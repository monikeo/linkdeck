// SPDX-License-Identifier: GPL-3.0-only
//! The ten actions. Everything that is saved for later sits in the machine registry, where only
//! administrators can write, so it survives a crash of the broker and a restart of the PC.

use ld_core::ethernet::AddressSettings;
use ld_core::{Code, LdError, Result};
use ld_ipc::broker::{Action, AdapterChange, Answer, RemoveRules, Rule};
use ld_ipc::guard;
use ld_win::net::{self, Adapter};
use ld_win::wfp::{Engine, Pause};
use ld_win::{etw, netcfg, registry, service, system, usb};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant};

const TEST_TIME: Duration = Duration::from_secs(20);
/// Registry value with the adapter under test and its old settings.
const TEST: &str = "test";
/// Registry value with every adapter whose lookups go to the guard.
const ADAPTERS: &str = "adapters";

/// What the broker keeps alive between calls.
#[derive(Default)]
pub struct Held {
    pause: Mutex<Option<(Pause, Instant)>>,
    test: Mutex<Option<Instant>>,
}

impl Held {
    pub fn waiting(&self) -> bool {
        self.pause.lock().unwrap().is_some() || self.test.lock().unwrap().is_some()
    }

    /// Ends what has run out: a pause in blocking, or an address nobody confirmed.
    pub fn tick(&self) {
        self.pause.lock().unwrap().take_if(|p| Instant::now() >= p.1);
        if self.test.lock().unwrap().is_some_and(|t| Instant::now() >= t) {
            self.end_test();
        }
    }

    /// Puts the settings from before a test back, if there is one.
    pub fn end_test(&self) {
        let mut t = self.test.lock().unwrap();
        *t = None;
        if let Some((adapter, old)) = registry::read(TEST).as_deref().and_then(split_test) {
            // The adapter may be unplugged. Its old settings then wait for the next start.
            if adapter_by_id(&adapter).and_then(|a| apply(&a, &old)).is_ok() {
                let _ = registry::delete(TEST);
            }
        }
    }
}

fn split_test(text: &str) -> Option<(String, AddressSettings)> {
    let (adapter, settings) = text.split_once('|')?;
    Some((adapter.into(), settings.parse().ok()?))
}

fn adapter_by_id(id: &str) -> Result<Adapter> {
    net::adapters()?.into_iter().find(|a| a.guid.eq_ignore_ascii_case(id)).ok_or_else(|| LdError::new(Code::NotFound, "That network adapter is not there any more."))
}

pub fn act(action: Action, held: &Held) -> Result<Answer> {
    let done = |()| Answer::Done;
    match action {
        Action::RestartDevice { instance } => usb::restart(&instance).map(done),
        Action::SetDeviceEnabled { instance, on } => usb::set_enabled(&instance, on).map(done),
        Action::RollBackDriver { instance } => {
            system::restore_point("LinkDeck: before returning to an earlier driver");
            usb::roll_back(&instance).map(Answer::RestartNeeded)
        }
        Action::RestartService(s) => {
            // A service that is stopped already only needs the second half.
            let _ = service::stop(s.name());
            service::start(s.name()).map(done)
        }
        Action::SetPowerSaving { instance, on } => netcfg::set_power_saving(&instance, on).map(done),
        Action::VolumeOffline { letter } => netcfg::volume_offline(letter).map(done),
        Action::AddRule(rule) => {
            let e = Engine::open()?;
            match rule {
                Rule::App(path) => e.block_app(&path),
                Rule::Address(ip) => e.block_address(ip),
                Rule::Range(r) => e.block_ranges("LinkDeck: block range", &[r]),
                Rule::BadNetworks(list) => e.block_ranges("LinkDeck: known bad networks", &list),
            }
            .map(Answer::Rules)
        }
        Action::RemoveRules(RemoveRules::These(ids)) => Engine::open()?.remove(&ids).map(|()| Answer::Removed(ids.len() as u32)),
        Action::RemoveRules(RemoveRules::All) => {
            held.pause.lock().unwrap().take();
            Engine::open()?.remove_all().map(|n| Answer::Removed(n as u32))
        }
        Action::RemoveRules(RemoveRules::Pause { seconds }) => {
            let mut p = held.pause.lock().unwrap();
            let until = Instant::now() + Duration::from_secs(seconds);
            match &mut *p {
                Some(p) => p.1 = until,
                None => *p = Some((Pause::begin()?, until)),
            }
            Ok(Answer::Done)
        }
        Action::RemoveRules(RemoveRules::Resume) => {
            held.pause.lock().unwrap().take();
            Ok(Answer::Done)
        }
        Action::Guard { on: true } => {
            service::start(service::GUARD)?;
            // Otherwise counting would end with the next restart of the PC, and nobody would notice.
            service::set_auto_start(service::GUARD, true).map(done)
        }
        Action::Guard { on: false } => {
            // Lookups leave the guard before it stops, so there is no moment without a name server.
            restore_names()?;
            service::stop(service::GUARD)?;
            service::set_auto_start(service::GUARD, false).map(done)
        }
        Action::Adapter(change) => adapter(change, held).map(done),
    }
}

fn adapter(change: AdapterChange, held: &Held) -> Result<()> {
    match change {
        AdapterChange::Address { adapter, settings } => {
            let a = adapter_by_id(&adapter)?;
            let mut t = held.test.lock().unwrap();
            if t.is_some() {
                return Err(LdError::new(Code::Busy, "Another address is being tested. Keep it or put the old one back first."));
            }
            let old = netcfg::current(&a);
            registry::write(TEST, &format!("{}|{old}", a.guid))?;
            if let Err(e) = apply(&a, &settings) {
                let _ = apply(&a, &old);
                let _ = registry::delete(TEST);
                return Err(e);
            }
            *t = Some(Instant::now() + TEST_TIME);
            Ok(())
        }
        AdapterChange::Keep => {
            *held.test.lock().unwrap() = None;
            registry::delete(TEST)
        }
        AdapterChange::Restore => {
            held.end_test();
            Ok(())
        }
        AdapterChange::GuardNames { adapter } => send_names_to_guard(&adapter_by_id(&adapter)?),
        AdapterChange::RestoreNames => restore_names(),
        AdapterChange::ClearNames => net::flush_names(),
        AdapterChange::Priority { adapter, metric } => netcfg::set_priority(adapter_by_id(&adapter)?.index, metric),
    }
}

/// Sets address and name servers. While the guard answers lookups for this adapter, the servers are
/// only written down for it, and the adapter keeps pointing at the guard.
fn apply(a: &Adapter, settings: &AddressSettings) -> Result<()> {
    netcfg::set_address(a.index, &a.guid, settings)?;
    if netcfg::saved_name_servers(&a.guid).is_some() {
        registry::write(&format!("dns.{}", a.guid), &join(&settings.name_servers, None))?;
        point_at_guard(&a.guid)?;
    }
    net::flush_names()
}

fn join(servers: &[IpAddr], v6: Option<bool>) -> String {
    servers.iter().filter(|s| v6.is_none_or(|v| s.is_ipv6() == v)).map(ToString::to_string).collect::<Vec<_>>().join(",")
}

fn point_at_guard(id: &str) -> Result<()> {
    netcfg::set_name_servers(id, false, "127.0.0.1")?;
    // Without this, Windows would ask the network's IPv6 name server and go around the guard.
    if guard::answers(true) { netcfg::set_name_servers(id, true, "::1") } else { Ok(()) }
}

fn send_names_to_guard(a: &Adapter) -> Result<()> {
    // Never point the PC at a name server that does not answer.
    if !guard::answers(false) {
        return Err(LdError::new(Code::NeedsGuard, "The guard does not answer lookups yet, so nothing was changed. Try again in a moment."));
    }
    match netcfg::saved_name_servers(&a.guid) {
        None => {
            // Saved first and changed second: whatever happens in between, the old servers are known.
            registry::write(&format!("dns.{}", a.guid), &join(&netcfg::current(a).name_servers, None))?;
            let mut all = listed();
            all.push(a.guid.clone());
            registry::write(ADAPTERS, &all.join(","))?;
        }
        Some(saved) => {
            let chosen: Vec<IpAddr> = [false, true].iter().flat_map(|v6| netcfg::name_servers(&a.guid, *v6).unwrap_or_default().split([',', ' ']).filter_map(|s| s.parse().ok()).collect::<Vec<_>>()).collect();
            registry::write(&format!("dns.{}", a.guid), &join(&newest(&saved, &chosen), None))?;
        }
    }
    point_at_guard(&a.guid)?;
    service::set_auto_start(service::GUARD, true)?;
    net::flush_names()
}

/// The servers to go back to one day. One that was chosen since the last time replaces the saved ones of its
/// kind, so it is not lost.
fn newest(saved: &[IpAddr], chosen: &[IpAddr]) -> Vec<IpAddr> {
    let of = |list: &[IpAddr], v6: bool| list.iter().copied().filter(|s| s.is_ipv6() == v6 && !s.is_loopback()).collect::<Vec<_>>();
    [false, true].into_iter().flat_map(|v6| Some(of(chosen, v6)).filter(|c| !c.is_empty()).unwrap_or_else(|| of(saved, v6))).collect()
}

fn listed() -> Vec<String> {
    registry::read(ADAPTERS).unwrap_or_default().split(',').filter(|s| !s.is_empty()).map(String::from).collect()
}

/// Gives every adapter its own name servers back. One that fails does not keep the others waiting.
pub fn restore_names() -> Result<()> {
    let (mut first_error, mut left) = (None, vec![]);
    for id in listed() {
        let old = netcfg::saved_name_servers(&id).unwrap_or_default();
        let r = netcfg::set_name_servers(&id, false, &join(&old, Some(false))).and_then(|()| netcfg::set_name_servers(&id, true, &join(&old, Some(true))));
        match r {
            Ok(()) => registry::delete(&format!("dns.{id}"))?,
            Err(e) if adapter_by_id(&id).is_ok() => {
                first_error.get_or_insert(e);
                left.push(id);
            }
            // The adapter is gone, and its settings with it.
            Err(_) => registry::delete(&format!("dns.{id}"))?,
        }
    }
    if left.is_empty() { registry::delete(ADAPTERS)? } else { registry::write(ADAPTERS, &left.join(","))? }
    // A guard that still runs goes on counting traffic, so it also starts with Windows again.
    if service::status(service::GUARD) == service::Status::Stopped {
        let _ = service::set_auto_start(service::GUARD, false);
        // One that crashed could not end the recording itself.
        etw::stop();
    }
    let _ = net::flush_names();
    first_error.map_or(Ok(()), Err)
}

/// The guard's lists and its copy of the settings, in the profile of the account it runs under.
fn guard_data() -> Option<PathBuf> {
    Some(PathBuf::from(std::env::var_os("SystemRoot")?).join(r"ServiceProfiles\LocalService\AppData\Local\LinkDeck"))
}

/// Leaves the PC as it was before LinkDeck: name servers, address, block rules, services, saved values.
pub fn uninstall() -> Result<()> {
    if !system::is_admin() {
        return Err(LdError::new(Code::NeedsAdmin, "Removing the services needs an administrator."));
    }
    restore_names()?;
    Held::default().end_test();
    let rules = Engine::open()?.remove_all()?;
    service::uninstall(service::GUARD)?;
    // The recording belongs to Windows and outlives a guard that crashed.
    etw::stop();
    service::uninstall(service::BROKER)?;
    registry::delete_all()?;
    // A file that stays behind does no harm, so it does not stop the uninstall.
    if let Some(folder) = guard_data()
        && let Err(e) = std::fs::remove_dir_all(&folder)
        && e.kind() != std::io::ErrorKind::NotFound
    {
        println!("The guard's lists could not be deleted ({e}). They are in {}.", folder.display());
    }
    println!("LinkDeck's services and {rules} block rules are removed. Your name servers are as before.");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_server_chosen_in_between_is_kept() {
        let ips = |t: &str| t.split(' ').filter_map(|s| s.parse().ok()).collect::<Vec<IpAddr>>();
        assert_eq!(newest(&ips("1.1.1.1 2606:4700::1111"), &ips("127.0.0.1 ::1")), ips("1.1.1.1 2606:4700::1111"), "the guard's own address is no choice");
        assert_eq!(newest(&ips("1.1.1.1 2606:4700::1111"), &ips("9.9.9.9 ::1")), ips("9.9.9.9 2606:4700::1111"));
        assert!(newest(&[], &[]).is_empty());
    }

    #[test]
    fn an_interrupted_test_can_be_read_back() {
        let (id, s) = split_test("{01234567-89AB-CDEF-0123-456789ABCDEF}|192.168.1.20/24 192.168.1.1 dns 1.1.1.1").unwrap();
        assert_eq!(id.len(), 38);
        assert_eq!(s.to_string(), "192.168.1.20/24 192.168.1.1 dns 1.1.1.1");
        assert!(split_test("nonsense").is_none());
        assert!(split_test("{x}|nonsense").is_none());
    }

    #[test]
    fn servers_split_by_family() {
        let all: Vec<IpAddr> = ["1.1.1.1", "2606:4700:4700::1111", "9.9.9.9"].iter().map(|s| s.parse().unwrap()).collect();
        assert_eq!(join(&all, Some(false)), "1.1.1.1,9.9.9.9");
        assert_eq!(join(&all, Some(true)), "2606:4700:4700::1111");
        assert_eq!(join(&all, None), "1.1.1.1,2606:4700:4700::1111,9.9.9.9");
        assert_eq!(join(&[], None), "", "empty means automatic");
    }

    #[test]
    fn nothing_waits_at_the_start() {
        let h = Held::default();
        h.tick();
        assert!(!h.waiting());
    }
}
