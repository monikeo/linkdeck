// SPDX-License-Identifier: GPL-3.0-only
//! The ten actions. Everything that is saved for later sits in the machine registry, where only
//! administrators can write, so it survives a crash of the broker and a restart of the PC.

use ld_core::ethernet::AddressSettings;
use ld_core::{Code, LdError, Result};
use ld_ipc::broker::{Action, AdapterChange, Answer, RemoveRules, Rule};
use ld_ipc::guard;
use ld_win::net::{self, Adapter};
use ld_win::wfp::{self, Engine, Pause};
use ld_win::{etw, netcfg, registry, service, system, usb};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant};

const TEST_TIME: Duration = Duration::from_secs(20);
/// Registry value with the adapter under test and its old settings.
const TEST: &str = "test";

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
                Rule::Http { browsers, near, sites } => {
                    // The guard may have lost this, for example to a program that resets Windows' filter. The rule
                    // itself works without it.
                    let _ = wfp::guard_may_watch(true);
                    e.block_http(&browsers, &near, &sites).inspect(|all| drop(e.guard_may_read(all)))
                }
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
            registry::write(&format!("dns.{}", a.guid), &join(&newest(&[], &netcfg::current(a).name_servers), None))?;
            let mut all = listed();
            if !all.iter().any(|x| x.eq_ignore_ascii_case(&a.guid)) {
                all.push(a.guid.clone());
            }
            registry::write(netcfg::SENT_HERE, &all.join(","))?;
        }
        Some(saved) => {
            let chosen: Vec<IpAddr> = [false, true].iter().flat_map(|v6| netcfg::addresses(&netcfg::name_servers(&a.guid, *v6).unwrap_or_default())).collect();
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
    let of = |list: &[IpAddr], v6: bool| list.iter().copied().filter(|s| s.is_ipv6() == v6 && !netcfg::is_guard(s)).collect::<Vec<_>>();
    [false, true].into_iter().flat_map(|v6| Some(of(chosen, v6)).filter(|c| !c.is_empty()).unwrap_or_else(|| of(saved, v6))).collect()
}

fn listed() -> Vec<String> {
    registry::read(netcfg::SENT_HERE).unwrap_or_default().split(',').filter(|s| !s.is_empty()).map(String::from).collect()
}

/// What an adapter gets when its lookups leave the guard. `None` leaves it alone: somebody chose another server
/// in the meantime, and the old one must not come back over it.
fn old_servers(now: &[IpAddr], saved: &[IpAddr], v6: bool) -> Option<String> {
    let ours = now.is_empty() || now.iter().any(netcfg::is_guard);
    ours.then(|| join(&newest(saved, now), Some(v6)))
}

fn give_back(id: &str) -> Result<()> {
    let saved = netcfg::saved_name_servers(id).unwrap_or_default();
    for v6 in [false, true] {
        let now = netcfg::addresses(&netcfg::name_servers(id, v6)?);
        if let Some(old) = old_servers(&now, &saved, v6) {
            netcfg::set_name_servers(id, v6, &old)?;
        }
    }
    Ok(())
}

/// Gives every adapter its own name servers back. One that fails does not keep the others waiting.
pub fn restore_names() -> Result<()> {
    let (mut first_error, mut left) = (None, vec![]);
    for id in listed() {
        match give_back(&id) {
            Ok(()) => registry::delete(&format!("dns.{id}"))?,
            Err(e) if adapter_by_id(&id).is_ok() => {
                first_error.get_or_insert(e);
                left.push(id);
            }
            // The adapter is gone, and its settings with it.
            Err(_) => registry::delete(&format!("dns.{id}"))?,
        }
    }
    if left.is_empty() { registry::delete(netcfg::SENT_HERE)? } else { registry::write(netcfg::SENT_HERE, &left.join(","))? }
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
    // The running helper service may hold a pause, and Windows keeps the filter for as long as it does.
    let _ = service::stop(service::BROKER);
    restore_names()?;
    Held::default().end_test();
    let rules = Engine::open()?.remove_all()?;
    // While the service is there, Windows still knows its name.
    if service::status(service::GUARD) != service::Status::Missing {
        wfp::guard_may_watch(false)?;
    }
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
        assert!(newest(&[], &ips("127.0.0.1 ::1")).is_empty(), "going back to the guard itself would end all lookups");
        assert_eq!(newest(&[], &ips("127.0.0.2")), ips("127.0.0.2"), "another program of the person may listen there");
    }

    #[test]
    fn old_servers_never_replace_a_newer_choice() {
        let ips = |t: &str| netcfg::addresses(t);
        let back = |now: &str, saved: &str| old_servers(&ips(now), &ips(saved), false);
        assert_eq!(back("127.0.0.1", "1.1.1.1").as_deref(), Some("1.1.1.1"));
        assert_eq!(back("127.0.0.1", "").as_deref(), Some(""), "back to automatic");
        assert_eq!(back("", "1.1.1.1").as_deref(), Some("1.1.1.1"), "a program put it to automatic");
        assert_eq!(back("9.9.9.9", "1.1.1.1"), None);
        assert_eq!(back("127.0.0.1,9.9.9.9", "1.1.1.1").as_deref(), Some("9.9.9.9"));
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
