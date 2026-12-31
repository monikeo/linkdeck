// SPDX-License-Identifier: GPL-3.0-only
//! Cable adapters, their addresses, and the network tools.

use crate::engine::{Msg, Topic};
use crate::shared::Shared;
use crate::{log, services};
use ld_core::command::{AddressInfo, Hop, Reply};
use ld_core::ethernet::{AddressSettings, slow_link, speed_from_name};
use ld_core::model::{Detail, Device, DeviceKind, Evidence, Link, State};
use ld_core::traffic::{Bytes, ProgramRate};
use ld_core::{Code, LdError, Result};
use ld_ipc::broker::{Action, AdapterChange};
use ld_win::net::{self, Adapter, AdapterKind, Echo};
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

pub fn read_cables() -> Vec<Device> {
    net::adapters()
        .unwrap_or_default()
        .into_iter()
        .filter(|a| a.kind == AdapterKind::Ethernet)
        .map(|a| {
            let mut d = Device::new(format!("eth:{}", a.guid), DeviceKind::Ethernet, &a.name);
            d.evidence = Evidence::Verified;
            let max = speed_from_name(&a.description);
            if a.up {
                d.link = Link::Connected;
                d.note = slow_link(a.link_mbps, max);
            }
            d.detail = Detail::Ethernet { link_mbps: if a.up { a.link_mbps } else { 0 }, max_mbps: max, address: a.ipv4().map(|x| x.0.to_string()) };
            d
        })
        .collect()
}

/// An adapter by its Windows name, its description, its ID, or simply “wifi” and “ethernet”.
fn adapter(name: &str) -> Result<Adapter> {
    let want = name.trim().to_lowercase();
    let kind = match want.as_str() {
        "wifi" | "wi-fi" => Some(AdapterKind::Wifi),
        "ethernet" | "cable" => Some(AdapterKind::Ethernet),
        _ => None,
    };
    let all = net::adapters()?;
    let exact = |a: &&Adapter| a.name.to_lowercase() == want || a.guid.to_lowercase() == want || want.ends_with(&a.guid.to_lowercase());
    all.iter()
        .find(exact)
        .or_else(|| all.iter().find(|a| Some(a.kind) == kind && a.up))
        .or_else(|| all.iter().find(|a| Some(a.kind) == kind || a.description.to_lowercase().contains(&want)))
        .cloned()
        .ok_or_else(|| LdError::not_found(name))
}

fn address_event(s: &Shared) {
    s.post(Msg::Changed(Topic::Cable));
    s.post(Msg::Changed(Topic::Wifi));
}

pub fn set_address(s: &Shared, name: &str, settings: AddressSettings) -> Result<Reply> {
    settings.check().map_err(|m| LdError::new(Code::BadRequest, m))?;
    let a = adapter(name)?;
    services::broker(Action::Adapter(AdapterChange::Address { adapter: a.guid.clone(), settings }))?;
    address_event(s);
    Ok(Reply::Done(format!("{} has the new settings. They go back in 20 seconds unless you keep them.", a.name)))
}

/// A network is known by its router, and the router only by a salted hash of its address.
fn key(store: &ld_store::Store, router: [u8; 6]) -> String {
    format!("{:016x}", store.network_hash(&format!("{router:02X?}")))
}

/// Keeps the tested settings, and remembers them for this network.
pub fn keep_address(s: &Shared) -> Result<Reply> {
    services::broker(Action::Adapter(AdapterChange::Keep))?;
    if let Some(a) = net::primary()
        && let Some(router) = a.gateway4().and_then(net::arp) {
            let store = s.store();
            store.save_profile(&key(&store, router), &ld_win::netcfg::current(&a).to_string())?;
        }
    address_event(s);
    Ok(Reply::Done("The new settings stay. LinkDeck also remembers them for this network.".into()))
}

pub fn restore_address(s: &Shared) -> Result<Reply> {
    services::broker(Action::Adapter(AdapterChange::Restore))?;
    address_event(s);
    Ok(Reply::Done("The earlier settings are back.".into()))
}

pub fn use_profile(s: &Shared, name: &str) -> Result<Reply> {
    let a = adapter(name)?;
    let router = a.gateway4().and_then(net::arp).ok_or_else(|| LdError::new(Code::NotFound, "The router did not answer, so LinkDeck cannot tell which network this is."))?;
    let text = {
        let store = s.store();
        store.profile(&key(&store, router))?
    };
    let settings = text.and_then(|t| t.parse().ok()).ok_or_else(|| LdError::new(Code::NotFound, "There are no saved settings for this network."))?;
    set_address(s, name, settings)
}

// ---- Tools -------------------------------------------------------------------------------------

pub fn addresses() -> Result<Reply> {
    let text = |v: &[IpAddr]| v.iter().map(ToString::to_string).collect();
    Ok(Reply::Addresses(
        net::adapters()?
            .into_iter()
            .map(|a| AddressInfo {
                kind: format!("{:?}", a.kind),
                addresses: a.addresses.iter().map(|(ip, p)| format!("{ip}/{p}")).collect(),
                gateways: text(&a.gateways),
                name_servers: text(&a.name_servers),
                adapter: a.name,
                up: a.up,
                mac: a.mac,
                link_mbps: a.link_mbps,
            })
            .collect(),
    ))
}

fn resolve(host: &str) -> Result<Vec<IpAddr>> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(vec![ip]);
    }
    if host.eq_ignore_ascii_case("router") {
        let gateway = net::primary().and_then(|a| a.gateway4());
        return gateway.map(|g| vec![g.into()]).ok_or_else(|| LdError::new(Code::NotFound, "This PC has no router right now. Connect to a network first."));
    }
    if host.is_empty() || host.len() > 253 || host.contains([' ', '/']) {
        return Err(LdError::new(Code::BadRequest, "Enter a name such as example.com, or an address such as 192.168.1.1."));
    }
    let mut out: Vec<IpAddr> = (host, 0)
        .to_socket_addrs()
        .map_err(|_| LdError::new(Code::NotFound, format!("“{host}” cannot be found. Check the spelling, or let LinkDeck check the internet connection.")))?
        .map(|a| a.ip())
        .collect();
    out.dedup();
    Ok(out)
}

fn resolve4(host: &str) -> Result<Ipv4Addr> {
    let all = resolve(host)?;
    all.iter()
        .find_map(|ip| match ip {
            IpAddr::V4(v) => Some(*v),
            IpAddr::V6(v) => v.to_ipv4_mapped(),
        })
        .ok_or_else(|| LdError::new(Code::Unsupported, format!("“{host}” has only IPv6 addresses, which this check cannot use. Test one of its ports instead, such as 443.")))
}

pub fn ping(s: &Shared, host: &str, count: u32) -> Result<Reply> {
    let to = resolve4(host)?;
    let is_router = net::primary().and_then(|a| a.gateway4()) == Some(to);
    let mut micros = Vec::new();
    let start = Instant::now();
    for i in 0..count.clamp(1, 600) {
        // One check a second, whatever the replies take.
        std::thread::sleep(Duration::from_secs(u64::from(i)).saturating_sub(start.elapsed()));
        let r = match net::ping(to, 64, Duration::from_secs(1))? {
            Echo::Reply { micros, .. } => Some(micros),
            _ => None,
        };
        if is_router {
            let mut lag = s.lag.lock().unwrap();
            // A lost reply counts as a long delay. Ten minutes of samples are enough to see a cycle.
            lag.push((ld_win::system::now() as u32, r.unwrap_or(1_000_000)));
            let extra = lag.len().saturating_sub(600);
            lag.drain(..extra);
        }
        micros.push(r);
    }
    let good: Vec<u32> = micros.iter().flatten().copied().collect();
    let ms = |v: u32| f64::from(v) / 1000.0;
    let summary = match (good.iter().min(), good.iter().max()) {
        (Some(min), Some(max)) => {
            let average = good.iter().map(|v| u64::from(*v)).sum::<u64>() / good.len() as u64;
            format!("{} of {} answered, {:.1} / {:.1} / {:.1} ms (fastest / average / slowest)", good.len(), micros.len(), ms(*min), ms(average as u32), ms(*max))
        }
        _ => format!("{to} did not answer. Some devices never answer pings, so this alone proves little."),
    };
    Ok(Reply::Ping { address: to.into(), micros, summary })
}

pub fn route(host: &str) -> Result<Reply> {
    let to = resolve4(host)?;
    let mut hops = Vec::new();
    for ttl in 1..=30u8 {
        let answer = (0..2).find_map(|_| match net::ping(to, ttl, Duration::from_millis(800)) {
            Ok(Echo::Reply { from, micros }) => Some((from, micros, true)),
            Ok(Echo::Expired { from, micros }) => Some((from, micros, false)),
            _ => None,
        });
        hops.push(Hop { number: u32::from(ttl), address: answer.map(|a| a.0.into()), micros: answer.map(|a| a.1) });
        let silent = hops.iter().rev().take_while(|h| h.address.is_none()).count();
        if answer.is_some_and(|a| a.2) || silent >= 5 {
            break;
        }
    }
    Ok(Reply::Route(hops))
}

pub fn lookup(s: &Shared, name: &str) -> Result<Reply> {
    let blocked_by = services::who_blocks(s, name);
    let start = Instant::now();
    let found = resolve(name);
    let micros = start.elapsed().as_micros() as u32;
    if let Some(rule) = &blocked_by {
        *s.own_block.lock().unwrap() = Some((name.into(), rule.clone(), ld_win::system::now()));
        s.post(Msg::Changed(Topic::Faults));
        return Ok(Reply::Lookup { name: name.into(), addresses: vec![], blocked_by, micros });
    }
    Ok(Reply::Lookup { name: name.into(), addresses: found?, blocked_by, micros })
}

pub fn port(host: &str, port: u16) -> Result<Reply> {
    let mut last = None;
    for ip in resolve(host)?.into_iter().take(4) {
        let start = Instant::now();
        match TcpStream::connect_timeout(&SocketAddr::new(ip, port), Duration::from_secs(2)) {
            Ok(_) => return Ok(Reply::Done(format!("Port {port} on {host} is open. It answered in {:.0} ms.", start.elapsed().as_secs_f64() * 1000.0))),
            Err(e) => last = Some(e),
        }
    }
    let why = match last.map(|e| e.kind()) {
        Some(std::io::ErrorKind::ConnectionRefused) => "is closed. The device answers, but nothing listens on that port",
        _ => "does not answer. A firewall may be dropping the request, or the device is off",
    };
    Err(LdError::new(Code::Blocked, format!("Port {port} on {host} {why}.")))
}

/// Devices on the local network. Only on a network the user marked as private.
pub fn devices(s: &Shared) -> Result<Reply> {
    if !net::on_private_network() {
        return Err(LdError::new(
            Code::Blocked,
            "This network is marked as public, and looking around on a public network is not polite. If it is your own, set it to private in Windows settings under Network.",
        ));
    }
    let a = net::primary().ok_or_else(|| LdError::new(Code::NotFound, "This PC is not on a network."))?;
    let mut list = net::neighbours(&a, &[])?;
    let store = s.store();
    // Hardware addresses are remembered only as salted hashes. On the first look nothing counts as new.
    let first = !store.known_apps()?.iter().any(|k| k.starts_with("lan:"));
    for n in &mut list {
        let hash = store.network_hash(&n.mac);
        n.new = store.remember_app(&format!("lan:{hash:016x}"), ld_win::system::now())? && !first;
    }
    Ok(Reply::Neighbours(list))
}

pub fn wake(mac: &str) -> Result<Reply> {
    let address = ld_core::bluetooth::parse_address(mac).ok_or_else(|| LdError::new(Code::BadRequest, "Enter a hardware address such as AA:BB:CC:DD:EE:FF."))?;
    net::wake(address)?;
    Ok(Reply::Done("The wake-up packet is sent. The device needs “Wake on LAN” switched on in its own settings.".into()))
}

/// Where the counters stood at one moment. Rates are the difference to the next one.
struct Sample {
    round: u32,
    at: Instant,
    adapters: Vec<(String, u32, Bytes)>,
    guard: Option<services::Meter>,
}

/// The last look of an open traffic screen, which asks once a second.
static LAST: Mutex<Option<Sample>> = Mutex::new(None);

/// Counts the changes of the network, so a sample from before one is not used after it.
static ROUND: AtomicU32 = AtomicU32::new(0);

/// An adapter came, left or changed.
pub fn adapters_changed() {
    ROUND.fetch_add(1, Ordering::SeqCst);
}

/// Nobody shows traffic any more, so the guard's line can be closed too.
pub fn forget_rates() {
    LAST.lock().unwrap().take();
}

fn bytes(index: u32) -> Option<Bytes> {
    // Software adapters would count the same bytes a second time.
    net::counters(index).filter(|c| c.3).map(|c| Bytes { received: c.0, sent: c.1 })
}

/// What uses the network right now: over the last second, or since the previous look.
pub fn top(s: &Shared, wait: bool) -> Result<Reply> {
    let round = ROUND.load(Ordering::SeqCst);
    let last = if wait { None } else { LAST.lock().unwrap().take().filter(|l| l.round == round && l.at.elapsed() < Duration::from_secs(5)) };
    let mut measured = wait || last.is_some();
    let mut last = match last {
        Some(l) => l,
        None => {
            let up = net::adapters()?.into_iter().filter(|a| a.up);
            Sample { round, at: Instant::now(), adapters: up.filter_map(|a| Some((a.name, a.index, bytes(a.index)?))).collect(), guard: services::Meter::open(s) }
        }
    };
    if last.guard.is_none() {
        // Counting per program can be switched on while the screen is open.
        last.guard = services::Meter::open(s);
    }
    if wait {
        std::thread::sleep(Duration::from_secs(1));
    }
    let seconds = last.at.elapsed().as_secs_f64();
    measured &= seconds > 0.2;
    let rate = |new: u64, old: u64| if measured { (new.saturating_sub(old) as f64 / seconds) as u64 } else { 0 };
    let live = last.guard.as_mut().and_then(services::Meter::rates).map(|l| if measured { l } else { vec![] });
    last.at = Instant::now();
    let mut adapters: Vec<(String, Bytes)> = Vec::new();
    for (name, index, old) in &mut last.adapters {
        let Some(new) = bytes(*index) else { continue };
        adapters.push((name.clone(), Bytes { received: rate(new.received, old.received), sent: rate(new.sent, old.sent) }));
        *old = new;
    }
    adapters.sort_by_key(|a| std::cmp::Reverse(a.1.total()));
    if !wait {
        // The same line to the guard is used again. A failed one is opened anew next time.
        *LAST.lock().unwrap() = Some(last).filter(|l| l.guard.is_none() || live.is_some());
    }

    let mut open: BTreeMap<String, u32> = BTreeMap::new();
    // Connections that are only waiting to be forgotten belong to no program any more.
    for c in net::connections(false)?.into_iter().filter(|c| c.pid != 0) {
        *open.entry(c.program).or_default() += 1;
    }
    let detailed = live.is_some();
    let mut programs: Vec<ProgramRate> = match live {
        Some(rows) => rows.into_iter().map(|(app, per_second)| ProgramRate { connections: open.get(&app).copied().unwrap_or(0), signed_by: None, app, per_second }).collect(),
        None => open.into_iter().map(|(app, connections)| ProgramRate { app, connections, per_second: Bytes::default(), signed_by: None }).collect(),
    };
    programs.retain(|p| p.per_second.total() > 0 || p.connections > 0);
    programs.sort_by_key(|p| std::cmp::Reverse((p.per_second.total(), p.connections)));
    programs.truncate(100);
    let shown = programs.iter_mut().take(30);
    if wait {
        shown.for_each(|p| p.signed_by = services::publisher(&p.app));
    } else {
        // Reading a signature takes longer than an open screen should wait. The next answer has it.
        let unknown: Vec<String> = shown.filter_map(|p| services::known_publisher(&p.app).map(|k| p.signed_by = k).is_none().then(|| p.app.clone())).collect();
        services::learn_publishers(unknown);
    }
    Ok(Reply::Traffic { programs, adapters, alerts: s.alerts.lock().unwrap().iter().rev().cloned().collect(), detailed, measured })
}

// ---- Report ------------------------------------------------------------------------------------

/// Everything a bug report needs, with names replaced by codes that differ on every run.
pub fn report(s: &Shared, state: &State, faults: &[ld_core::rules::Finding]) -> String {
    use std::fmt::Write;
    let mut t = String::new();
    let _ = writeln!(t, "LinkDeck {}, Windows {}, {}", env!("CARGO_PKG_VERSION"), ld_win::system::os_build(), std::env::consts::ARCH);
    let _ = writeln!(t, "Abilities: {:?}", s.caps());
    let _ = writeln!(t, "Location access: {:?}", state.location_allowed);
    let _ = writeln!(t, "\nAdapters");
    for a in net::adapters().unwrap_or_default() {
        let _ = writeln!(
            t,
            "  {} {:?} up={} {} Mbps, {} addresses, router={}, automatic={}",
            a.description,
            a.kind,
            a.up,
            a.link_mbps,
            a.addresses.len(),
            a.gateway4().is_some(),
            a.dhcp
        );
    }
    let _ = writeln!(t, "\nDrivers");
    for d in ld_win::usb::radio_drivers() {
        let _ = writeln!(t, "  {} {} ({})", d.name, d.version, d.inf);
    }
    let _ = writeln!(t, "\nDevices");
    for d in state.devices.values() {
        let detail = match &d.detail {
            Detail::Wifi { band, channel, rssi, quality, tx_mbps, rx_mbps, low_latency, .. } => format!("band {band:?}, channel {channel}, {rssi:?} dBm, {quality}%, {tx_mbps}/{rx_mbps} Mbps, low latency {low_latency}"),
            Detail::Ethernet { link_mbps, max_mbps, .. } => format!("{link_mbps} of {max_mbps:?} Mbps"),
            Detail::Usb { speed, capable, removable, problem, .. } => format!("{speed:?} of {capable:?}, removable {removable}, problem {problem:?}"),
            other => format!("{other:?}"),
        };
        let _ = writeln!(t, "  {} {} ({:?}): {detail}", s.code(d.kind.label(), &d.id.0), d.link_text(), d.evidence);
    }
    let _ = writeln!(t, "\nRadios: {:?}", state.radios);
    let _ = writeln!(t, "Hotspot: supported {}, on {}, always on {}, {} devices", state.hotspot.supported, state.hotspot.on, state.hotspot.always_on, state.hotspot.clients.len());
    let _ = writeln!(t, "\nServices");
    for n in ["WlanSvc", "bthserv", "Audiosrv", ld_win::service::BROKER, ld_win::service::GUARD] {
        let _ = writeln!(t, "  {n}: {:?}", ld_win::service::status(n));
    }
    let _ = writeln!(t, "\nReach: {:?}", net::reach());
    let _ = writeln!(t, "Faults: {:?}", faults.iter().map(|f| f.rule).collect::<Vec<_>>());
    let _ = writeln!(t, "\nCrashes");
    for (at, what) in ld_core::crash::for_report(&ld_win::crash::read(&s.folder), 10) {
        let _ = writeln!(t, "  {}, {what}", ld_win::system::local_text(at));
    }
    let _ = writeln!(t, "\nLog\n{}", log::tail(&s.folder, 80));
    t
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn odd_host_names_are_refused_before_any_lookup() {
        for bad in ["", "a b", "http://example.com/", &"x".repeat(300)] {
            assert_eq!(resolve(bad).unwrap_err().code, Code::BadRequest, "{bad}");
        }
        assert_eq!(resolve("127.0.0.1").unwrap(), [IpAddr::V4(Ipv4Addr::LOCALHOST)]);
    }
}
