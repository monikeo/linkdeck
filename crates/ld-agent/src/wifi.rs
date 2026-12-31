// SPDX-License-Identifier: GPL-3.0-only
//! Wi-Fi: the row in the window, the network list, connecting, and low-latency mode.

use crate::engine::{Msg, Topic, low_latency_event, requested};
use crate::shared::Shared;
use ld_core::caps::{QualitySource, quality_source};
use ld_core::command::{Reply, Secret};
use ld_core::model::{Detail, Device, DeviceId, DeviceKind, Event, Evidence, Link, Subject};
use ld_core::wifi::{Auth, Band, Network, channel, group, reason_text};
use ld_core::{Code, LdError, Result};
use ld_win::net::{self, Echo};
use ld_win::system::now;
use ld_win::wlan::{Interface, LatencyGuard, WlanEvent};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::sync::mpsc::Receiver;
use std::time::{Duration, Instant};

fn id_of(i: &Interface) -> DeviceId {
    DeviceId(format!("wifi:{}", i.id()))
}

pub fn read(s: &Shared) -> Vec<Device> {
    let Some((w, all)) = s.wlan() else { return vec![] };
    let (low, caps) = (s.latency.lock().unwrap().is_some(), s.caps());
    all.into_iter()
        .map(|i| {
            let mut d = Device::new(id_of(&i).0, DeviceKind::Wifi, "Wi-Fi");
            d.evidence = Evidence::Verified;
            if !i.connected {
                return d;
            }
            let current = w.current(&i.guid).ok().flatten();
            let name = current.as_ref().map(|c| c.ssid.clone()).or_else(net::wifi_name).unwrap_or_else(|| "Wi-Fi".into());
            let quality = match quality_source(caps, current.is_some()) {
                QualitySource::Realtime => w.realtime(&i.guid).ok(),
                _ => None,
            }
            .or_else(|| {
                // Older versions give one value for the link. Its frequency comes from the access point.
                let c = current.as_ref()?;
                let mut q = c.quality.clone();
                if let Some(p) = w.access_points(&i.guid).ok()?.into_iter().find(|p| p.bssid == c.bssid) {
                    q.links = vec![(p.khz, p.rssi)];
                }
                Some(q)
            })
            .unwrap_or_default();
            // Wi-Fi 7 can use several links at once. The strongest one speaks for the row.
            let best = quality.links.iter().max_by_key(|l| l.1).copied();
            d.name = ld_core::text::clean_name(&name);
            d.link = Link::Connected;
            d.detail = Detail::Wifi {
                ssid: name,
                band: best.and_then(|l| Band::from_khz(l.0)),
                channel: best.map_or(0, |l| channel(l.0)),
                rssi: best.map(|l| l.1),
                quality: quality.percent,
                tx_mbps: quality.tx_mbps,
                rx_mbps: quality.rx_mbps,
                low_latency: low,
            };
            d
        })
        .collect()
}

/// One Wi-Fi connection in the driver journal, from its start to its end.
pub struct Span {
    row: i64,
    name: String,
    network: u64,
    band: u8,
}

/// Keeps the driver journal in step with what was just read. It runs when Windows reports a change,
/// so a connection that lasts all day costs two short writes and no timer.
pub fn journal(s: &Shared, list: &[Device]) {
    let mut open = s.span.lock().unwrap();
    let mut save = || -> Result<()> {
        let now = now();
        let current = list.iter().find_map(|d| if let Detail::Wifi { ssid, band, .. } = &d.detail { Some((d, ssid, band.map_or(0, |b| b as u8 + 1))) } else { None });
        // A quick reconnect can hide the gap, so a drop always ends the old connection.
        let dropped = s.wifi_dropped.swap(false, Ordering::SeqCst);
        if let Some(o) = open.take_if(|o| dropped || current.is_none_or(|c| *c.1 != o.name)) {
            s.store().link_down(o.row, now, dropped)?;
        }
        let Some((d, name, band)) = current else { return Ok(()) };
        let known = open.as_ref().map_or(0, |o| o.network);
        let network = if known == 0 { router_hash(s) } else { known };
        match open.as_mut() {
            Some(o) => {
                if (o.network, o.band) != (network, band) {
                    (o.network, o.band) = (network, band);
                }
                s.store().link_seen(o.row, now, network, band)
            }
            None => {
                let store = s.store();
                let row = store.link_up(store.device(&d.id, d.kind, "Wi-Fi", now)?, now, network, band)?;
                *open = Some(Span { row, name: name.clone(), network, band });
                Ok(())
            }
        }
    };
    if let Err(e) = save() {
        s.log(&format!("connection not saved: {}", e.message));
    }
}

/// The router's hardware address tells networks apart without location access. Only its salted hash
/// is kept, and 0 means that the router is not known yet.
fn router_hash(s: &Shared) -> u64 {
    let router = net::adapters().ok().and_then(|a| a.into_iter().find(|a| a.kind == net::AdapterKind::Wifi && a.up)?.gateway4()).and_then(net::arp);
    router.map_or(0, |m| s.store().network_hash(&format!("{m:02X?}")))
}

/// Ends the current record, before sleep and before LinkDeck stops.
pub fn close_journal(s: &Shared) {
    if let Some(o) = s.span.lock().unwrap().take() {
        let _ = s.store().link_down(o.row, now(), false);
    }
}

pub fn list(s: &Shared, refresh: bool) -> Result<Reply> {
    let (w, i) = s.wifi()?;
    if refresh {
        let events = s.listen();
        w.scan(&i.guid)?;
        // The list is read when the scan is done, or after 4 seconds.
        let _ = wait(&events, Duration::from_secs(4), |e| matches!(e, WlanEvent::ScanDone | WlanEvent::ScanFailed).then_some(()));
    }
    let points = w.access_points(&i.guid);
    s.event(Event::Location { allowed: !matches!(&points, Err(e) if e.code == Code::NeedsLocation) });
    if refresh {
        s.tell(Subject::Networks);
    }
    let saved = w.saved(&i.guid).unwrap_or_default();
    let current = w.current(&i.guid).ok().flatten().map(|c| c.ssid);
    Ok(Reply::Networks(group(points?, &saved, current.as_deref())))
}

pub fn networks(s: &Shared) -> Result<Vec<Network>> {
    match list(s, false)? {
        Reply::Networks(n) => Ok(n),
        _ => Ok(vec![]),
    }
}

pub fn saved(s: &Shared) -> Result<Reply> {
    let (w, i) = s.wifi()?;
    Ok(Reply::Names(w.saved(&i.guid)?))
}

fn wait<T>(events: &Receiver<WlanEvent>, time: Duration, mut pick: impl FnMut(WlanEvent) -> Option<T>) -> Option<T> {
    let end = Instant::now() + time;
    loop {
        match events.recv_timeout(end.saturating_duration_since(Instant::now())) {
            Ok(e) => {
                if let Some(v) = pick(e) {
                    return Some(v);
                }
            }
            Err(_) => return None,
        }
    }
}

/// Finds a saved network whatever the case of the letters.
fn saved_name(s: &Shared, name: &str) -> Result<String> {
    let (w, i) = s.wifi()?;
    let all = w.saved(&i.guid)?;
    let found = all.iter().find(|n| *n == name).or_else(|| all.iter().find(|n| n.to_lowercase() == name.to_lowercase()));
    found.cloned().ok_or_else(|| LdError::new(Code::NotFound, format!("“{name}” is not a saved network. Join it with its password first.")))
}

pub fn connect(s: &Shared, name: &str, bssid: Option<[u8; 6]>) -> Result<Reply> {
    let name = saved_name(s, name)?;
    let (w, i) = s.wifi()?;
    let on = || w.interfaces().is_ok_and(|l| l.iter().any(|x| x.guid == i.guid && x.connected));
    if bssid.is_none() && on() && net::wifi_name().as_deref() == Some(name.as_str()) {
        return Ok(Reply::Done(format!("Already connected to {name}.")));
    }
    let events = s.listen();
    s.event(requested(&id_of(&i)));
    w.connect(&i.guid, &name, bssid)?;
    let done = wait(&events, Duration::from_secs(12), |e| match e {
        WlanEvent::Connected => Some(Ok(())),
        WlanEvent::ConnectFailed { reason } => Some(Err(LdError::windows(reason, reason_text(reason)))),
        _ => None,
    });
    s.post(Msg::Changed(Topic::Wifi));
    match done {
        Some(Ok(())) if on() => Ok(Reply::Done(format!("Connected to {name}."))),
        Some(Err(e)) => Err(e),
        _ => Err(LdError::new(Code::Timeout, format!("{name} did not answer. Move closer, or check that the router is on."))),
    }
}

pub fn join(s: &Shared, name: &str, password: &Secret, auth: Auth) -> Result<Reply> {
    let (w, i) = s.wifi()?;
    let known = w.saved(&i.guid)?.iter().any(|n| n == name);
    w.save(&i.guid, name, auth, password)?;
    connect(s, name, None).inspect_err(|_| {
        // A wrong password would otherwise stay saved and fail again and again.
        if !known {
            let _ = w.forget(&i.guid, name);
        }
    })
}

pub fn disconnect(s: &Shared) -> Result<Reply> {
    let (w, i) = s.wifi()?;
    let events = s.listen();
    w.disconnect(&i.guid)?;
    if i.connected {
        // Windows answers before it is done, and whoever connects next must not find the old connection.
        let _ = wait(&events, Duration::from_secs(3), |e| matches!(e, WlanEvent::Disconnected { .. }).then_some(()));
    }
    Ok(Reply::Done("Wi-Fi is disconnected. Windows does not reconnect until you choose a network.".into()))
}

pub fn forget(s: &Shared, name: &str) -> Result<Reply> {
    let name = saved_name(s, name)?;
    let (w, i) = s.wifi()?;
    w.forget(&i.guid, &name)?;
    Ok(Reply::Done(format!("{name} is forgotten. To use it again, enter its password.")))
}

pub fn priority(s: &Shared, name: &str, position: u32) -> Result<Reply> {
    let name = saved_name(s, name)?;
    let (w, i) = s.wifi()?;
    w.set_priority(&i.guid, &name, position)?;
    Ok(Reply::Done(format!("{name} is now number {} in the list.", position + 1)))
}

/// Leaves the access point and lets Windows choose again. `connect` alone would keep the old one.
pub fn reconnect(s: &Shared, name: &str) -> Result<Reply> {
    disconnect(s)?;
    connect(s, name, None)
}

// ---- Low-latency mode --------------------------------------------------------------------------

pub fn engage_low_latency(s: &Arc<Shared>) -> Result<()> {
    let (w, i) = s.wifi()?;
    let mut slot = s.latency.lock().unwrap();
    // The old guard switches the mode off when it goes, so it has to go before the new one starts.
    slot.take();
    *slot = Some(LatencyGuard::engage(w, i.guid)?);
    Ok(())
}

/// The worst of a few router delays, because lag spikes are what this mode removes.
fn delay(router: Option<std::net::Ipv4Addr>) -> Option<u32> {
    let to = router?;
    let replies = (0..5).filter_map(|_| match net::ping(to, 64, Duration::from_millis(500)) {
        Ok(Echo::Reply { micros, .. }) => Some(micros),
        _ => None,
    });
    replies.max()
}

pub fn low_latency(s: &Arc<Shared>, on: bool, seconds: Option<u64>) -> Result<Reply> {
    if !on {
        s.latency.lock().unwrap().take();
        s.event(low_latency_event(false, None, None, None));
        s.post(Msg::Changed(Topic::Wifi));
        return Ok(Reply::Done("Low-latency mode is off. Windows looks for better networks again.".into()));
    }
    let router = net::primary().and_then(|a| a.gateway4());
    let before = delay(router);
    engage_low_latency(s)?;
    let after = delay(router);
    s.event(low_latency_event(true, seconds.map(|n| now() + n as i64), before, after));
    s.post(Msg::Changed(Topic::Wifi));
    let ms = |v: Option<u32>| v.map(|v| format!("{:.1} ms", f64::from(v) / 1000.0));
    let numbers = match (ms(before), ms(after)) {
        (Some(b), Some(a)) => format!(" The slowest of five router checks took {b} before and {a} now."),
        _ => String::new(),
    };
    Ok(Reply::Done(format!("Low-latency mode is on.{numbers} While it is on, Windows is slower to move between access points.")))
}
