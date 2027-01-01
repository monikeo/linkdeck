// SPDX-License-Identifier: GPL-3.0-only
//! The one true state: what is connected, and how we know.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

use crate::rules::Finding;
use crate::settings::Settings;
use crate::text::{clean_name, joined};
use crate::update::Newer;

/// Stable identity of one physical device, for example `bt:AABBCCDDEEFF` or `usb:{container}`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct DeviceId(pub String);

impl std::fmt::Display for DeviceId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum DeviceKind {
    Wifi,
    Ethernet,
    Bluetooth,
    Usb,
    Other,
}

impl DeviceKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Wifi => "Wi-Fi",
            Self::Ethernet => "Ethernet",
            Self::Bluetooth => "Bluetooth",
            Self::Usb => "USB",
            Self::Other => "Other hardware",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Link {
    Disconnected,
    Connecting,
    Connected,
}

/// Who told us. A guess never overwrites something the driver confirmed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Evidence {
    Requested,
    Reported,
    Verified,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Policy {
    #[default]
    Always,
    Ask,
    Never,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Detail {
    #[default]
    None,
    Wifi {
        ssid: String,
        band: Option<crate::wifi::Band>,
        channel: u32,
        /// Signal in dBm, when Windows gives one.
        rssi: Option<i32>,
        /// 0 to 100, always available while connected.
        quality: u8,
        tx_mbps: u32,
        rx_mbps: u32,
        low_latency: bool,
    },
    Ethernet {
        link_mbps: u64,
        max_mbps: Option<u64>,
        address: Option<String>,
    },
    Bluetooth {
        le: bool,
        audio: bool,
        input: bool,
        in_call_quality: bool,
        /// Windows can start the connection. Other devices connect by a button on themselves.
        can_connect: bool,
        can_disconnect: bool,
    },
    Usb {
        port: String,
        speed: Option<UsbSpeed>,
        capable: Option<UsbSpeed>,
        removable: bool,
        driver: String,
        problem: Option<String>,
    },
    /// Hardware that LinkDeck shows and does not change.
    Part {
        part: crate::hardware::Part,
        about: String,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum UsbSpeed {
    Low,
    Full,
    High,
    Super,
    SuperPlus,
}

impl UsbSpeed {
    pub fn label(self) -> &'static str {
        match self {
            Self::Low => "USB 1 low speed",
            Self::Full => "USB 1 speed",
            Self::High => "USB 2 speed",
            Self::Super => "USB 3 speed",
            Self::SuperPlus => "USB 3 fast speed",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Device {
    pub id: DeviceId,
    pub kind: DeviceKind,
    pub name: String,
    pub link: Link,
    pub evidence: Evidence,
    pub battery: Option<u8>,
    /// Unix seconds of the last battery reading.
    pub battery_at: i64,
    pub policy: Policy,
    /// A quiet warning that stays in the row, such as a slow port.
    pub note: Option<String>,
    pub detail: Detail,
}

impl Device {
    pub fn new(id: impl Into<String>, kind: DeviceKind, name: &str) -> Self {
        Self {
            id: DeviceId(id.into()),
            kind,
            name: clean_name(name),
            link: Link::Disconnected,
            evidence: Evidence::Reported,
            battery: None,
            battery_at: 0,
            policy: Policy::default(),
            note: None,
            detail: Detail::None,
        }
    }

    /// The state in words. Colour alone never carries it.
    pub fn link_text(&self) -> &'static str {
        match (self.link, self.evidence) {
            (Link::Connected, Evidence::Verified) => "Connected",
            (Link::Connected, _) => "Connected, checking",
            (Link::Connecting, _) => "Connecting",
            (Link::Disconnected, _) => "Not connected",
        }
    }

    /// Everything worth a second line: signal, speed, battery and a quiet warning.
    pub fn detail_text(&self, now: i64) -> String {
        let mut parts: Vec<String> = vec![];
        match &self.detail {
            Detail::Wifi { band, channel, rssi, quality, tx_mbps, rx_mbps, low_latency, .. } => {
                parts.extend(band.map(|b| format!("{}, channel {channel}", b.label())));
                parts.extend(rssi.map(|r| format!("{} ({r} dBm)", crate::wifi::signal_text(r))));
                // The quality of the link is not the strength of the signal, and beside it the two seem to disagree.
                parts.extend((*quality > 0 && rssi.is_none()).then(|| format!("link quality {quality}%")));
                parts.extend((*rx_mbps > 0).then(|| format!("{rx_mbps} Mbps down, {tx_mbps} up")));
                parts.extend(low_latency.then(|| "low latency".into()));
            }
            Detail::Ethernet { link_mbps, address, .. } => {
                parts.extend((*link_mbps > 0).then(|| format!("{link_mbps} Mbps")));
                parts.extend(address.clone());
            }
            Detail::Bluetooth { in_call_quality, .. } => parts.extend(in_call_quality.then(|| "call quality".into())),
            Detail::Usb { speed, .. } => parts.extend(speed.map(|s| s.label().to_string())),
            // One piece, because `about` can start with the name of a mobile network.
            Detail::Part { part, about } => parts.push(crate::text::join([part.label().to_string(), about.clone()])),
            Detail::None => {}
        }
        parts.extend(self.battery_text(now));
        parts.extend(self.note.clone());
        joined(parts)
    }

    /// A battery level older than 30 minutes carries its age, never the look of a current one.
    pub fn battery_text(&self, now: i64) -> Option<String> {
        let percent = self.battery?;
        let minutes = (now - self.battery_at).max(0) / 60;
        Some(match minutes {
            0..=30 => format!("Battery {percent}%"),
            31..=119 => format!("Battery {percent}%, {minutes} minutes ago"),
            _ => format!("Battery {percent}%, {} hours ago", minutes / 60),
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum RadioKind {
    Wifi,
    Bluetooth,
    Mobile,
}

impl RadioKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Wifi => "Wi-Fi",
            Self::Bluetooth => "Bluetooth",
            Self::Mobile => "Mobile data",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RadioState {
    On,
    Off,
    /// A hardware switch, company policy or driver keeps it off.
    Blocked,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hotspot {
    pub supported: bool,
    pub on: bool,
    pub always_on: bool,
    pub name: String,
    pub clients: Vec<HotspotClient>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HotspotClient {
    pub name: String,
    pub address: String,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LowLatency {
    pub on: bool,
    /// Unix seconds when it switches off by itself.
    pub until: Option<i64>,
    /// Gateway delay in microseconds, before and after.
    pub before_us: Option<u32>,
    pub after_us: Option<u32>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum Event {
    Upsert(Device),
    LinkChanged { id: DeviceId, link: Link, evidence: Evidence },
    Battery { id: DeviceId, percent: u8, at: i64 },
    Removed(DeviceId),
    Radio { kind: RadioKind, state: RadioState },
    /// For example a Bluetooth stick that was pulled out.
    RadioGone(RadioKind),
    Hotspot(Hotspot),
    LowLatency(LowLatency),
    /// The full list of current faults, replacing the previous one.
    Faults(Vec<Finding>),
    /// Location consent, which decides whether networks can be listed.
    Location { allowed: bool },
    Settings(Box<Settings>),
    /// Every device of this kind was read once, so an empty list means that there are none.
    Loaded(DeviceKind),
    /// Somebody looked for a new version of LinkDeck.
    Update(Option<Newer>),
}

/// A list that is read only when someone looks at it. The agent says that it changed, and a window
/// that shows it asks again.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Subject {
    Networks,
    Sound,
    Blocking,
    Traffic,
    Drivers,
    Actions,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct State {
    pub seq: u64,
    pub devices: BTreeMap<DeviceId, Device>,
    pub radios: BTreeMap<RadioKind, RadioState>,
    pub hotspot: Hotspot,
    pub low_latency: LowLatency,
    pub faults: Vec<Finding>,
    pub location_allowed: Option<bool>,
    pub settings: Settings,
    /// The kinds of device that were read at least once.
    pub loaded: BTreeSet<DeviceKind>,
    /// A newer LinkDeck than this one.
    pub update: Option<Newer>,
}

fn replace<T: PartialEq + Clone>(slot: &mut T, value: &T) -> bool {
    let changed = slot != value;
    if changed {
        slot.clone_from(value);
    }
    changed
}

impl State {
    /// Applies one event. Returns true, and advances `seq`, only if something changed.
    pub fn apply(&mut self, event: &Event) -> bool {
        let changed = match event {
            Event::Upsert(d) => self.devices.insert(d.id.clone(), d.clone()).as_ref() != Some(d),
            Event::LinkChanged { id, link, evidence } => match self.devices.get_mut(id) {
                // "Connecting" is only a request. It must not hide a confirmed link.
                Some(d) if *evidence == Evidence::Requested && d.link == Link::Connected => false,
                Some(d) if d.link != *link || d.evidence < *evidence => {
                    d.link = *link;
                    d.evidence = *evidence;
                    true
                }
                _ => false,
            },
            Event::Battery { id, percent, at } => match self.devices.get_mut(id) {
                Some(d) if d.battery != Some((*percent).min(100)) || at - d.battery_at >= 60 => {
                    d.battery = Some((*percent).min(100));
                    d.battery_at = *at;
                    true
                }
                _ => false,
            },
            Event::Removed(id) => self.devices.remove(id).is_some(),
            Event::Radio { kind, state } => self.radios.insert(*kind, *state) != Some(*state),
            Event::RadioGone(kind) => self.radios.remove(kind).is_some(),
            Event::Hotspot(h) => replace(&mut self.hotspot, h),
            Event::LowLatency(l) => replace(&mut self.low_latency, l),
            Event::Faults(f) => replace(&mut self.faults, f),
            Event::Location { allowed } => self.location_allowed.replace(*allowed) != Some(*allowed),
            Event::Settings(s) => replace(&mut self.settings, s),
            Event::Loaded(kind) => self.loaded.insert(*kind),
            Event::Update(n) => replace(&mut self.update, n),
        };
        self.seq += u64::from(changed);
        changed
    }

    /// After sleep nothing is certain: keep showing every device, but as reported, not verified.
    pub fn resume_events(&self) -> Vec<Event> {
        self.devices
            .values()
            .filter(|d| d.evidence == Evidence::Verified)
            .map(|d| Event::Upsert(Device { evidence: Evidence::Reported, ..d.clone() }))
            .collect()
    }

    /// Finds a device by its ID, then by its exact name, then by part of its name. Two devices can have
    /// the same name, and then only the ID says which one is meant.
    pub fn find(&self, query: &str, kind: Option<DeviceKind>) -> Option<&Device> {
        let q = query.trim().to_lowercase();
        let of_kind = || self.devices.values().filter(|d| kind.is_none_or(|k| d.kind == k));
        if q.is_empty() {
            return None;
        }
        if let Some(d) = of_kind().find(|d| d.id.0.eq_ignore_ascii_case(&q)) {
            return Some(d);
        }
        for fits in [|n: &str, q: &str| n == q, |n: &str, q: &str| n.contains(q)] {
            let mut hits = of_kind().filter(|d| fits(&d.name.to_lowercase(), &q));
            if let Some(d) = hits.next() {
                return hits.next().is_none().then_some(d);
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn buds() -> Device {
        Device::new("bt:1", DeviceKind::Bluetooth, "Buds")
    }

    fn link(link: Link, evidence: Evidence) -> Event {
        Event::LinkChanged { id: DeviceId("bt:1".into()), link, evidence }
    }

    #[test]
    fn a_request_never_hides_a_confirmed_link() {
        let mut s = State::default();
        s.apply(&Event::Upsert(buds()));
        assert!(s.apply(&link(Link::Connected, Evidence::Verified)));
        assert!(!s.apply(&link(Link::Connecting, Evidence::Requested)));
        assert_eq!(s.devices.values().next().unwrap().link, Link::Connected);
    }

    #[test]
    fn duplicates_change_nothing_and_keep_the_sequence() {
        let mut s = State::default();
        assert!(s.apply(&Event::Upsert(buds())));
        let seq = s.seq;
        assert!(!s.apply(&Event::Upsert(buds())));
        assert!(!s.apply(&link(Link::Disconnected, Evidence::Reported)));
        assert!(!s.apply(&Event::Removed(DeviceId("bt:none".into()))));
        assert_eq!(s.seq, seq);
    }

    #[test]
    fn a_departed_device_is_shown_as_departed() {
        let mut s = State::default();
        s.apply(&Event::Upsert(buds()));
        s.apply(&link(Link::Connected, Evidence::Verified));
        assert!(s.apply(&link(Link::Disconnected, Evidence::Reported)));
        assert_eq!(s.find("buds", None).unwrap().link_text(), "Not connected");
    }

    #[test]
    fn resume_downgrades_evidence_but_keeps_the_device() {
        let mut s = State::default();
        s.apply(&Event::Upsert(buds()));
        s.apply(&link(Link::Connected, Evidence::Verified));
        for e in s.resume_events() {
            s.apply(&e);
        }
        assert_eq!(s.find("Buds", None).unwrap().link_text(), "Connected, checking");
    }

    #[test]
    fn old_battery_levels_show_their_age() {
        let mut d = buds();
        d.battery = Some(80);
        d.battery_at = 1_000;
        assert_eq!(d.battery_text(1_000 + 60 * 10).unwrap(), "Battery 80%");
        assert_eq!(d.battery_text(1_000 + 60 * 45).unwrap(), "Battery 80%, 45 minutes ago");
        assert_eq!(d.battery_text(1_000 + 3600 * 5).unwrap(), "Battery 80%, 5 hours ago");
    }

    #[test]
    fn an_ambiguous_name_matches_nothing() {
        let mut s = State::default();
        s.apply(&Event::Upsert(Device::new("bt:1", DeviceKind::Bluetooth, "Buds left")));
        s.apply(&Event::Upsert(Device::new("bt:2", DeviceKind::Bluetooth, "Buds right")));
        assert!(s.find("buds", None).is_none());
        assert_eq!(s.find("left", None).unwrap().id.0, "bt:1");
        assert_eq!(s.find("buds left", None).unwrap().id.0, "bt:1");
        s.apply(&Event::Upsert(Device::new("bt:3", DeviceKind::Bluetooth, "Buds left")));
        assert!(s.find("Buds left", None).is_none(), "two devices with one name");
        assert_eq!(s.find("BT:3", None).unwrap().id.0, "bt:3");
    }

    /// Random streams must leave the agent and a window that replays its events identical.
    #[test]
    fn random_streams_converge() {
        let mut rng = 0x9E37_79B9_7F4A_7C15u64;
        let mut next = |n: u64| {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            rng % n
        };
        for _ in 0..50 {
            let (mut agent, mut window) = (State::default(), State::default());
            for _ in 0..400 {
                let id = format!("bt:{}", next(6));
                let links = [Link::Disconnected, Link::Connecting, Link::Connected];
                let proofs = [Evidence::Requested, Evidence::Reported, Evidence::Verified];
                let e = match next(5) {
                    0 => Event::Upsert(Device::new(id, DeviceKind::Bluetooth, "x")),
                    1 | 2 => Event::LinkChanged {
                        id: DeviceId(id),
                        link: links[next(3) as usize],
                        evidence: proofs[next(3) as usize],
                    },
                    3 => Event::Battery { id: DeviceId(id), percent: next(130) as u8, at: next(9_000) as i64 },
                    _ => Event::Removed(DeviceId(id)),
                };
                let before = agent.seq;
                if agent.apply(&e) {
                    assert_eq!(agent.seq, before + 1);
                    assert!(window.apply(&e));
                }
            }
            assert_eq!(agent, window);
        }
    }
}
