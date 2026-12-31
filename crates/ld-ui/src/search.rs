// SPDX-License-Identifier: GPL-3.0-only
//! “Type to connect, eject or fix”: everything the flyout can do, found by a few letters.

use crate::desk::{Desk, Msg, Page, What};
use crate::screens::{device_glyph, device_key, main_action, net_key};
use ld_core::command::{Command, Reply};
use ld_core::model::{RadioKind, RadioState, State};
use ld_core::wifi::{Auth, Network, signal_text};

pub const FIELD: &str = "search";
const MOST: usize = 12;

pub struct Hit {
    pub key: String,
    pub glyph: &'static str,
    pub name: String,
    pub about: String,
    /// The label of the button, for example “Eject”.
    pub label: String,
    pub act: Option<Msg>,
}

pub fn find(d: &Desk) -> Vec<Hit> {
    let networks = match d.list(What::Networks) {
        Some(Ok(Reply::Networks(n))) => n.as_slice(),
        _ => &[],
    };
    search(&d.state, networks, d.field(FIELD), d.now)
}

/// Every word must fit. A name that begins with the text comes first, and equal ones keep their order.
fn search(state: &State, networks: &[Network], text: &str, now: i64) -> Vec<Hit> {
    let words: Vec<String> = text.split_whitespace().map(str::to_lowercase).collect();
    if words.is_empty() {
        return vec![];
    }
    let mut hits: Vec<(u8, Hit)> = everything(state, networks, now)
        .into_iter()
        .filter_map(|h| {
            let name = h.name.to_lowercase();
            let all = format!("{} {name} {}", h.label.to_lowercase(), h.about.to_lowercase());
            if !words.iter().all(|w| all.contains(w.as_str())) {
                return None;
            }
            let last = words.last().unwrap();
            let rank = match () {
                () if name.starts_with(last.as_str()) => 0,
                () if name.split(' ').any(|n| n.starts_with(last.as_str())) => 1,
                () if name.contains(last.as_str()) => 2,
                () => 3,
            };
            Some((rank + if h.act.is_none() { 4 } else { 0 }, h))
        })
        .collect();
    hits.sort_by_key(|(rank, _)| *rank);
    hits.into_iter().map(|(_, h)| h).take(MOST).collect()
}

fn everything(state: &State, networks: &[Network], now: i64) -> Vec<Hit> {
    let mut all = Vec::new();
    for f in &state.faults {
        // What only a person can do has its buttons on the Health screen.
        let (label, act) = if f.steps.iter().any(|s| !s.manual()) { ("Fix", Msg::Fix(f.clone())) } else { ("See fix", Msg::Open(Page::Health)) };
        all.push(Hit { key: crate::screens::fault_key(f), glyph: crate::parts::WARNING, name: f.title.clone(), about: f.cause.clone(), label: label.into(), act: Some(act) });
    }
    for d in state.devices.values() {
        let (label, act) = match main_action(d) {
            Some((label, command)) => (label.to_string(), Some(Msg::Do(device_key(d), command))),
            None => (String::new(), None),
        };
        let detail = crate::screens::glance(d, now);
        all.push(Hit { key: device_key(d), glyph: device_glyph(d), name: d.name.clone(), about: ld_core::text::joined([d.kind.label(), d.link_text(), &detail]), label, act });
    }
    // The network in use is a device already.
    for n in networks.iter().filter(|n| !n.connected && !n.ssid.is_empty()) {
        let about = ld_core::text::joined(["Wi-Fi", n.points.first().map_or("", |p| signal_text(p.rssi))]);
        // A new network needs its password, and that has room on the Wi-Fi screen.
        let known = n.saved || matches!(n.auth, Auth::Open | Auth::Owe);
        let act = if n.saved {
            Msg::Do(net_key(&n.ssid), Command::WifiConnect { name: n.ssid.clone() })
        } else if known {
            Msg::Do(net_key(&n.ssid), Command::WifiJoin { name: n.ssid.clone(), password: Default::default(), auth: n.auth })
        } else {
            Msg::Open(Page::Wifi)
        };
        all.push(Hit { key: net_key(&n.ssid), glyph: Page::Wifi.glyph(), name: n.ssid.clone(), about, label: if known { "Connect" } else { "Open" }.into(), act: Some(act) });
    }
    for (kind, radio) in &state.radios {
        let on = *radio == RadioState::On;
        if *radio == RadioState::Blocked {
            continue;
        }
        let glyph = if *kind == RadioKind::Bluetooth { Page::Bluetooth.glyph() } else { Page::Wifi.glyph() };
        let act = Msg::Do(format!("radio:{}", kind.label()), Command::RadioSet { kind: *kind, on: !on });
        all.push(Hit { key: format!("radio:{}", kind.label()), glyph, name: kind.label().into(), about: if on { "Radio is on" } else { "Radio is off" }.into(), label: if on { "Turn off" } else { "Turn on" }.into(), act: Some(act) });
    }
    if state.hotspot.supported {
        let on = state.hotspot.on;
        let act = Msg::Do("hotspot".into(), Command::HotspotSet { on: !on, always_on: state.hotspot.always_on });
        all.push(Hit { key: "hotspot".into(), glyph: "\u{E88A}", name: "Hotspot".into(), about: "Share this connection".into(), label: if on { "Turn off" } else { "Turn on" }.into(), act: Some(act) });
    }
    let checks = Command::Fix { area: None, dry_run: true, approved: vec![] };
    all.push(Hit { key: "check".into(), glyph: Page::Health.glyph(), name: "Check for problems".into(), about: "Fix Wi-Fi, Bluetooth and internet".into(), label: "Check".into(), act: Some(Msg::Do("check".into(), checks)) });
    all.push(Hit { key: "pause".into(), glyph: "\u{E769}", name: "Pause all blocking".into(), about: "For 10 minutes".into(), label: "Pause".into(), act: Some(Msg::Do("pause".into(), Command::BlockPause { seconds: 600 })) });
    for p in Page::ALL {
        all.push(Hit { key: format!("page:{}", p.name()), glyph: p.glyph(), name: p.name().into(), about: "Screen".into(), label: "Open".into(), act: Some(Msg::Open(p)) });
    }
    all
}

#[cfg(test)]
mod tests {
    use super::*;
    use ld_core::model::{Detail, Device, DeviceKind, Link};
    use ld_core::wifi::AccessPoint;

    fn state() -> State {
        let mut s = State::default();
        let mut add = |mut d: Device, link, detail| {
            (d.link, d.detail) = (link, detail);
            s.devices.insert(d.id.clone(), d);
        };
        let usb = Detail::Usb { port: "Port 1".into(), speed: None, capable: None, removable: true, driver: String::new(), problem: None };
        let bt = Detail::Bluetooth { le: false, audio: true, input: false, in_call_quality: false, can_connect: true, can_disconnect: true };
        add(Device::new("usb:1", DeviceKind::Usb, "Backup SSD"), Link::Connected, usb);
        add(Device::new("bt:1", DeviceKind::Bluetooth, "Pixel Buds"), Link::Disconnected, bt.clone());
        add(Device::new("bt:2", DeviceKind::Bluetooth, "Old Buds"), Link::Connected, bt);
        s.radios.insert(RadioKind::Wifi, RadioState::On);
        s
    }

    fn network(name: &str, saved: bool, auth: Auth) -> Network {
        let p = AccessPoint { bssid: [0; 6], ssid: name.into(), khz: 5_180_000, width_mhz: 80, rssi: -50, auth };
        Network { ssid: name.into(), auth, saved, connected: false, points: vec![p] }
    }

    fn first(text: &str) -> Hit {
        search(&state(), &[network("Cafe", false, Auth::Wpa2), network("Home", true, Auth::Wpa3)], text, 0).remove(0)
    }

    #[test]
    fn a_verb_and_a_name_find_the_action() {
        let h = first("eject back");
        assert!(matches!(h.act, Some(Msg::Do(_, Command::UsbEject { name })) if name == "usb:1"));
        let h = first("connect pixel");
        assert!(matches!(h.act, Some(Msg::Do(_, Command::BtConnect { name })) if name == "bt:1"));
        assert_eq!(first("disconnect buds").name, "Old Buds");
        assert!(matches!(first("turn off wi").act, Some(Msg::Do(_, Command::RadioSet { kind: RadioKind::Wifi, on: false }))));
    }

    #[test]
    fn a_new_network_with_a_password_opens_its_screen() {
        assert!(matches!(first("home").act, Some(Msg::Do(_, Command::WifiConnect { .. }))));
        assert!(matches!(first("cafe").act, Some(Msg::Open(Page::Wifi))));
    }

    #[test]
    fn only_a_fault_with_a_step_for_linkdeck_offers_to_fix_it() {
        use ld_core::rules::{Finding, RuleId, StepKind};
        let fault = |title: &str, steps: &[StepKind]| Finding { rule: RuleId::SignInWaiting, device: None, title: title.into(), cause: String::new(), steps: steps.to_vec() };
        let mut s = state();
        s.faults = vec![fault("Sign in first", &[StepKind::OpenSignInPage]), fault("No address", &[StepKind::OpenSignInPage, StepKind::RenewAddress])];
        let hit = |text: &str| search(&s, &[], text, 0).remove(0);
        assert!(matches!(hit("sign in").act, Some(Msg::Open(Page::Health))));
        assert!(matches!(hit("no address").act, Some(Msg::Fix(_))));
    }

    #[test]
    fn a_name_that_begins_with_the_text_comes_first() {
        let names: Vec<_> = search(&state(), &[], "s", 0).into_iter().map(|h| h.name).collect();
        let at = |n: &str| names.iter().position(|x| x == n).unwrap();
        assert!(at("Sound") < at("Backup SSD") && at("Backup SSD") < at("Devices"), "{names:?}");
        assert!(search(&state(), &[], "  ", 0).is_empty());
        assert!(search(&state(), &[], "zebra", 0).is_empty());
    }
}
