// SPDX-License-Identifier: GPL-3.0-only
//! Works out, before a command runs, the command that takes it back.

use crate::services::own_rule;
use crate::shared::Shared;
use ld_core::blocklist::{covers, site_name};
use ld_core::bluetooth::QualityChoice;
use ld_core::command::{BlockTarget, Command};
use ld_core::model::{Detail, Device, DeviceKind, Link, RadioState, State};
use ld_win::system::now;

/// `None` when nothing would change, or when nothing can take it back.
pub fn way_back(s: &Shared, state: &State, command: &Command) -> Option<Command> {
    let rule = |t: &BlockTarget| s.store().find_rule(t).ok().flatten();
    match command {
        // LinkDeck's own two rules come back with their setting. They name no program and no address.
        Command::Unblock { target, seconds: None } if own_rule(target).is_some() => {
            rule(target)?;
            Some(Command::SettingsSet { key: own_rule(target)?.into(), value: "on".into() })
        }
        Command::WifiPriority { name, .. } => {
            let (w, i) = s.wifi().ok()?;
            let position = w.saved(&i.guid).ok()?.iter().position(|n| n.eq_ignore_ascii_case(name))? as u32;
            Some(Command::WifiPriority { name: name.clone(), position })
        }
        Command::AudioDefault { id } => {
            let all = ld_win::audio::list().ok()?;
            let output = all.iter().find(|d| d.id == *id)?.output;
            let old = all.into_iter().find(|d| d.output == output && d.default && d.id != *id)?;
            Some(Command::AudioDefault { id: old.id })
        }
        Command::Block { target, .. } => rule(target).is_none().then(|| Command::Unblock { target: target.clone(), seconds: None }),
        Command::Unblock { target, seconds: None } => {
            let seconds = rule(target)?.expires_at.map(|t| (t - now()).max(1) as u64);
            Some(Command::Block { target: target.clone(), seconds })
        }
        _ => from_state(state, command),
    }
}

/// The part that needs nothing but the state.
fn from_state(state: &State, command: &Command) -> Option<Command> {
    let bt = |name: &str| state.find(name, Some(DeviceKind::Bluetooth));
    let can = |d: &Device| if let Detail::Bluetooth { can_connect, can_disconnect, .. } = d.detail { (can_connect, can_disconnect) } else { (false, false) };
    let network = || state.devices.values().find_map(|d| if let Detail::Wifi { ssid, .. } = &d.detail { Some(ssid.clone()) } else { None });
    match command {
        Command::WifiDisconnect => Some(Command::WifiConnect { name: network()? }),
        Command::WifiConnect { name } | Command::WifiPin { name, .. } => network().filter(|old| old != name).map(|name| Command::WifiConnect { name }),
        Command::LowLatency { on, .. } => (state.low_latency.on != *on).then_some(Command::LowLatency { on: !on, seconds: None }),
        Command::BtConnect { name } => bt(name).filter(|d| d.link != Link::Connected && can(d).1).map(|d| Command::BtDisconnect { name: d.id.0.clone() }),
        Command::BtDisconnect { name } => bt(name).filter(|d| d.link == Link::Connected && can(d).0).map(|d| Command::BtConnect { name: d.id.0.clone() }),
        Command::BtPolicy { name, policy } => bt(name).filter(|d| d.policy != *policy).map(|d| Command::BtPolicy { name: d.id.0.clone(), policy: d.policy }),
        Command::Quality { name, choice } => {
            let d = bt(name)?;
            let old = state.settings.headsets.get(&d.id.0).copied().unwrap_or(QualityChoice::KeepCallMode);
            (old != *choice).then(|| Command::Quality { name: d.id.0.clone(), choice: old })
        }
        Command::HotspotSet { on, always_on } => {
            let old = (state.hotspot.on, state.settings.hotspot_always_on);
            (old != (*on, *always_on)).then_some(Command::HotspotSet { on: old.0, always_on: old.1 })
        }
        Command::RadioSet { kind, on } => match state.radios.get(kind)? {
            RadioState::On if !on => Some(Command::RadioSet { kind: *kind, on: true }),
            RadioState::Off if *on => Some(Command::RadioSet { kind: *kind, on: false }),
            _ => None,
        },
        Command::HttpSite { site, allow } => {
            let there = site_name(site).is_some_and(|n| covers(&state.settings.http_sites, &n));
            (there != *allow).then(|| Command::HttpSite { site: site.clone(), allow: !allow })
        }
        Command::BlockPause { .. } => Some(Command::BlockResume),
        Command::GuardSet { traffic, websites } => {
            let x = &state.settings;
            ((x.traffic, x.websites) != (*traffic, *websites)).then_some(Command::GuardSet { traffic: x.traffic, websites: x.websites })
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ld_core::model::{Event, Policy, RadioKind};

    fn state() -> State {
        let mut s = State::default();
        let mut buds = Device::new("bt:1", DeviceKind::Bluetooth, "Buds");
        buds.link = Link::Connected;
        buds.detail = Detail::Bluetooth { le: false, audio: true, input: false, in_call_quality: false, can_connect: true, can_disconnect: true };
        let mut mouse = Device::new("bt:2", DeviceKind::Bluetooth, "Mouse");
        mouse.link = Link::Connected;
        mouse.detail = Detail::Bluetooth { le: false, audio: false, input: true, in_call_quality: false, can_connect: false, can_disconnect: true };
        let mut wifi = Device::new("wifi:1", DeviceKind::Wifi, "Home");
        wifi.detail = Detail::Wifi { ssid: "Home".into(), band: None, channel: 0, rssi: None, quality: 0, tx_mbps: 0, rx_mbps: 0, low_latency: false };
        for d in [buds, mouse, wifi] {
            s.apply(&Event::Upsert(d));
        }
        s.apply(&Event::Radio { kind: RadioKind::Bluetooth, state: RadioState::On });
        s
    }

    #[test]
    fn each_change_gets_its_opposite() {
        let s = state();
        let back = |c: Command| from_state(&s, &c);
        assert_eq!(back(Command::BtDisconnect { name: "buds".into() }), Some(Command::BtConnect { name: "bt:1".into() }));
        assert_eq!(back(Command::BtPolicy { name: "Buds".into(), policy: Policy::Never }), Some(Command::BtPolicy { name: "bt:1".into(), policy: Policy::Always }));
        assert_eq!(back(Command::WifiConnect { name: "Office".into() }), Some(Command::WifiConnect { name: "Home".into() }));
        assert_eq!(back(Command::RadioSet { kind: RadioKind::Bluetooth, on: false }), Some(Command::RadioSet { kind: RadioKind::Bluetooth, on: true }));
        assert_eq!(back(Command::LowLatency { on: true, seconds: Some(60) }), Some(Command::LowLatency { on: false, seconds: None }));
        let http = |allow| Command::HttpSite { site: "old.example".into(), allow };
        assert_eq!((back(http(true)), back(http(false))), (Some(http(false)), None));
    }

    #[test]
    fn nothing_is_offered_that_would_not_work() {
        let s = state();
        let back = |c: Command| from_state(&s, &c);
        assert_eq!(back(Command::BtDisconnect { name: "Mouse".into() }), None, "Windows cannot connect this mouse again");
        assert_eq!(back(Command::BtConnect { name: "Buds".into() }), None, "it is connected already");
        assert_eq!(back(Command::RadioSet { kind: RadioKind::Bluetooth, on: true }), None, "it is on already");
        assert_eq!(back(Command::WifiForget { name: "Home".into() }), None, "the password is gone");
        assert_eq!(back(Command::BlockClear), None);
    }
}
