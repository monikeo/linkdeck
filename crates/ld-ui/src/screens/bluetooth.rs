// SPDX-License-Identifier: GPL-3.0-only
//! Paired devices with battery and policy, and pairing a new one.

use super::*;
use ld_core::command::{Reply, Secret};
use ld_core::model::Policy;

const OWN: &str = "bluetooth";
const SCAN_SECONDS: u32 = 10;
const POLICIES: [Policy; 3] = [Policy::Always, Policy::Ask, Policy::Never];

pub fn view(d: &Desk, to: &To) -> Sheet {
    let mut sheet = Sheet { head: radio_switch(d, to, RadioKind::Bluetooth), ..Sheet::default() };
    if let Some(off) = radio_off(d, to, RadioKind::Bluetooth, Page::Bluetooth.glyph()) {
        sheet.main.push(off);
        // Without an adapter there is nothing to tell about it.
        if d.state.radios.contains_key(&RadioKind::Bluetooth) {
            sheet.main.push(own(d, to));
        }
        return sheet;
    }
    sheet.main.push(section("Paired devices", paired(d, to)));
    sheet.side.push(section("New device", nearby(d, to)));
    sheet.side.push(own(d, to));
    sheet
}

/// The agent answers to this name with the facts about the radio itself.
fn own(d: &Desk, to: &To) -> View {
    let (key, name) = (format!("{DEVICE}{OWN}"), "Bluetooth in this PC");
    let line = folding(d, to, Page::Bluetooth.glyph(), name, "Version, abilities, address and driver", vec![], &key);
    section("Adapter", card(vec![unfolding(line, d.is_open(&key).then(|| all_facts(d, to, OWN, name)))]))
}

fn paired(d: &Desk, to: &To) -> View {
    if !d.state.loaded.contains(&DeviceKind::Bluetooth) {
        return loading(d, "Reading the paired devices");
    }
    let rows: Vec<View> = d.state.devices.values().filter(|x| x.kind == DeviceKind::Bluetooth).map(|x| entry(d, to, x)).collect();
    if rows.is_empty() {
        return empty(d, Page::Bluetooth.glyph(), "No paired devices", "Put a device in pairing mode, then choose “Pair a device”.", None);
    }
    card(rows)
}

fn entry(d: &Desk, to: &To, x: &Device) -> View {
    let key = device_key(x);
    let side = main_button(d, to, x).into_iter().collect();
    unfolding(folding(d, to, device_glyph(x), &x.name, &about(d, x), side, &key), d.is_open(&key).then(|| details(d, to, x)))
}

fn details(d: &Desk, to: &To, x: &Device) -> Vec<View> {
    let id = &x.id.0;
    let mut all = vec![];
    if matches!(x.detail, Detail::Bluetooth { can_connect: false, .. }) && x.link == Link::Disconnected {
        all.push(v(quiet(d, "Windows cannot start this connection. Press a button on the device and it connects.")));
    }
    let name = id.clone();
    let chosen = POLICIES.iter().position(|p| *p == x.policy).unwrap_or(0);
    all.push(v(stack(XS, vec![
        v(quiet(d, "When it wants to connect")),
        pick(d, to, &format!("When {} wants to connect", x.name), &["Let it", "Ask me", "Never let it"], chosen, &format!("policy:{id}"), move |i| Command::BtPolicy { name: name.clone(), policy: POLICIES[i] }),
    ])));
    if matches!(x.detail, Detail::Bluetooth { can_connect: true, .. }) {
        let list = d.state.settings.favourites.clone();
        let (on, id) = (list.contains(id), id.clone());
        let set = move |on: bool| {
            let mut list = list.clone();
            list.retain(|x| *x != id);
            if on {
                list.push(id.clone());
            }
            Command::SettingsSet { key: "favourites".into(), value: list.join(",") }
        };
        all.push(v(stack(XS, vec![v(quiet(d, "Connect again after sleep")), switch(d, to, &format!("Connect {} again after sleep", x.name), on, "favourites", set)])));
    }
    let key = format!("remove:{id}");
    let then = Msg::Do(key.clone(), Command::BtRemove { name: x.id.0.clone() });
    let ask = careful(&format!("Remove {}?", x.name), "To use it again, you have to pair it again.", "Remove device", then);
    all.push(v(line(S, vec![acting(d, to, Tone::Plain, "Remove device", &format!("Remove {}", x.name), &key, ask)])));
    all.extend(all_facts(d, to, id, &x.name));
    all
}

fn nearby(d: &Desk, to: &To) -> View {
    let looking = d.busy("nearby");
    let scan = act(d, to, Tone::Main, "Pair a device", "Look for a device to pair", "nearby", Command::BtScan { seconds: SCAN_SECONDS });
    let mut rows = vec![row(d, Page::Bluetooth.glyph(), if looking { "Looking for ten seconds" } else { "Add a device" }, "Put it in pairing mode first.", vec![scan])];
    if let (false, Some(Reply::Nearby(found))) = (looking, d.shown.get("nearby")) {
        if found.is_empty() {
            rows.push(row(d, INFO, "Nothing found", "Check that the device is in pairing mode and close by, then try again.", vec![]));
        }
        for n in found {
            let key = format!("pair:{}", n.id);
            let near = match n.rssi {
                Some(-60..) => "Very close",
                Some(-80..) => "Close",
                Some(_) => "Further away",
                None => "In reach",
            };
            let pair = act(d, to, Tone::Plain, "Pair", &format!("Pair {}", n.name), &key, Command::BtPair { id: n.id.clone(), pin: None });
            let code = d.is_open(&key).then(|| code(d, to, &n.id, &key));
            rows.push(unfolding(row(d, Page::Bluetooth.glyph(), &n.name, near, vec![pair]), code));
        }
    }
    card(rows)
}

/// Older devices want a code, often printed on them or 0000.
fn code(d: &Desk, to: &To, id: &str, key: &str) -> Vec<View> {
    let send = Msg::Do(key.into(), Command::BtPair { id: id.into(), pin: Some(d.password.clone()) });
    let field = PasswordBox::new().password(d.password.expose()).password_reveal_mode(PasswordRevealMode::Visible).header("Code").on_password_changed(to.callback(|t: std::rc::Rc<str>| Msg::Password(Secret::new(&*t))));
    vec![v(on_enter(to, send.clone(), held(d, v(field)))), v(line(S, vec![acting(d, to, Tone::Main, "Send code", "Send code", key, send)]))]
}
