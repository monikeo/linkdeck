// SPDX-License-Identifier: GPL-3.0-only
//! Every device, by type or by port. The main action opens the details of one.

use super::*;

const FILTER: &str = "filter";

pub fn view(d: &Desk, to: &To) -> Sheet {
    let filter = input(d, to, FILTER, "Find a device", "Find a device").width(if d.narrow() { 160.0 } else { 240.0 });
    let mut sheet = Sheet { head: Some(v(filter)), top: vec![tabs(d, to, &["By type", "By port"])], ..Sheet::default() };
    if d.reading() {
        sheet.main.push(loading(d, "Looking at your devices"));
        return sheet;
    }
    let needle = d.field(FILTER).trim().to_lowercase();
    let fits = |x: &&Device| needle.is_empty() || x.name.to_lowercase().contains(&needle) || about(d, x).to_lowercase().contains(&needle);
    let all: Vec<&Device> = d.state.devices.values().filter(fits).collect();
    if all.is_empty() {
        let (name, text) = if needle.is_empty() { ("No devices", "Plug something in or turn on Bluetooth, and it appears here.") } else { ("Nothing fits", "No device has this in its name or its state.") };
        sheet.main.push(empty(d, Page::Devices.glyph(), name, text, None));
        return sheet;
    }
    for (name, group) in groups(&all, d.tab == 1) {
        let rows = group.into_iter().map(|x| entry(d, to, x)).collect();
        sheet.main.push(section(&name, card(rows)));
    }
    if d.wide() {
        // The details get their own place, so the list keeps still.
        let x = d.open.as_ref().and_then(|k| d.state.devices.values().find(|x| device_key(x) == *k));
        sheet.side.push(match x {
            Some(x) => section(&x.name, card(vec![padded(details(d, to, x))])),
            None => empty(d, INFO, "Choose a device", "Its details and rare actions appear here.", None),
        });
    }
    sheet
}

/// Groups in a fixed order. Devices keep the order of the state, so nothing jumps.
fn groups<'a>(all: &[&'a Device], by_port: bool) -> Vec<(String, Vec<&'a Device>)> {
    let mut out: Vec<(String, Vec<&Device>)> = Vec::new();
    for &x in all {
        let name = match &x.detail {
            Detail::Usb { port, .. } if by_port && !port.is_empty() => port.clone(),
            _ if by_port && x.kind == DeviceKind::Usb => "Built in".into(),
            _ if by_port => "No port".into(),
            _ => x.kind.label().into(),
        };
        match out.iter_mut().find(|(n, _)| *n == name) {
            Some((_, g)) => g.push(x),
            None => out.push((name, vec![x])),
        }
    }
    if by_port {
        // Port 2 comes before port 10, and the ports of one hub stay together.
        let numbers = |n: &str| n.split(|c: char| !c.is_ascii_digit()).filter_map(|x| x.parse::<u32>().ok()).rev().collect::<Vec<_>>();
        out.sort_by_key(|(n, _)| (n == "No port", numbers(n), n.clone()));
    } else {
        out.sort_by_key(|(_, g)| g[0].kind);
    }
    out
}

fn entry(d: &Desk, to: &To, x: &Device) -> View {
    let key = device_key(x);
    let side = main_button(d, to, x).into_iter().collect();
    let row = folding(d, to, device_glyph(x), &x.name, &about(d, x), side, &key);
    unfolding(row, (d.is_open(&key) && !d.wide()).then(|| details(d, to, x)))
}

fn details(d: &Desk, to: &To, x: &Device) -> Vec<View> {
    let mut all = vec![fact(d, "State", x.link_text())];
    let mut add = |name: &str, value: String| {
        if !value.is_empty() {
            all.push(fact(d, name, &value));
        }
    };
    // Only what the full list below does not say.
    match &x.detail {
        Detail::Ethernet { link_mbps, max_mbps, .. } => {
            add("Link speed", if *link_mbps > 0 { format!("{link_mbps} Mbps") } else { String::new() });
            add("Top speed", max_mbps.map(|m| format!("{m} Mbps")).unwrap_or_default());
        }
        Detail::Bluetooth { in_call_quality, .. } => {
            if main_action(x).is_none() && x.link == Link::Disconnected {
                add("To connect", "Press a button on the device.".into());
            }
            add("Sound", if *in_call_quality { "Call quality right now".into() } else { String::new() });
        }
        Detail::Usb { speed, capable, .. } => {
            add("Runs at", speed.map(|s| s.label().to_string()).unwrap_or_default());
            add("Could run at", capable.filter(|c| Some(*c) != *speed).map(|s| s.label().to_string()).unwrap_or_default());
        }
        Detail::Part { part, .. } => add("Type", part.label().into()),
        Detail::Wifi { .. } | Detail::None => {}
    }
    add("Battery", x.battery_text(d.now).map(|t| t.trim_start_matches("Battery ").to_string()).unwrap_or_default());
    add("Note", x.note.clone().unwrap_or_default());

    let mut buttons = vec![];
    match x.kind {
        DeviceKind::Wifi => buttons.push(v(button(to, Tone::Plain, "Open Wi-Fi", "Open Wi-Fi", Msg::Go(Page::Wifi)))),
        DeviceKind::Ethernet => buttons.push(v(button(to, Tone::Plain, "Open Ethernet", "Open Ethernet", Msg::Go(Page::Ethernet)))),
        DeviceKind::Bluetooth => buttons.push(v(button(to, Tone::Plain, "Open Bluetooth", "Open Bluetooth", Msg::Go(Page::Bluetooth)))),
        _ => {}
    }
    if matches!(x.kind, DeviceKind::Wifi | DeviceKind::Ethernet | DeviceKind::Usb) {
        let key = format!("restart:{}", x.id);
        let then = Msg::Do(key.clone(), Command::DeviceRestart { name: x.id.0.clone() });
        let ask = careful(&format!("Restart {}?", x.name), "It is off for a few seconds. Copying files or a call over it stops.", "Restart", then);
        buttons.push(acting(d, to, Tone::Plain, "Restart", &format!("Restart {}", x.name), &key, ask));
    }
    if !buttons.is_empty() {
        all.push(v(line(S, buttons)));
    }
    all.extend(all_facts(d, to, &x.id.0, &x.name));
    all
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn groups_have_a_fixed_order() {
        let usb = |id: &str, port: &str| {
            let mut x = Device::new(id, DeviceKind::Usb, id);
            x.detail = Detail::Usb { port: port.into(), speed: None, capable: None, removable: false, driver: String::new(), problem: None };
            x
        };
        let all = [Device::new("bt:1", DeviceKind::Bluetooth, "Buds"), usb("usb:1", "Port 10, hub 1"), usb("usb:4", "Port 2, hub 1"), usb("usb:2", ""), usb("usb:3", "Port 1"), Device::new("wifi:1", DeviceKind::Wifi, "Radio")];
        let all: Vec<&Device> = all.iter().collect();
        let names = |by_port| groups(&all, by_port).into_iter().map(|(n, _)| n).collect::<Vec<_>>();
        assert_eq!(names(false), ["Wi-Fi", "Bluetooth", "USB"]);
        assert_eq!(names(true), ["Built in", "Port 1", "Port 2, hub 1", "Port 10, hub 1", "No port"]);
    }
}
