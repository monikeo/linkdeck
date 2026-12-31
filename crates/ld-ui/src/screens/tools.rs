// SPDX-License-Identifier: GPL-3.0-only
//! Small checks: is it there, which way does it go, what is its address, is a port open.

use super::*;
use crate::desk::What;
use ld_core::command::{Connection, Neighbour, Reply};
use ld_core::traffic::short_name;

const HOST: &str = "host";
const PORT: &str = "port";
const KEYS: [&str; 4] = ["ping", "route", "lookup", "port"];

pub fn view(d: &Desk, to: &To) -> Sheet {
    let mut sheet = Sheet { top: vec![tabs(d, to, &["Check a host", "Local devices", "Open ports"])], ..Sheet::default() };
    match d.tab {
        0 => sheet.main.extend(checks(d, to)),
        1 => sheet.main.extend(neighbours(d, to)),
        _ => {
            sheet.head = Some(v(button(to, Tone::Plain, "Refresh", "Read the open ports again", Msg::Again(What::Ports))));
            sheet.main.push(listed(d, to, What::Ports, "Reading the open ports", |r| ports(d, r)));
        }
    }
    sheet
}

fn ms(micros: u32) -> String {
    format!("{:.1} ms", f64::from(micros) / 1000.0)
}

fn checks(d: &Desk, to: &To) -> Vec<View> {
    let host = d.field(HOST).trim().to_string();
    let ready = !host.is_empty();
    let port = d.field(PORT).trim().parse::<u16>().ok().filter(|p| *p > 0);
    let ping = Command::NetPing { host: host.clone(), count: 4 };
    let run = |label: &str, spoken: &str, key: &str, tone, command: Command, ready: bool| {
        if ready || d.busy(key) { act(d, to, tone, label, spoken, key, command) } else { v(button(to, tone, label, spoken, Msg::Nothing).min_width(88.0).is_enabled(false)) }
    };
    let enter = if ready { Msg::Do("ping".into(), ping.clone()) } else { Msg::Nothing };
    let hint = "example.com or 192.168.1.1";
    let mut all = vec![v(on_enter(to, enter, v(input(d, to, HOST, "Name or address", hint).header("Name or address"))))];
    let buttons = vec![
        run("Ping", "Ping this host", "ping", Tone::Main, ping, ready),
        run("Route", "Show the route to this host", "route", Tone::Plain, Command::NetRoute { host: host.clone() }, ready),
        run("Look up", "Look up the addresses of this name", "lookup", Tone::Plain, Command::NetLookup { name: host.clone() }, ready),
    ];
    all.push(v(line(S, buttons)));
    let port_row = vec![
        v(input(d, to, PORT, "Port", "443").width(96.0)),
        run("Try port", "Check if this port is open", "port", Tone::Plain, Command::NetPort { host, port: port.unwrap_or(0) }, ready && port.is_some()),
    ];
    all.push(v(line(S, port_row)));
    let mut out = vec![card(vec![padded(all)])];
    out.extend(KEYS.iter().filter_map(|k| result(d, k, d.shown.get(*k)?)));
    out.push(section("Screens and speakers", card(vec![row(d, "\u{EC15}", "Cast to a TV or speaker", "Opens the cast panel of Windows.", vec![act(d, to, Tone::Plain, "Open", "Open the Windows cast panel", "cast", Command::OpenCast)])])));
    out
}

fn result(d: &Desk, key: &str, r: &Reply) -> Option<View> {
    // An old answer beside a running check would look like the new one.
    if d.busy(key) {
        return None;
    }
    Some(match r {
        Reply::Ping { address, micros, summary } => {
            let mut rows = vec![fact(d, "Address", &address.to_string())];
            rows.extend(micros.iter().enumerate().map(|(i, m)| fact(d, &format!("Try {}", i + 1), &m.map_or("No answer".into(), ms))));
            rows.push(v(body(summary)));
            section("Ping", card(vec![padded(rows)]))
        }
        Reply::Route(hops) => {
            let rows = hops.iter().map(|h| fact(d, &format!("Step {}", h.number), &format!("{}{}", h.address.map_or("No answer".into(), |a| a.to_string()), h.micros.map(|m| format!(", {}", ms(m))).unwrap_or_default())));
            section("Route", card(vec![padded(rows.collect())]))
        }
        Reply::Lookup { name, blocked_by: Some(rule), .. } => section("Look up", card(vec![row(d, WARNING, name, &format!("LinkDeck blocks this name, because it is on {rule}. You can allow it under Traffic, Blocked."), vec![])])),
        Reply::Lookup { name, addresses, micros, .. } => {
            let list: Vec<String> = addresses.iter().map(ToString::to_string).collect();
            section("Look up", card(vec![padded(vec![fact(d, "Name", name), fact(d, "Addresses", &list.join("\n")), fact(d, "Took", &ms(*micros))])]))
        }
        _ => return None,
    })
}

fn neighbours(d: &Desk, to: &To) -> Vec<View> {
    let look = act(d, to, Tone::Main, "Look now", "Look for devices on this network", "neighbours", Command::NetDevices);
    let mut all = vec![card(vec![row(d, Page::Devices.glyph(), "Devices on this network", "Asks every address of your own network once. That takes a few seconds.", vec![look])])];
    if let Some(Reply::Neighbours(found)) = d.shown.get("neighbours") {
        let name = |n: &Neighbour| n.name.clone().unwrap_or_else(|| n.address.to_string());
        let rows: Vec<View> = found
            .iter()
            .map(|n| {
                let new = if n.new { "New, " } else { "" };
                let wake = act(d, to, Tone::Quiet, "Wake up", &format!("Wake up {}", name(n)), &format!("wake:{}", n.mac), Command::NetWake { mac: n.mac.clone() });
                row(d, Page::Devices.glyph(), &name(n), &format!("{new}{}, {}", n.address, n.mac), vec![wake])
            })
            .collect();
        all.push(if rows.is_empty() { empty(d, INFO, "Nobody answered", "Some networks, such as in a hotel, keep devices apart.", None) } else { section(&format!("{} devices", rows.len()), card(rows)) });
    }
    all
}

fn ports(d: &Desk, r: &Reply) -> View {
    let Reply::Connections(all) = r else { return v(Border::new()) };
    if all.is_empty() {
        return empty(d, LOCK, "No open ports", "No program on this PC waits for a connection.", None);
    }
    let all: Vec<Connection> = all.clone();
    let keys = all.iter().map(|c| format!("{}{}{}", c.protocol, c.local, c.pid)).collect();
    let (count, contrast) = (all.len(), d.look.contrast);
    let list = long_card(keys, move |i| {
        let c = &all[i];
        slim_text(contrast, &format!("{} {}", c.protocol, c.local), &format!("{}, process {}", short_name(&c.program), c.pid))
    });
    section(&if count == 1 { "1 open port".into() } else { format!("{count} open ports") }, list)
}
