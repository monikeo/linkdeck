// SPDX-License-Identifier: GPL-3.0-only
//! Networks nearby, their access points, the order of the known ones, and how full each channel is.

use super::*;
use crate::desk::What;
use ld_core::command::{Reply, Secret};
use ld_core::wifi::{Auth, Band, Network, channel, signal_text};
use std::collections::BTreeMap;

const GLYPH: &str = "\u{E701}";

pub fn view(d: &Desk, to: &To) -> Sheet {
    let mut sheet = Sheet { head: radio_switch(d, to, RadioKind::Wifi), ..Sheet::default() };
    if let Some(off) = radio_off(d, to, RadioKind::Wifi, GLYPH) {
        sheet.main.push(off);
        sheet.main.extend(idle(d, to));
        return sheet;
    }
    sheet.main.extend(current(d, to));
    if d.state.location_allowed == Some(false) {
        let ask = act(d, to, Tone::Main, "Allow", "Allow the network list", "location", Command::AskLocation);
        sheet.main.push(empty(d, LOCK, "Windows hides the networks nearby", "Windows treats their names as your location and asks you first. LinkDeck never reads your position.", Some(ask)));
    } else {
        let list = listed(d, to, What::Networks, "Looking for networks", |r| networks(d, to, r));
        let scan = act(d, to, Tone::Plain, "Scan again", "Scan for networks again", "scan", Command::WifiList { refresh: true });
        sheet.main.push(section("Networks", v(stack(S, vec![list, v(Border::new().horizontal_alignment(HorizontalAlignment::Left).content(scan))]))));
    }
    sheet.side.push(section("Known networks, first choice on top", listed(d, to, What::Saved, "Reading the known networks", |r| saved(d, to, r))));
    if let Some(Ok(Reply::Networks(all))) = d.list(What::Networks) {
        sheet.side.push(section("Channels", channels(d, all)));
    }
    sheet.side.extend(idle(d, to));
    sheet
}

/// Adapters that are not connected. Their details stay in reach too.
fn idle(d: &Desk, to: &To) -> Option<View> {
    let line = |x: &Device| {
        let key = device_key(x);
        let whole = d.is_open(&key).then(|| all_facts(d, to, &x.id.0, &x.name));
        unfolding(folding(d, to, device_glyph(x), &x.name, &super::about(d, x), vec![], &key), whole)
    };
    let rows: Vec<View> = d.state.devices.values().filter(|x| x.kind == DeviceKind::Wifi && x.link != Link::Connected).map(line).collect();
    (!rows.is_empty()).then(|| section("Adapter", card(rows)))
}

fn current(d: &Desk, to: &To) -> Option<View> {
    let x = d.state.devices.values().find(|x| x.kind == DeviceKind::Wifi && x.link == Link::Connected)?;
    let on = d.state.low_latency.on;
    let about = match (on, d.state.low_latency.before_us, d.state.low_latency.after_us) {
        (true, Some(b), Some(a)) => format!("On. The router answered in {:.0} ms before and {:.0} ms now.", f64::from(b) / 1000.0, f64::from(a) / 1000.0),
        _ => "Stops background scans, for games and calls. Windows is slower to change access points then.".into(),
    };
    let calm = toggled(d, "Low-latency mode", &about, switch(d, to, "Low-latency mode", on, "latency", |on| Command::LowLatency { on, seconds: None }));
    let key = device_key(x);
    let side = main_button(d, to, x).into_iter().collect();
    let whole = d.is_open(&key).then(|| all_facts(d, to, &x.id.0, &x.name));
    Some(section("In use", card(vec![unfolding(folding(d, to, device_glyph(x), &x.name, &super::about(d, x), side, &key), whole), calm])))
}

fn networks(d: &Desk, to: &To, r: &Reply) -> View {
    let Reply::Networks(all) = r else { return v(Border::new()) };
    if all.is_empty() {
        return empty(d, GLYPH, "No networks nearby", "Move closer to a router, then scan again.", None);
    }
    card(all.iter().map(|n| network(d, to, n)).collect())
}

fn network(d: &Desk, to: &To, n: &Network) -> View {
    let hidden = n.ssid.is_empty();
    let name = if hidden { "Hidden network" } else { &n.ssid };
    let key = net_key(&n.ssid);
    let best = &n.points[0];
    let band = Band::from_khz(best.khz).map_or("", Band::label);
    let state = if n.connected {
        "Connected"
    } else if n.saved {
        "Known"
    } else {
        ""
    };
    let about = ld_core::text::joined([state, signal_text(best.rssi), band, n.auth.label()]);
    let mut side = vec![];
    let join = format!("join:{}", n.ssid);
    if !n.connected && !hidden {
        side.push(match n.auth {
            _ if n.saved => act(d, to, Tone::Plain, "Connect", &format!("Connect to {name}"), &key, Command::WifiConnect { name: n.ssid.clone() }),
            Auth::Open | Auth::Owe => act(d, to, Tone::Plain, "Connect", &format!("Connect to {name}"), &key, Command::WifiJoin { name: n.ssid.clone(), password: Secret::default(), auth: n.auth }),
            Auth::Wpa2 | Auth::Wpa3 | Auth::Wep => v(button(to, Tone::Plain, "Connect", &format!("Connect to {name}, asks for the password"), Msg::Details(join.clone())).min_width(88.0).is_enabled(d.online())),
            // Windows has its own sign-in for work networks, with certificates and accounts.
            Auth::Enterprise | Auth::Unknown => v(button(to, Tone::Plain, "Windows settings", &format!("Open Windows settings to join {name}"), Msg::Web("ms-settings:network-wifi"))),
        });
    }
    let more = if d.is_open(&join) {
        Some(password(d, to, n, &join))
    } else if d.is_open(&key) {
        Some(points(d, to, n))
    } else {
        None
    };
    unfolding(folding(d, to, GLYPH, name, &about, side, &key), more)
}

fn password(d: &Desk, to: &To, n: &Network, key: &str) -> Vec<View> {
    let join = Msg::Do(key.into(), Command::WifiJoin { name: n.ssid.clone(), password: d.password.clone(), auth: n.auth });
    let long_enough = d.password.expose().chars().count() >= if n.auth == Auth::Wep { 5 } else { 8 };
    let field = PasswordBox::new().password(d.password.expose()).header("Password").on_password_changed(to.callback(|t: std::rc::Rc<str>| Msg::Password(Secret::new(&*t))));
    let enter = if long_enough { join.clone() } else { Msg::Nothing };
    let go = acting(d, to, Tone::Main, "Join", &format!("Join {}", n.ssid), key, join);
    let go = if long_enough || d.busy(key) { go } else { v(button(to, Tone::Main, "Join", "Join, needs at least 8 characters", Msg::Nothing).min_width(88.0).is_enabled(false)) };
    vec![v(on_enter(to, enter, held(d, v(field)))), v(line(S, vec![go, v(button(to, Tone::Plain, "Cancel", "Cancel", Msg::Details(key.into())))]))]
}

fn points(d: &Desk, to: &To, n: &Network) -> Vec<View> {
    let mut all = vec![v(quiet(d, if n.points.len() == 1 { "One access point" } else { "Access points, strongest first" }))];
    for p in &n.points {
        let mac = p.bssid.iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(":");
        let text = format!("{}, channel {}, {} MHz wide, {} dBm", Band::from_khz(p.khz).map_or("", Band::label), channel(p.khz), p.width_mhz, p.rssi);
        let side = (n.saved && n.points.len() > 1).then(|| act(d, to, Tone::Quiet, "Use this", &format!("Use access point {mac}"), &format!("pin:{mac}"), Command::WifiPin { name: n.ssid.clone(), bssid: p.bssid }));
        let mut line = vec![v(stack(0.0, vec![v(body(text)), v(quiet(d, mac))]))];
        line.extend(side.map(|s| v(Border::new().grid_column(1).content(s))));
        all.push(v(Grid::new().columns([GridLength::STAR, GridLength::Auto]).column_spacing(S).children(line)));
    }
    all
}

/// Windows tries these from the top.
fn saved(d: &Desk, to: &To, r: &Reply) -> View {
    let Reply::Names(names) = r else { return v(Border::new()) };
    if names.is_empty() {
        return empty(d, GLYPH, "No known networks", "A network you join is remembered here.", None);
    }
    let (names, count) = (names.clone(), names.len());
    let rows = names.iter().enumerate().map(|(i, n)| {
        let to_place = |p: usize| Msg::Do(format!("order:{n}"), Command::WifiPriority { name: n.clone(), position: p as u32 });
        let forget = careful(&format!("Forget {n}?"), "To use it again, you need its password.", "Forget network", Msg::Do(format!("forget:{n}"), Command::WifiForget { name: n.clone() }));
        let mut entries = vec![];
        if i > 0 {
            entries.extend([("Move to the top", to_place(0)), ("Move up", to_place(i - 1))]);
        }
        if i + 1 < count {
            entries.push(("Move down", to_place(i + 1)));
        }
        entries.push(("Forget network", forget));
        row_with_menu(d, GLYPH, n, "", vec![], Some(more(d, to, &format!("Order and actions for {n}"), entries)))
    });
    card(rows.collect())
}

/// How many access points share each channel. A long bar means a crowded one.
fn channels(d: &Desk, all: &[Network]) -> View {
    let mut count: BTreeMap<(Band, u32), u64> = BTreeMap::new();
    for p in all.iter().flat_map(|n| &n.points) {
        if let Some(b) = Band::from_khz(p.khz) {
            *count.entry((b, channel(p.khz))).or_default() += 1;
        }
    }
    let most = count.values().copied().max().unwrap_or(1);
    let mut rows = vec![];
    for band in [Band::G2, Band::G5, Band::G6] {
        let of_band: Vec<_> = count.iter().filter(|((b, _), _)| *b == band).collect();
        if of_band.is_empty() {
            continue;
        }
        let mut lines = vec![v(strong(band.label()))];
        for ((_, c), n) in of_band {
            let text = if *n == 1 { "1 access point".into() } else { format!("{n} access points") };
            lines.push(v(Grid::new().columns([GridLength::Pixel(84.0 * d.look.text.min(1.6)), GridLength::STAR, GridLength::Auto]).column_spacing(M).children((
                quiet(d, format!("Channel {c}")),
                Border::new().grid_column(1).vertical_alignment(VerticalAlignment::Center).content(gauge(*n, most, &text)),
                quiet(d, text).grid_column(2),
            ))));
        }
        rows.push(v(stack(S, lines).margin(L)));
    }
    if rows.is_empty() { empty(d, GLYPH, "No channels in use", "No access point is in reach.", None) } else { card(rows) }
}
