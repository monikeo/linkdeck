// SPDX-License-Identifier: GPL-3.0-only
//! The flyout: open it, press one button, leave.

use super::*;
use crate::search;

/// A few devices that are ready to connect are a help. A long list belongs on the Devices screen.
const READY: usize = 4;

pub fn view(d: &Desk, to: &To) -> View {
    let typed = !d.field(search::FIELD).is_empty();
    let mut all = vec![];
    if typed {
        all.push(results(d, to));
    } else {
        all.extend(offline(d, to));
        all.extend(welcome(d, to));
        all.extend(faults(d, to));
        all.push(section("Connected", connected(d, to)));
        all.extend(ready(d, to));
    }
    let list = ScrollViewer::new().grid_row(2).horizontal_scroll_bar_visibility(ScrollBarVisibility::Disabled).content(stack(L, all).margin(Thickness::xy(L, 0.0)));

    let shown = search_box(d, to).grid_row(1).margin(Thickness::xy(L, M));
    let bar = Border::new().grid_row(3).margin(Thickness::xy(L, S)).content(result_bar(d, to));
    let whole = Grid::new()
        .rows([GridLength::Auto, GridLength::Auto, GridLength::STAR, GridLength::Auto, GridLength::Auto])
        // The search box comes first, because Windows gives the first control the keyboard. A key pressed at
        // the wrong moment must not switch a radio off.
        .children((shown, Border::new().margin(Thickness::new(L, L, L, 0.0)).content(chips(d, to)), list, bar, foot(d, to)));

    let esc = to.clone();
    v(Border::new().content(confirm_dialog(d, to, v(whole))).on_preview_key_down(RoutedCallback::new(move |k: KeyEventInfo| k.key == VirtualKey::ESCAPE && esc.send(Msg::Escape))))
}

fn search_box(d: &Desk, to: &To) -> Border {
    let hint = "Type to connect, eject or fix";
    on_enter(to, Msg::Enter, v(input(d, to, search::FIELD, hint, hint).element_ref(&d.search_box)))
}

/// Large text leaves no room for three switches side by side, or for hints.
fn tall(d: &Desk) -> bool {
    d.look.text > 1.3
}

/// Pressed means on, and the word beside it says it too.
fn chip(d: &Desk, to: &To, glyph: &str, name: &str, on: Option<bool>, key: &str, command: impl Fn(bool) -> Command + 'static) -> View {
    let state = match on {
        _ if d.busy(key) => "Working",
        Some(true) => "On",
        Some(false) => "Off",
        None => "Not available",
    };
    let key_ = key.to_string();
    let was = on.unwrap_or(false);
    let change = to.callback(move |now: Option<bool>| if now == Some(was) { Msg::Nothing } else { Msg::Do(key_.clone(), command(!was)) });
    let picture = FontIcon::new().glyph(glyph).font_size(20.0);
    let content = if tall(d) {
        line(M, vec![v(picture), v(body(name)), v(quiet(d, state).vertical_alignment(VerticalAlignment::Center))])
    } else {
        stack(XS, vec![v(picture), v(body(name).font_size(12.0).text_alignment(TextAlignment::Center)), v(quiet(d, state).text_alignment(TextAlignment::Center))])
    };
    v(ToggleButton::new()
        .is_checked(was)
        .is_enabled(d.online() && on.is_some() && !d.busy(key))
        .automation_name(format!("{name}, {state}"))
        .horizontal_alignment(HorizontalAlignment::Stretch)
        .on_is_checked_changed(change)
        .content(content))
}

fn chips(d: &Desk, to: &To) -> View {
    let radio = |kind: RadioKind, glyph: &str| {
        let on = d.state.radios.get(&kind).and_then(|r| match r {
            RadioState::On => Some(true),
            RadioState::Off => Some(false),
            RadioState::Blocked => None,
        });
        chip(d, to, glyph, kind.label(), on, &format!("radio:{}", kind.label()), move |on| Command::RadioSet { kind, on })
    };
    let h = &d.state.hotspot;
    let always_on = h.always_on;
    let all = [
        radio(RadioKind::Wifi, Page::Wifi.glyph()),
        radio(RadioKind::Bluetooth, Page::Bluetooth.glyph()),
        chip(d, to, "\u{E88A}", "Hotspot", h.supported.then_some(h.on), "hotspot", move |on| Command::HotspotSet { on, always_on }),
    ];
    let tall = tall(d);
    let place = |(i, c): (usize, View)| {
        let b = Border::new().content(c);
        v(if tall { b.grid_row(i as i32) } else { b.grid_column(i as i32) })
    };
    let grid = Grid::new().column_spacing(S).row_spacing(S).children(all.into_iter().enumerate().map(place).collect::<Vec<_>>());
    v(if tall { grid.rows([GridLength::Auto; 3]) } else { grid.columns([GridLength::STAR; 3]) })
}

fn results(d: &Desk, to: &To) -> View {
    let hits = search::find(d);
    if hits.is_empty() {
        return empty(d, "\u{E721}", "Nothing fits", "Try the name of a device, a network or a screen.", None);
    }
    let rows = hits.into_iter().enumerate().map(|(i, h)| {
        // Enter runs the first one, so it is the one in the accent color.
        let tone = if i == 0 { Tone::Main } else { Tone::Plain };
        let side = h.act.map(|m| acting(d, to, tone, &h.label, &format!("{} {}", h.label, h.name), &h.key, m));
        row(d, h.glyph, &h.name, &h.about, side.into_iter().collect())
    });
    section("Results", card(rows.collect()))
}

/// The first fault with its button, or the one with an open question. The others are one press away.
fn faults(d: &Desk, to: &To) -> Vec<View> {
    let asks = |f: &&Finding| d.consent.as_ref().is_some_and(|c| c.rule == f.rule && c.device == f.device);
    let one = d.state.faults.iter().find(asks).or(d.state.faults.first());
    let mut all: Vec<View> = one.map(|f| fault_card(d, to, f, true)).into_iter().collect();
    let more = d.state.faults.len().saturating_sub(1);
    if more > 0 {
        let label = if more == 1 { "One more fault".to_string() } else { format!("{more} more faults") };
        // The words line up with the card, not the button's own empty edge.
        all.push(v(button(to, Tone::Quiet, &label, &label, Msg::Open(Page::Health)).margin(flush(d))));
    }
    all
}

/// Built-in parts are connected all the time, and nobody opens a flyout for them.
fn matters(x: &Device) -> bool {
    match &x.detail {
        _ if x.note.is_some() => true,
        Detail::Usb { removable, .. } => *removable,
        Detail::Part { part, .. } => matches!(part, Part::WirelessDisplay | Part::Mobile | Part::Controller),
        _ => x.kind != DeviceKind::Usb,
    }
}

fn connected(d: &Desk, to: &To) -> View {
    if d.reading() {
        return loading(d, "Looking at your devices");
    }
    let rows: Vec<View> = d.state.devices.values().filter(|x| x.link != Link::Disconnected && matters(x)).map(|x| device_row(d, to, x)).collect();
    if rows.is_empty() {
        return empty(d, INFO, "Nothing is connected", "Type a name above to connect a device or a network.", None);
    }
    card(rows)
}

fn ready(d: &Desk, to: &To) -> Option<View> {
    let can = |x: &&Device| x.link == Link::Disconnected && matches!(x.detail, Detail::Bluetooth { can_connect: true, .. });
    let on = d.state.radios.get(&RadioKind::Bluetooth) == Some(&RadioState::On);
    let rows: Vec<View> = d.state.devices.values().filter(can).filter(|_| on).take(READY).map(|x| device_row(d, to, x)).collect();
    (!rows.is_empty()).then(|| section("Ready to connect", card(rows)))
}

/// Asked once, on the first start.
fn welcome(d: &Desk, to: &To) -> Option<View> {
    if !d.ready || d.state.settings.welcomed {
        return None;
    }
    let set = |key: &str, value: &str| Command::SettingsSet { key: key.into(), value: value.into() };
    let seen = || ("welcomed".to_string(), set("welcomed", "true"));
    let (traffic, protect) = (d.state.settings.traffic, d.busy("protect"));
    // Networks come last: their list is fetched first, and without a connection the websites are on already.
    let yes = Msg::Then(vec![("list".into(), set("threat_list", "medium")), ("protect".into(), Command::GuardSet { traffic, websites: true }), seen(), ("networks".into(), set("bad_networks", "true"))]);
    let text = "LinkDeck can refuse known scam and malware sites, and networks run by criminals. The lists come from HaGeZi and the Spamhaus Project. LinkDeck asks for your permission before it starts.";
    let buttons = vec![v(button(to, Tone::Main, "Turn on", "Turn on protection", yes).is_enabled(d.online() && !protect)), v(button(to, Tone::Plain, "Not now", "Not now", Msg::Then(vec![seen()])))];
    Some(card(vec![padded(vec![v(strong("Block dangerous sites?")), v(body(text)), v(line(S, buttons)), v(quiet(d, "You find this later under Traffic."))])]))
}

fn foot(d: &Desk, to: &To) -> View {
    let all = button(to, Tone::Quiet, "All devices", "Open LinkDeck and show all devices", Msg::Open(Page::Devices));
    let hint = d.state.settings.shortcut_text().filter(|_| !tall(d)).unwrap_or_default();
    let settings = Button::new().style(ButtonStyle::Subtle).automation_name("Settings").on_click(to.message(Msg::Open(Page::Settings))).content(FontIcon::new().glyph(Page::Settings.glyph()).font_size(16.0));
    // In a contrast theme the buttons have borders, and those line up with the cards.
    let edge = if d.look.contrast { L } else { S };
    let foot = Grid::new().columns([GridLength::Auto, GridLength::STAR, GridLength::Auto]).column_spacing(S).margin(Thickness::new(edge, 0.0, edge, S)).children((
        all,
        quiet(d, hint).grid_column(1).text_alignment(TextAlignment::Right).vertical_alignment(VerticalAlignment::Center),
        settings.grid_column(2),
    ));
    v(Border::new().grid_row(4).content(foot))
}
