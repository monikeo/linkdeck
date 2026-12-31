// SPDX-License-Identifier: GPL-3.0-only
//! The frame around every screen, and what several screens share: device rows and fault cards.

mod bluetooth;
mod devices;
mod ethernet;
pub mod flyout;
mod health;
mod settings;
mod sound;
mod tools;
mod traffic;
mod wifi;

pub use traffic::{is_fetching, is_late};

use crate::desk::{Desk, Msg, Page, To};
use crate::parts::*;
use ld_core::command::{Command, Reply};
use ld_core::hardware::Part;
use ld_core::model::{Detail, Device, DeviceKind, Link, RadioKind, RadioState};
use ld_core::rules::{Finding, StepKind};
use windows_reactor::*;

/// What a screen is made of. The frame puts it in place for each window width.
#[derive(Default)]
struct Sheet {
    /// Beside the title: the main action or the switch of the screen.
    head: Option<View>,
    /// Stays above the rest, for example tabs.
    top: Vec<View>,
    main: Vec<View>,
    /// A second column in a wide window, and below the first one otherwise.
    side: Vec<View>,
}

pub fn main(d: &Desk, to: &To) -> View {
    let item = |p: Page| {
        let i = NavigationViewItem::new().icon(Icon::font(p.glyph())).tag(p.name()).is_selected(d.page == p).content(p.name());
        keyed(p.name(), i)
    };
    let (last, first) = Page::ALL.split_last().unwrap();
    let mode = match d.width {
        crate::desk::Width::Narrow => NavigationViewPaneDisplayMode::LeftMinimal,
        crate::desk::Width::Medium => NavigationViewPaneDisplayMode::LeftCompact,
        crate::desk::Width::Wide => NavigationViewPaneDisplayMode::Left,
    };
    let nav = NavigationView::new()
        .grid_row(1)
        .pane_display_mode(mode)
        .is_settings_visible(false)
        .is_back_button_visible(NavigationViewBackButtonVisible::Collapsed)
        .is_pane_toggle_button_visible(false)
        .always_show_header(false)
        .open_pane_length(220.0 * d.look.text.min(1.4))
        .is_pane_open(d.wide() || d.pane)
        .on_is_pane_open_changed(to.callback(Msg::Pane))
        .keyed_menu_items(first.iter().map(|p| item(*p)))
        .keyed_footer_menu_items([item(*last)])
        .on_selected_tag_changed(to.callback(|t: Option<std::rc::Rc<str>>| t.and_then(|t| Page::from_name(&t)).map_or(Msg::Nothing, Msg::Go)))
        .content(content(d, to));
    let bar = TitleBar::new().title("LinkDeck").is_pane_toggle_button_visible(!d.wide()).on_pane_toggle_requested(to.message(Msg::Pane(!d.pane)));
    let whole = Grid::new().rows([GridLength::Auto, GridLength::STAR]).children((bar, nav));
    confirm_dialog(d, to, v(whole))
}

fn content(d: &Desk, to: &To) -> View {
    let sheet = match d.page {
        Page::Devices => devices::view(d, to),
        Page::Wifi => wifi::view(d, to),
        Page::Bluetooth => bluetooth::view(d, to),
        Page::Sound => sound::view(d, to),
        Page::Ethernet => ethernet::view(d, to),
        Page::Traffic => traffic::view(d, to),
        Page::Health => health::view(d, to),
        Page::Tools => tools::view(d, to),
        Page::Settings => settings::view(d, to),
    };
    let edge = match d.width {
        crate::desk::Width::Narrow => L,
        crate::desk::Width::Medium => XL,
        crate::desk::Width::Wide => XXL,
    };
    let mut head = vec![v(title(d.page.name()).vertical_alignment(VerticalAlignment::Center))];
    head.extend(sheet.head.map(|h| v(Border::new().grid_column(1).vertical_alignment(VerticalAlignment::Center).content(h))));
    let mut all = vec![v(Grid::new().columns([GridLength::STAR, GridLength::Auto]).column_spacing(L).min_height(40.0).children(head))];
    all.extend(offline(d, to));
    if let Some(area) = d.page.area() {
        all.extend(d.state.faults.iter().filter(|f| f.rule.area() == area).enumerate().map(|(i, f)| fault_card(d, to, f, i == 0)));
    }
    all.extend(sheet.top);
    let mut below = vec![];
    if d.wide() && !sheet.side.is_empty() {
        let side = Border::new().grid_column(1).content(stack(XL, sheet.side));
        below.push(v(Grid::new().columns([GridLength::Star(3.0), GridLength::Star(2.0)]).column_spacing(XL).children((stack(XL, sheet.main), side))));
    } else {
        below.extend(sheet.main);
        below.extend(sheet.side);
    }
    if let Some(address) = d.page.in_windows() {
        let link = button(to, Tone::Quiet, "More in Windows Settings", &format!("Open {} in Windows Settings", d.page.name()), Msg::Web(address));
        below.push(v(link.horizontal_alignment(HorizontalAlignment::Left).margin(flush(d))));
    }
    // A tab changes only what is below the tabs. Built anew with it, they would drop the keyboard.
    all.push(v(Grid::new().keyed_children([keyed(format!("tab{}", d.tab), stack(XL, below))])));
    // One scroll position per screen, so a new screen starts at its top.
    // The border fills the whole width, and the page sits in its middle. Directly inside the scroll viewer the
    // toolkit places a limited page by the width of its content, which is different on every screen.
    let page = Border::new().content(stack(XL, all).max_width(960.0).margin(Thickness::new(edge, L, edge, XL)));
    let page = ScrollViewer::new().horizontal_scroll_bar_visibility(ScrollBarVisibility::Disabled).content(page);
    let page = Grid::new().keyed_children([keyed(d.page.name(), page)]);
    // Without a message the list reaches down to the window's edge.
    let bar = Border::new().grid_row(1).margin(if d.said.is_some() { Thickness::xy(edge, S) } else { Thickness::uniform(0.0) }).content(result_bar(d, to));
    v(Grid::new().rows([GridLength::STAR, GridLength::Auto]).children((page, bar)))
}

// ---- Devices -----------------------------------------------------------------------------------

pub const DEVICE: &str = "device:";
pub const FACTS: &str = "facts:";
/// The answer to “does LinkDeck block this website?”.
pub const SITE_CHECK: &str = "site-check";

pub fn device_key(d: &Device) -> String {
    format!("{DEVICE}{}", d.id)
}

pub fn facts_key(id: &str) -> String {
    format!("{FACTS}{id}")
}

pub fn net_key(ssid: &str) -> String {
    format!("net:{ssid}")
}

pub fn fault_key(f: &Finding) -> String {
    format!("fault:{:?}:{}", f.rule, f.device.as_ref().map_or("", |d| &d.0))
}

pub fn device_glyph(d: &Device) -> &'static str {
    match (&d.detail, d.kind) {
        (_, DeviceKind::Wifi) => Page::Wifi.glyph(),
        (_, DeviceKind::Ethernet) => Page::Ethernet.glyph(),
        (Detail::Bluetooth { audio: true, .. }, _) => "\u{E7F6}",
        (Detail::Bluetooth { input: true, .. }, _) => "\u{E961}",
        (Detail::Part { part, .. }, _) => match part {
            Part::Display => "\u{E7F4}",
            Part::WirelessDisplay => "\u{EC15}",
            Part::Mobile => "\u{EC05}",
            Part::Camera => "\u{E722}",
            Part::Controller => "\u{E7FC}",
            Part::Nfc => "\u{E9A1}",
            Part::Usb4 => "\u{E945}",
            Part::CardReader => "\u{E7F1}",
            Part::SignIn => "\u{E928}",
        },
        (_, DeviceKind::Bluetooth) => Page::Bluetooth.glyph(),
        (Detail::Usb { removable: true, .. }, _) => "\u{E88E}",
        (_, DeviceKind::Usb) => "\u{ECF0}",
        _ => Page::Devices.glyph(),
    }
}

/// The one thing people do with this device, if LinkDeck can do it. The ID names the device, because two
/// can have the same name.
pub fn main_action(d: &Device) -> Option<(&'static str, Command)> {
    let name = d.id.0.clone();
    match (&d.detail, d.link) {
        (Detail::Wifi { .. }, Link::Connected) => Some(("Disconnect", Command::WifiDisconnect)),
        (Detail::Bluetooth { can_disconnect: true, .. }, Link::Connected) => Some(("Disconnect", Command::BtDisconnect { name })),
        (Detail::Bluetooth { can_connect: true, .. }, Link::Disconnected) => Some(("Connect", Command::BtConnect { name })),
        (Detail::Usb { removable: true, .. }, Link::Connected) => Some(("Eject", Command::UsbEject { name })),
        _ => None,
    }
}

/// What matters at a glance. The channel, the strength in numbers and the rest are in the details.
pub fn glance(x: &Device, now: i64) -> String {
    let Detail::Wifi { band, rssi, rx_mbps, low_latency, .. } = &x.detail else { return x.detail_text(now) };
    let mut parts: Vec<String> = band.map(|b| b.label().to_string()).into_iter().collect();
    parts.extend(rssi.map(|r| ld_core::wifi::signal_text(r).to_string()));
    parts.extend((*rx_mbps > 0).then(|| format!("{rx_mbps} Mbps")));
    parts.extend(low_latency.then(|| "low latency".into()));
    parts.extend(x.note.clone());
    parts.join(", ")
}

pub fn about(d: &Desk, x: &Device) -> String {
    let link = match &x.detail {
        // The network's name is what people know. The adapter's name is only in the details.
        Detail::Wifi { ssid, .. } if x.link == Link::Connected && *ssid != x.name => format!("Connected to {ssid}"),
        _ => x.link_text().into(),
    };
    ld_core::text::joined([link, glance(x, d.now)])
}

fn main_button(d: &Desk, to: &To, x: &Device) -> Option<View> {
    let (label, command) = main_action(x)?;
    Some(act(d, to, Tone::Plain, label, &format!("{label} {}", x.name), &device_key(x), command))
}

pub fn device_row(d: &Desk, to: &To, x: &Device) -> View {
    row(d, device_glyph(x), &x.name, &about(d, x), main_button(d, to, x).into_iter().collect())
}

/// Everything Windows knows about a device, in groups. It is read when the row opens, and again when the
/// device changes.
fn all_facts(d: &Desk, to: &To, id: &str, name: &str) -> Vec<View> {
    let key = facts_key(id);
    let groups = match d.shown.get(&key) {
        Some(Reply::Details(g)) if g.is_empty() => return vec![v(quiet(d, "Windows knows nothing more about it."))],
        Some(Reply::Details(g)) => g,
        Some(Reply::Text(why)) => {
            let again = act(d, to, Tone::Plain, "Try again", &format!("Read the details of {name} again"), &key, Command::Details { name: id.into() });
            return vec![v(quiet(d, why)), v(line(S, vec![again]))];
        }
        _ => return vec![v(line(M, vec![ring(), v(quiet(d, "Reading the details"))]))],
    };
    let mut all: Vec<View> = groups
        .iter()
        .map(|g| {
            let mut lines = vec![v(strong(&g.about).automation_heading_level(AutomationHeadingLevel::Level3))];
            lines.extend(g.facts.iter().map(|(name, value)| fact(d, name, value)));
            v(stack(XS, lines))
        })
        .collect();
    let group = |g: &ld_core::command::Facts| format!("{}\r\n{}", g.about, g.facts.iter().map(|(n, x)| format!("{n}: {}\r\n", x.replace('\n', ", "))).collect::<String>());
    let text = format!("{name}\r\n\r\n{}", groups.iter().map(group).collect::<Vec<_>>().join("\r\n"));
    let copy = button(to, Tone::Plain, "Copy details", &format!("Copy the details of {name}"), Msg::Copy(text, "The details are on the clipboard. They hold hardware addresses, so think before you share them."));
    all.push(v(line(S, vec![v(copy)])));
    all
}

// ---- Faults ------------------------------------------------------------------------------------

/// What a person can press for a step that LinkDeck cannot take itself.
fn by_hand(d: &Desk, f: &Finding, step: StepKind) -> Option<Msg> {
    Some(match step {
        StepKind::OpenSignInPage => Msg::Web("http://www.msftconnecttest.com/redirect"),
        StepKind::CopyNoteForIt => Msg::Copy(
            format!("{}\r\n{}\r\nThe network should sign in with certificates (EAP-TLS) or another method that does not use MS-CHAPv2.", f.title, f.cause),
            "The note is on the clipboard. Paste it into a message to your IT team.",
        ),
        StepKind::PairAgain => Msg::Open(Page::Bluetooth),
        StepKind::QualityGuard => Msg::Open(Page::Sound),
        StepKind::AllowOwnRule | StepKind::BlockForAnHour => Msg::Open(Page::Traffic),
        StepKind::RollBackDriver => {
            let device = f.device.as_ref().map(|d| d.0.clone()).or_else(|| d.state.devices.values().find(|x| x.kind == DeviceKind::Wifi).map(|x| x.id.0.clone()))?;
            let then = Msg::Do(format!("rollback:{device}"), Command::DriverRollBack { name: device });
            careful("Return to the previous driver?", "Windows puts back the driver this device had before. The device is off for a moment, and LinkDeck cannot undo this step.", "Return to it", then)
        }
        _ => return None,
    })
}

/// Only the first fault of a screen has its button in the accent color.
pub fn fault_card(d: &Desk, to: &To, f: &Finding, first: bool) -> View {
    let key = fault_key(f);
    let tone = if first { Tone::Main } else { Tone::Plain };
    if d.consent.as_ref().is_some_and(|c| c.rule == f.rule && c.device == f.device) {
        let steps: Vec<&str> = f.steps.iter().filter(|s| !s.manual() && s.asks_first()).map(|s| s.label()).collect();
        let text = format!("LinkDeck would do this, one step at a time, until the fault is gone: {}. The connection can drop for a moment.", steps.join(", then ").to_lowercase());
        let yes = button(to, Tone::Main, "Allow", "Allow these steps", Msg::FixApproved(f.clone()));
        let no = button(to, Tone::Plain, "Not now", "Not now", Msg::FixNot);
        return fault(d, f, vec![v(yes), v(no)], Some(v(body(text))));
    }
    let automatic = f.steps.iter().any(|s| !s.manual());
    let mut buttons = vec![];
    if automatic {
        buttons.push(acting(d, to, tone, "Fix", &format!("Fix: {}", f.title), &key, Msg::Fix(f.clone())));
    }
    let hand: Vec<(&str, Msg)> = f.steps.iter().filter(|s| s.manual()).filter_map(|s| Some((s.label(), by_hand(d, f, *s)?))).collect();
    if automatic && !hand.is_empty() {
        buttons.push(more(d, to, &format!("Other steps for {}", f.title), hand));
    } else if let Some((label, msg)) = hand.into_iter().next() {
        buttons.push(v(button(to, tone, label, label, msg)));
    }
    // Something only a person can do has words and no button.
    let told = f.steps.iter().find(|s| **s == StepKind::CheckCable).map(|s| v(body(format!("{}.", s.label()))));
    fault(d, f, buttons, told)
}

// ---- Radios ------------------------------------------------------------------------------------

/// The switch beside the title. `None` when this PC has no such radio.
fn radio_switch(d: &Desk, to: &To, kind: RadioKind) -> Option<View> {
    let radio = *d.state.radios.get(&kind)?;
    if radio == RadioState::Blocked {
        return None;
    }
    Some(switch(d, to, kind.label(), radio == RadioState::On, &format!("radio:{}", kind.label()), move |on| Command::RadioSet { kind, on }))
}

/// Why this screen has no list, when the radio is the reason.
fn radio_off(d: &Desk, to: &To, kind: RadioKind, glyph: &str) -> Option<View> {
    let (name, key) = (kind.label(), format!("radio:{}", kind.label()));
    match d.state.radios.get(&kind) {
        Some(RadioState::Off) => {
            let on = act(d, to, Tone::Main, "Turn on", &format!("Turn on {name}"), &key, Command::RadioSet { kind, on: true });
            Some(empty(d, glyph, &format!("{name} is off"), "Turn it on to see what is nearby.", Some(on)))
        }
        Some(RadioState::Blocked) => Some(empty(d, LOCK, &format!("{name} is blocked"), "A switch on this PC, a driver or your company's policy keeps it off.", None)),
        // The agent has only just started, and nobody knows yet what this PC has.
        None if !d.state.loaded.contains(&if kind == RadioKind::Bluetooth { DeviceKind::Bluetooth } else { DeviceKind::Wifi }) => Some(loading(d, &format!("Looking for {name}"))),
        None if d.ready => Some(empty(d, glyph, &format!("No {name} adapter"), "Windows does not see one in this PC. If it had one before, look at Health.", None)),
        _ => None,
    }
}
