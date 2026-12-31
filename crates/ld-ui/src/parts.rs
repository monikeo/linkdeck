// SPDX-License-Identifier: GPL-3.0-only
//! The building blocks of every screen. `docs/design-guide.md` says when to use which.

use crate::desk::{Mood, Confirm, Desk, Msg, To, What, Width};
use crate::link::Up;
use ld_core::command::{Command, Reply};
use std::collections::HashMap;
use std::hash::{DefaultHasher, Hash, Hasher};
use windows_reactor::*;

// Everything sits on a grid of 4.
pub const XS: f64 = 4.0;
pub const S: f64 = 8.0;
pub const M: f64 = 12.0;
pub const L: f64 = 16.0;
pub const XL: f64 = 24.0;
pub const XXL: f64 = 32.0;

const SEMIBOLD: FontWeight = FontWeight::new(600).unwrap();
const CAPTION: f64 = 12.0;
const HEADING: f64 = 20.0;
const TITLE: f64 = 28.0;

pub const WARNING: &str = "\u{E7BA}";
pub const INFO: &str = "\u{E946}";
pub const CHECK: &str = "\u{E73E}";
pub const LOCK: &str = "\u{E72E}";

pub fn v(x: impl Into<View>) -> View {
    x.into()
}

// ---- Text --------------------------------------------------------------------------------------

pub fn body(text: impl AsRef<str>) -> TextBlock {
    TextBlock::new().text(text).text_wrapping(TextWrapping::Wrap)
}

pub fn strong(text: impl AsRef<str>) -> TextBlock {
    body(text).font_weight(SEMIBOLD)
}

/// Keeps a number and its unit on one line: “60 Hz” reads badly when it is split.
fn whole(text: &str) -> String {
    [" Hz", " MHz", " GHz", " Mbps", " dBm", " MB", " GB", " TB", " mA"].iter().fold(text.to_string(), |t, unit| if t.contains(unit) { t.replace(unit, &format!("\u{a0}{}", &unit[1..])) } else { t })
}

/// The quiet second line. High contrast has no room for grey.
pub fn quiet(d: &Desk, text: impl AsRef<str>) -> TextBlock {
    body(whole(text.as_ref())).font_size(CAPTION).opacity(if d.look.contrast { 1.0 } else { 0.75 })
}

pub fn title(text: &str) -> TextBlock {
    body(text).font_size(TITLE).font_weight(SEMIBOLD).automation_heading_level(AutomationHeadingLevel::Level1)
}

/// A number or a name that a screen is about.
pub fn big(text: impl AsRef<str>) -> TextBlock {
    body(text).font_size(HEADING).font_weight(SEMIBOLD)
}

pub fn icon(glyph: &str) -> FontIcon {
    FontIcon::new().glyph(glyph).font_size(20.0).vertical_alignment(VerticalAlignment::Center)
}

fn fault_icon() -> FontIcon {
    icon(WARNING).foreground(ThemeBrush::SystemCritical).automation_name("Problem")
}

// ---- Groups ------------------------------------------------------------------------------------

pub fn stack(gap: f64, children: Vec<View>) -> StackPanel {
    StackPanel::new().spacing(gap).children(children)
}

pub fn line(gap: f64, children: Vec<View>) -> StackPanel {
    stack(gap, children).orientation(Orientation::Horizontal)
}

fn frame() -> Border {
    Border::new().background(ThemeBrush::CardBackground).border_brush(ThemeBrush::CardStroke).border_thickness(1.0).corner_radius(8.0)
}

/// A thin line above every row but the first.
fn ruled(first: bool, row: View) -> View {
    let top = if first { 0.0 } else { 1.0 };
    v(Border::new().border_brush(ThemeBrush::CardStroke).border_thickness(Thickness::new(0.0, top, 0.0, 0.0)).content(row))
}

pub fn card(rows: Vec<View>) -> View {
    let rows = rows.into_iter().enumerate().map(|(i, r)| ruled(i == 0, r)).collect();
    v(frame().content(stack(0.0, rows)))
}

/// Free content inside a card.
pub fn padded(children: Vec<View>) -> View {
    v(stack(M, children).margin(L))
}

pub fn section(name: &str, content: View) -> View {
    v(stack(S, vec![v(strong(name).automation_heading_level(AutomationHeadingLevel::Level2)), content]))
}

/// The toolkit ends the program when two rows have the same key, and Windows does report equal rows: a
/// program may open one port twice. Every repeat gets its number, after a character that no key contains.
fn unique(mut keys: Vec<String>) -> Vec<String> {
    let mut seen: HashMap<String, u32> = HashMap::with_capacity(keys.len());
    for k in &mut keys {
        let n = seen.entry(k.clone()).and_modify(|n| *n += 1).or_default();
        if *n > 0 {
            *k = format!("{k}\0{n}");
        }
    }
    keys
}

/// A card that makes only the rows on screen, for lists that can grow long.
pub fn long_card(keys: Vec<String>, row: impl Fn(usize) -> View + 'static) -> View {
    let keys = unique(keys);
    let mut h = DefaultHasher::new();
    keys.hash(&mut h);
    let len = keys.len();
    let source = VirtualSource::new(h.finish(), len, move |i| keys[i].clone(), move |i| ruled(i == 0, row(i)));
    v(frame().content(ItemsRepeater::new().virtual_source(source)))
}

// ---- Rows --------------------------------------------------------------------------------------

/// Icon, name and second line on the left, buttons on the right. Without room the buttons go below.
pub fn row(d: &Desk, glyph: &str, name: &str, about: &str, side: Vec<View>) -> View {
    shape(d, v(icon(glyph)), name, about, side, None)
}

/// A row with a menu. The menu always stays at the right end.
pub fn row_with_menu(d: &Desk, glyph: &str, name: &str, about: &str, side: Vec<View>, menu: Option<View>) -> View {
    shape(d, v(icon(glyph)), name, about, side, menu)
}

/// A row whose details open below it. Its arrow always stays at the right end.
pub fn folding(d: &Desk, to: &To, glyph: &str, name: &str, about: &str, side: Vec<View>, key: &str) -> View {
    shape(d, v(icon(glyph)), name, about, side, Some(unfold(d, to, key, name)))
}

fn shape(d: &Desk, icon: View, name: &str, about: &str, mut side: Vec<View>, end: Option<View>) -> View {
    let mut text = vec![v(body(name))];
    if !about.is_empty() {
        text.push(v(quiet(d, about)));
    }
    let text = stack(0.0, text).vertical_alignment(VerticalAlignment::Center);
    let count = side.len() + usize::from(end.is_some());
    let below = !side.is_empty() && (d.tight() || count > 2 && d.narrow());
    let mut parts = vec![icon, v(Border::new().grid_column(1).min_height(36.0).content(text))];
    if below {
        parts.push(v(line(S, side).grid_row(1).grid_column(1).grid_column_span(2).margin(Thickness::new(0.0, S, 0.0, 0.0))));
        parts.extend(end.map(|e| v(Border::new().grid_column(2).vertical_alignment(VerticalAlignment::Center).content(e))));
    } else {
        side.extend(end);
        parts.push(v(line(S, side).grid_column(2).vertical_alignment(VerticalAlignment::Center)));
    }
    v(Grid::new()
        .columns([GridLength::Auto, GridLength::STAR, GridLength::Auto])
        .rows([GridLength::Auto, GridLength::Auto])
        .column_spacing(M)
        .margin(Thickness::xy(L, S))
        .children(parts))
}

/// The left margin of a quiet button, so that its words line up with the text above. In a contrast theme it
/// has a border, and then the border lines up.
pub fn flush(d: &Desk) -> Thickness {
    Thickness::new(if d.look.contrast { 0.0 } else { -M }, 0.0, 0.0, 0.0)
}

/// A plain row for long lists. It holds no reference to the window, so rows can be made while scrolling.
pub fn slim_text(contrast: bool, name: &str, about: &str) -> View {
    let quiet = body(about).font_size(CAPTION).opacity(if contrast { 1.0 } else { 0.75 });
    v(stack(0.0, vec![v(body(name)), v(quiet)]).margin(Thickness::xy(L, S)))
}

/// Like `slim_text`, with a menu at the right.
pub fn slim_row(to: &To, online: bool, contrast: bool, name: &str, about: &str, spoken: &str, entries: Vec<(&str, Msg)>) -> View {
    let menu = Border::new().grid_column(1).vertical_alignment(VerticalAlignment::Center).margin(Thickness::new(0.0, 0.0, S, 0.0)).content(menu_button(to, online, spoken, entries));
    v(Grid::new().columns([GridLength::STAR, GridLength::Auto]).children((slim_text(contrast, name, about), menu)))
}

/// A row, and more about it below when it is open.
pub fn unfolding(row: View, more: Option<Vec<View>>) -> View {
    let Some(more) = more else { return row };
    // In line with the text of the row.
    v(stack(0.0, vec![row, v(stack(M, more).margin(Thickness::new(L + 20.0 + M, XS, L, L)))]))
}

/// Name on the left, value on the right.
pub fn fact(d: &Desk, name: &str, value: &str) -> View {
    v(Grid::new().columns([GridLength::Pixel(120.0 * d.look.text.min(1.4)), GridLength::STAR]).column_spacing(M).children((quiet(d, name).margin(Thickness::new(0.0, 2.0, 0.0, 0.0)), body(whole(value)).grid_column(1).is_text_selection_enabled(true))))
}

/// A setting: what it is, what it does, and a list of answers.
pub fn choice(d: &Desk, name: &str, about: &str, control: View) -> View {
    setting(d, name, about, control, d.narrow())
}

/// The same in the second column, which is always short of width.
pub fn choice_aside(d: &Desk, name: &str, about: &str, control: View) -> View {
    setting(d, name, about, control, d.width != Width::Medium)
}

/// A setting with a switch, which is small enough to stay on the right.
pub fn toggled(d: &Desk, name: &str, about: &str, switch: View) -> View {
    setting(d, name, about, switch, false)
}

fn setting(d: &Desk, name: &str, about: &str, control: View, below: bool) -> View {
    let text = stack(0.0, vec![v(body(name)), v(quiet(d, about))]).vertical_alignment(VerticalAlignment::Center);
    let place = Border::new().content(control);
    let place = if below { place.grid_row(1).margin(Thickness::new(0.0, S, 0.0, 0.0)) } else { place.grid_column(1).vertical_alignment(VerticalAlignment::Center) };
    v(Grid::new().columns([GridLength::STAR, GridLength::Auto]).rows([GridLength::Auto, GridLength::Auto]).column_spacing(XL).margin(Thickness::xy(L, M)).children((text, place)))
}

// ---- Controls ----------------------------------------------------------------------------------

/// How a button looks. Only the main action of a screen is `Main`.
#[derive(Clone, Copy, PartialEq)]
pub enum Tone {
    Main,
    Plain,
    Quiet,
}

/// `spoken` makes sense alone, such as “Disconnect Pixel Buds”.
pub fn button(to: &To, tone: Tone, label: &str, spoken: &str, msg: Msg) -> Button {
    let style = match tone {
        Tone::Main => ButtonStyle::Accent,
        Tone::Plain => ButtonStyle::Default,
        Tone::Quiet => ButtonStyle::Subtle,
    };
    Button::new().style(style).automation_name(spoken).on_click(to.message(msg)).content(label)
}

/// A button that runs a command. While it works, a ring takes the place of its text and the button keeps
/// its width.
pub fn act(d: &Desk, to: &To, tone: Tone, label: &str, spoken: &str, key: &str, command: Command) -> View {
    acting(d, to, tone, label, spoken, key, Msg::Do(key.into(), command))
}

pub fn acting(d: &Desk, to: &To, tone: Tone, label: &str, spoken: &str, key: &str, msg: Msg) -> View {
    let b = button(to, tone, label, spoken, msg).min_width(88.0);
    if d.busy(key) {
        return v(b.is_enabled(false).automation_name(format!("{spoken}, working")).content(ring()));
    }
    v(b.is_enabled(d.online()))
}

pub fn ring() -> View {
    v(ProgressRing::new().is_active(true).width(16.0).height(16.0))
}

/// Asks first, for what cannot be taken back.
pub fn careful(title: &str, text: &str, yes: &str, then: Msg) -> Msg {
    Msg::Ask(Confirm { title: title.into(), text: text.into(), yes: yes.into(), then: Box::new(then) })
}

/// The rare actions of a row, behind one button.
pub fn more(d: &Desk, to: &To, spoken: &str, entries: Vec<(&str, Msg)>) -> View {
    menu_button(to, d.online(), spoken, entries)
}

fn menu_button(to: &To, online: bool, spoken: &str, entries: Vec<(&str, Msg)>) -> View {
    let items: Vec<MenuItem> = entries.iter().enumerate().map(|(i, (label, _))| MenuItem::item(i.to_string(), *label)).collect();
    let messages: Vec<Msg> = entries.into_iter().map(|(_, m)| m).collect();
    let menu = Menu::new(items, to.callback(move |k: Key| k.as_str().and_then(|k| messages.get(k.parse::<usize>().ok()?)).cloned().unwrap_or(Msg::Nothing)));
    let b = Button::new().style(ButtonStyle::Subtle).automation_name(spoken).is_enabled(online).content(FontIcon::new().glyph("\u{E712}").font_size(16.0));
    b.menu(menu)
}

/// Opens and closes the details of a row.
fn unfold(d: &Desk, to: &To, key: &str, name: &str) -> View {
    let (glyph, word) = if d.is_open(key) { ("\u{E70E}", "Hide") } else { ("\u{E70D}", "Show") };
    v(Button::new().style(ButtonStyle::Subtle).automation_name(format!("{word} details of {name}")).on_click(to.message(Msg::Details(key.into()))).content(FontIcon::new().glyph(glyph).font_size(12.0)))
}

/// An on/off setting that the agent carries out.
pub fn switch(d: &Desk, to: &To, name: &str, on: bool, key: &str, command: impl Fn(bool) -> Command + 'static) -> View {
    let key_ = key.to_string();
    switching(d, to, name, on, key, move |on| Msg::Do(key_.clone(), command(on)))
}

pub fn switching(d: &Desk, to: &To, name: &str, on: bool, key: &str, change: impl Fn(bool) -> Msg + 'static) -> View {
    // The word stands on the left, as in Windows Settings, so that all switches end at the same edge. The
    // control keeps 12 empty pixels on its right for a word of its own.
    let knob = ToggleSwitch::new()
        .is_on(on)
        .automation_name(name)
        .on_content("")
        .off_content("")
        .min_width(0.0)
        .margin(Thickness::new(0.0, 0.0, -M, 0.0))
        .is_enabled(d.online() && !d.busy(key))
        .on_toggled(to.callback(change));
    v(line(M, vec![v(body(if on { "On" } else { "Off" }).vertical_alignment(VerticalAlignment::Center)), v(knob)]))
}

/// One of a few fixed answers.
pub fn pick(d: &Desk, to: &To, name: &str, labels: &[&str], chosen: usize, key: &str, command: impl Fn(usize) -> Command + 'static) -> View {
    let key_ = key.to_string();
    picking(d, to, name, labels, chosen, key, move |i| Msg::Do(key_.clone(), command(i)))
}

pub fn picking(d: &Desk, to: &To, name: &str, labels: &[&str], chosen: usize, key: &str, change: impl Fn(usize) -> Msg + 'static) -> View {
    let change = to.callback(move |i: Option<usize>| match i {
        Some(i) if i != chosen => change(i),
        _ => Msg::Nothing,
    });
    v(ComboBox::new().items_source(labels.iter().copied()).selected_index(Some(chosen)).automation_name(name).min_width(160.0).is_enabled(d.online() && !d.busy(key)).on_selection_changed(change))
}

pub fn input(d: &Desk, to: &To, field: &'static str, name: &str, hint: &str) -> TextBox {
    TextBox::new().text(d.field(field)).placeholder_text(hint).automation_name(name).on_text_changed(to.callback(move |t: std::rc::Rc<str>| Msg::Type(field, t.to_string())))
}

/// A box to type in, as wide as its content needs. It lines up with the text above it.
pub fn held(d: &Desk, field: View) -> View {
    if d.narrow() { field } else { v(Grid::new().columns([GridLength::Pixel(320.0)]).children(vec![field])) }
}

/// Runs a message when Enter is pressed inside, and leaves every other key alone.
pub fn on_enter(to: &To, msg: Msg, content: View) -> Border {
    let to = to.clone();
    Border::new().content(content).on_preview_key_down(RoutedCallback::new(move |k: KeyEventInfo| k.key == VirtualKey::ENTER && to.send(msg.clone())))
}

/// Whether all names fit side by side. Each has 12 pixels on both sides, and a letter is about 7 wide.
fn fit(names: &[&str], text: f64, width: f64) -> bool {
    names.iter().map(|n| 24.0 + 7.2 * text * n.chars().count() as f64).sum::<f64>() <= width
}

/// The parts of a screen. Where their names do not fit side by side, a list takes their place.
pub fn tabs(d: &Desk, to: &To, names: &[&str]) -> View {
    if !fit(names, d.look.text, d.size - 2.0 * L) {
        let now = d.tab;
        let change = to.callback(move |i: Option<usize>| i.filter(|i| *i != now).map_or(Msg::Nothing, Msg::Tab));
        return v(ComboBox::new().items_source(names.iter().copied()).selected_index(Some(now)).automation_name("Part of this screen").min_width(160.0).on_selection_changed(change));
    }
    let list: Vec<String> = names.iter().map(ToString::to_string).collect();
    let items = names.iter().enumerate().map(|(i, n)| keyed(*n, SelectorBarItem::new().text(n).is_selected(i == d.tab)));
    // The control has 12 pixels of its own around each word. Without them the first word starts at the title's edge.
    v(SelectorBar::new().margin(Thickness::new(-M, -S, 0.0, -S)).keyed_items(items).on_selected_text_changed(to.callback(move |t: Option<std::rc::Rc<str>>| t.and_then(|t| list.iter().position(|n| **n == *t)).map_or(Msg::Nothing, Msg::Tab))))
}

/// A thin bar for a share of the whole. The number stands beside it, so the bar is only for the eye.
pub fn share(part: u64, whole: u64) -> View {
    gauge(part, whole, &format!("{:.0}% of all", percent(part, whole)))
}

/// A thin bar for a number beside the largest one, with words for a screen reader.
pub fn gauge(part: u64, most: u64, spoken: &str) -> View {
    v(ProgressBar::new().minimum(0.0).maximum(100.0).value(percent(part, most)).automation_name(spoken))
}

fn percent(part: u64, whole: u64) -> f64 {
    if whole == 0 { 0.0 } else { part as f64 * 100.0 / whole as f64 }
}

// ---- States ------------------------------------------------------------------------------------

/// Why there is nothing here, and what can be done about it.
pub fn empty(d: &Desk, glyph: &str, name: &str, text: &str, action: Option<View>) -> View {
    let mut side = vec![];
    side.extend(action);
    card(vec![row(d, glyph, name, text, side)])
}

pub fn loading(d: &Desk, text: &str) -> View {
    // A quick answer never flashes a ring, but the room for it is there from the start.
    let shown = if d.waited { 1.0 } else { 0.0 };
    v(line(M, vec![ring(), v(quiet(d, text))]).margin(L).opacity(shown))
}

/// Shows a list in whatever state it is in: loading, failed, or there.
pub fn listed(d: &Desk, to: &To, what: What, waiting: &str, show: impl FnOnce(&Reply) -> View) -> View {
    match d.list(what) {
        Some(Ok(r)) => show(r),
        Some(Err(e)) if d.online() => empty(d, INFO, "This list could not be read", &e.message, Some(v(button(to, Tone::Plain, "Try again", &format!("Try again: {}", waiting.to_lowercase()), Msg::Again(what))))),
        Some(Err(_)) => empty(d, INFO, "Nothing to show yet", "This list appears as soon as LinkDeck runs again.", None),
        _ => loading(d, waiting),
    }
}

/// The line to the agent is down.
pub fn offline(d: &Desk, to: &To) -> Option<View> {
    let Up::Lost(why) = &d.up else { return None };
    Some(card(vec![row(d, INFO, "LinkDeck is not running", &format!("{why} The list below may be old."), vec![v(button(to, Tone::Main, "Start", "Start LinkDeck", Msg::Launch))])]))
}

/// What happened, at the bottom edge, so that nothing above it moves.
pub fn result_bar(d: &Desk, to: &To) -> View {
    let Some(s) = &d.said else { return v(Border::new()) };
    let severity = match s.mood {
        Mood::Good => InfoBarSeverity::Success,
        Mood::Question => InfoBarSeverity::Informational,
        Mood::Bad => InfoBarSeverity::Error,
    };
    let bar = InfoBar::new().is_open(true).is_closable(true).severity(severity).message(&s.text).on_closed(to.message(Msg::Dismiss));
    let next = s.next.as_ref().map(|(label, msg)| button(to, Tone::Plain, label, label, msg.clone()));
    let whole = match next {
        None => v(bar),
        // Beside the message the button would leave it a few letters of width.
        Some(b) if d.narrow() => v(stack(S, vec![v(bar), v(b.horizontal_alignment(HorizontalAlignment::Left))])),
        Some(b) => v(Grid::new().columns([GridLength::STAR, GridLength::Auto]).column_spacing(S).children((bar, b.grid_column(1).vertical_alignment(VerticalAlignment::Center)))),
    };
    // A new key for each message, so a screen reader hears every one.
    v(Grid::new().keyed_children([keyed(s.number, whole)]))
}

pub fn confirm_dialog(d: &Desk, to: &To, content: View) -> View {
    let (title, text, yes) = d.confirm.as_ref().map_or(("", "", ""), |c| (&c.title, &c.text, &c.yes));
    let dialog = ContentDialog::new()
        .is_open(d.confirm.is_some())
        .title(title)
        .primary_button_text(yes)
        .close_button_text("Cancel")
        .default_button(ContentDialogButton::Close)
        .content(body(text))
        .on_closed(to.callback(|r| Msg::Answer(r == ContentDialogResult::Primary)));
    content.content_dialog(dialog)
}

/// A fault: the cause in one sentence, then one button.
pub fn fault(d: &Desk, f: &ld_core::rules::Finding, buttons: Vec<View>, steps: Option<View>) -> View {
    let text = stack(0.0, vec![v(strong(&f.title)), v(quiet(d, &f.cause))]);
    let below = d.narrow();
    let mut all = vec![v(text)];
    all.extend(steps);
    let side = line(S, buttons);
    if below {
        all.push(v(side));
        let content = Border::new().grid_column(1).content(stack(M, all));
        return v(frame().content(Grid::new().columns([GridLength::Auto, GridLength::STAR]).column_spacing(M).margin(L).children((fault_icon().vertical_alignment(VerticalAlignment::Top), content))));
    }
    let content = Border::new().grid_column(1).content(stack(M, all));
    let side = side.grid_column(2).vertical_alignment(VerticalAlignment::Top);
    v(frame().content(Grid::new().columns([GridLength::Auto, GridLength::STAR, GridLength::Auto]).column_spacing(M).margin(L).children((fault_icon().vertical_alignment(VerticalAlignment::Top), content, side))))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tabs_become_a_list_only_when_they_do_not_fit() {
        let traffic = ["Now", "30 days", "Connections", "Blocked"];
        assert!(fit(&traffic, 1.0, 360.0 - 2.0 * L));
        assert!(!fit(&traffic, 2.0, 400.0 - 2.0 * L));
        assert!(fit(&traffic, 2.0, 800.0 - 2.0 * L));
        assert!(fit(&["By type", "By port"], 2.0, 400.0 - 2.0 * L));
    }

    #[test]
    fn equal_rows_get_different_keys() {
        let all = |k: &[&str]| unique(k.iter().map(ToString::to_string).collect());
        assert_eq!(all(&["UDP:5353", "TCP:80"]), ["UDP:5353", "TCP:80"], "a key of its own stays as it is");
        let k = all(&["UDP:5353", "TCP:80", "UDP:5353", "UDP:5353"]);
        assert_eq!(k.iter().collect::<std::collections::HashSet<_>>().len(), 4);
        assert_eq!(k[0], "UDP:5353", "the first row stays where it is when a second one comes");
    }
}
