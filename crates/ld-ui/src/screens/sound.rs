// SPDX-License-Identifier: GPL-3.0-only
//! Which speaker and microphone come first, and what happens to a headset during a call.

use super::*;
use crate::desk::What;
use ld_core::bluetooth::QualityChoice;
use ld_core::command::{AudioDevice, Reply};

const CHOICES: [QualityChoice; 3] = [QualityChoice::OtherMicrophone, QualityChoice::MusicOnly, QualityChoice::KeepCallMode];

pub fn view(d: &Desk, to: &To) -> Sheet {
    let list = |output: bool| {
        listed(d, to, What::Sound, "Reading the sound devices", |r| match r {
            Reply::Audio(all) => order(d, to, all, output),
            _ => v(Border::new()),
        })
    };
    let main = match d.list(What::Sound) {
        // Both lists come from one answer, so a failure is told once.
        Some(Err(_)) => vec![section("Speakers and microphones", list(true))],
        _ => vec![section("Speakers, first choice on top", list(true)), section("Microphones, first choice on top", list(false))],
    };
    let mut sheet = Sheet { main, ..Sheet::default() };
    sheet.side.push(section("Headsets during calls", headsets(d, to)));
    sheet
}

/// The user's order first, then the rest as Windows lists it.
fn sorted<'a>(all: &'a [AudioDevice], wanted: &[String], output: bool) -> Vec<&'a AudioDevice> {
    let place = |x: &AudioDevice| wanted.iter().position(|w| *w == x.id || w.eq_ignore_ascii_case(&x.name)).unwrap_or(usize::MAX);
    let mut list: Vec<_> = all.iter().filter(|x| x.output == output).collect();
    list.sort_by_key(|x| place(x));
    list
}

/// The new order as the setting stores it. Devices that are away keep their place behind the others.
fn moved(list: &[&AudioDevice], wanted: &[String], from: usize, onto: usize) -> String {
    let mut ids: Vec<String> = list.iter().map(|x| x.id.clone()).collect();
    let x = ids.remove(from);
    ids.insert(onto, x);
    let away = wanted.iter().filter(|w| !list.iter().any(|x| x.id == **w || x.name.eq_ignore_ascii_case(w)));
    ids.extend(away.cloned());
    ids.join(",")
}

fn order(d: &Desk, to: &To, all: &[AudioDevice], output: bool) -> View {
    let (wanted, key, glyph) = if output { (&d.state.settings.outputs, "outputs", Page::Sound.glyph()) } else { (&d.state.settings.microphones, "microphones", "\u{E720}") };
    let list = sorted(all, wanted, output);
    // A headset is in both lists, so the names for screen readers say which one is meant.
    let kind = if output { "speaker" } else { "microphone" };
    if list.is_empty() {
        return empty(d, glyph, &format!("No {kind}"), "Plug one in or connect a headset, and it appears here.", None);
    }
    let rows = list.iter().enumerate().map(|(i, x)| {
        let step = |onto: usize| Msg::Do(key.into(), Command::SettingsSet { key: key.into(), value: moved(&list, wanted, i, onto) });
        let mut entries = vec![];
        if i > 0 {
            entries.extend([("Move to the top", step(0)), ("Move up", step(i - 1))]);
        }
        if i + 1 < list.len() {
            entries.push(("Move down", step(i + 1)));
        }
        let mut side = vec![];
        if !x.default {
            side.push(act(d, to, Tone::Plain, "Set as default", &format!("Use {} as the {kind}", x.name), &format!("sound:{}", x.id), Command::AudioDefault { id: x.id.clone() }));
        }
        let menu = (!entries.is_empty()).then(|| more(d, to, &format!("Order of the {kind} {}", x.name), entries));
        row_with_menu(d, glyph, &x.name, if x.default { "In use by default" } else { "" }, side, menu)
    });
    card(rows.collect())
}

fn headsets(d: &Desk, to: &To) -> View {
    let all: Vec<&Device> = d.state.devices.values().filter(|x| matches!(x.detail, Detail::Bluetooth { audio: true, .. })).collect();
    if all.is_empty() {
        return empty(d, "\u{E7F6}", "No Bluetooth headset", "When you pair one, you choose here how it sounds during calls.", None);
    }
    let rows = all.into_iter().map(|x| {
        let id = x.id.0.clone();
        let chosen = d.state.settings.headsets.get(&id).and_then(|c| CHOICES.iter().position(|x| x == c)).unwrap_or(2);
        let now = matches!(x.detail, Detail::Bluetooth { in_call_quality: true, .. });
        let name = x.name.clone();
        let labels = ["Keep music quality, use another microphone", "Music only, no calls", "Let calls lower the quality"];
        let key = format!("quality:{id}");
        let change = to.callback(move |i: Option<usize>| match i {
            Some(i) if i != chosen => Msg::Do(key.clone(), Command::Quality { name: id.clone(), choice: CHOICES[i] }),
            _ => Msg::Nothing,
        });
        let buttons = RadioButtons::new().items_source(labels).selected_index(Some(chosen)).automation_name(format!("{name} during calls")).on_selection_changed(change).is_enabled(d.online());
        let mut parts = vec![v(strong(&x.name))];
        parts.extend(now.then(|| v(quiet(d, "It is in call quality right now."))));
        parts.push(v(buttons));
        padded(parts)
    });
    let why = quiet(d, "A Bluetooth headset plays music in full quality only while its own microphone is off.");
    v(stack(S, vec![v(why), card(rows.collect())]))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dev(id: &str, output: bool) -> AudioDevice {
        AudioDevice { id: id.into(), name: format!("Name {id}"), output, default: false }
    }

    #[test]
    fn the_users_order_wins_and_absent_devices_are_kept() {
        let all = [dev("a", true), dev("m", false), dev("b", true), dev("c", true)];
        let wanted = ["c".to_string(), "away".into(), "name b".into()];
        let list = sorted(&all, &wanted, true);
        assert_eq!(list.iter().map(|x| x.id.as_str()).collect::<Vec<_>>(), ["c", "b", "a"]);
        assert_eq!(moved(&list, &wanted, 2, 0), "a,c,b,away");
        assert_eq!(moved(&list, &wanted, 0, 1), "b,c,a,away");
    }
}
