// SPDX-License-Identifier: GPL-3.0-only
//! Faults with their repairs, what LinkDeck did, and which driver version dropped the connection most.

use super::*;
use crate::desk::What;
use ld_core::command::{ActionRow, DriverRow, Reply};
use ld_win::system::local_text;

/// A person looks for something recent. The rest is in the report.
const RECENT: usize = 30;

pub fn view(d: &Desk, to: &To) -> Sheet {
    let faulty = !d.state.faults.is_empty() || matches!(d.shown.get("check"), Some(Reply::Plan(f)) if !f.is_empty());
    let check = act(d, to, if faulty { Tone::Plain } else { Tone::Main }, "Check now", "Check Wi-Fi, Bluetooth and internet now", "check", Command::Fix { area: None, dry_run: true, approved: vec![] });
    let mut sheet = Sheet { head: Some(check), ..Sheet::default() };
    sheet.main.push(faults(d, to));
    sheet.main.push(section("What LinkDeck did", listed(d, to, What::Actions, "Reading the list", |r| match r {
        Reply::Actions(all) => actions(d, to, all),
        _ => v(Border::new()),
    })));
    sheet.side.push(section("Driver journal", listed(d, to, What::Drivers, "Comparing the drivers", |r| match r {
        Reply::Drivers(all) => drivers(d, all),
        _ => v(Border::new()),
    })));
    let report = act(d, to, Tone::Plain, "Copy", "Copy a report for support", "report", Command::Report);
    sheet.side.push(section("Report", card(vec![row(d, "\u{E8C8}", "Report for support", "The state, the faults and the adapters, without passwords. It goes to the clipboard and nowhere else.", vec![report])])));
    sheet
}

fn faults(d: &Desk, to: &To) -> View {
    // A check looks deeper than the live list. Faults that both know appear once.
    let mut all: Vec<&Finding> = d.state.faults.iter().collect();
    if let Some(Reply::Plan(found)) = d.shown.get("check") {
        all.extend(found.iter().filter(|f| !d.state.faults.iter().any(|x| x.rule == f.rule && x.device == f.device)));
    }
    if all.is_empty() {
        return card(vec![row(d, CHECK, "No faults", "LinkDeck watches Wi-Fi, Bluetooth and the cable, and shows a fault here with its cause.", vec![])]);
    }
    v(stack(S, all.into_iter().enumerate().map(|(i, f)| fault_card(d, to, f, i == 0)).collect()))
}

fn actions(d: &Desk, to: &To, all: &[ActionRow]) -> View {
    if all.is_empty() {
        return empty(d, INFO, "Nothing yet", "Repairs and changes appear here, and many can be undone.", None);
    }
    let rows = all.iter().take(RECENT).map(|a| {
        let (glyph, result) = match (a.ok, a.undone) {
            (_, true) => ("\u{E7A7}", "undone"),
            (true, _) => (CHECK, "done"),
            _ => (WARNING, "failed"),
        };
        let name = a.target.as_ref().map_or_else(|| a.action.clone(), |t| format!("{}: {t}", a.action));
        let undo = a.can_undo.then(|| act(d, to, Tone::Plain, "Undo", &format!("Undo {name}"), &format!("undo:{}", a.id), Command::Undo { id: a.id }));
        row(d, glyph, &name, &format!("{}, {result}", local_text(a.at)), undo.into_iter().collect())
    });
    card(rows.collect())
}

fn drivers(d: &Desk, all: &[DriverRow]) -> View {
    if all.is_empty() {
        return empty(d, INFO, "Not enough yet", "After ten hours with a driver, LinkDeck compares how often each version drops the connection.", None);
    }
    let rows = all.iter().map(|x| {
        let about = format!("{:.1} drops in ten hours, over {:.0} hours. Windows build {}", x.drops_per_hour * 10.0, x.hours, x.os_build);
        row(d, Page::Devices.glyph(), &format!("{}, version {}", x.device, x.version), &about, vec![])
    });
    card(rows.collect())
}
