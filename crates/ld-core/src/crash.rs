// SPDX-License-Identifier: GPL-3.0-only
//! The list of crashes. A program writes one line when it crashes, and later starts read them.

use std::path::PathBuf;

pub const FILE: &str = "crash.log";
/// The agent comes back by itself this often in ten minutes. After that it waits for the person.
pub const RESTARTS: usize = 3;
const SPAN: i64 = 600;
const CAREFUL: &str = "started carefully";

/// `%LOCALAPPDATA%\LinkDeck`, or the folder in `LINKDECK_DATA` for tests and portable use.
pub fn folder() -> PathBuf {
    match (std::env::var_os("LINKDECK_DATA"), std::env::var_os("LOCALAPPDATA")) {
        (Some(f), _) => f.into(),
        (None, Some(l)) => PathBuf::from(l).join("LinkDeck"),
        _ => std::env::temp_dir().join("LinkDeck"),
    }
}

/// One line: when, which program, which version, where, and what it said.
pub fn line(at: i64, program: &str, version: &str, place: &str, message: &str) -> String {
    let clean = |t: &str| t.chars().take(300).map(|c| if c.is_control() { ' ' } else { c }).collect::<String>();
    format!("{at}\t{program}\t{version}\t{}\t{}\n", clean(place), clean(message))
}

/// The line that ends a row of crashes: the start after them was a careful one.
pub fn careful_line(at: i64, program: &str, version: &str) -> String {
    line(at, program, version, CAREFUL, "")
}

/// The crashes of `program` since its last careful start, oldest first.
fn times(text: &str, program: &str) -> Vec<i64> {
    let mut out = vec![];
    for l in text.lines() {
        let mut parts = l.split('\t');
        let (Some(at), Some(who), Some(_), Some(place)) = (parts.next().and_then(|t| t.parse().ok()), parts.next(), parts.next(), parts.next()) else { continue };
        if who == program {
            if place == CAREFUL { out.clear() } else { out.push(at) }
        }
    }
    out
}

/// How often `program` crashed in the last ten minutes.
pub fn recent(text: &str, program: &str, now: i64) -> usize {
    times(text, program).iter().filter(|t| (0..SPAN).contains(&(now - **t))).count()
}

/// True when `program` last ended because it had crashed too often, however long ago that was.
pub fn gave_up(text: &str, program: &str) -> bool {
    let t = times(text, program);
    t.len() > RESTARTS && t[t.len() - 1] - t[t.len() - 1 - RESTARTS] < SPAN
}

/// The latest crashes for a report: when, which program and where. What it said stays out, because that can
/// hold names and addresses.
pub fn for_report(text: &str, most: usize) -> Vec<(i64, String)> {
    let all: Vec<_> = text
        .lines()
        .filter_map(|l| {
            let p: Vec<&str> = l.split('\t').collect();
            (p.len() >= 4).then(|| Some((p[0].parse().ok()?, format!("{} {}: {}", p[1], p[2], p[3]))))?
        })
        .collect();
    all[all.len().saturating_sub(most)..].to_vec()
}

/// `windows-reactor-0.101.0/src/widgets/list.rs` from a long path: enough to find the place, without the
/// folder of the person who built the program.
pub fn short_place(path: &str) -> String {
    let parts: Vec<&str> = path.split(['/', '\\']).collect();
    let from = parts.iter().rposition(|p| *p == "src").map_or(parts.len().saturating_sub(2), |i| i.saturating_sub(1));
    parts[from..].join("/")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn crashes(times: &[i64]) -> String {
        times.iter().map(|t| line(*t, "agent", "1.0", "a.rs:1", "why")).collect()
    }

    #[test]
    fn three_restarts_and_then_a_careful_start() {
        let mut text = crashes(&[1000, 1100, 1200]);
        assert_eq!((recent(&text, "agent", 1200), gave_up(&text, "agent")), (3, false));
        assert_eq!((recent(&text, "window", 1200), recent(&text, "agent", 1650)), (0, 2));
        text += &crashes(&[1300]);
        assert!(recent(&text, "agent", 1300) > RESTARTS && gave_up(&text, "agent"));
        text += &careful_line(9000, "agent", "1.0");
        assert_eq!((recent(&text, "agent", 1300), gave_up(&text, "agent")), (0, false), "only the next start is careful");
        assert!(!gave_up(&crashes(&[0, 700, 1400, 2100]), "agent"), "four crashes in 35 minutes");
    }

    #[test]
    fn damaged_lines_do_no_harm() {
        for text in ["", "\n\n", "x\ty", "abc\tagent\t1\tplace\tm", "\u{0}\u{0}\t\t\t"] {
            assert_eq!((recent(text, "agent", 0), gave_up(text, "agent"), for_report(text, 5).len()), (0, false, 0), "{text:?}");
        }
        assert_eq!(line(5, "agent", "1", "a\tb", "two\nlines").matches(['\t', '\n']).count(), 5);
    }

    #[test]
    fn a_report_names_the_place_and_not_the_message() {
        let text = line(7, "window", "1.0", "list.rs:22", "duplicate key TCP 192.168.1.20");
        assert_eq!(for_report(&text, 5), [(7, "window 1.0: list.rs:22".to_string())]);
        assert_eq!(for_report(&crashes(&[1, 2, 3]), 2).len(), 2);
        assert_eq!(short_place(r"C:\Users\me\.cargo\registry\src\index\reactor-0.1\src\widgets\list.rs"), "reactor-0.1/src/widgets/list.rs");
        assert_eq!(short_place("crates/ld-ui/src/desk.rs"), "ld-ui/src/desk.rs");
        assert_eq!(short_place("x.rs"), "x.rs");
    }
}
