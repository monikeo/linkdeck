// SPDX-License-Identifier: GPL-3.0-only
//! A small log file. Names and addresses never go in: callers use `Shared::code` for them.

use std::io::Write;
use std::path::Path;

const MAX: u64 = 256 * 1024;

pub fn write(folder: &Path, line: &str) {
    let path = folder.join("agent.log");
    if std::fs::metadata(&path).is_ok_and(|m| m.len() > MAX) {
        let _ = std::fs::rename(&path, folder.join("agent.old.log"));
    }
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(&path) {
        let now = ld_win::system::now();
        let day = ld_win::system::date_text(now);
        let s = now.rem_euclid(86_400);
        let _ = writeln!(f, "{day} {:02}:{:02}:{:02}Z {line}", s / 3600, s / 60 % 60, s % 60);
    }
}

/// The last lines, for a report.
pub fn tail(folder: &Path, lines: usize) -> String {
    let text = std::fs::read_to_string(folder.join("agent.log")).unwrap_or_default();
    let all: Vec<&str> = text.lines().collect();
    all[all.len().saturating_sub(lines)..].join("\n")
}
