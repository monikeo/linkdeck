// SPDX-License-Identifier: GPL-3.0-only
//! Names from nearby devices are hostile input, and logs must not reveal them.

use std::hash::{BuildHasher, RandomState};

pub const MAX_NAME: usize = 64;

/// Plain text only: no control or direction-changing characters, 64 characters at most.
pub fn clean_name(raw: &str) -> String {
    let visible = raw.chars().filter(|c| {
        !c.is_control() && !matches!(*c, '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2060}'..='\u{2069}' | '\u{FEFF}')
    });
    let name: String = visible.take(MAX_NAME + 1).collect();
    if name.chars().count() > MAX_NAME {
        // A cut name shows that it was cut.
        let short: String = name.chars().take(MAX_NAME - 1).collect();
        return format!("{}…", short.trim());
    }
    let name = name.trim();
    if name.is_empty() { "Unnamed device".into() } else { name.into() }
}

/// Swaps names and addresses for short codes. The same input gives the same code within one report.
#[derive(Default)]
pub struct Redactor {
    salt: RandomState,
}

impl Redactor {
    pub fn code(&self, kind: &str, value: &str) -> String {
        if value.is_empty() {
            return format!("{kind}-none");
        }
        format!("{kind}-{:04x}", self.salt.hash_one(value) & 0xFFFF)
    }
}

pub fn human_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let (mut value, mut unit) = (bytes as f64, 0);
    while value >= 1000.0 && unit < UNITS.len() - 1 {
        value /= 1000.0;
        unit += 1;
    }
    if unit == 0 { format!("{bytes} B") } else { format!("{value:.1} {}", UNITS[unit]) }
}

/// Bits per second in words, from a byte rate.
pub fn human_rate(bytes_per_second: u64) -> String {
    let mbps = bytes_per_second as f64 * 8.0 / 1e6;
    match mbps {
        m if m >= 10.0 => format!("{m:.0} Mbps"),
        m if m >= 1.0 => format!("{m:.1} Mbps"),
        m if m > 0.0 => "Under 1 Mbps".into(),
        _ => "No traffic".into(),
    }
}

/// Where a USB device is plugged in, from the way Windows writes it: “Port_#0010.Hub_#0001”.
pub fn usb_port(raw: &str) -> String {
    let number = |mark: &str| {
        let after = &raw[raw.find(mark)? + mark.len()..];
        after[..after.find(|c: char| !c.is_ascii_digit()).unwrap_or(after.len())].parse::<u32>().ok()
    };
    match (number("Port_#"), number("Hub_#")) {
        (Some(p), Some(h)) => format!("Port {p}, hub {h}"),
        (Some(p), None) => format!("Port {p}"),
        // A path such as “0000.0014.0000.009” means nothing to a person.
        _ if raw.chars().all(|c| c.is_ascii_digit() || c == '.') => String::new(),
        _ => raw.to_string(),
    }
}

/// One line from parts: “Connected, battery 72%, WPA2”. Only the first word starts with a capital, and
/// names and short forms such as WPA2 keep theirs. Empty parts are left out.
pub fn joined<T: AsRef<str>>(parts: impl IntoIterator<Item = T>) -> String {
    let mut out = String::new();
    for p in parts {
        let p = p.as_ref();
        let mut letters = p.chars();
        let Some(first) = letters.next() else { continue };
        let a_name = ["Windows", "Wi-Fi", "Bluetooth"].iter().any(|n| p.starts_with(n));
        let a_word = !a_name && letters.next().is_some_and(char::is_lowercase);
        if out.is_empty() {
            out.extend(first.to_uppercase());
        } else {
            out.push_str(", ");
            if a_word { out.extend(first.to_lowercase()) } else { out.push(first) }
        }
        out.push_str(letters_after(p, first));
    }
    out
}

fn letters_after(text: &str, first: char) -> &str {
    &text[first.len_utf8()..]
}

/// A count with commas, such as 423,118.
pub fn counted(n: u64) -> String {
    let digits = n.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

/// The parts with commas between them, and without the empty ones.
pub fn join<const N: usize>(parts: [String; N]) -> String {
    parts.into_iter().filter(|p| !p.is_empty()).collect::<Vec<_>>().join(", ")
}

/// Both directions in one phrase, such as “24 Mbps down, under 1 Mbps up”.
pub fn human_rates(received: u64, sent: u64) -> String {
    let slow = |b: u64| b * 8 < 1_000_000;
    if received == 0 && sent == 0 || slow(received) && slow(sent) {
        return human_rate(received.max(sent));
    }
    let part = |b: u64, start: bool| match (b, start) {
        (0, true) => "Nothing".into(),
        (0, false) => "nothing".into(),
        (b, false) if slow(b) => "under 1 Mbps".into(),
        (b, _) => human_rate(b),
    };
    format!("{} down, {} up", part(received, true), part(sent, false))
}

/// Reads `10m`, `2h`, `45s` or plain minutes. Returns seconds.
pub fn parse_duration(text: &str) -> Option<u64> {
    let t = text.trim();
    let split = t.find(|c: char| !c.is_ascii_digit()).unwrap_or(t.len());
    let n: u64 = t[..split].parse().ok()?;
    let unit = match t[split..].trim() {
        "s" => 1,
        "" | "m" | "min" => 60,
        "h" => 3600,
        "d" => 86_400,
        _ => return None,
    };
    n.checked_mul(unit).filter(|s| *s > 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hostile_names_become_plain_text() {
        assert_eq!(clean_name("Buds\u{0}\u{1b}[31m\r\n"), "Buds[31m");
        assert_eq!(clean_name("\u{202E}gpj.exe"), "gpj.exe");
        assert_eq!(clean_name("  \t "), "Unnamed device");
        assert_eq!(clean_name(&"é".repeat(500)).chars().count(), MAX_NAME);
    }

    #[test]
    fn codes_are_stable_inside_one_report_and_hide_the_name() {
        let r = Redactor::default();
        assert_eq!(r.code("wifi", "Home"), r.code("wifi", "Home"));
        assert!(!r.code("wifi", "Home").contains("Home"));
    }

    #[test]
    fn counts_have_commas() {
        let all = [0, 999, 1_000, 423_118, 1_000_000].map(counted);
        assert_eq!(all, ["0", "999", "1,000", "423,118", "1,000,000"]);
    }

    #[test]
    fn durations() {
        assert_eq!(parse_duration("2h"), Some(7200));
        assert_eq!(parse_duration("10m"), Some(600));
        assert_eq!(parse_duration("5"), Some(300));
        assert_eq!(parse_duration("soon"), None);
        assert_eq!(parse_duration("0m"), None);
        assert_eq!(parse_duration("99999999999999999999h"), None);
    }

    #[test]
    fn rates() {
        assert_eq!(human_rate(3_000_000), "24 Mbps");
        assert_eq!(human_rate(100), "Under 1 Mbps");
        assert_eq!(human_rate(0), "No traffic");
        assert_eq!(joined(["Connected", "", "Battery 72%", "WPA2", "5 GHz"]), "Connected, battery 72%, WPA2, 5 GHz");
        assert_eq!(joined(["weak signal", "Open, not protected"]), "Weak signal, open, not protected");
        assert_eq!(joined(["Connected", "Windows has no driver"]), "Connected, Windows has no driver");
        assert_eq!(usb_port("Port_#0010.Hub_#0001"), "Port 10, hub 1");
        assert_eq!(usb_port("0000.0014.0000.009.000.000"), "");
        assert_eq!(usb_port("Left side"), "Left side");
        assert_eq!(usb_port("Port_#x"), "Port_#x");
        assert_eq!(joined::<&str>([]), "");
        assert_eq!(human_rates(3_000_000, 100), "24 Mbps down, under 1 Mbps up");
        assert_eq!(human_rates(100, 3_000_000), "Under 1 Mbps down, 24 Mbps up");
        assert_eq!(human_rates(3_000_000, 0), "24 Mbps down, nothing up");
        assert_eq!(human_rates(100, 0), "Under 1 Mbps");
        assert_eq!(human_rates(0, 0), "No traffic");
        assert_eq!(human_bytes(1_500_000), "1.5 MB");
    }
}
