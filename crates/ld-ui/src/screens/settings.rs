// SPDX-License-Identifier: GPL-3.0-only
//! Start-up, shortcut, notices, hotspot and privacy. A change applies at once.

use super::*;

const NEW: &str = "\u{E896}";
const LETTERS: [&str; 26] = ["A", "B", "C", "D", "E", "F", "G", "H", "I", "J", "K", "L", "M", "N", "O", "P", "Q", "R", "S", "T", "U", "V", "W", "X", "Y", "Z"];
/// Name servers with encrypted lookups that refuse known malware on their side.
const SERVERS: [(&str, &str); 3] = [("Your network's own", ""), ("Quad9, encrypted", "https://dns.quad9.net/dns-query"), ("Cloudflare, encrypted", "https://cloudflare-dns.com/dns-query")];
const BATTERY: [(&str, &str); 4] = [("Never", "0"), ("Under 10%", "10"), ("Under 20%", "20"), ("Under 40%", "40")];

fn set(key: &str, value: &str) -> Command {
    Command::SettingsSet { key: key.into(), value: value.into() }
}

fn toggle(d: &Desk, to: &To, key: &'static str, name: &str, about: &str, on: bool) -> View {
    toggled(d, name, about, switch(d, to, name, on, key, move |on| set(key, if on { "on" } else { "off" })))
}

pub fn view(d: &Desk, to: &To) -> Sheet {
    let s = &d.state.settings;
    if !d.ready {
        return Sheet { main: vec![loading(d, "Reading the settings")], ..Sheet::default() };
    }
    let letter = (s.shortcut_key as u8).saturating_sub(b'A') as usize;
    let shortcut = pick(d, to, "Letter of the shortcut", &LETTERS, letter, "shortcut_key", |i| set("shortcut_key", LETTERS[i]));
    let mut start = vec![
        toggle(d, to, "start_with_windows", "Start with Windows", "LinkDeck waits beside the clock and uses almost no power.", s.start_with_windows),
        toggle(d, to, "shortcut", "Open with a shortcut", "Works in every program.", s.shortcut),
    ];
    if s.shortcut {
        start.push(choice(d, "Letter", &format!("{} opens LinkDeck.", s.shortcut_text().unwrap_or_default()), shortcut));
    }
    start.push(toggle(d, to, "notices", "Notices", "For a fault you can fix, at most one per device in an hour, and for a page that LinkDeck stopped.", s.notices));

    let level = BATTERY.iter().position(|(_, v)| *v == s.hotspot_min_battery.to_string()).unwrap_or(2);
    let labels: Vec<&str> = BATTERY.iter().map(|(l, _)| *l).collect();
    let mut hotspot = vec![toggle(d, to, "hotspot_always_on", "Keep the hotspot on", "Windows switches it off when nobody uses it. LinkDeck can keep it on.", s.hotspot_always_on)];
    if s.hotspot_always_on {
        hotspot.push(choice(d, "Rest on low battery", "The hotspot may switch off then.", pick(d, to, "Rest on low battery", &labels, level, "hotspot_min_battery", |i| set("hotspot_min_battery", BATTERY[i].1))));
    }

    let server = SERVERS.iter().position(|(_, v)| *v == s.name_server);
    let mut names: Vec<&str> = SERVERS.iter().map(|(l, _)| *l).collect();
    if server.is_none() {
        names.push(&s.name_server);
    }
    let lookups = pick(d, to, "Name server", &names, server.unwrap_or(SERVERS.len()), "name_server", |i| SERVERS.get(i).map_or(Command::SettingsGet, |(_, v)| set("name_server", v)));
    let location = match d.state.location_allowed {
        Some(true) => row(d, LOCK, "Location access is allowed", "Windows needs it for the network list. LinkDeck never reads your position.", vec![]),
        _ => row(d, LOCK, "Location access", "Windows needs it for the network list. LinkDeck never reads your position.", vec![act(d, to, Tone::Plain, "Allow", "Allow the network list", "location", Command::AskLocation)]),
    };
    let ask = careful("Delete the history?", "The traffic history, the driver journal and the action list are deleted. Your settings and block rules stay. This cannot be undone.", "Delete history", Msg::Do("history".into(), Command::DeleteHistory));
    let privacy = vec![
        location,
        choice(d, "Name server", "Used while website blocking is on.", lookups),
        row(d, "\u{E74D}", "Delete the history", "Everything stays on this PC. LinkDeck sends nothing about you anywhere.", vec![acting(d, to, Tone::Plain, "Delete", "Delete the history", "history", ask)]),
    ];

    let own = format!("LinkDeck {}", env!("CARGO_PKG_VERSION"));
    let version = match &d.state.update {
        Some(n) => {
            let (about, label) = if n.installs { ("Windows asks for an administrator. Your settings and block rules stay.", "Install") } else { ("Its page has the download and says what is new.", "Open page") };
            let spoken = format!("{label}, LinkDeck {}", n.version);
            row(d, NEW, &format!("LinkDeck {} is available", n.version), &format!("You have {}. {about}", env!("CARGO_PKG_VERSION")), vec![act(d, to, Tone::Main, label, &spoken, "update", Command::UpdateGet)])
        }
        None => row(d, INFO, &own, "Free software under the GNU General Public License, version 3. No account, no ads, no telemetry.", vec![act(d, to, Tone::Plain, "Check for updates", "Check for a new version of LinkDeck", "update", Command::UpdateCheck)]),
    };
    let about = vec![
        version,
        toggle(d, to, "update_check", "Look for updates every day", "Asks GitHub, which then sees your internet address and nothing else. LinkDeck installs nothing without your click.", s.update_check),
        padded(vec![v(quiet(d, "Lists: HaGeZi DNS Blocklists (GPL-3.0) and DROP by The Spamhaus Project."))]),
    ];
    Sheet {
        main: vec![section("Start and notices", card(start)), section("Hotspot", card(hotspot)), section("Privacy", card(privacy)), section("About", card(about))],
        ..Sheet::default()
    }
}
