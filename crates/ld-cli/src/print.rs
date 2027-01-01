// SPDX-License-Identifier: GPL-3.0-only
//! Answers as text for people, or as JSON for scripts.

use ld_core::command::{Facts, Reply};
use ld_core::model::{DeviceKind, RadioState, State};
use ld_core::repair::Outcome;
use ld_core::rules::Finding;
use ld_core::text::{human_bytes, human_rate, human_rates};
use ld_core::traffic::short_name;
use ld_core::wifi::{Band, channel, signal_text};
use ld_core::LdError;
use serde_json::{Value, json};

/// Version of the JSON format. Fields are only added within one version.
const FORMAT: u32 = 1;

pub fn json(result: &Result<Reply, LdError>) -> String {
    let v = match result {
        Ok(r) => {
            // `{"Networks": [...]}` becomes a kind and its data, which is easier to test for.
            let (kind, data) = match serde_json::to_value(r) {
                Ok(Value::Object(m)) => m.into_iter().next().unwrap_or_default(),
                Ok(Value::String(kind)) => (kind, Value::Null),
                _ => Default::default(),
            };
            json!({ "version": FORMAT, "ok": true, "kind": kind.to_lowercase(), "data": data })
        }
        Err(e) => json!({ "version": FORMAT, "ok": false, "error": { "code": e.code.as_str(), "message": e.message, "windows": e.windows } }),
    };
    serde_json::to_string_pretty(&v).unwrap_or_default()
}

/// The room a text takes in a console. Chinese, Japanese and Korean characters are two columns wide.
fn cells(text: &str) -> usize {
    let wide = |c: char| matches!(c, '\u{1100}'..='\u{115F}' | '\u{2E80}'..='\u{A4CF}' | '\u{AC00}'..='\u{D7A3}' | '\u{F900}'..='\u{FAFF}' | '\u{FE30}'..='\u{FE6F}' | '\u{FF00}'..='\u{FF60}');
    text.chars().map(|c| 1 + usize::from(wide(c))).sum()
}

/// Columns as wide as their longest cell. The last one is never padded.
fn table(head: &[&str], rows: &[Vec<String>]) -> String {
    let width = |i: usize| rows.iter().map(|r| cells(&r[i])).chain([cells(head[i])]).max().unwrap_or(0);
    let widths: Vec<usize> = (0..head.len()).map(width).collect();
    let line = |row: Vec<&str>| {
        let mut t = String::new();
        for (i, c) in row.iter().enumerate() {
            t += c;
            if i + 1 < row.len() {
                t += &" ".repeat(widths[i] - cells(c) + 2);
            }
        }
        t.trim_end().to_string()
    };
    let mut out = vec![line(head.to_vec())];
    out.extend(rows.iter().map(|r| line(r.iter().map(String::as_str).collect())));
    out.join("\n")
}

fn ms(micros: u32) -> String {
    format!("{:.1} ms", f64::from(micros) / 1000.0)
}


pub fn devices(state: &State, kind: Option<DeviceKind>, now: i64) -> String {
    let rows: Vec<Vec<String>> = state
        .devices
        .values()
        .filter(|d| kind.is_none_or(|k| d.kind == k))
        .map(|d| vec![d.kind.label().into(), d.name.clone(), d.link_text().into(), d.detail_text(now)])
        .collect();
    if rows.is_empty() { "No devices.".into() } else { table(&["TYPE", "NAME", "STATE", "DETAILS"], &rows) }
}

fn facts(all: &[Facts]) -> String {
    let wide = all.iter().flat_map(|g| &g.facts).map(|f| cells(&f.0)).max().unwrap_or(0) + 2;
    let line = |(name, value): &(String, String)| {
        // More lines of one value stand below its first one.
        let value = value.replace('\n', &format!("\n{}", " ".repeat(wide + 2)));
        format!("  {name}{}{value}", " ".repeat(wide - cells(name)))
    };
    let group = |g: &Facts| format!("{}\n{}", g.about, g.facts.iter().map(line).collect::<Vec<_>>().join("\n"));
    if all.is_empty() { "Windows knows nothing more about this device.".into() } else { all.iter().map(group).collect::<Vec<_>>().join("\n\n") }
}

fn status(s: &State, now: i64) -> String {
    let mut out = vec![devices(s, None, now), String::new()];
    let radios: Vec<String> = s
        .radios
        .iter()
        .map(|(k, v)| {
            let k = k.label();
            let v = match v {
                RadioState::On => "on",
                RadioState::Off => "off",
                RadioState::Blocked => "blocked by a switch or policy",
            };
            format!("{k} {v}")
        })
        .collect();
    out.push(format!("Radios: {}", if radios.is_empty() { "none".into() } else { radios.join(", ") }));
    let h = &s.hotspot;
    out.push(match (h.supported, h.on) {
        (false, _) => "Hotspot: not available now".into(),
        (_, false) => "Hotspot: off".into(),
        _ => format!("Hotspot: on as {}, {} connected{}", h.name, h.clients.len(), if h.always_on { ", stays on" } else { "" }),
    });
    if s.low_latency.on {
        out.push("Low-latency mode: on".into());
    }
    if s.location_allowed == Some(false) {
        out.push("Nearby networks: hidden by Windows until you run “ld location”".into());
    }
    if !s.faults.is_empty() {
        out.push(String::new());
        out.push(plan(&s.faults));
    }
    out.join("\n")
}

pub fn plan(f: &[Finding]) -> String {
    if f.is_empty() {
        return "No faults found.".into();
    }
    let one = |f: &Finding| {
        let mut t = format!("{}\n  {}", f.title, f.cause);
        for (i, k) in f.steps.iter().enumerate() {
            let mut notes = vec![];
            if k.manual() {
                notes.push("for you to do");
            } else if k.asks_first() {
                notes.push("asks first");
            }
            if !k.undoable() && !k.manual() {
                notes.push("cannot be undone");
            }
            let notes = if notes.is_empty() { String::new() } else { format!(" ({})", notes.join(", ")) };
            t += &format!("\n  {}. {}{notes}", i + 1, k.label());
        }
        t
    };
    f.iter().map(one).collect::<Vec<_>>().join("\n\n")
}

/// Windows hides the files of some system programs, and then nothing is known about a signature.
fn publisher(p: &ld_core::traffic::ProgramRate) -> String {
    p.signed_by.clone().unwrap_or_else(|| if p.app.contains('\\') { "no signature" } else { "" }.into())
}

use ld_win::system::local_text as when;

pub fn text(r: &Reply, now: i64) -> String {
    match r {
        Reply::Done(t) | Reply::Text(t) => t.trim_end().into(),
        Reply::State(s) => status(s, now),
        Reply::Details(f) => facts(f),
        Reply::Devices(d) => table(&["TYPE", "NAME", "STATE", "DETAILS"], &d.iter().map(|d| vec![d.kind.label().into(), d.name.clone(), d.link_text().into(), d.detail_text(now)]).collect::<Vec<_>>()),
        Reply::Names(n) => n.join("\n"),
        Reply::Networks(list) => {
            let rows: Vec<_> = list
                .iter()
                .flat_map(|n| {
                    n.points.iter().enumerate().map(move |(i, p)| {
                        let state = match (n.connected, n.saved) {
                            (true, _) => "connected",
                            (_, true) => "saved",
                            _ => "",
                        };
                        let first = i == 0;
                        let mac = p.bssid.iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(":");
                        vec![
                            if first { n.ssid.clone() } else { String::new() },
                            if first { state.into() } else { String::new() },
                            if first { n.auth.label().into() } else { String::new() },
                            format!("{} dBm, {}", p.rssi, signal_text(p.rssi)),
                            Band::from_khz(p.khz).map_or("", Band::label).into(),
                            channel(p.khz).to_string(),
                            format!("{} MHz", p.width_mhz),
                            mac,
                        ]
                    })
                })
                .collect();
            if rows.is_empty() { "No networks nearby.".into() } else { table(&["NAME", "STATE", "SECURITY", "SIGNAL", "BAND", "CHANNEL", "WIDTH", "ACCESS POINT"], &rows) }
        }
        Reply::Audio(l) => table(&["TYPE", "NAME", ""], &l.iter().map(|d| vec![if d.output { "speaker" } else { "microphone" }.into(), d.name.clone(), if d.default { "default" } else { "" }.into()]).collect::<Vec<_>>()),
        Reply::Nearby(l) if l.is_empty() => "Nothing found. Put the device in pairing mode and try again.".into(),
        Reply::Nearby(l) => table(&["NAME", "SIGNAL", "ID"], &l.iter().map(|d| vec![d.name.clone(), d.rssi.map(|r| format!("{r} dBm")).unwrap_or_default(), d.id.clone()]).collect::<Vec<_>>()),
        Reply::Hotspot(h) => format!("Hotspot {}: {}", h.name, if h.on { "on" } else { "off" }),
        Reply::EjectBlocked { message, pid, .. } => match pid {
            Some(p) => format!("{message}\nTo ask it to close, run: ld usb close {p}"),
            None => message.clone(),
        },
        Reply::Plan(f) => plan(f),
        Reply::Repair { finding, outcome, log } => {
            let mut t = finding.as_ref().map(|f| format!("{}\n  {}\n", f.title, f.cause)).unwrap_or_default();
            for l in log {
                t += &format!("  - {l}\n");
            }
            t + match outcome {
                Outcome::NotApplicable => "Nothing to repair.",
                Outcome::Fixed => "Fixed.",
                Outcome::StillBroken => "Still broken after every step LinkDeck can take.",
                Outcome::NeedsConsent => "Not fixed yet. The remaining steps need your OK: run the command again with --yes, or answer its questions.",
            }
        }
        Reply::Traffic { programs, adapters, alerts, detailed, .. } => {
            let mut t: Vec<String> = adapters.iter().map(|(n, b)| format!("{n}: {}", human_rates(b.received, b.sent))).collect();
            t.push(String::new());
            let total: u64 = programs.iter().map(|p| p.per_second.total()).sum();
            if *detailed {
                let share = |b: u64| format!("{}%", (b * 100).checked_div(total).unwrap_or(0));
                let rows: Vec<_> = programs.iter().map(|p| vec![p.short_name().into(), human_rate(p.per_second.received), human_rate(p.per_second.sent), share(p.per_second.total()), p.connections.to_string(), publisher(p)]).collect();
                t.push(table(&["PROGRAM", "DOWN", "UP", "SHARE", "CONNECTIONS", "PUBLISHER"], &rows));
            } else {
                let rows: Vec<_> = programs.iter().map(|p| vec![p.short_name().into(), p.connections.to_string(), publisher(p)]).collect();
                t.push(table(&["PROGRAM", "CONNECTIONS", "PUBLISHER"], &rows));
                t.push("\nSpeed per program needs the guard. Turn it on with: ld guard on".into());
            }
            for a in alerts {
                t.push(format!("! {}", a.text()));
            }
            t.join("\n")
        }
        Reply::History(l) if l.is_empty() => "No history yet. It is recorded while the guard counts traffic: ld guard on".into(),
        Reply::History(l) => table(&["PROGRAM", "RECEIVED", "SENT"], &l.iter().map(|r| vec![short_name(&r.app).into(), human_bytes(r.bytes.received), human_bytes(r.bytes.sent)]).collect::<Vec<_>>()),
        Reply::Connections(l) => {
            let rows: Vec<_> = l.iter().map(|c| vec![c.protocol.clone(), c.local.clone(), c.site.as_ref().map_or_else(|| c.remote.clone(), |s| format!("{} ({s})", c.remote)), c.state.clone(), c.pid.to_string(), short_name(&c.program).into()]).collect();
            table(&["TYPE", "LOCAL", "REMOTE", "STATE", "PID", "PROGRAM"], &rows)
        }
        Reply::Addresses(l) => l
            .iter()
            .map(|a| {
                let line = |k: &str, v: &[String]| if v.is_empty() { String::new() } else { format!("\n  {k}: {}", v.join(", ")) };
                format!("{} ({}, {}){}{}{}\n  Hardware address: {}", a.adapter, a.kind, if a.up { "connected" } else { "not connected" }, line("Address", &a.addresses), line("Router", &a.gateways), line("Name servers", &a.name_servers), a.mac)
            })
            .collect::<Vec<_>>()
            .join("\n"),
        Reply::Ping { address, micros, summary } => {
            let mut t: Vec<String> = micros.iter().map(|m| format!("{address}: {}", m.map_or("no answer".into(), ms))).collect();
            t.push(summary.clone());
            t.join("\n")
        }
        Reply::Route(h) => table(&["HOP", "ADDRESS", "DELAY"], &h.iter().map(|h| vec![h.number.to_string(), h.address.map_or("no answer".into(), |a| a.to_string()), h.micros.map(ms).unwrap_or_default()]).collect::<Vec<_>>()),
        Reply::Lookup { name, blocked_by: Some(rule), .. } => format!("{name} is blocked by LinkDeck: {rule}.\nTo allow it for a while, run: ld allow site {name} --for 10m"),
        Reply::Lookup { name, addresses, micros, .. } => format!("{name}: {} ({})", addresses.iter().map(ToString::to_string).collect::<Vec<_>>().join(", "), ms(*micros)),
        Reply::Neighbours(l) => table(&["ADDRESS", "HARDWARE", "NAME", ""], &l.iter().map(|n| vec![n.address.to_string(), n.mac.clone(), n.name.clone().unwrap_or_default(), if n.new { "new" } else { "" }.into()]).collect::<Vec<_>>()),
        Reply::Blocks { rules, guard, recent } => {
            let mut t = vec![if rules.is_empty() { "No block rules.".into() } else { table(&["TYPE", "BLOCKED", "UNTIL"], &rules.iter().map(|r| vec![r.kind.clone(), r.target.clone(), r.expires_at.map(when).unwrap_or_default()]).collect::<Vec<_>>()) }];
            let yes = |b: bool| if b { "on" } else { "off" };
            t.push(match (guard.installed, guard.running) {
                (false, _) => "Guard: not installed".into(),
                (_, false) => "Guard: off".into(),
                _ => format!("Guard: traffic {}, website blocking {}, {} names loaded", yes(guard.traffic), yes(guard.websites), ld_core::text::counted(guard.names_loaded)),
            });
            t.extend(guard.lists.iter().map(|(topic, names)| format!("  {}: {} names", topic.name(), ld_core::text::counted(*names))));
            t.extend(guard.explains.then(|| "Windows tells you when a page without encryption was blocked.".into()));
            t.extend(guard.lists_late.then(|| "A list could not be fetched yet. LinkDeck tries again by itself.".into()));
            t.extend(guard.paused_until.map(|u| format!("Paused until {}", ld_win::system::local_text_inside(u))));
            if !recent.is_empty() {
                t.push(table(&["REFUSED LATELY", "LIST", "WHEN"], &recent.iter().take(10).map(|r| vec![r.site.clone(), r.topic.name().into(), when(r.at)]).collect::<Vec<_>>()));
            }
            t.extend(guard.aside.clone());
            t.extend(guard.broken.as_ref().map(|why| format!("Website blocking is not working. {why}\nTo repair it, run: ld fix internet")));
            t.join("\n")
        }
        Reply::Drivers(l) if l.is_empty() => "No driver has ten hours of use yet. LinkDeck compares versions once there is enough to go by.".into(),
        Reply::Drivers(l) => table(&["DEVICE", "DRIVER", "WINDOWS", "HOURS", "DROPS AN HOUR"], &l.iter().map(|d| vec![d.device.clone(), d.version.clone(), d.os_build.clone(), format!("{:.0}", d.hours), format!("{:.2}", d.drops_per_hour)]).collect::<Vec<_>>()),
        Reply::Actions(l) if l.is_empty() => "Nothing yet.".into(),
        Reply::Actions(l) => table(
            &["NUMBER", "WHEN", "ACTION", "ABOUT", "RESULT"],
            &l.iter()
                .map(|a| {
                    let result = match (a.ok, a.undone) {
                        (_, true) => "undone",
                        (true, _) if a.can_undo => "done, can be undone",
                        (true, _) => "done",
                        _ => "failed",
                    };
                    vec![a.id.to_string(), when(a.at), a.action.clone(), a.target.clone().unwrap_or_default(), result.into()]
                })
                .collect::<Vec<_>>(),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ld_core::Code;
    use ld_core::model::{Device, Link, RadioKind};

    #[test]
    fn json_has_a_version_a_kind_and_stable_codes() {
        let ok: Value = serde_json::from_str(&json(&Ok(Reply::Names(vec!["Home".into()])))).unwrap();
        assert_eq!(ok, json!({ "version": 1, "ok": true, "kind": "names", "data": ["Home"] }));
        let bad: Value = serde_json::from_str(&json(&Err(LdError::new(Code::NeedsLocation, "No.")))).unwrap();
        assert_eq!(bad["error"]["code"], "needs_location");
        // The state has maps with unusual keys, which JSON must be able to hold.
        let mut s = State::default();
        s.devices.insert("bt:1".into_id(), Device::new("bt:1", DeviceKind::Bluetooth, "Buds"));
        s.radios.insert(RadioKind::Wifi, RadioState::On);
        let v: Value = serde_json::from_str(&json(&Ok(Reply::State(Box::new(s))))).unwrap();
        assert_eq!(v["data"]["devices"]["bt:1"]["name"], "Buds");
    }

    trait IntoId {
        fn into_id(self) -> ld_core::model::DeviceId;
    }
    impl IntoId for &str {
        fn into_id(self) -> ld_core::model::DeviceId {
            ld_core::model::DeviceId(self.into())
        }
    }

    #[test]
    fn columns_line_up_with_accents() {
        let t = table(&["NAME", "STATE"], &[vec!["Café".into(), "on".into()], vec!["Backup SSD".into(), "off".into()]]);
        assert_eq!(t, "NAME        STATE\nCafé        on\nBackup SSD  off");
    }

    #[test]
    fn a_device_line_holds_its_note_and_battery() {
        let mut d = Device::new("bt:1", DeviceKind::Bluetooth, "Buds");
        (d.link, d.battery, d.battery_at, d.note) = (Link::Connected, Some(80), 1000, Some("Low".into()));
        assert_eq!(d.detail_text(1000), "Battery 80%, low");
    }
}
