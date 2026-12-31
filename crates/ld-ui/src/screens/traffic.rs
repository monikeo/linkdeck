// SPDX-License-Identifier: GPL-3.0-only
//! Who uses the network, now and over 30 days, and what is blocked.

use super::*;
use crate::desk::What;
use ld_core::blocklist::ListSize;
use ld_core::command::{BlockTarget, Connection, GuardStatus, Reply, Rule};
use ld_core::rules::RuleId;
use ld_core::text::{human_bytes, human_rates};
use ld_core::traffic::{ProgramRate, short_name};
use ld_win::system::local_text_inside;

const APP: &str = "\u{ECAA}";
const SITE: &str = "\u{E774}";
// The lists change every day, so the sizes are rough.
const LISTS: [(ListSize, &str, &str); 4] = [(ListSize::Off, "Off", "off"), (ListSize::Mini, "Small, over 100,000 sites", "mini"), (ListSize::Medium, "Medium, over 200,000 sites", "medium"), (ListSize::Full, "Full, over 500,000 sites", "full")];

pub fn view(d: &Desk, to: &To) -> Sheet {
    let mut sheet = Sheet { top: vec![tabs(d, to, &["Now", "30 days", "Connections", "Blocked"])], ..Sheet::default() };
    match d.tab {
        0 => sheet.main.push(listed(d, to, What::Traffic, "Measuring for a second", |r| now(d, to, r))),
        1 => sheet.main.push(listed(d, to, What::History, "Reading the last 30 days", |r| history(d, to, r))),
        2 => {
            sheet.head = Some(v(button(to, Tone::Plain, "Refresh", "Read the connections again", Msg::Again(What::Connections))));
            sheet.main.push(listed(d, to, What::Connections, "Reading the connections", |r| connections(d, to, r)));
        }
        _ => blocked(d, to, &mut sheet),
    }
    sheet
}

fn guard(d: &Desk) -> Option<&GuardStatus> {
    match d.list(What::Blocks)? {
        Ok(Reply::Blocks { guard, .. }) => Some(guard),
        _ => None,
    }
}

fn block(d: &Desk, to: &To, name: &str, target: BlockTarget) -> View {
    let (BlockTarget::App(t) | BlockTarget::Address(t) | BlockTarget::Site(t)) = &target;
    act(d, to, Tone::Plain, "Block", &format!("Block {name}"), &format!("block:{t}"), Command::Block { target: target.clone(), seconds: None })
}

/// Counting per program needs the guard, and it is off until the user wants it.
fn counting(d: &Desk, to: &To, why: &str) -> Option<View> {
    let g = guard(d)?;
    if g.traffic && g.running {
        return None;
    }
    let websites = d.state.settings.websites;
    let on = act(d, to, Tone::Main, "Turn on", "Turn on traffic per program", "counting", Command::GuardSet { traffic: true, websites });
    Some(empty(d, INFO, "Traffic per program is off", &format!("{why} LinkDeck's guard counts bytes on this PC only, and never looks inside."), Some(on)))
}

fn now(d: &Desk, to: &To, r: &Reply) -> View {
    let Reply::Traffic { programs, adapters, alerts, detailed, measured } = r else { return v(Border::new()) };
    let mut all = vec![];
    if !alerts.is_empty() {
        let rows = alerts.iter().map(|a| row(d, WARNING, short_name(a.app()), &a.text(), vec![block(d, to, &format!("{} because of this warning", short_name(a.app())), BlockTarget::App(a.app().into()))]));
        all.push(section("Worth a look", card(rows.collect())));
    }
    let speeds = adapters.iter().map(|(name, b)| {
        let text = if *measured { human_rates(b.received, b.sent) } else { "Measuring".into() };
        padded(vec![v(stack(0.0, vec![v(big(text)), v(quiet(d, name))]))])
    });
    all.push(if adapters.is_empty() { empty(d, INFO, "No network", "This PC is not connected right now.", None) } else { card(speeds.collect()) });
    all.extend((!detailed).then(|| counting(d, to, "You see which programs are online, but not how much they use.")).flatten());
    let total: u64 = programs.iter().map(|p| p.per_second.total()).sum();
    let rows: Vec<View> = programs.iter().map(|p| program(d, to, p, total, *detailed)).collect();
    let list = if rows.is_empty() { empty(d, APP, "No program is online", "A program appears here as soon as it connects.", None) } else { card(rows) };
    all.push(section("Programs", list));
    v(stack(XL, all))
}

fn program(d: &Desk, to: &To, p: &ProgramRate, total: u64, detailed: bool) -> View {
    let count = if p.connections == 1 { "1 connection".to_string() } else { format!("{} connections", p.connections) };
    let by = match &p.signed_by {
        Some(by) => format!(", from {by}"),
        None if p.app.contains('\\') => ", no signature".into(),
        None => String::new(),
    };
    let rate = if detailed { format!("{}, ", human_rates(p.per_second.received, p.per_second.sent)) } else { String::new() };
    // Windows' own core has no program file to block.
    let side = p.app.contains('\\').then(|| block(d, to, p.short_name(), BlockTarget::App(p.app.clone())));
    let line = row(d, APP, p.short_name(), &format!("{rate}{count}{by}"), side.into_iter().collect());
    if !detailed {
        return line;
    }
    v(stack(0.0, vec![line, v(Border::new().margin(Thickness::new(L, 0.0, L, S)).content(share(p.per_second.total(), total)))]))
}

fn history(d: &Desk, to: &To, r: &Reply) -> View {
    let Reply::History(all) = r else { return v(Border::new()) };
    let off = counting(d, to, "The history grows only while counting is on.");
    if all.is_empty() {
        return off.unwrap_or_else(|| empty(d, INFO, "Nothing yet", "The first numbers appear within an hour.", None));
    }
    let total: u64 = all.iter().map(|x| x.bytes.total()).sum();
    let rows = all.iter().map(|x| {
        let about = format!("{} received, {} sent", human_bytes(x.bytes.received), human_bytes(x.bytes.sent));
        let line = row(d, APP, short_name(&x.app), &about, vec![]);
        v(stack(0.0, vec![line, v(Border::new().margin(Thickness::new(L, 0.0, L, S)).content(share(x.bytes.total(), total)))]))
    });
    let mut out: Vec<View> = off.into_iter().collect();
    out.push(card(vec![padded(vec![v(stack(0.0, vec![v(big(human_bytes(total))), v(quiet(d, "In the last 30 days"))]))])]));
    out.push(section("Programs", card(rows.collect())));
    v(stack(XL, out))
}

/// Can be hundreds, so only the rows on screen exist.
fn connections(d: &Desk, to: &To, r: &Reply) -> View {
    let Reply::Connections(all) = r else { return v(Border::new()) };
    if all.is_empty() {
        return empty(d, SITE, "No open connections", "Nothing on this PC talks to the network right now.", None);
    }
    let all: Vec<Connection> = all.clone();
    let keys = all.iter().map(|c| format!("{}{}{}", c.protocol, c.local, c.remote)).collect();
    let (count, online, contrast, to) = (all.len(), d.online(), d.look.contrast, to.clone());
    let list = long_card(keys, move |i| {
        let c = &all[i];
        let place = c.site.clone().unwrap_or_else(|| c.remote.clone());
        let address = c.remote.rsplit_once(':').map_or(c.remote.as_str(), |(a, _)| a).trim_matches(['[', ']']).to_string();
        let mut entries = vec![("Copy the address", Msg::Copy(c.remote.clone(), "The address is on the clipboard."))];
        if c.program.contains('\\') {
            entries.push(("Block this program", Msg::Do("block".into(), Command::Block { target: BlockTarget::App(c.program.clone()), seconds: None })));
        }
        if let Some(site) = &c.site {
            entries.push(("Block this website", Msg::Do("block".into(), Command::Block { target: BlockTarget::Site(site.clone()), seconds: None })));
        }
        if !address.is_empty() && address != "*" {
            entries.push(("Block this address", Msg::Do("block".into(), Command::Block { target: BlockTarget::Address(address), seconds: None })));
        }
        slim_row(&to, online, contrast, &format!("{} to {place}", short_name(&c.program)), &format!("{}, {}", c.protocol, c.state), &format!("Actions for {} to {place}", short_name(&c.program)), entries)
    });
    section(&format!("{count} connections"), list)
}

fn blocked(d: &Desk, to: &To, sheet: &mut Sheet) {
    sheet.main.push(listed(d, to, What::Blocks, "Reading the rules", |r| match r {
        Reply::Blocks { rules, guard } => rules_view(d, to, rules, guard),
        _ => v(Border::new()),
    }));
    sheet.side.push(section("Lists of dangerous places", lists(d, to)));
}

/// What was typed: an address when it reads like one, a program by its path, and a website otherwise.
fn target(text: &str) -> Option<BlockTarget> {
    let text = text.trim().trim_matches('"');
    let network = |t: &str| t.split_once('/').map_or(t, |(a, _)| a).parse::<std::net::IpAddr>().is_ok();
    Some(match text {
        "" => return None,
        t if network(t) => BlockTarget::Address(t.into()),
        t if t.contains('\\') => BlockTarget::App(t.into()),
        t => {
            let site = t.split("://").last().unwrap_or(t).split(['/', ':', '?']).next().unwrap_or(t).trim_start_matches("www.");
            if !site.contains('.') || site.contains(' ') {
                return None;
            }
            BlockTarget::Site(site.to_lowercase())
        }
    })
}

fn rules_view(d: &Desk, to: &To, rules: &[Rule], guard: &GuardStatus) -> View {
    let mut all = vec![];
    if let Some(why) = &guard.aside {
        all.push(empty(d, INFO, "Website blocking steps aside", why, None));
    }
    all.extend(d.state.faults.iter().find(|f| f.rule == RuleId::NotBlocking).map(|f| fault_card(d, to, f, true)));
    let wanted = target(d.field("block"));
    let block = wanted.map_or(Msg::Nothing, |target| Msg::Do("block".into(), Command::Block { target, seconds: None }));
    let ready = !matches!(block, Msg::Nothing);
    let field = on_enter(to, block.clone(), v(input(d, to, "block", "Website or address to block", "bad-site.example or 203.0.113.7")));
    let go = acting(d, to, Tone::Main, "Block", "Block this website or address", "block", block);
    let go = if ready || d.busy("block") { go } else { v(button(to, Tone::Main, "Block", "Block, needs a website or an address first", Msg::Nothing).min_width(88.0).is_enabled(false)) };
    let add = Grid::new().columns([GridLength::STAR, GridLength::Auto]).column_spacing(S).margin(L).children((field, Border::new().grid_column(1).content(go)));
    let mut rows = vec![v(add)];
    for r in rules {
        let (glyph, target) = match r.kind.as_str() {
            "program" => (APP, BlockTarget::App(r.target.clone())),
            "address" => (INFO, BlockTarget::Address(r.target.clone())),
            _ => (SITE, BlockTarget::Site(r.target.clone())),
        };
        let name = short_name(&r.target);
        let until = r.expires_at.map_or("until you allow it".to_string(), |t| format!("until {}", local_text_inside(t)));
        let kind = r.kind.chars().next().map(|c| c.to_uppercase().collect::<String>() + &r.kind[c.len_utf8()..]).unwrap_or_default();
        rows.push(row(d, glyph, name, &format!("{kind}, blocked {until}"), vec![act(d, to, Tone::Plain, "Allow", &format!("Allow {name}"), &format!("rule:{}", r.id), Command::Unblock { target, seconds: None })]));
    }
    all.push(section("Your rules", card(rows)));
    if !rules.is_empty() || guard.websites {
        let pause = match guard.paused_until {
            Some(t) => row(d, "\u{E769}", "Blocking is paused", &format!("It resumes by itself, {}.", local_text_inside(t)), vec![act(d, to, Tone::Plain, "Resume", "Resume blocking", "pause", Command::BlockResume)]),
            None => row(d, "\u{E769}", "Pause all blocking", "For 10 minutes, to see if a rule is the reason that something fails.", vec![act(d, to, Tone::Plain, "Pause", "Pause all blocking for 10 minutes", "pause", Command::BlockPause { seconds: 600 })]),
        };
        let ask = careful("Remove every rule?", "Your own rules are deleted and the public lists are switched off. LinkDeck then blocks nothing.", "Remove every rule", Msg::Do("clear".into(), Command::BlockClear));
        let clear = row(d, "\u{E74D}", "Remove every rule", "The way back when something important is blocked.", vec![acting(d, to, Tone::Plain, "Remove", "Remove every rule", "clear", ask)]);
        all.push(card(vec![pause, clear]));
    }
    v(stack(XL, all))
}

fn lists(d: &Desk, to: &To) -> View {
    let s = &d.state.settings;
    let set = |key: &str, value: &str| Command::SettingsSet { key: key.into(), value: value.into() };
    let traffic = s.traffic;
    let websites = toggled(d, "Website blocking", "Refuses the names on your rules and on the list below, for every program. LinkDeck asks for your permission first.", switch(d, to, "Website blocking", s.websites, "websites", move |on| Command::GuardSet { traffic, websites: on }));
    let chosen = LISTS.iter().position(|(size, ..)| *size == s.threat_list).unwrap_or(0);
    let labels: Vec<&str> = LISTS.iter().map(|(_, l, _)| *l).collect();
    let threat = choice_aside(d, "Scam and malware sites", "A larger list catches more, and needs more memory.", pick(d, to, "Size of the list of scam and malware sites", &labels, chosen, "threat_list", move |i| set("threat_list", LISTS[i].2)));
    let networks = toggled(d, "Networks run by criminals", "Address ranges with no honest use.", switch(d, to, "Block networks run by criminals", s.bad_networks, "bad_networks", move |on| set("bad_networks", if on { "on" } else { "off" })));
    let loaded = guard(d).filter(|g| g.names_loaded > 0).map_or("The lists are fetched once a day while they are on.".into(), |g| format!("{} names are loaded.", ld_core::text::counted(g.names_loaded)));
    let update = row(d, "\u{E72C}", "Update the lists", &loaded, vec![act(d, to, Tone::Plain, "Update", "Update the lists now", "update", Command::BlockUpdateLists)]);
    let credit = v(quiet(d, "Sites: HaGeZi Threat Intelligence Feeds, GPL-3.0. Networks: DROP, © The Spamhaus Project.").margin(L));
    card(vec![websites, threat, networks, update, credit])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn typed_text_becomes_the_right_rule() {
        assert_eq!(target("https://www.Bad.example/page?x=1"), Some(BlockTarget::Site("bad.example".into())));
        assert_eq!(target("203.0.113.0/24"), Some(BlockTarget::Address("203.0.113.0/24".into())));
        assert_eq!(target("2001:db8::1"), Some(BlockTarget::Address("2001:db8::1".into())));
        assert_eq!(target("\"C:\\Games\\play.exe\""), Some(BlockTarget::App("C:\\Games\\play.exe".into())));
        for nothing in ["", "  ", "word", "two words.example"] {
            assert_eq!(target(nothing), None, "{nothing}");
        }
    }
}
