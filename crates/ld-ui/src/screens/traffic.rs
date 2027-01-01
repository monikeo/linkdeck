// SPDX-License-Identifier: GPL-3.0-only
//! Who uses the network, now and over 30 days, and what is blocked.

use super::*;
use crate::desk::What;
use ld_core::blocklist::{AdsLevel, ListSize, Refused, Topic, YouTube, site_name};
use ld_core::command::{BlockTarget, Connection, GuardStatus, Reply, Rule};
use ld_core::rules::RuleId;
use ld_core::text::{human_bytes, human_rates};
use ld_core::traffic::{ProgramRate, short_name};
use ld_win::system::local_text_inside;

const APP: &str = "\u{ECAA}";
const SITE: &str = "\u{E774}";
// The lists change every day, so the sizes are rough.
const THREATS: [(ListSize, &str, &str); 4] = [(ListSize::Off, "Off", "off"), (ListSize::Mini, "Small, over 100,000 sites", "mini"), (ListSize::Medium, "Medium, over 200,000 sites", "medium"), (ListSize::Full, "Full, over 500,000 sites", "full")];
const ADS: [(AdsLevel, &str, &str); 4] = [(AdsLevel::Off, "Off", "off"), (AdsLevel::Light, "Light, about 100,000 names", "light"), (AdsLevel::Normal, "Normal, about 200,000 names", "normal"), (AdsLevel::Strong, "Strong, about 240,000 names", "strong")];
const YOUTUBE: [(YouTube, &str, &str); 3] = [(YouTube::Open, "Everything", "open"), (YouTube::Moderate, "Moderate", "moderate"), (YouTube::Strict, "Strict", "strict")];

/// The command that lets a website open without encryption.
const HTTP_ADD: &str = "http";
/// How many of the names that were refused lately are shown at first.
const LATELY: usize = 5;

pub fn view(d: &Desk, to: &To) -> Sheet {
    let mut sheet = Sheet { top: vec![tabs(d, to, &["Now", "30 days", "Connections", "Blocked"])], ..Sheet::default() };
    match d.tab {
        0 => sheet.main.push(listed(d, to, What::Traffic, "Measuring for a second", |r| now(d, to, r))),
        1 => sheet.main.push(listed(d, to, What::History, "Reading the last 30 days", |r| history(d, to, r))),
        2 => {
            sheet.head = Some(v(button(to, Tone::Plain, "Refresh", "Read the connections again", Msg::Again(What::Connections))));
            sheet.main.push(listed(d, to, What::Connections, "Reading the connections", |r| connections(d, to, r)));
        }
        _ => {
            sheet.head = Some(v(button(to, Tone::Plain, "Refresh", "Read what is blocked again", Msg::Again(What::Blocks))));
            blocked(d, to, &mut sheet);
        }
    }
    sheet
}

fn guard(d: &Desk) -> Option<&GuardStatus> {
    match d.list(What::Blocks)? {
        Ok(Reply::Blocks { guard, .. }) => Some(guard),
        _ => None,
    }
}

/// Each target has a key of its own, because the question about one may still be open when the next is chosen.
fn block_key(target: &BlockTarget) -> String {
    let (BlockTarget::App(t) | BlockTarget::Address(t) | BlockTarget::Site(t)) = target;
    format!("block:{t}")
}

fn blocking(target: BlockTarget) -> Msg {
    Msg::Do(block_key(&target), Command::Block { target, seconds: None })
}

fn block(d: &Desk, to: &To, name: &str, target: BlockTarget) -> View {
    acting(d, to, Tone::Plain, "Block", &format!("Block {name}"), &block_key(&target), blocking(target))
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
            entries.push(("Block this program", blocking(BlockTarget::App(c.program.clone()))));
        }
        if let Some(site) = &c.site {
            entries.push(("Block this website", blocking(BlockTarget::Site(site.clone()))));
        }
        if !address.is_empty() && address != "*" {
            entries.push(("Block this address", blocking(BlockTarget::Address(address))));
        }
        slim_row(&to, online, contrast, &format!("{} to {place}", short_name(&c.program)), &format!("{}, {}", c.protocol, c.state), &format!("Actions for {} to {place}", short_name(&c.program)), entries)
    });
    section(&format!("{count} connections"), list)
}

fn blocked(d: &Desk, to: &To, sheet: &mut Sheet) {
    sheet.main.push(listed(d, to, What::Blocks, "Reading the rules", |r| match r {
        Reply::Blocks { rules, guard, recent } => rules_view(d, to, rules, guard, recent),
        _ => v(Border::new()),
    }));
    sheet.side.push(section("Websites", websites(d, to)));
    sheet.side.push(section("Connections", connections_card(d, to)));
    sheet.side.push(lists(d, to));
}

fn set(key: &str, value: &str) -> Command {
    Command::SettingsSet { key: key.into(), value: value.into() }
}

fn on_off(on: bool) -> &'static str {
    if on { "on" } else { "off" }
}

/// The lists that the person chose, and that must be loaded before they do anything.
fn chosen(d: &Desk) -> Vec<Topic> {
    let s = &d.state.settings;
    let all = [
        (Topic::Threats, s.threat_list != ListSize::Off),
        (Topic::Ads, s.ads_list != AdsLevel::Off),
        (Topic::Adult, s.adult_sites),
        (Topic::Gambling, s.gambling_sites),
        (Topic::Social, s.social_sites),
        (Topic::Around, s.ways_around),
    ];
    all.into_iter().filter(|(_, on)| *on && s.websites).map(|(t, _)| t).collect()
}

/// A chosen list that the guard does not have yet.
fn missing(d: &Desk, topic: Topic) -> bool {
    chosen(d).contains(&topic) && guard(d).is_some_and(|g| g.running && g.websites && !g.lists.iter().any(|l| l.0 == topic))
}

/// A list that is late is tried again by the guard in minutes, not seconds.
pub fn is_late(d: &Desk) -> bool {
    guard(d).is_some_and(|g| g.lists_late)
}

/// Whether the page shows a list that is still on its way.
pub fn is_fetching(d: &Desk) -> bool {
    !d.flyout && d.page == Page::Traffic && d.tab == 3 && chosen(d).into_iter().any(|t| missing(d, t))
}

/// What was typed: an address when it reads like one, a program by its path, and a website otherwise.
fn target(text: &str) -> Option<BlockTarget> {
    let text = text.trim().trim_matches('"');
    let network = |t: &str| t.split_once('/').map_or(t, |(a, _)| a).parse::<std::net::IpAddr>().is_ok();
    Some(match text {
        "" => return None,
        t if network(t) => BlockTarget::Address(t.into()),
        t if t.contains('\\') => BlockTarget::App(t.into()),
        t => BlockTarget::Site(website(t)?),
    })
}

/// The website in what was typed. The name without `www` also covers the one with it.
fn website(text: &str) -> Option<String> {
    let name = site_name(text)?;
    Some(name.strip_prefix("www.").filter(|n| n.contains('.')).map_or(name.clone(), Into::into))
}

fn rules_view(d: &Desk, to: &To, rules: &[Rule], guard: &GuardStatus, recent: &[Refused]) -> View {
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
            // LinkDeck's own rule about pages without encryption goes by its name.
            "browsers" => (SITE, BlockTarget::App(r.target.clone())),
            "address" => (INFO, BlockTarget::Address(r.target.clone())),
            _ => (SITE, BlockTarget::Site(r.target.clone())),
        };
        let name = short_name(&r.target);
        let until = r.expires_at.map_or("until you allow it".to_string(), |t| format!("until {}", local_text_inside(t)));
        let kind = capital(&r.kind);
        rows.push(row(d, glyph, name, &format!("{kind}, blocked {until}"), vec![act(d, to, Tone::Plain, "Allow", &format!("Allow {name}"), &format!("rule:{}", r.id), Command::Unblock { target, seconds: None })]));
    }
    all.push(section("Your rules", card(rows)));
    if guard.websites {
        all.push(section("When a site does not open", trouble(d, to, recent)));
    }
    all.extend(allowed(d, to));
    all.extend(open_http(d, to));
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

fn capital(text: &str) -> String {
    text.chars().next().map(|c| c.to_uppercase().collect::<String>() + &text[c.len_utf8()..]).unwrap_or_default()
}

fn allow(d: &Desk, to: &To, site: &str) -> View {
    act(d, to, Tone::Plain, "Allow", &format!("Always allow {site}"), &format!("allow:{site}"), Command::Unblock { target: BlockTarget::Site(site.into()), seconds: None })
}

/// Finds out whether LinkDeck is the reason, and takes one name off the lists.
fn trouble(d: &Desk, to: &To, recent: &[Refused]) -> View {
    let check = match target(d.field("site")) {
        Some(BlockTarget::Site(name)) => Msg::Do(SITE_CHECK.into(), Command::NetLookup { name }),
        _ => Msg::Nothing,
    };
    let ready = !matches!(check, Msg::Nothing);
    let field = on_enter(to, check.clone(), v(input(d, to, "site", "Website to check", "shop.example")));
    let go = if ready || d.busy(SITE_CHECK) { acting(d, to, Tone::Plain, "Check", "Check if LinkDeck blocks this website", SITE_CHECK, check) } else { v(button(to, Tone::Plain, "Check", "Check, needs a website first", Msg::Nothing).min_width(88.0).is_enabled(false)) };
    let mut rows = vec![v(Grid::new().columns([GridLength::STAR, GridLength::Auto]).column_spacing(S).margin(L).children((field, Border::new().grid_column(1).content(go))))];
    if let Some(Reply::Lookup { name, blocked_by, .. }) = d.shown.get(SITE_CHECK).filter(|_| !d.busy(SITE_CHECK)) {
        rows.push(match blocked_by {
            Some(list) => row(d, WARNING, name, &format!("Blocked, because it is on {list}."), vec![allow(d, to, name)]),
            None => row(d, CHECK, name, "LinkDeck does not block this name. A page often needs other names too, and those would be below.", vec![]),
        });
    }
    let all = d.is_open("lately");
    for r in recent.iter().take(if all { recent.len() } else { LATELY }) {
        rows.push(row(d, SITE, &r.site, &format!("{}, {}", capital(r.topic.name()), local_text_inside(r.at)), vec![allow(d, to, &r.site)]));
    }
    if recent.len() > LATELY {
        let (label, spoken) = if all { ("Show fewer", "Show fewer blocked names") } else { ("Show all", "Show all names that were blocked lately") };
        rows.push(row(d, INFO, &format!("{} names were blocked lately", recent.len()), "Kept in memory only, and never for an adult or gambling site.", vec![v(button(to, Tone::Plain, label, spoken, Msg::Details("lately".into())).min_width(88.0))]));
    } else if recent.is_empty() {
        rows.push(row(d, INFO, "Nothing was blocked lately", "Names that a list refuses appear here, except adult and gambling sites.", vec![]));
    }
    card(rows)
}

/// The person's own exceptions, which beat every list.
fn allowed(d: &Desk, to: &To) -> Option<View> {
    let sites = &d.state.settings.allow_sites;
    let rows = sites.iter().map(|site| {
        let others = sites.iter().filter(|x| *x != site).cloned().collect::<Vec<_>>().join(",");
        row(d, CHECK, site, "Never blocked, whatever a list says", vec![act(d, to, Tone::Plain, "Remove", &format!("No longer always allow {site}"), &format!("exception:{site}"), set("allow_sites", &others))])
    });
    (!sites.is_empty()).then(|| section("Always allowed", card(rows.collect())))
}

/// Websites that may open without encryption although such pages are blocked.
fn open_http(d: &Desk, to: &To) -> Option<View> {
    let s = &d.state.settings;
    if !s.http_pages && s.http_sites.is_empty() {
        return None;
    }
    let add = website(d.field("http")).map_or(Msg::Nothing, |site| Msg::Do(HTTP_ADD.into(), Command::HttpSite { site, allow: true }));
    let ready = !matches!(add, Msg::Nothing);
    let field = on_enter(to, add.clone(), v(input(d, to, "http", "Website that may open without encryption", "old-site.example")));
    let go = if ready || d.busy(HTTP_ADD) { acting(d, to, Tone::Plain, "Allow", "Let this website open without encryption", HTTP_ADD, add) } else { v(button(to, Tone::Plain, "Allow", "Allow, needs a website first", Msg::Nothing).min_width(88.0).is_enabled(false)) };
    let mut rows = vec![v(Grid::new().columns([GridLength::STAR, GridLength::Auto]).column_spacing(S).margin(L).children((field, Border::new().grid_column(1).content(go))))];
    for site in &s.http_sites {
        let about = if s.http_pages { "Opens without encryption, and so do other websites at the same address" } else { "Stays open when you block pages without encryption" };
        rows.push(row(d, CHECK, site, about, vec![act(d, to, Tone::Plain, "Remove", &format!("No longer open {site} without encryption"), &format!("http:{site}"), Command::HttpSite { site: site.clone(), allow: false })]));
    }
    if s.http_pages && !s.tells_of_stops() {
        rows.push(row(d, INFO, "Notices about stopped pages are off", "LinkDeck can tell which page was stopped while website blocking is on, and notices are on in the settings.", vec![]));
    }
    Some(section("Open without encryption (HTTP)", card(rows)))
}

/// What website blocking refuses. Each choice stands for itself, and choosing one turns blocking on.
fn websites(d: &Desk, to: &To) -> View {
    let s = &d.state.settings;
    let (on, traffic) = (s.websites, s.traffic);
    let choose = move |key: &'static str, value: &str, wanted: bool| {
        let first = (key.to_string(), set(key, value));
        // Without website blocking the choice would do nothing.
        if wanted && !on { Msg::Then(vec![first, ("websites".into(), Command::GuardSet { traffic, websites: true })]) } else { Msg::Do(first.0, first.1) }
    };
    let about = |topic: Topic, text: &'static str| match missing(d, topic) {
        true if is_late(d) => "This list could not be fetched yet. LinkDeck tries again by itself.",
        true => "LinkDeck is fetching this list. It counts as soon as it is here.",
        false => text,
    };
    let main = if on || !s.uses_lists() { "Refuses what you choose below and your own rules, for every program. LinkDeck asks for your permission first." } else { "Off, so the choices below do nothing right now." };
    let main = toggled(d, "Website blocking", main, switch(d, to, "Website blocking", on, "websites", move |on| Command::GuardSet { traffic, websites: on }));

    let size = THREATS.iter().position(|x| x.0 == s.threat_list).unwrap_or(0);
    let threats = picking(d, to, "Size of the list of scam and malware sites", &THREATS.map(|x| x.1), size, "threat_list", move |i| choose("threat_list", THREATS[i].2, i > 0));
    let level = ADS.iter().position(|x| x.0 == s.ads_list).unwrap_or(0);
    let ads = picking(d, to, "Strength of the list of ads and trackers", &ADS.map(|x| x.1), level, "ads_list", move |i| choose("ads_list", ADS[i].2, i > 0));
    let limit = YOUTUBE.iter().position(|x| x.0 == s.youtube).unwrap_or(0);
    let youtube = picking(d, to, "What YouTube may show", &YOUTUBE.map(|x| x.1), limit, "youtube", move |i| choose("youtube", YOUTUBE[i].2, i > 0));
    let flip = |name: &str, on: bool, key: &'static str| switching(d, to, name, on, key, move |on| choose(key, on_off(on), on));
    card(vec![
        main,
        choice_aside(d, "Scam and malware sites", about(Topic::Threats, "A larger list catches more, and needs more memory."), threats),
        choice_aside(d, "Ads and trackers", about(Topic::Ads, "Normal suits most people. Strong breaks a site now and then. Ads inside YouTube stay."), ads),
        toggled(d, "Adult sites (18+)", about(Topic::Adult, "Refuses over 300,000 adult sites."), flip("Block adult sites", s.adult_sites, "adult_sites")),
        toggled(d, "Gambling", about(Topic::Gambling, "Refuses over 100,000 betting and casino sites."), flip("Block gambling sites", s.gambling_sites, "gambling_sites")),
        toggled(d, "Social media", about(Topic::Social, "Facebook, Instagram, TikTok, X, Reddit and others. YouTube and WhatsApp stay open."), flip("Block social media", s.social_sites, "social_sites")),
        toggled(d, "Safe search", "Google, Bing and DuckDuckGo leave out adult results. Search engines that cannot do that are refused.", flip("Safe search", s.safe_search, "safe_search")),
        choice_aside(d, "YouTube", "A limit hides videos that are not for everyone, and all comments.", youtube),
        toggled(d, "Ways around blocking", about(Topic::Around, "Refuses encrypted name servers, with which a browser would skip these lists."), flip("Block ways around blocking", s.ways_around, "ways_around")),
    ])
}

/// What Windows itself refuses, also with a VPN and with LinkDeck closed.
fn connections_card(d: &Desk, to: &To) -> View {
    let s = &d.state.settings;
    let rule = match d.list(What::Blocks) {
        Some(Ok(Reply::Blocks { rules, .. })) => rules.iter().any(|r| r.kind == "browsers"),
        _ => true,
    };
    let http = if s.http_pages && !rule { "Rests while this network asks you to sign in." } else { "Browsers cannot open http pages from the internet, which others can read and change on the way. Devices at home still open." };
    let flip = |name: &str, on: bool, key: &'static str| switch(d, to, name, on, key, move |on| set(key, on_off(on)));
    card(vec![
        toggled(d, "Pages without encryption (HTTP)", http, flip("Block pages without encryption", s.http_pages, "http_pages")),
        toggled(d, "Networks run by criminals", "Address ranges with no honest use.", flip("Block networks run by criminals", s.bad_networks, "bad_networks")),
    ])
}

fn lists(d: &Desk, to: &To) -> View {
    let loaded = guard(d).filter(|g| g.names_loaded > 0).map_or("The lists are fetched once a day while they are on.".into(), |g| format!("{} names are loaded.", ld_core::text::counted(g.names_loaded)));
    let update = row(d, "\u{E72C}", "Update the lists", &loaded, vec![act(d, to, Tone::Plain, "Update", "Update the lists now", "update", Command::BlockUpdateLists)]);
    let credit = v(quiet(d, "Sites: DNS blocklists by HaGeZi, GPL-3.0. Networks: DROP, © The Spamhaus Project.").margin(L));
    card(vec![update, credit])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_word_starts_a_sentence() {
        assert_eq!((capital("ads and trackers").as_str(), capital("").as_str()), ("Ads and trackers", ""));
    }

    #[test]
    fn typed_text_becomes_the_right_rule() {
        assert_eq!(target("https://www.Bad.example/page?x=1"), Some(BlockTarget::Site("bad.example".into())));
        assert_eq!(target("203.0.113.0/24"), Some(BlockTarget::Address("203.0.113.0/24".into())));
        assert_eq!(target("2001:db8::1"), Some(BlockTarget::Address("2001:db8::1".into())));
        assert_eq!(target("\"C:\\Games\\play.exe\""), Some(BlockTarget::App("C:\\Games\\play.exe".into())));
        for nothing in ["", "  ", "word", "two words.example"] {
            assert_eq!(target(nothing), None, "{nothing}");
        }
        assert_eq!(website("www.example").as_deref(), Some("www.example"), "this one is a name of its own");
    }
}
