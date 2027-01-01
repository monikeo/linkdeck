// SPDX-License-Identifier: GPL-3.0-only
//! The two services: the broker for rare admin actions, the guard for traffic and website blocking.

use crate::engine::{Msg, Offer};
use crate::shared::Shared;
use ld_core::blocklist::{Near, Range, covers, is_public, near_networks, normalize, site_name};
use ld_core::command::{BlockTarget, Command, Connection, GuardStatus, Reply, Rule as Row};
use ld_core::traffic::{Alert, Bytes, short_name, unusual_upload};
use ld_core::model::Subject;
use ld_core::rules::Reach;
use ld_core::settings::Settings;
use ld_core::text::counted;
use ld_core::{Code, LdError, Result};
use ld_ipc::broker::{self, Action, AdapterChange, MAX_SITE_ADDRESSES, RemoveRules, Rule, is_browser, program_path_ok};
use ld_ipc::guard::{Answer, Call, Config, HEALTH_NAME, Request, Response, Stopped};
use ld_ipc::{MAJOR, recv, send};
use ld_store::StoredRule;
use ld_win::net::{self, AdapterKind};
use ld_win::netcfg;
use ld_win::pipe::{self, Pipe};
use ld_win::registry::install_number;
use ld_win::service::{self, Status};
use ld_win::system::{self, now};
use std::collections::HashMap;
use std::net::{IpAddr, ToSocketAddrs};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;

/// How the rule with the public list of bad networks appears among the user's own rules.
const BAD_NETWORKS: &str = "Known bad networks (Spamhaus DROP)";
/// How the rule about pages without encryption appears there.
const HTTP_PAGES: &str = "Pages without encryption (HTTP)";

/// The setting behind one of LinkDeck's own two rules.
pub fn own_rule(t: &BlockTarget) -> Option<&'static str> {
    match t {
        BlockTarget::App(t) if t == HTTP_PAGES => Some("http_pages"),
        BlockTarget::Address(t) if t == BAD_NETWORKS => Some("bad_networks"),
        _ => None,
    }
}

fn lost(what: &str) -> impl Fn(std::io::Error) -> LdError + '_ {
    move |e| match e.kind() {
        std::io::ErrorKind::TimedOut => LdError::new(Code::Timeout, format!("LinkDeck's {what} did not answer in time.")),
        _ => LdError::new(Code::Windows, format!("The connection to LinkDeck's {what} broke. Try again.")),
    }
}

fn open(name: &'static str, pipe_name: &str, what: &str, missing: Code, start: bool) -> Result<Pipe> {
    match service::status(name) {
        Status::Missing => {
            let text = format!("This needs LinkDeck's {what}, which a portable copy does not have. Install LinkDeck on this PC to use it.");
            return Err(LdError::new(missing, text));
        }
        Status::Running => {}
        _ if start => service::start(name)?,
        _ => return Err(LdError::new(missing, format!("LinkDeck's {what} is not running."))),
    }
    let p = pipe::connect(pipe_name, Duration::from_secs(5)).map_err(lost(what))?;
    // Any program could have made a pipe with this name first. Only a Windows service may own it.
    if !p.owned_by_service() {
        return Err(LdError::new(Code::Blocked, format!("Another program pretends to be LinkDeck's {what}. LinkDeck did not talk to it.")));
    }
    Ok(p)
}

/// Asks the broker for one of its ten actions. It may show its own question first.
pub fn broker(action: Action) -> Result<broker::Answer> {
    let request = broker::Request::new(action);
    request.check()?;
    let mut p = open(service::BROKER, pipe::BROKER, "helper service", Code::NeedsBroker, true)?;
    p.timeout = Some(Duration::from_secs(u64::from(broker::ANSWER_TIME) + 20));
    send(&mut p, &request).map_err(lost("helper service"))?;
    recv::<broker::Response>(&mut p).map_err(lost("helper service"))?
}

fn guard_pipe() -> Result<Pipe> {
    let mut p = open(service::GUARD, pipe::GUARD, "guard", Code::NeedsGuard, false)?;
    p.timeout = Some(Duration::from_secs(5));
    Ok(p)
}

fn ask(p: &mut Pipe, r: Request) -> Result<Answer> {
    let call: Call = (MAJOR, r);
    send(p, &call).map_err(lost("guard"))?;
    recv::<Response>(p).map_err(lost("guard"))?
}

fn guard(r: Request) -> Result<Answer> {
    let mut p = guard_pipe()?;
    if matches!(r, Request::UpdateLists | Request::BadNetworks) {
        p.timeout = Some(Duration::from_secs(100));
    }
    ask(&mut p, r)
}

pub fn status() -> GuardStatus {
    match guard(Request::Status) {
        Ok(Answer::Status(s)) => s,
        _ => GuardStatus { installed: service::status(service::GUARD) != Status::Missing, ..GuardStatus::default() },
    }
}

/// What the guard says about itself, checked against what really happens on this PC.
pub fn status_checked(s: &Shared) -> GuardStatus {
    let mut g = status();
    g.broken = if s.settings().websites { not_blocking(&g) } else { None };
    g
}

/// Why no website is refused although blocking is on, in one sentence for the person.
fn not_blocking(g: &GuardStatus) -> Option<String> {
    if !g.installed || g.aside.is_some() || g.paused_until.is_some() || service::status(service::GUARD) == Status::Changing {
        return None;
    }
    if !g.running || !g.websites {
        return Some("LinkDeck's guard is not running, so no website is refused.".into());
    }
    if g.broken.is_some() {
        return g.broken.clone();
    }
    // The settings are right. The last word has Windows itself: does a lookup arrive at the guard?
    let arrives = || (HEALTH_NAME, 0).to_socket_addrs().is_ok_and(|mut a| a.any(|a| a.ip().is_loopback()));
    if net::primary().is_none() || arrives() {
        return None;
    }
    std::thread::sleep(Duration::from_secs(1));
    (!arrives()).then(|| "Windows does not pass website lookups to LinkDeck. A VPN or a rule of your company can be the reason.".into())
}

/// Brings website blocking back. The helper service asks the person only about what they did not allow before.
pub fn block_again(s: &Shared) -> Result<()> {
    if service::status(service::GUARD) != Status::Running {
        broker(Action::Guard { on: true })?;
    }
    configure(s)?;
    send_names_to_guard()
}

// ---- Settings that reach the guard -------------------------------------------------------------

fn config(s: &Shared, now: i64) -> Config {
    let x = s.settings();
    let mut block: Vec<String> = s.store().rules().unwrap_or_default().into_iter().filter_map(|r| if let BlockTarget::Site(n) = r.target { Some(n) } else { None }).collect();
    let mut allow = x.allow_sites;
    let exceptions: Vec<String> = s.exceptions.lock().unwrap().iter().filter(|e| e.1 > now).map(|e| e.0.clone()).collect();
    // An exception for a moment also beats the user's own rule for the same name.
    block.retain(|b| !exceptions.contains(b));
    allow.extend(exceptions);
    let http = if s.settings().hears_of_stops() { s.store().find_rule(&BlockTarget::App(HTTP_PAGES.into())).ok().flatten() } else { None };
    Config {
        traffic: x.traffic,
        websites: x.websites,
        threats: x.threat_list,
        ads: x.ads_list,
        adult: x.adult_sites,
        gambling: x.gambling_sites,
        social: x.social_sites,
        safe_search: x.safe_search,
        youtube: x.youtube,
        around: x.ways_around,
        bad_networks: x.bad_networks,
        block,
        allow,
        name_server: x.name_server,
        http_filters: http.map(|r| r.filters).unwrap_or_default(),
    }
}

/// Sends the current settings to the guard, if it runs. Returns whether it blocks websites with them now.
fn send_settings(s: &Shared) -> Result<bool> {
    // One after another, so the guard never ends up with the older ones.
    static ONE: Mutex<()> = Mutex::new(());
    let _one = ONE.lock().unwrap();
    let at = now();
    let c = config(s, at);
    let (websites, runs) = (c.websites, service::status(service::GUARD) == Status::Running);
    if runs {
        guard(Request::Configure(c))?;
    }
    if runs || !websites {
        // What has ended is forgotten only now that the guard knows. Before that, it is sent again.
        s.exceptions.lock().unwrap().retain(|e| e.1 > at);
    }
    Ok(runs && websites)
}

pub fn configure(s: &Shared) -> Result<()> {
    if send_settings(s)? {
        clear_names(s);
    }
    Ok(())
}

/// The guard starts with the settings from its last time. If the agent ended while a website was allowed for a
/// moment, the guard would allow it for ever, so it gets the settings once after each start.
pub fn remind_guard(s: &Shared) {
    for _ in 0..6 {
        if !s.settings().websites {
            return;
        }
        if send_settings(s).is_ok_and(|done| done) {
            return;
        }
        // Right after the PC starts, the guard may need a moment more.
        std::thread::sleep(Duration::from_secs(20));
    }
    s.log("the guard did not get its settings");
}

/// Windows remembers the address of a site for minutes or hours. Without this, a site that was just visited
/// would stay open after it was blocked. The new rule counts either way, so trouble here is only noted.
fn clear_names(s: &Shared) {
    if let Err(e) = broker(Action::Adapter(AdapterChange::ClearNames)) {
        s.log(&format!("name cache not cleared: {}", e.code.as_str()));
    }
}

/// Switches the guard's two halves. With both off, the service stops and costs nothing.
pub fn set_guard(s: &Arc<Shared>, traffic: bool, websites: bool) -> Result<Reply> {
    let before = s.settings();
    let running = service::status(service::GUARD) == Status::Running;
    if (traffic || websites) && !running {
        broker(Action::Guard { on: true })?;
    }
    if !websites && (before.websites || netcfg::sent_here()) {
        // First of all, because afterwards nobody answers the lookups that still come here.
        broker(Action::Adapter(AdapterChange::RestoreNames))?;
    }
    let save = |t: bool, w: bool| {
        s.change_settings(|x| {
            (x.traffic, x.websites) = (t, w);
            Ok(())
        })
    };
    let change = || {
        save(traffic, websites)?;
        configure(s)?;
        if websites && !(before.websites && netcfg::sent_here()) { send_names_to_guard() } else { Ok(()) }
    };
    if let Err(e) = change() {
        // Half a change would count as “on” while nothing is blocked. But as long as Windows sends its
        // lookups here, the guard has to stay and answer them.
        let wanted_now = websites && !before.websites;
        if !wanted_now || broker(Action::Adapter(AdapterChange::RestoreNames)).is_ok() {
            save(before.traffic, before.websites && websites)?;
            let _ = configure(s);
            if !running && !before.traffic && !(before.websites && websites) {
                let _ = broker(Action::Guard { on: false });
            }
        }
        announce(s, None);
        return Err(e);
    }
    if !traffic && !websites && running {
        broker(Action::Guard { on: false })?;
    }
    announce(s, None);
    follow_guard(s);
    follow_stops(s);
    Ok(Reply::Done(
        match (traffic, websites) {
            (true, true) => "LinkDeck counts traffic per program and refuses names on your lists.",
            (true, false) => "LinkDeck counts traffic per program. Website blocking is off.",
            (false, true) => "LinkDeck refuses names on your lists. Traffic per program is off.",
            (false, false) => "The guard is off, and your earlier name servers are back.",
        }
        .into(),
    ))
}

/// Every real adapter, also one that is not connected now, so a cable plugged in later is covered too.
fn send_names_to_guard() -> Result<()> {
    for a in net::adapters()?.into_iter().filter(|a| matches!(a.kind, AdapterKind::Wifi | AdapterKind::Ethernet)) {
        broker(Action::Adapter(AdapterChange::GuardNames { adapter: a.guid }))?;
    }
    Ok(())
}

// ---- Block rules -------------------------------------------------------------------------------

/// Tells the tray menu and the state thread whether anything is blocked.
fn announce(s: &Shared, paused_until: Option<i64>) {
    let on = s.settings().websites || s.store().rules().is_ok_and(|r| !r.is_empty());
    s.post(Msg::Blocking { on, paused_until });
}

fn is_filter(t: &BlockTarget) -> bool {
    !matches!(t, BlockTarget::Site(_))
}

fn no_website(text: &str) -> LdError {
    LdError::new(Code::BadRequest, format!("“{}” is not a website name. Use a name such as example.com.", text.trim()))
}

/// Checks the text and gives it one spelling, so the same rule is not added twice.
fn tidy(target: BlockTarget) -> Result<BlockTarget> {
    let bad = |m: String| LdError::new(Code::BadRequest, m);
    Ok(match target {
        BlockTarget::App(p) if p == HTTP_PAGES => BlockTarget::App(p),
        BlockTarget::App(p) => {
            let p = p.trim().trim_matches('"').replace('/', "\\");
            if !program_path_ok(&p) {
                return Err(bad("Give the whole path of a program on this PC, such as C:\\Tools\\x.exe.".into()));
            }
            BlockTarget::App(p)
        }
        BlockTarget::Address(a) => {
            let a = a.trim();
            if a == BAD_NETWORKS {
                return Ok(BlockTarget::Address(a.into()));
            }
            let text = a.parse::<IpAddr>().map(|i| i.to_string()).or_else(|_| a.parse::<Range>().map(|r| r.to_string()));
            BlockTarget::Address(text.map_err(|_| bad(format!("“{a}” is not an address. Use 203.0.113.7 or a range such as 203.0.113.0/24.")))?)
        }
        BlockTarget::Site(n) => {
            BlockTarget::Site(site_name(&n).ok_or_else(|| no_website(&n))?)
        }
    })
}

/// An uninstall removes the rules from Windows, but this list stays with the user's data. After the next
/// install it would promise blocks that do not exist, so those rules leave the list too.
pub fn forget_lost_rules(s: &Shared) {
    let install = install_number();
    if install == 0 && service::status(service::BROKER) != Status::Missing {
        // The services are there but have no number, so nothing is certain. A block too many in the list
        // can be removed there. One that is missing could not.
        return;
    }
    let gone = s.store().forget_rules(install).unwrap_or(0);
    if gone == 0 {
        return;
    }
    let rules = |x: &mut Settings| {
        x.bad_networks = false;
        x.forget_http_rule();
        Ok(())
    };
    if let Err(e) = s.change_settings(rules) {
        s.log(&format!("settings not saved: {}", e.code.as_str()));
    }
    s.log(&format!("{gone} block rules of an earlier installation are gone"));
    let title = "Old block rules no longer apply".into();
    s.post(Msg::Notice { about: "rules".into(), title, offer: None, text: format!("LinkDeck was uninstalled in between, which removed {} from Windows. Block again what you still want blocked.", if gone == 1 { "1 rule".into() } else { format!("{gone} rules") }) });
}

/// Takes a name off the list of websites that are always allowed, which would win over a rule for the same name.
fn forget_exception(s: &Shared, name: &str) -> Result<bool> {
    let mut found = {
        let mut e = s.exceptions.lock().unwrap();
        let before = e.len();
        e.retain(|e| e.0 != name);
        e.len() < before
    };
    if s.settings().allow_sites.iter().any(|a| normalize(a) == name) {
        found = true;
        s.change_settings(|x| {
            x.allow_sites.retain(|a| normalize(a) != name);
            Ok(())
        })?;
    }
    Ok(found)
}

/// The allowed website that keeps `name` open although a rule blocks it, such as example.com for www.example.com.
fn allowed_above<'a>(allowed: &'a [String], name: &str) -> Option<&'a String> {
    allowed.iter().find(|a| name.strip_suffix(normalize(a).as_str()).is_some_and(|rest| rest.ends_with('.')))
}

pub fn block(s: &Arc<Shared>, target: BlockTarget, seconds: Option<u64>) -> Result<Reply> {
    let target = tidy(target)?;
    let site = if let BlockTarget::Site(n) = &target { Some(n.clone()) } else { None };
    let freed = match &site {
        Some(n) if s.settings().websites => forget_exception(s, n)?,
        _ => false,
    };
    let above = || {
        let allowed = s.settings().allow_sites;
        let by = site.as_deref().and_then(|n| allowed_above(&allowed, n));
        by.map(|a| format!(" It still opens, because you always allow {a}.")).unwrap_or_default()
    };
    let expires = seconds.map(|n| now() + n as i64);
    let until = seconds.map(|n| format!(" for {}", duration_text(n))).unwrap_or_default();
    let there = s.store().find_rule(&target)?;
    if let Some(r) = there {
        let later = lasts_longer(expires, r.expires_at);
        let expires = if later { expires } else { r.expires_at };
        if is_incomplete(&r) {
            let _one = ONE_OWN_RULE.lock().unwrap();
            replace_rule(s, &target, filter_rule(&target)?, expires)?;
        } else if later {
            s.store().add_rule(install_number(), &target, &r.filters, now(), expires)?;
        }
        if freed {
            configure(s)?;
        }
        if later {
            announce(s, None);
        }
        return Ok(Reply::Done(format!("{} is blocked{}.{}", label(&target), if later { until.as_str() } else { " already" }, above())));
    }
    if site.is_some() && !s.settings().websites {
        return Err(LdError::new(Code::NeedsGuard, "Website blocking is off. Turn it on under Traffic first."));
    }
    let filters = filter_rule(&target)?.map(add_filter).transpose()?.unwrap_or_default();
    let saved = s.store().add_rule(install_number(), &target, &filters, now(), expires);
    let done = saved.and_then(|id| if is_filter(&target) { Ok(id) } else { configure(s).map(|()| id).inspect_err(|_| drop(s.store().remove_rule(id))) });
    if let Err(e) = done {
        // A filter nobody has on record could never be removed from the window.
        if !filters.is_empty() {
            let _ = broker(Action::RemoveRules(RemoveRules::These(filters)));
        }
        return Err(e);
    }
    announce(s, None);
    let open = if is_filter(&target) { " Connections that are open already stay until they close.".into() } else { above() };
    Ok(Reply::Done(format!("{} is blocked{until}.{open}", label(&target))))
}

/// What Windows has to enforce for this target. Websites are the guard's work.
fn filter_rule(target: &BlockTarget) -> Result<Option<Rule>> {
    Ok(Some(match target {
        BlockTarget::App(p) => {
            if !Path::new(p).exists() {
                return Err(LdError::new(Code::NotFound, format!("There is no program at {p}.")));
            }
            Rule::App(p.clone())
        }
        BlockTarget::Address(a) => match a.parse::<IpAddr>() {
            Ok(ip) => Rule::Address(ip),
            Err(_) => Rule::Range(a.parse().map_err(|_| LdError::new(Code::BadRequest, format!("“{a}” is not an address.")))?),
        },
        BlockTarget::Site(_) => return Ok(None),
    }))
}

/// Whether blocking until `new` ends later than until `old`. `None` never ends.
fn lasts_longer(new: Option<i64>, old: Option<i64>) -> bool {
    old.is_some_and(|old| new.is_none_or(|new| new > old))
}

/// A rule from version 0.1.0. It stops only what this PC starts, and has half of the filters.
fn is_incomplete(r: &StoredRule) -> bool {
    own_rule(&r.target).is_none()
        && match r.target {
            BlockTarget::App(_) => r.filters.len() < 4,
            BlockTarget::Address(_) => r.filters.len() < 2,
            BlockTarget::Site(_) => false,
        }
}

/// Adds the other direction to rules from version 0.1.0. For a program the helper service would ask the
/// person again, so that waits until they block it once more.
pub fn complete_old_rules(s: &Shared) {
    let rules = s.store().rules().unwrap_or_default();
    for r in rules.into_iter().filter(|r| !s.careful && matches!(r.target, BlockTarget::Address(_)) && is_incomplete(r)) {
        let _one = ONE_OWN_RULE.lock().unwrap();
        // The person may have taken it back in the meantime.
        let still = s.store().find_rule(&r.target).is_ok_and(|x| x.is_some());
        if still && let Err(e) = filter_rule(&r.target).and_then(|new| replace_rule(s, &r.target, new, r.expires_at)) {
            s.log(&format!("an old rule keeps one direction: {}", e.code.as_str()));
        }
    }
}

fn add_filter(rule: Rule) -> Result<Vec<u64>> {
    match broker(Action::AddRule(rule))? {
        broker::Answer::Rules(ids) => Ok(ids),
        _ => Err(LdError::new(Code::Protocol, "LinkDeck's helper service gave an unexpected answer.")),
    }
}

fn label(t: &BlockTarget) -> String {
    match t {
        BlockTarget::App(p) => short_name(p).into(),
        BlockTarget::Address(a) | BlockTarget::Site(a) => a.clone(),
    }
}

fn duration_text(seconds: u64) -> String {
    let (n, unit) = match seconds {
        s if s % 86_400 == 0 => (s / 86_400, "day"),
        s if s % 3_600 == 0 => (s / 3_600, "hour"),
        s if s % 60 == 0 => (s / 60, "minute"),
        s => (s, "second"),
    };
    format!("{n} {unit}{}", if n == 1 { "" } else { "s" })
}

pub fn unblock(s: &Arc<Shared>, target: BlockTarget, seconds: Option<u64>) -> Result<Reply> {
    let target = tidy(target)?;
    match own_rule(&target).filter(|_| seconds.is_none()) {
        Some("http_pages") => return set_http(s, false),
        Some(_) => return set_bad_networks(s, false),
        None => {}
    }
    let rule = s.store().find_rule(&target)?;
    if let (BlockTarget::Site(name), Some(n)) = (&target, seconds) {
        let exception = (name.clone(), now() + n as i64);
        s.exceptions.lock().unwrap().push(exception.clone());
        configure(s).inspect_err(|_| s.exceptions.lock().unwrap().retain(|e| *e != exception))?;
        announce(s, None);
        return Ok(Reply::Done(format!("{name} is allowed for {}.", duration_text(n))));
    }
    if seconds.is_some() {
        return Err(LdError::new(Code::BadRequest, "Only a website can be allowed for a while. Use “Pause all blocking” for programs and addresses."));
    }
    match (rule, &target) {
        (Some(r), _) => {
            take_back(s, r)?;
            if let BlockTarget::Site(name) = &target
                && let Some(by) = who_blocks(s, name)
            {
                return Ok(Reply::Done(format!("{name} is off your own list, but {by} still refuses it. Allow it once more to open it anyway.")));
            }
            return Ok(Reply::Done(format!("{} is allowed again.", label(&target))));
        }
        // The name is on a public list, so the user's own exception is what helps.
        (None, BlockTarget::Site(name)) if who_blocks(s, name).is_some() => {
            s.change_settings(|x| {
                if !x.allow_sites.contains(name) {
                    x.allow_sites.push(name.clone());
                }
                Ok(())
            })?;
            configure(s)?;
        }
        _ => return Err(LdError::new(Code::NotFound, format!("LinkDeck does not block {}.", label(&target)))),
    }
    *s.own_block.lock().unwrap() = None;
    announce(s, None);
    Ok(Reply::Done(format!("{} is allowed again.", label(&target))))
}

/// Removes one of the person's own rules.
fn take_back(s: &Shared, r: StoredRule) -> Result<()> {
    {
        let _one = ONE_OWN_RULE.lock().unwrap();
        if !r.filters.is_empty() {
            broker(Action::RemoveRules(RemoveRules::These(r.filters)))?;
        }
        s.store().remove_rule(r.id)?;
    }
    if !is_filter(&r.target) {
        configure(s)?;
    }
    *s.own_block.lock().unwrap() = None;
    announce(s, None);
    Ok(())
}

/// Ends a rule because its time is up, or because somebody undoes a block. It never adds an exception, and a
/// rule that is gone already is fine.
pub fn end_block(s: &Shared, target: BlockTarget, only_due: bool) -> Result<Reply> {
    let target = tidy(target)?;
    let rule = s.store().find_rule(&target)?;
    if let Some(r) = rule.filter(|r| !only_due || r.expires_at.is_some_and(|t| t <= now())) {
        take_back(s, r)?;
    }
    Ok(Reply::Done(format!("{} is off your own list.", label(&target))))
}

pub fn list(s: &Shared) -> Result<Reply> {
    let kind = |t: &BlockTarget| match t {
        BlockTarget::App(t) if t == HTTP_PAGES => "browsers",
        BlockTarget::App(_) => "program",
        BlockTarget::Address(_) => "address",
        BlockTarget::Site(_) => "website",
    };
    let rules = s
        .store()
        .rules()?
        .into_iter()
        .map(|r| {
            let (BlockTarget::App(target) | BlockTarget::Address(target) | BlockTarget::Site(target)) = &r.target;
            Row { id: r.id, kind: kind(&r.target).into(), target: target.clone(), expires_at: r.expires_at }
        })
        .collect();
    let recent = match s.settings().websites.then(|| guard(Request::Recent)) {
        Some(Ok(Answer::Recent(r))) => r,
        _ => vec![],
    };
    Ok(Reply::Blocks { rules, guard: status_checked(s), recent })
}

pub fn pause(s: &Shared, seconds: u64) -> Result<Reply> {
    if !(1..=86_400).contains(&seconds) {
        return Err(LdError::new(Code::BadRequest, "Blocking can be paused for up to 24 hours. After that it resumes by itself."));
    }
    let (filters, websites) = (s.store().rules()?.iter().any(|r| is_filter(&r.target)), s.settings().websites);
    if !filters && !websites {
        return Ok(Reply::Done("Nothing is blocked right now.".into()));
    }
    if filters {
        broker(Action::RemoveRules(RemoveRules::Pause { seconds }))?;
    }
    if websites {
        guard(Request::Pause { seconds })?;
        clear_names(s);
    }
    announce(s, Some(now() + seconds as i64));
    Ok(Reply::Done(format!("All blocking is paused for {}. It resumes by itself.", duration_text(seconds))))
}

pub fn resume(s: &Shared) -> Result<Reply> {
    if s.store().rules()?.iter().any(|r| is_filter(&r.target)) {
        broker(Action::RemoveRules(RemoveRules::Resume))?;
    }
    if s.settings().websites {
        guard(Request::Resume)?;
        clear_names(s);
    }
    announce(s, None);
    Ok(Reply::Done("Blocking is on again.".into()))
}

/// The big button for someone in trouble: afterwards nothing of LinkDeck blocks anything.
pub fn clear(s: &Shared) -> Result<Reply> {
    let _one = ONE_OWN_RULE.lock().unwrap();
    if s.store().rules()?.iter().any(|r| is_filter(&r.target)) || service::status(service::BROKER) != Status::Missing {
        broker(Action::RemoveRules(RemoveRules::All))?;
    }
    s.store().clear_rules()?;
    s.exceptions.lock().unwrap().clear();
    s.change_settings(|x| {
        x.block_nothing();
        Ok(())
    })?;
    configure(s)?;
    announce(s, None);
    Ok(Reply::Done("Every block rule is removed, and the public lists are off. LinkDeck blocks nothing now.".into()))
}

// ---- LinkDeck's own two rules ------------------------------------------------------------------

/// These rules change because of the person, the network and the clock, but only once at a time.
static ONE_OWN_RULE: Mutex<()> = Mutex::new(());

/// Puts `rule` in the place of the one that is there. The new one comes first and the old one leaves after it,
/// so there is no moment without one. While both are in Windows both are on record, so whatever fails in
/// between, no filter is left that nobody could remove. The caller holds the lock above.
fn replace_rule(s: &Shared, target: &BlockTarget, rule: Option<Rule>, expires: Option<i64>) -> Result<()> {
    let old = s.store().find_rule(target)?;
    let new = rule.map(add_filter).transpose()?;
    let record = |ids: &[u64]| s.store().add_rule(install_number(), target, ids, now(), expires);
    let mut filters = old.as_ref().map(|r| r.filters.clone()).unwrap_or_default();
    if let Some(ids) = &new
        && let Err(e) = record(&[ids.as_slice(), &filters].concat()) {
            let _ = broker(Action::RemoveRules(RemoveRules::These(ids.clone())));
            return Err(e);
        }
    if !filters.is_empty() {
        broker(Action::RemoveRules(RemoveRules::These(std::mem::take(&mut filters))))?;
    }
    match (new, old) {
        (Some(ids), _) => record(&ids).map(|_| ()),
        (None, Some(r)) => s.store().remove_rule(r.id),
        (None, None) => Ok(()),
    }
}

// ---- Pages without encryption ------------------------------------------------------------------

/// The browsers on this PC that the rule may name.
fn browsers() -> Vec<String> {
    let mut all = ld_win::registry::browsers();
    all.retain(|p| is_browser(p) && program_path_ok(p) && Path::new(p).exists());
    all.truncate(40);
    all
}

/// Which browsers the rule should name now. A network that asks for a sign-in often does so on a page without
/// encryption, so the rule rests there.
fn covered(on: bool, reach: Reach, installed: impl FnOnce() -> Vec<String>) -> Vec<String> {
    if on && reach != Reach::SignInPage { installed() } else { vec![] }
}

/// The networks this PC is part of whose devices have public addresses, such as the router's own page.
/// `None` without a network, because then nothing has to change yet.
fn at_home() -> Option<Vec<Near>> {
    let mut all = net::adapters().ok()?;
    all.retain(|a| a.up && matches!(a.kind, AdapterKind::Wifi | AdapterKind::Ethernet) && !a.gateways.is_empty());
    (!all.is_empty()).then(|| near_networks(all.into_iter().flat_map(|a| a.addresses)))
}

/// The public addresses of one website, also under its `www` name.
fn addresses_of(site: &str) -> Vec<IpAddr> {
    let look = |name: &str| (name, 80).to_socket_addrs().map(|all| all.map(|a| a.ip()).collect::<Vec<_>>()).unwrap_or_default();
    let mut all = look(site);
    all.extend(look(&format!("www.{site}")));
    all.retain(is_public);
    all
}

/// The addresses of these websites, and whether each one has any now.
fn look_up(sites: &[String]) -> (Vec<IpAddr>, bool) {
    let (mut all, mut complete) = (vec![], true);
    for some in sites.chunks(8) {
        std::thread::scope(|t| {
            let asked: Vec<_> = some.iter().map(|site| t.spawn(|| addresses_of(site))).collect();
            for a in asked {
                let found = a.join().unwrap_or_default();
                complete &= !found.is_empty();
                all.extend(found);
            }
        });
    }
    (all, complete)
}

/// Which addresses the rule leaves open from now on. A website often has more of them than one answer holds, so
/// what is open stays while it still fits, or while a name cannot be looked up. `anew` forgets the old ones.
fn left_open(old: &[IpAddr], found: (Vec<IpAddr>, bool), anew: bool) -> Vec<IpAddr> {
    let (new, complete) = found;
    let mut all = vec![];
    if !anew && (!complete || new.iter().all(|ip| old.contains(ip))) {
        all.extend_from_slice(old);
    }
    for ip in new {
        if !all.contains(&ip) {
            all.push(ip);
        }
    }
    // The oldest ones leave first.
    all.drain(..all.len().saturating_sub(MAX_SITE_ADDRESSES));
    all
}

/// Why the rule is looked at.
#[derive(Clone, Copy, PartialEq)]
enum Tend {
    /// The network or a browser may have changed.
    Fit,
    /// The person changed which websites may open.
    Sites,
    /// The guard cannot hear what the rule stops, for example because an earlier version made it.
    Renew,
}

/// Makes Windows' rule fit the settings, the browsers on this PC and the network. Returns whether anything
/// changed.
fn tend_http(s: &Shared, why: Tend) -> Result<bool> {
    let wanted = |x: &Settings| if x.http_pages { x.http_sites.clone() } else { vec![] };
    let changed = loop {
        // Names can take seconds on a bad network, and other rules do not wait for that.
        let asked = wanted(&s.settings());
        let found = look_up(&asked);
        let _one = ONE_OWN_RULE.lock().unwrap();
        let target = BlockTarget::App(HTTP_PAGES.into());
        let x = s.settings();
        // The person changed the list in the meantime. These addresses would open a website that is off it.
        if wanted(&x) != asked {
            continue;
        }
        let there = s.store().find_rule(&target)?.is_some();
        let wanted = covered(x.http_pages, net::reach(), browsers);
        let near = if wanted.is_empty() { vec![] } else { at_home().unwrap_or_else(|| x.http_near.clone()) };
        let sites = if wanted.is_empty() || x.http_sites.is_empty() { vec![] } else { left_open(&x.http_site_ips, found, why == Tend::Sites) };
        if why != Tend::Renew && there != wanted.is_empty() && x.http_browsers == wanted && x.http_near == near && x.http_site_ips == sites {
            break false;
        }
        put_http(s, wanted, near, sites)?;
        break true;
    };
    if changed {
        tell_filters(s);
    }
    Ok(changed)
}

/// The caller holds the lock for LinkDeck's own rules.
fn put_http(s: &Shared, browsers: Vec<String>, near: Vec<Near>, sites: Vec<IpAddr>) -> Result<()> {
    let rule = (!browsers.is_empty()).then(|| Rule::Http { browsers: browsers.clone(), near: near.clone(), sites: sites.clone() });
    replace_rule(s, &BlockTarget::App(HTTP_PAGES.into()), rule, None)?;
    s.change_settings(|x| {
        (x.http_browsers, x.http_near, x.http_site_ips) = (browsers, near, sites);
        Ok(())
    })
}

/// The guard listens for what the newest filters stop. Without that, only the notices are missing.
fn tell_filters(s: &Shared) {
    if s.settings().websites
        && let Err(e) = send_settings(s)
    {
        s.log(&format!("the guard does not know the new filters: {}", e.code.as_str()));
    }
}

/// After a change of the network, and once after the start.
pub fn follow_http(s: &Shared) {
    static FIRST: AtomicBool = AtomicBool::new(true);
    if s.careful {
        return;
    }
    let deaf = || {
        let g = status();
        g.running && g.websites && !g.explains
    };
    let why = if FIRST.swap(false, Ordering::SeqCst) && s.settings().hears_of_stops() && deaf() { Tend::Renew } else { Tend::Fit };
    match tend_http(s, why) {
        Ok(true) => s.post(Msg::Tell(Subject::Blocking)),
        Ok(false) => {}
        Err(e) => s.log(&format!("the rule about pages without encryption stays as it is: {}", e.code.as_str())),
    }
}

/// Whether browsers may open pages without encryption from the internet.
pub fn set_http(s: &Arc<Shared>, on: bool) -> Result<Reply> {
    if on && browsers().is_empty() {
        return Err(LdError::new(Code::NotFound, "LinkDeck found no browser that it knows on this PC, so there is nothing to block."));
    }
    let save = |on: bool| {
        s.change_settings(|x| {
            x.http_pages = on;
            Ok(())
        })
    };
    let before = s.settings().http_pages;
    save(on)?;
    if let Err(e) = tend_http(s, Tend::Fit) {
        save(before)?;
        // The rule can be there although the last step failed, and with the switch off nobody looks after it.
        let _ = tend_http(s, Tend::Fit);
        return Err(e);
    }
    announce(s, None);
    follow_stops(s);
    Ok(Reply::Done(
        match (on, s.settings().http_browsers.is_empty()) {
            (true, false) => "Browsers no longer open pages without encryption from the internet. Pages that are open already stay.",
            (true, true) => "This network asks you to sign in first. After that, browsers no longer open pages without encryption.",
            (false, _) => "Browsers open pages without encryption again.",
        }
        .into(),
    ))
}

/// Lets browsers open one website without encryption, or takes that back. What is below its name opens too.
pub fn http_site(s: &Arc<Shared>, site: &str, allow: bool) -> Result<Reply> {
    let name = site_name(site).ok_or_else(|| no_website(site))?;
    let name = name.strip_prefix("www.").filter(|n| n.contains('.')).unwrap_or(&name).to_string();
    let save = |allow: bool| {
        s.change_settings(|x| {
            let there = x.http_sites.contains(&name);
            x.http_sites.retain(|n| *n != name);
            if allow {
                x.http_sites.push(name.clone());
            }
            x.check().map_err(|m| LdError::new(Code::BadRequest, m))?;
            Ok(there != allow)
        })
    };
    let changed = save(allow)?;
    let on = s.settings().http_pages;
    if changed
        && let Err(e) = tend_http(s, Tend::Sites)
    {
        save(!allow)?;
        return Err(e);
    }
    follow_stops(s);
    Ok(Reply::Done(match (allow, on) {
        (true, true) if addresses_of(&name).is_empty() => format!("{name} may open without encryption, but it has no address right now. LinkDeck looks again when you join a network."),
        (true, true) => format!("{name} opens without encryption now. Load the page again."),
        (true, false) => format!("{name} stays open when you block pages without encryption."),
        (false, true) => format!("{name} no longer opens without encryption."),
        (false, false) => format!("{name} is off the list."),
    }))
}

/// After the setting for these websites was changed as a whole. `before` comes back if Windows' rule cannot follow.
pub fn http_sites_changed(s: &Arc<Shared>, before: Vec<String>) -> Result<()> {
    if let Err(e) = tend_http(s, Tend::Sites) {
        s.change_settings(|x| {
            x.http_sites = before;
            Ok(())
        })?;
        return Err(e);
    }
    follow_stops(s);
    Ok(())
}

static HEARING: AtomicBool = AtomicBool::new(false);

/// One waiting thread while pages without encryption are blocked. The guard answers it when Windows stops one.
pub fn follow_stops(s: &Arc<Shared>) {
    if !s.settings().hears_of_stops() || s.careful || HEARING.swap(true, Ordering::SeqCst) {
        return;
    }
    let s = s.clone();
    let run = move || {
        let mut rest = 60;
        while s.settings().hears_of_stops() {
            match hear(&s) {
                Ok(()) => rest = 60,
                Err(e) => {
                    if rest == 60 {
                        s.log(&format!("stopped pages not heard: {}", e.code.as_str()));
                    }
                    std::thread::sleep(Duration::from_secs(rest));
                    rest = (rest * 2).min(3600);
                }
            }
        }
        HEARING.store(false, Ordering::SeqCst);
        // Somebody may have switched it on again a moment ago.
        follow_stops(&s);
    };
    if std::thread::Builder::new().name("stops".into()).stack_size(256 * 1024).spawn(run).is_err() {
        HEARING.store(false, Ordering::SeqCst);
    }
}

fn hear(s: &Shared) -> Result<()> {
    const DAY: u32 = 86_400;
    let mut p = guard_pipe()?;
    p.timeout = Some(Duration::from_secs(u64::from(DAY) + 30));
    while s.settings().hears_of_stops() {
        let Answer::Stopped(pages) = ask(&mut p, Request::Stopped { seconds: DAY })? else {
            return Err(LdError::new(Code::Protocol, "The guard gave an unexpected answer."));
        };
        pages.into_iter().for_each(|page| stopped(s, page));
    }
    Ok(())
}

/// Windows stopped a page without encryption in a browser.
fn stopped(s: &Shared, page: Stopped) {
    let x = s.settings();
    if covers(&x.http_sites, &page.site) {
        // The website has another address than before, and the browser tries again in a moment.
        let opened = {
            let _one = ONE_OWN_RULE.lock().unwrap();
            let x = s.settings();
            if !x.http_pages || x.http_browsers.is_empty() || x.http_site_ips.contains(&page.ip) || !covers(&x.http_sites, &page.site) {
                return;
            }
            put_http(s, x.http_browsers, x.http_near, left_open(&x.http_site_ips, (vec![page.ip], false), false))
        };
        match opened {
            Ok(()) => tell_filters(s),
            Err(e) => s.log(&format!("an allowed website stays closed: {}", e.code.as_str())),
        }
    } else if system::is_at_the_screen() {
        s.post(Msg::Notice {
            about: format!("{PAGE}{}", page.site),
            title: format!("LinkDeck stopped {}", page.site),
            text: "This page has no encryption, so others on the way can read and change it. Allow it only if you know the website.".into(),
            offer: Some(Offer { label: "Allow", command: Command::HttpSite { site: page.site, allow: true } }),
        });
    }
}

/// What notices about stopped pages begin with. There is a limit for all of them together.
pub const PAGE: &str = "page:";

pub fn update_lists(s: &Shared) -> Result<Reply> {
    let Answer::Updated { names, networks, note } = guard(Request::UpdateLists)? else {
        return Err(LdError::new(Code::Protocol, "The guard gave an unexpected answer."));
    };
    update_bad_networks(s)?;
    let more = note.map(|n| format!(" {n}")).unwrap_or_default();
    Ok(Reply::Done(format!("The lists are up to date: {} site names and {} networks.{more}", counted(names), counted(networks))))
}

fn bad_networks() -> Result<Rule> {
    match guard(Request::BadNetworks)? {
        Answer::BadNetworks(list) => Ok(Rule::BadNetworks(list)),
        _ => Err(LdError::new(Code::Protocol, "The guard gave an unexpected answer.")),
    }
}

/// Brings the rule about bad networks up to date, if it is wanted.
fn update_bad_networks(s: &Shared) -> Result<()> {
    if !s.settings().bad_networks {
        return Ok(());
    }
    // The download can take a while, and other rules do not wait for it.
    let new = bad_networks()?;
    let _one = ONE_OWN_RULE.lock().unwrap();
    if !s.settings().bad_networks {
        return Ok(());
    }
    replace_rule(s, &BlockTarget::Address(BAD_NETWORKS.into()), Some(new), None)
}

/// True when the rule about bad networks is a day old, or missing.
fn networks_are_old(s: &Shared) -> Result<bool> {
    Ok(s.store().find_rule(&BlockTarget::Address(BAD_NETWORKS.into()))?.is_none_or(|r| now() - r.created_at >= 86_400))
}

pub fn set_bad_networks(s: &Arc<Shared>, on: bool) -> Result<Reply> {
    let new = if on { Some(bad_networks()?) } else { None };
    {
        let _one = ONE_OWN_RULE.lock().unwrap();
        let target = BlockTarget::Address(BAD_NETWORKS.into());
        replace_rule(s, &target, new, None)?;
        let saved = s.change_settings(|x| {
            x.bad_networks = on;
            Ok(())
        });
        if let Err(e) = saved {
            if on {
                let _ = replace_rule(s, &target, None, None);
            }
            return Err(e);
        }
    }
    follow_guard(s);
    Ok(Reply::Done(if on { "Networks run by criminals are blocked, for every program." } else { "Networks run by criminals are no longer blocked." }.into()))
}

/// The LinkDeck rule that refuses this name, if one does.
pub fn who_blocks(s: &Shared, name: &str) -> Option<String> {
    if !s.settings().websites {
        return None;
    }
    match guard(Request::Check(normalize(name))) {
        Ok(Answer::Blocked(by)) => by,
        _ => None,
    }
}

/// Adds the website behind each address, where the guard answered the lookup for it.
pub fn with_sites(s: &Shared, mut list: Vec<Connection>) -> Vec<Connection> {
    if !s.settings().websites {
        return list;
    }
    let ip = |c: &Connection| c.remote.parse::<std::net::SocketAddr>().ok().map(|a| a.ip());
    let mut wanted: Vec<IpAddr> = list.iter().filter_map(ip).collect();
    wanted.sort_unstable();
    wanted.dedup();
    if let Ok(Answer::Sites(names)) = guard(Request::Sites(wanted)) {
        let names: HashMap<IpAddr, String> = names.into_iter().collect();
        for c in &mut list {
            c.site = ip(c).and_then(|i| names.get(&i).cloned());
        }
    }
    list
}

// ---- Traffic -----------------------------------------------------------------------------------
/// A line to the guard that measures bytes per program from one question to the next.
pub struct Meter(Pipe);

impl Meter {
    /// `None` without the guard.
    pub fn open(s: &Shared) -> Option<Self> {
        let mut p = s.settings().traffic.then(guard_pipe)?.ok()?;
        ask(&mut p, Request::Rates).ok()?;
        Some(Self(p))
    }

    /// Bytes per second for each program since the last call.
    pub fn rates(&mut self) -> Option<Vec<(String, Bytes)>> {
        let Answer::Rates { millis, programs, .. } = ask(&mut self.0, Request::Rates).ok()? else { return None };
        let per_second = |b: u64| b.saturating_mul(1000) / millis.max(1);
        Some(programs.into_iter().map(|(app, b)| (app, Bytes { sent: per_second(b.sent), received: per_second(b.received) })).collect())
    }
}

/// Bytes per second for each program over `time`.
pub fn rates(s: &Shared, time: Duration) -> Option<Vec<(String, Bytes)>> {
    let mut m = Meter::open(s)?;
    std::thread::sleep(time);
    m.rates()
}

/// Checking a signature reads the whole file, so each program is checked once.
static PUBLISHERS: LazyLock<Mutex<HashMap<String, Option<String>>>> = LazyLock::new(Mutex::default);

/// The outer `None` means that nobody checked this program yet.
pub fn known_publisher(app: &str) -> Option<Option<String>> {
    PUBLISHERS.lock().unwrap().get(app).cloned()
}

pub fn publisher(app: &str) -> Option<String> {
    known_publisher(app).unwrap_or_else(|| {
        let p = app.contains('\\').then(|| ld_win::process::publisher(Path::new(app))).flatten();
        PUBLISHERS.lock().unwrap().insert(app.into(), p.clone());
        p
    })
}

/// Checks these programs in the background, one after another.
pub fn learn_publishers(apps: Vec<String>) {
    static BUSY: AtomicBool = AtomicBool::new(false);
    if !apps.is_empty() && !BUSY.swap(true, Ordering::SeqCst) {
        ld_win::system::spawn(move || {
            apps.iter().for_each(|a| drop(publisher(a)));
            BUSY.store(false, Ordering::SeqCst);
        });
    }
}

static FOLLOWING: AtomicBool = AtomicBool::new(false);

/// One waiting thread while the guard is on: hour totals for the history, alerts, and list updates.
pub fn follow_guard(s: &Arc<Shared>) {
    announce(s, None);
    let x = s.settings();
    if !(x.traffic || x.bad_networks) || s.careful || FOLLOWING.swap(true, Ordering::SeqCst) {
        return;
    }
    let s = s.clone();
    let run = move || {
        let mut last = None;
        loop {
            let x = s.settings();
            if !(x.traffic || x.bad_networks) {
                break;
            }
            match follow(&s) {
                Ok(()) => last = None,
                Err(e) => {
                    // The same trouble is written down once, not every minute.
                    if last.replace(e.code) != Some(e.code) {
                        s.log(&format!("guard: {}", e.code.as_str()));
                    }
                    // Without the guard only the list of bad networks waits for an update, and that has time.
                    std::thread::sleep(Duration::from_secs(if x.traffic || x.websites { 60 } else { 1800 }));
                }
            }
        }
        FOLLOWING.store(false, Ordering::SeqCst);
    };
    if std::thread::Builder::new().name("guard".into()).stack_size(256 * 1024).spawn(run).is_err() {
        FOLLOWING.store(false, Ordering::SeqCst);
    }
}

/// On the first day, and after “Delete my history”, every program is new. That is not worth a hundred notices.
fn learning(first: Option<i64>, now: i64) -> bool {
    first.is_none_or(|t| now - t < 86_400)
}

/// Writes down what the guard counted, and tells about programs that are online for the first time.
fn keep(s: &Shared, hour: i64, programs: &[(String, Bytes)], fresh: Vec<(String, IpAddr)>) -> Result<()> {
    if !programs.is_empty() {
        s.store().add_traffic(hour, programs)?;
    }
    if fresh.is_empty() {
        return Ok(());
    }
    let quiet = learning(s.store().first_app()?, now());
    for (app, to) in fresh {
        let new = s.store().remember_app(&app, now())?;
        if new && !quiet {
            first_connection(s, app, to);
        }
    }
    Ok(())
}

/// Brings the history up to this moment. The guard hands its totals over only once an hour by itself.
pub fn collect(s: &Shared) {
    if !s.settings().traffic {
        return;
    }
    if let Ok(Answer::Rates { programs, fresh, .. }) = guard(Request::Next { seconds: 0 })
        && let Err(e) = keep(s, now() / 3600, &programs, fresh)
    {
        s.log(&format!("traffic not written down: {}", e.code.as_str()));
    }
}

fn follow(s: &Shared) -> Result<()> {
    let mut p = guard_pipe()?;
    let mut alerted: HashMap<String, i64> = HashMap::new();
    let mut tried = 0;
    loop {
        let x = s.settings();
        if !x.traffic && !x.bad_networks {
            return Ok(());
        }
        // The age counts from the rule itself, so it also gets new on a PC that never runs a whole day.
        if x.bad_networks && now() - tried >= 3000 && networks_are_old(s)? {
            tried = now();
            if let Err(e) = update_bad_networks(s) {
                s.log(&format!("bad networks not updated: {}", e.code.as_str()));
            }
        }
        let hour = now() / 3600;
        let wait = 3600 - now().rem_euclid(3600);
        p.timeout = Some(Duration::from_secs(wait as u64 + 30));
        let Answer::Rates { programs, fresh, .. } = ask(&mut p, Request::Next { seconds: wait as u32 })? else { return Ok(()) };
        keep(s, hour, &programs, fresh)?;
        if now() / 3600 != hour {
            unusual(s, &mut alerted)?;
        }
    }
}

fn alert(s: &Shared, a: Alert, app: &str, title: String, text: String) {
    let mut list = s.alerts.lock().unwrap();
    list.push(a);
    let extra = list.len().saturating_sub(50);
    list.drain(..extra);
    s.tell(Subject::Traffic);
    s.post(Msg::Notice { about: app.into(), title, text, offer: None });
}

fn first_connection(s: &Shared, app: String, to: IpAddr) {
    let (name, to) = (short_name(&app).to_string(), to.to_string());
    match publisher(&app) {
        Some(by) => {
            let text = format!("Published by {by}. It contacted {to}. Open LinkDeck to block it.");
            alert(s, Alert::FirstConnection { app: app.clone(), to, signed_by: Some(by) }, &app, format!("{name} went online for the first time"), text);
        }
        None => {
            let text = format!("Nobody signed this program, so its maker is unknown. It contacted {to}.");
            alert(s, Alert::Unsigned { app: app.clone(), to }, &app, format!("{name} went online without a signature"), text);
        }
    }
}

fn unusual(s: &Shared, alerted: &mut HashMap<String, i64>) -> Result<()> {
    let day = now() / 86_400;
    for (app, sent, usual) in { s.store().uploads(now())? } {
        if unusual_upload(sent, usual) && alerted.insert(app.clone(), day) != Some(day) {
            let title = format!("{} is sending far more than usual", short_name(&app));
            let text = format!("{} today, against {} on a normal day.", ld_core::text::human_bytes(sent), ld_core::text::human_bytes(usual));
            alert(s, Alert::UnusualUpload { app: app.clone(), sent, usual }, &app, title, text);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_spelling_for_each_target() {
        let site = |t: &str| tidy(BlockTarget::Site(t.into()));
        for t in ["Bad.Example", "https://bad.example/page?x=1", "bad.example.", " bad.example:443 "] {
            assert_eq!(site(t).unwrap(), BlockTarget::Site("bad.example".into()), "{t}");
        }
        for t in ["", "com", "a b.example", "-"] {
            assert!(site(t).is_err(), "{t}");
        }
        assert_eq!(tidy(BlockTarget::App("\"C:/Tools/x.exe\"".into())).unwrap(), BlockTarget::App("C:\\Tools\\x.exe".into()));
        assert!(tidy(BlockTarget::App("x.exe".into())).is_err());
        assert!(tidy(BlockTarget::App(HTTP_PAGES.into())).is_ok(), "LinkDeck's own rule can be allowed again from the list");
        assert_eq!(tidy(BlockTarget::Address("2001:DB8::1".into())).unwrap(), BlockTarget::Address("2001:db8::1".into()));
        assert_eq!(tidy(BlockTarget::Address("203.0.113.0/24".into())).unwrap(), BlockTarget::Address("203.0.113.0/24".into()));
        assert!(tidy(BlockTarget::Address("203.0.113".into())).is_err());
    }

    #[test]
    fn a_longer_block_wins() {
        assert!(lasts_longer(None, Some(5)) && lasts_longer(Some(6), Some(5)));
        assert!(!lasts_longer(Some(5), Some(5)) && !lasts_longer(Some(9), None) && !lasts_longer(None, None));
    }

    #[test]
    fn rules_from_the_first_version_lack_a_direction() {
        let rule = |target, filters: usize| StoredRule { id: 1, target, filters: vec![7; filters], created_at: 0, expires_at: None };
        let (app, address) = (BlockTarget::App(r"C:\x.exe".into()), BlockTarget::Address("203.0.113.7".into()));
        assert!(is_incomplete(&rule(app.clone(), 2)) && is_incomplete(&rule(address.clone(), 1)));
        assert!(!is_incomplete(&rule(app, 4)) && !is_incomplete(&rule(address, 2)));
        for own in [BlockTarget::App(HTTP_PAGES.into()), BlockTarget::Address(BAD_NETWORKS.into()), BlockTarget::Site("bad.example".into())] {
            assert!(!is_incomplete(&rule(own, 0)));
        }
    }

    #[test]
    fn the_first_day_brings_no_notices() {
        assert!(learning(None, 1000) && learning(Some(1000), 1000 + 86_399));
        assert!(!learning(Some(1000), 1000 + 86_400));
    }

    #[test]
    fn an_allowed_website_covers_what_is_below_it() {
        let allowed = ["Shop.Example".to_string(), "le.example".to_string()];
        assert_eq!(allowed_above(&allowed, "www.shop.example"), Some(&allowed[0]));
        for name in ["shop.example", "myshop.example", "example", "simple.example"] {
            assert_eq!(allowed_above(&allowed, name), None, "{name}");
        }
    }

    #[test]
    fn the_rule_about_http_rests_on_a_sign_in_page() {
        let installed = || vec![r"C:\Program Files\X\firefox.exe".to_string()];
        assert_eq!(covered(true, Reach::Online, installed).len(), 1);
        assert_eq!(covered(true, Reach::None, installed).len(), 1, "it is ready before the network is");
        assert!(covered(true, Reach::SignInPage, installed).is_empty());
        assert!(covered(false, Reach::Online, || panic!("nobody needs to look")).is_empty());
        for p in browsers() {
            assert!(broker::Request::new(Action::AddRule(Rule::Http { browsers: vec![p.clone()], near: at_home().unwrap_or_default(), sites: vec![] })).check().is_ok(), "{p}");
        }
    }

    #[test]
    fn an_allowed_website_keeps_its_addresses_while_they_fit() {
        let ip = |n: u8| IpAddr::from([198, 51, 100, n]);
        let old = [ip(1), ip(2)];
        assert_eq!(left_open(&old, (vec![ip(2)], true), false), old, "an answer with fewer addresses changes nothing");
        assert_eq!(left_open(&old, (vec![ip(2), ip(3)], true), false), [ip(2), ip(3)], "it has moved");
        assert_eq!(left_open(&old, (vec![ip(3)], false), false), [ip(1), ip(2), ip(3)], "another name could not be looked up");
        assert_eq!(left_open(&old, (vec![], false), false), old, "without a network everything stays");
        assert_eq!(left_open(&old, (vec![ip(2)], true), true), [ip(2)], "a website that was taken off the list closes");
        let many: Vec<IpAddr> = (0..=255).map(ip).collect();
        let kept = left_open(&[], (many.clone(), true), false);
        assert_eq!((kept.len(), kept.last()), (MAX_SITE_ADDRESSES, many.last()));
    }

    #[test]
    fn durations_read_naturally() {
        for (s, t) in [(600, "10 minutes"), (3600, "1 hour"), (90, "90 seconds"), (172_800, "2 days")] {
            assert_eq!(duration_text(s), t);
        }
    }
}
