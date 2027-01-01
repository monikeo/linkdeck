// SPDX-License-Identifier: GPL-3.0-only
//! Decides about each lookup: refuse it, or pass it on and hand back the answer.

use crate::lists::Source;
use crate::message::{self, Question};
use ld_core::blocklist::{NameList, Refused, Topic, YouTube, normalize};
use ld_ipc::guard::{Config, HEALTH_NAME, secure_host};
use ld_win::http::Client;
use ld_win::net::readable;
use ld_win::system::now;
use std::collections::{HashMap, VecDeque};
use std::hash::{BuildHasher, Hasher, RandomState};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

/// One name server gets this long before the next one is asked too. Good ones need 5 to 50 ms.
const HEAD_START: Duration = Duration::from_millis(300);
/// How long the last one that was asked may take.
const PATIENCE: Duration = Duration::from_millis(1500);
const MAX_ANSWER: usize = 65_535;
const MAX_SITES: usize = 2048;
/// Answers kept for programs that ask past the memory of Windows, as browsers do. With at most half a
/// kilobyte each, that is less than 400 KB in the worst case.
const MAX_KEPT: usize = 512;
const MAX_KEPT_SIZE: usize = 512;
/// Nothing is used longer than this, whatever its server allows.
const LONGEST: u32 = 3600;
/// Enough to find the site that just failed to open.
const MAX_REFUSED: usize = 50;

/// Firefox asks for this name before it sends lookups to a server of its own. “No such name” tells it that
/// the PC filters names, and then it stays with Windows, unless the person chose otherwise.
const FIREFOX: &str = "use-application-dns.net";
/// These versions of DuckDuckGo have no safe twin.
const NEVER_SAFE: [&str; 3] = ["html.duckduckgo.com", "lite.duckduckgo.com", "start.duckduckgo.com"];
const YOUTUBE: [&str; 5] = ["www.youtube.com", "m.youtube.com", "youtubei.googleapis.com", "youtube.googleapis.com", "www.youtube-nocookie.com"];

/// `www.google.com` and its sisters in each country, such as `www.google.co.uk`.
fn is_google_search(name: &str) -> bool {
    let country = |t: &str| t.len() == 2 && t.bytes().all(|b| b.is_ascii_lowercase());
    match name.strip_prefix("www.google.") {
        Some("com" | "cat") => true,
        Some(end) => country(end.strip_prefix("com.").or(end.strip_prefix("co.")).unwrap_or(end)),
        None => false,
    }
}

/// What the person chose besides the lists.
#[derive(Default)]
struct Extras {
    safe_search: bool,
    youtube: YouTube,
    around: bool,
}

/// Why a name is refused.
enum By {
    Own,
    Public(Source),
    Rule(Topic),
}

/// The network the PC is on now.
#[derive(Default, PartialEq)]
pub struct Place {
    pub servers: Vec<SocketAddr>,
    /// Why nothing is refused here, for example because a VPN is on.
    pub aside: Option<String>,
}

/// Which site each address belongs to. In memory only, and only the latest ones.
#[derive(Default)]
struct Sites {
    names: HashMap<IpAddr, String>,
    order: VecDeque<IpAddr>,
}

struct Encrypted {
    client: Client,
    url: String,
}

struct Kept {
    answer: Vec<u8>,
    from: Instant,
    /// Seconds.
    life: u32,
}

/// The latest answers, each until its own time is up.
#[derive(Default)]
struct Answers {
    all: HashMap<Vec<u8>, Kept>,
    order: VecDeque<Vec<u8>>,
}

impl Answers {
    /// The answer and its age in seconds.
    fn find(&self, key: &[u8]) -> Option<(&[u8], u32)> {
        let k = self.all.get(key)?;
        let age = k.from.elapsed().as_secs() as u32;
        (age < k.life).then_some((&k.answer, age))
    }

    fn keep(&mut self, key: Vec<u8>, answer: &[u8], life: u32) {
        let new = Kept { answer: answer.to_vec(), from: Instant::now(), life: life.min(LONGEST) };
        if self.all.insert(key.clone(), new).is_none() {
            self.order.push_back(key);
        }
        if self.order.len() > MAX_KEPT
            && let Some(old) = self.order.pop_front()
        {
            self.all.remove(&old);
        }
    }
}

pub struct Resolver {
    own: RwLock<NameList>,
    /// The person's exceptions, for a public list that arrives later.
    allowed: Mutex<Vec<String>>,
    public: RwLock<Vec<(Source, NameList)>>,
    /// A list that the person wants is not here yet.
    coming: AtomicBool,
    extras: RwLock<Extras>,
    refused: Mutex<VecDeque<Refused>>,
    place: RwLock<Place>,
    /// How often in a row the first name server needed longer than its head start.
    late: AtomicU8,
    encrypted: RwLock<Option<Arc<Encrypted>>>,
    paused: Mutex<Option<(Instant, i64)>>,
    sites: Mutex<Sites>,
    answers: Mutex<Answers>,
    /// Asks for a fresh look at the network after no name server answered.
    trouble: Sender<()>,
}

pub enum Step {
    Answer(Vec<u8>),
    Ask(Question),
    Ignore,
}

impl Resolver {
    pub fn new(trouble: Sender<()>) -> Self {
        Self {
            own: RwLock::default(),
            allowed: Mutex::default(),
            public: RwLock::default(),
            coming: AtomicBool::new(false),
            extras: RwLock::default(),
            refused: Mutex::default(),
            place: RwLock::default(),
            late: AtomicU8::new(0),
            encrypted: RwLock::default(),
            paused: Mutex::default(),
            sites: Mutex::default(),
            answers: Mutex::default(),
            trouble,
        }
    }

    // ---- Settings ------------------------------------------------------------------------------

    pub fn set_own(&self, block: &[String], allow: &[String]) {
        let names = |v: &[String]| v.iter().map(|n| normalize(n)).collect::<Vec<_>>();
        let (block, allow) = (names(block), names(allow));
        self.allowed.lock().unwrap().clone_from(&allow);
        *self.own.write().unwrap() = NameList::new(block.iter().map(String::as_str), allow.iter().map(String::as_str));
        for (_, list) in self.public.write().unwrap().iter_mut() {
            list.set_allow(allow.iter().map(String::as_str));
        }
    }

    pub fn set_extras(&self, c: &Config) {
        *self.extras.write().unwrap() = Extras { safe_search: c.safe_search, youtube: c.youtube, around: c.around };
    }

    /// Takes the place of an earlier list about the same thing.
    pub fn set_list(&self, source: Source, mut list: NameList) {
        let mut all = self.public.write().unwrap();
        // Read only now, so an exception counts that was made while the list was on its way.
        list.set_allow(self.allowed.lock().unwrap().iter().map(String::as_str));
        all.retain(|(s, _)| s.topic != source.topic);
        all.push((source, list));
    }

    /// Drops every list about something that is not wanted any more, and gives its memory back.
    pub fn keep_lists(&self, wanted: &[Source]) {
        let mut all = self.public.write().unwrap();
        all.retain(|(s, _)| wanted.iter().any(|w| w.topic == s.topic));
        all.shrink_to_fit();
    }

    /// While one of these lists is missing, Windows may keep each answer only for a moment. It would otherwise
    /// go on opening a site for hours that the list refuses once it is here.
    pub fn expect(&self, wanted: &[Source]) {
        self.coming.store(wanted.iter().any(|s| !self.has_list(s)), Ordering::Relaxed);
    }

    /// Whether a list that the person wants is still missing.
    pub fn list_missing(&self) -> bool {
        self.coming.load(Ordering::Relaxed)
    }

    pub fn has_list(&self, source: &Source) -> bool {
        self.public.read().unwrap().iter().any(|(s, _)| s == source)
    }

    /// The public lists in use, and how many names each one has.
    pub fn lists(&self) -> Vec<(Topic, u64)> {
        self.public.read().unwrap().iter().map(|(s, l)| (s.topic, l.len() as u64)).collect()
    }

    pub fn names_loaded(&self) -> usize {
        self.own.read().unwrap().len() + self.public.read().unwrap().iter().map(|(_, l)| l.len()).sum::<usize>()
    }

    /// Empty for the network's own name server.
    pub fn set_name_server(&self, url: &str) -> ld_core::Result<()> {
        let mut e = self.encrypted.write().unwrap();
        if e.as_ref().map_or("", |e| e.url.as_str()) != url {
            *e = if url.is_empty() { None } else { Some(Arc::new(Encrypted { client: Client::new(3)?, url: url.into() })) };
        }
        Ok(())
    }

    /// Answers belong to one network: another one may know other names, or give other addresses for them.
    /// Returns whether this is another network than before.
    pub fn set_place(&self, p: Place) -> bool {
        let mut place = self.place.write().unwrap();
        let other = *place != p;
        if other {
            *place = p;
            drop(place);
            self.forget_answers();
        }
        other
    }

    pub fn forget_answers(&self) {
        *self.answers.lock().unwrap() = Answers::default();
        self.late.store(0, Ordering::Relaxed);
    }

    /// Whether any name server of this network is known.
    pub fn has_server(&self) -> bool {
        !self.place.read().unwrap().servers.is_empty()
    }

    pub fn aside(&self) -> Option<String> {
        self.place.read().unwrap().aside.clone()
    }

    pub fn pause(&self, until: Option<(Instant, i64)>) {
        *self.paused.lock().unwrap() = until;
    }

    pub fn paused_until(&self) -> Option<i64> {
        let mut p = self.paused.lock().unwrap();
        p.take_if(|p| Instant::now() >= p.0);
        p.map(|p| p.1)
    }

    /// What refuses this name. Pauses do not matter here.
    fn verdict(&self, name: &str) -> Option<By> {
        if self.own.read().unwrap().is_blocked(name) {
            return Some(By::Own);
        }
        let found = self.public.read().unwrap().iter().find(|(_, l)| l.is_blocked(name)).map(|(s, _)| *s);
        // The encrypted name server that the person chose is itself on the list of ways around.
        if let Some(s) = found.filter(|s| s.topic != Topic::Around || !self.is_own_server(name)) {
            return Some(By::Public(s));
        }
        let e = self.extras.read().unwrap();
        let topic = match name {
            FIREFOX if e.around => Topic::Around,
            n if e.safe_search && NEVER_SAFE.contains(&n) => Topic::Search,
            _ => return None,
        };
        (!self.own.read().unwrap().is_allowed(name)).then_some(By::Rule(topic))
    }

    fn is_own_server(&self, name: &str) -> bool {
        self.encrypted.read().unwrap().as_ref().is_some_and(|e| secure_host(&e.url).is_some_and(|h| h.eq_ignore_ascii_case(name)))
    }

    /// The list that has this name on it, in words for the person.
    pub fn blocked_by(&self, name: &str) -> Option<String> {
        self.verdict(name).map(|by| match by {
            By::Own => "your own list".into(),
            By::Public(s) => s.label(),
            By::Rule(t) => format!("the list of {}", t.name()),
        })
    }

    /// The safe twin of a search engine or of YouTube, where the person wants it.
    fn safe_twin(&self, name: &str) -> Option<&'static str> {
        let twin = {
            let e = self.extras.read().unwrap();
            match (name, e.youtube) {
                ("www.bing.com" | "edgeservices.bing.com", _) if e.safe_search => "strict.bing.com",
                ("duckduckgo.com" | "www.duckduckgo.com", _) if e.safe_search => "safe.duckduckgo.com",
                (n, _) if e.safe_search && is_google_search(n) => "forcesafesearch.google.com",
                (n, YouTube::Moderate) if YOUTUBE.contains(&n) => "restrictmoderate.youtube.com",
                (n, YouTube::Strict) if YOUTUBE.contains(&n) => "restrict.youtube.com",
                _ => return None,
            }
        };
        (!self.own.read().unwrap().is_allowed(name)).then_some(twin)
    }

    /// Nothing is refused or changed during a pause, behind a VPN or on a sign-in page.
    fn active(&self) -> bool {
        self.paused_until().is_none() && self.place.read().unwrap().aside.is_none()
    }

    /// Remembers what was refused, so the person can find a site that a list broke. In memory only. Adult sites,
    /// gambling and searches are never noted.
    fn note(&self, name: &str, topic: Topic) {
        if !matches!(topic, Topic::Threats | Topic::Ads | Topic::Social) || self.is_private(name) {
            return;
        }
        let mut all = self.refused.lock().unwrap();
        let old = all.iter().position(|r| r.site == name).and_then(|i| all.remove(i));
        let site = old.map_or_else(|| name.into(), |r| r.site);
        all.push_front(Refused { site, topic, at: now() });
        all.truncate(MAX_REFUSED);
    }

    /// Many such sites are on another list as well.
    fn is_private(&self, name: &str) -> bool {
        self.public.read().unwrap().iter().any(|(s, l)| s.topic.is_private() && l.is_blocked(name))
    }

    /// The newest first, without those that are allowed by now. A private list can arrive after a site was noted,
    /// so it is asked again here.
    pub fn refused(&self) -> Vec<Refused> {
        let all: Vec<Refused> = self.refused.lock().unwrap().iter().cloned().collect();
        all.into_iter().filter(|r| self.verdict(&r.site).is_some() && !self.is_private(&r.site)).collect()
    }

    pub fn forget_refused(&self) {
        *self.refused.lock().unwrap() = VecDeque::new();
    }

    /// The sites behind these addresses, as far as they are known.
    pub fn sites(&self, ips: &[IpAddr]) -> Vec<(IpAddr, String)> {
        let s = self.sites.lock().unwrap();
        ips.iter().filter_map(|i| Some((*i, s.names.get(i)?.clone()))).collect()
    }

    pub fn forget_sites(&self) {
        *self.sites.lock().unwrap() = Sites::default();
    }

    // ---- Lookups -------------------------------------------------------------------------------

    /// The part that needs no waiting.
    pub fn decide(&self, query: &[u8]) -> Step {
        let Some(q) = message::question(query) else {
            return message::not_understood(query).map_or(Step::Ignore, Step::Answer);
        };
        if q.name == HEALTH_NAME {
            return Step::Answer(message::healthy(query, &q));
        }
        if self.active() {
            if let Some(by) = self.verdict(&q.name) {
                if let By::Public(s) = by {
                    self.note(&q.name, s.topic);
                }
                return Step::Answer(message::refuse(query, &q));
            }
            if let Some(twin) = self.safe_twin(&q.name) {
                // Whatever else a browser asks about the name would lead it past its twin.
                if !matches!(q.kind, 1 | 28) {
                    return Step::Answer(message::nothing(query, &q));
                }
                return self.known_twin(query, &q, twin).map_or(Step::Ask(q), Step::Answer);
            }
        }
        let answers = self.answers.lock().unwrap();
        if let Some((a, age)) = answers.find(&message::key(query, &q)) {
            let mut a = message::again(a, &q, query, age);
            if self.list_missing() {
                message::forget_soon(&mut a, &q);
            }
            return Step::Answer(a);
        }
        Step::Ask(q)
    }

    fn fetch(&self, query: &[u8], q: &Question) -> Option<Vec<u8>> {
        if self.goes_encrypted(&q.name) { self.ask_encrypted(query, q) } else { self.ask_network(query, q) }
    }

    /// The addresses of the safe twin under the name that was asked for, while they are still known.
    fn known_twin(&self, query: &[u8], q: &Question, twin: &str) -> Option<Vec<u8>> {
        let asked = message::rename(query, q, twin);
        let t = message::question(&asked)?;
        let ips = self.answers.lock().unwrap().find(&message::key(&asked, &t)).map(|(a, _)| message::addresses(a, &t))?;
        Some(message::alias(query, q, twin, &ips))
    }

    /// Asks for the addresses of the safe twin, and hands them out under the name that was asked for.
    fn ask_twin(&self, query: &[u8], q: &Question, twin: &str) -> Option<Vec<u8>> {
        let asked = message::rename(query, q, twin);
        let t = message::question(&asked)?;
        let a = self.fetch(&asked, &t)?;
        self.keep(&asked, &t, &a);
        let ips = message::addresses(&a, &t);
        self.remember(&q.name, ips.clone());
        Some(message::alias(query, q, twin, &ips))
    }

    /// Asks the network's name server, or the encrypted one, and waits for the answer.
    pub fn ask(&self, query: &[u8], q: &Question) -> Vec<u8> {
        let twin = self.safe_twin(&q.name);
        if let Some(twin) = twin.filter(|_| self.active()) {
            return self.ask_twin(query, q, twin).unwrap_or_else(|| {
                let _ = self.trouble.send(());
                message::failed(query, q)
            });
        }
        match self.fetch(query, q) {
            Some(mut a) => {
                self.remember(&q.name, message::addresses(&a, q));
                // It only came this far because of a pause, a VPN or a sign-in page.
                if twin.is_some() || self.verdict(&q.name).is_some() {
                    message::forget_soon(&mut a, q);
                } else {
                    self.keep(query, q, &a);
                    if self.list_missing() {
                        message::forget_soon(&mut a, q);
                    }
                }
                a
            }
            None => {
                let _ = self.trouble.send(());
                message::failed(query, q)
            }
        }
    }

    /// Behind a VPN or a sign-in page, answers are good for that moment only. Long ones may not fit every
    /// program that asks, so they are fetched each time.
    fn keep(&self, query: &[u8], q: &Question, answer: &[u8]) {
        if answer.len() > MAX_KEPT_SIZE || query.len() > MAX_KEPT_SIZE || self.place.read().unwrap().aside.is_some() {
            return;
        }
        if let Some(life) = message::lifetime(answer, q) {
            self.answers.lock().unwrap().keep(message::key(query, q), answer, life);
        }
    }

    /// Names of the home network only exist there, and the encrypted server's own name must be found first.
    /// On a sign-in page the network's own server is the only one that works.
    fn goes_encrypted(&self, name: &str) -> bool {
        let e = self.encrypted.read().unwrap();
        let Some(e) = &*e else { return false };
        let local = !name.contains('.') || [".local", ".lan", ".home", ".internal", ".localdomain", ".home.arpa", ".in-addr.arpa", ".ip6.arpa"].iter().any(|s| name.ends_with(s));
        let itself = secure_host(&e.url).is_some_and(|h| h.eq_ignore_ascii_case(name));
        !local && !itself && self.place.read().unwrap().aside.is_none()
    }

    /// Never falls back to an open lookup by itself, because the user chose that nobody can read along.
    fn ask_encrypted(&self, query: &[u8], q: &Question) -> Option<Vec<u8>> {
        // Nothing stays locked during the request, or a change of settings would wait for the internet.
        let e = self.encrypted.read().unwrap().clone()?;
        // The ID is zero on this path (RFC 8484), and put back afterwards.
        let mut m = query.to_vec();
        m[..2].fill(0);
        let mut a = e.client.post(&e.url, "application/dns-message", &m, MAX_ANSWER).ok()?;
        if !message::answers(&a, [0, 0], query, q) {
            return None;
        }
        a[..2].copy_from_slice(&query[..2]);
        Some(a)
    }

    fn ask_network(&self, query: &[u8], q: &Question) -> Option<Vec<u8>> {
        let servers: Vec<SocketAddr> = self.place.read().unwrap().servers.iter().take(3).copied().collect();
        let (server, a) = race(&servers, query, q)?;
        self.prefer(&servers, server);
        if message::is_cut_short(&a) { over_tcp(server, query, q).or(Some(a)) } else { Some(a) }
    }

    /// A first name server that was late three times in a row changes places with the one that answered.
    fn prefer(&self, asked: &[SocketAddr], answered: SocketAddr) {
        if asked.first() == Some(&answered) {
            return self.late.store(0, Ordering::Relaxed);
        }
        if self.late.fetch_add(1, Ordering::Relaxed) >= 2 {
            self.late.store(0, Ordering::Relaxed);
            let mut p = self.place.write().unwrap();
            if p.servers.first() == asked.first()
                && let Some(i) = p.servers.iter().position(|s| *s == answered)
            {
                p.servers.swap(0, i);
            }
        }
    }

    fn remember(&self, name: &str, ips: Vec<IpAddr>) {
        let mut s = self.sites.lock().unwrap();
        for ip in ips {
            if s.names.insert(ip, name.into()).is_none() {
                s.order.push_back(ip);
            }
            if s.order.len() > MAX_SITES
                && let Some(old) = s.order.pop_front()
            {
                s.names.remove(&old);
            }
        }
    }
}

/// Unpredictable, so an outsider cannot guess the ID or the port of a waiting lookup and forge its answer.
fn random() -> u64 {
    RandomState::new().build_hasher().finish()
}

/// A lookup on its way to one name server.
struct Asked {
    server: SocketAddr,
    socket: UdpSocket,
    id: [u8; 2],
}

impl Asked {
    fn new(server: SocketAddr, query: &[u8]) -> Option<Self> {
        let any: IpAddr = if server.is_ipv4() { Ipv4Addr::UNSPECIFIED.into() } else { Ipv6Addr::UNSPECIFIED.into() };
        let port = || 49_152 + (random() % 16_384) as u16;
        let socket = (0..4).find_map(|_| UdpSocket::bind((any, port())).ok()).or_else(|| UdpSocket::bind((any, 0)).ok())?;
        // A connected socket only takes messages from this one server.
        socket.connect(server).ok()?;
        socket.set_nonblocking(true).ok()?;
        let id = (random() as u16).to_be_bytes();
        let mut m = query.to_vec();
        m[..2].copy_from_slice(&id);
        socket.send(&m).ok()?;
        Some(Self { server, socket, id })
    }
}

/// Asks the first name server, and the next one too when an answer takes long. The first good answer counts.
fn race(servers: &[SocketAddr], query: &[u8], q: &Question) -> Option<(SocketAddr, Vec<u8>)> {
    let (mut left, mut open, mut no_help) = (servers.iter(), Vec::<Asked>::new(), None);
    let (mut next, mut b) = (left.next(), vec![0; 4096]);
    let (mut turn, mut end) = (Instant::now(), Instant::now());
    loop {
        let now = Instant::now();
        if let Some(server) = next.filter(|_| open.is_empty() || now >= turn) {
            open.extend(Asked::new(*server, query));
            (next, turn, end) = (left.next(), now + HEAD_START, now + PATIENCE);
            continue;
        }
        if open.is_empty() || now >= end {
            return no_help;
        }
        let until = if next.is_some() { turn } else { end };
        let ready = readable(open.iter().map(|a| &a.socket), until - now);
        // From the back, so removing one does not move those that are still to come.
        for i in (0..open.len()).rev().filter(|i| ready[*i]) {
            let Asked { server, socket, id } = &open[i];
            match socket.recv(&mut b) {
                Ok(n) if message::answers(&b[..n], *id, query, q) => {
                    let (server, mut a) = (*server, b[..n].to_vec());
                    a[..2].copy_from_slice(&query[..2]);
                    if !message::is_no_help(&a) {
                        return Some((server, a));
                    }
                    no_help.get_or_insert((server, a));
                    open.swap_remove(i);
                }
                // Something else that arrived there. The real answer may still come.
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                // Nothing listens there.
                Err(_) => drop(open.swap_remove(i)),
            }
        }
    }
}

fn over_tcp(server: SocketAddr, query: &[u8], q: &Question) -> Option<Vec<u8>> {
    let mut s = TcpStream::connect_timeout(&server, PATIENCE).ok()?;
    s.set_read_timeout(Some(PATIENCE)).ok()?;
    s.set_write_timeout(Some(PATIENCE)).ok()?;
    let mut m = (query.len() as u16).to_be_bytes().to_vec();
    m.extend(query);
    s.write_all(&m).ok()?;
    let mut size = [0; 2];
    s.read_exact(&mut size).ok()?;
    let mut a = vec![0; usize::from(u16::from_be_bytes(size))];
    s.read_exact(&mut a).ok()?;
    message::answers(&a, [query[0], query[1]], query, q).then_some(a)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lists::ALL;
    use crate::message::tests::ask;

    fn resolver() -> Resolver {
        Resolver::new(std::sync::mpsc::channel().0)
    }

    fn list_of(topic: Topic) -> Source {
        ALL.into_iter().find(|s| s.topic == topic).unwrap()
    }

    fn refused(r: &Resolver, name: &str) -> bool {
        match r.decide(&ask(1, name, 1)) {
            Step::Answer(a) => a[3] & 0xF == 3,
            _ => false,
        }
    }

    #[test]
    fn lists_pauses_and_a_vpn_decide_together() {
        let r = resolver();
        r.set_own(&["Mine.Example".into()], &["ok.listed.example".into()]);
        r.set_list(ALL[0], NameList::new(["listed.example"], []));
        assert!(refused(&r, "www.mine.example") && refused(&r, "listed.example"));
        assert!(!refused(&r, "ok.listed.example") && !refused(&r, "example.com"));
        assert_eq!(r.blocked_by("mine.example").unwrap(), "your own list");
        assert!(r.blocked_by("a.listed.example").unwrap().contains("HaGeZi"));
        assert_eq!(r.names_loaded(), 2);

        r.pause(Some((Instant::now() + Duration::from_secs(60), 5)));
        assert!(!refused(&r, "mine.example"));
        assert_eq!(r.paused_until(), Some(5));
        r.pause(Some((Instant::now(), 5)));
        assert!(refused(&r, "mine.example"), "a pause ends by itself");

        r.set_place(Place { servers: vec![], aside: Some("VPN".into()) });
        assert!(!refused(&r, "mine.example"));
    }

    #[test]
    fn exceptions_reach_a_list_that_is_already_loaded() {
        let r = resolver();
        r.set_list(ALL[0], NameList::new(["listed.example"], []));
        assert!(refused(&r, "listed.example"));
        r.set_own(&[], &["listed.example".into()]);
        assert!(!refused(&r, "listed.example"));
        r.set_list(ALL[0], NameList::new(["listed.example", "new.example"], []));
        assert!(!refused(&r, "listed.example") && refused(&r, "new.example"), "and one that arrives later");
    }

    #[test]
    fn answers_are_short_until_every_list_is_here() {
        use crate::message::tests::reply;
        let r = resolver();
        let query = ask(1, "good.example", 1);
        r.keep(&query, &message::question(&query).unwrap(), &reply(&query, &["192.0.2.7".parse().unwrap()]));
        let life = || match r.decide(&query) {
            Step::Answer(a) => message::lifetime(&a, &message::question(&query).unwrap()).unwrap(),
            _ => panic!("the answer is known"),
        };
        let long = life();
        assert!(long > 10);
        r.expect(&[ALL[0]]);
        assert!(r.list_missing() && life() <= 10);
        r.set_list(ALL[0], NameList::new(["bad.example"], []));
        r.expect(&[ALL[0]]);
        assert!(!r.list_missing() && life() > 10);
    }

    #[test]
    fn each_list_stands_for_itself() {
        let r = resolver();
        let (ads, adult) = (list_of(Topic::Ads), list_of(Topic::Adult));
        r.set_list(ALL[0], NameList::new(["scam.example"], []));
        r.set_list(ads, NameList::new(["ads.example", "count.example"], []));
        r.set_list(adult, NameList::new(["adult.example"], []));
        assert!(["scam.example", "x.ads.example", "adult.example"].iter().all(|n| refused(&r, n)));
        assert_eq!(r.lists(), [(Topic::Threats, 1), (Topic::Ads, 2), (Topic::Adult, 1)]);
        assert!(r.has_list(&ads) && !r.has_list(&ALL[1]));

        r.set_list(ALL[1], NameList::new(["other.example"], []));
        assert!(!refused(&r, "scam.example") && refused(&r, "other.example"), "another size takes the place of the first");
        r.keep_lists(&[ads]);
        assert!(refused(&r, "ads.example") && !refused(&r, "adult.example") && !refused(&r, "other.example"));
        assert_eq!(r.names_loaded(), 2);
    }

    #[test]
    fn what_was_refused_can_be_found_but_adult_sites_stay_private() {
        let r = resolver();
        r.set_list(list_of(Topic::Ads), NameList::new(["ads.example"], []));
        r.set_list(list_of(Topic::Adult), NameList::new(["adult.example"], []));
        r.set_own(&["mine.example".into()], &[]);
        for name in ["one.ads.example", "two.ads.example", "adult.example", "mine.example", "one.ads.example"] {
            assert!(refused(&r, name));
        }
        let sites = || r.refused().into_iter().map(|x| x.site).collect::<Vec<_>>();
        assert_eq!(sites(), ["one.ads.example", "two.ads.example"], "the newest first, and each once");
        r.set_own(&[], &["two.ads.example".into()]);
        assert_eq!(sites(), ["one.ads.example"], "an allowed site leaves the list");
        for i in 0..200 {
            refused(&r, &format!("n{i}.ads.example"));
        }
        assert_eq!((sites().len(), sites()[0].as_str()), (MAX_REFUSED, "n199.ads.example"));
        r.set_list(list_of(Topic::Adult), NameList::new(["both.ads.example"], []));
        assert!(refused(&r, "both.ads.example"));
        assert_eq!(sites()[0], "n199.ads.example", "a site on both lists stays private too");
        r.set_list(list_of(Topic::Adult), NameList::new(["n199.ads.example"], []));
        assert_eq!(sites()[0], "n198.ads.example", "also when the list came later");
        r.set_list(list_of(Topic::Social), NameList::new(["social.example"], []));
        r.set_list(list_of(Topic::Gambling), NameList::new(["bets.example", "bets.social.example"], []));
        assert!(["www.social.example", "bets.example", "bets.social.example"].iter().all(|n| refused(&r, n)));
        assert_eq!(sites()[0], "www.social.example", "gambling stays private like adult sites, and social media does not");
        r.forget_refused();
        assert!(sites().is_empty());
    }

    #[test]
    fn search_engines_have_safe_twins() {
        let r = resolver();
        let set = |safe_search, youtube, around| r.set_extras(&Config { safe_search, youtube, around, ..Default::default() });
        assert_eq!(r.safe_twin("www.google.com"), None, "off by default");
        assert!(!refused(&r, "html.duckduckgo.com") && !refused(&r, FIREFOX));

        set(true, YouTube::Open, false);
        for name in ["www.google.com", "www.google.de", "www.google.co.uk", "www.google.com.au", "www.google.cat"] {
            assert_eq!(r.safe_twin(name), Some("forcesafesearch.google.com"), "{name}");
        }
        for name in ["mail.google.com", "www.google.example", "www.google.com.example.com", "google.com", "www.googleapis.com", "www.youtube.com"] {
            assert_eq!(r.safe_twin(name), None, "{name}");
        }
        assert_eq!((r.safe_twin("www.bing.com"), r.safe_twin("duckduckgo.com")), (Some("strict.bing.com"), Some("safe.duckduckgo.com")));
        assert!(refused(&r, "html.duckduckgo.com") && !refused(&r, "duckduckgo.com"));

        set(false, YouTube::Strict, true);
        assert_eq!((r.safe_twin("m.youtube.com"), r.safe_twin("www.google.com")), (Some("restrict.youtube.com"), None));
        assert!(refused(&r, FIREFOX));
        set(false, YouTube::Moderate, false);
        assert_eq!(r.safe_twin("youtubei.googleapis.com"), Some("restrictmoderate.youtube.com"));

        // A browser also asks for other kinds of records, and would go past the twin with them.
        assert!(matches!(r.decide(&ask(1, "www.youtube.com", 65)), Step::Answer(a) if a[3] & 0xF == 0 && a[7] == 0));
        assert!(matches!(r.decide(&ask(1, "www.youtube.com", 28)), Step::Ask(_)));
        r.set_own(&[], &["youtube.com".into()]);
        assert_eq!(r.safe_twin("www.youtube.com"), None, "the person's exception wins");
    }

    #[test]
    fn the_chosen_name_server_is_no_way_around() {
        let r = resolver();
        r.set_list(list_of(Topic::Around), NameList::new(["dns.quad9.net", "dns.other.example"], []));
        assert!(refused(&r, "dns.quad9.net"));
        r.set_name_server("https://dns.quad9.net/dns-query").unwrap();
        assert!(!refused(&r, "dns.quad9.net") && refused(&r, "dns.other.example"));
    }

    #[test]
    fn local_names_never_leave_the_network() {
        let r = resolver();
        assert!(!r.goes_encrypted("example.com"), "off by default");
        r.set_name_server("https://dns.quad9.net/dns-query").unwrap();
        assert!(r.goes_encrypted("example.com"));
        for name in ["router", "nas.local", "printer.lan", "1.1.168.192.in-addr.arpa", "dns.quad9.net"] {
            assert!(!r.goes_encrypted(name), "{name}");
        }
        r.set_name_server("https://DNS.Quad9.net/dns-query").unwrap();
        assert!(!r.goes_encrypted("dns.quad9.net"), "or finding the server would need the server");
        r.set_place(Place { servers: vec![], aside: Some("sign-in page".into()) });
        assert!(!r.goes_encrypted("example.com"));
    }

    #[test]
    fn answers_are_kept_for_their_time_and_their_network() {
        use crate::message::tests::reply;
        let r = resolver();
        let (first, again) = (ask(1, "good.example", 1), ask(2, "GOOD.example", 1));
        let keep = |name: &str| {
            let query = ask(1, name, 1);
            r.keep(&query, &message::question(&query).unwrap(), &reply(&query, &["192.0.2.7".parse().unwrap()]));
        };
        let known = |query: &[u8]| matches!(r.decide(query), Step::Answer(a) if a[..2] == query[..2] && a[3] & 0xF == 0);
        assert!(!known(&first));
        keep("good.example");
        assert!(known(&first) && known(&again));
        assert!(!known(&ask(1, "good.example", 28)), "another kind of address is another question");

        r.set_own(&["good.example".into()], &[]);
        assert!(refused(&r, "good.example"), "a new rule counts at once");
        r.set_own(&[], &[]);
        r.set_place(Place { servers: vec!["192.0.2.53:53".parse().unwrap()], aside: None });
        assert!(!known(&first), "another network, another answer");

        r.set_place(Place { servers: vec![], aside: Some("VPN".into()) });
        keep("good.example");
        assert!(!known(&first), "nothing is kept behind a VPN");
        r.set_place(Place::default());
        for i in 0..MAX_KEPT + 100 {
            keep(&format!("site{i}.example"));
        }
        let kept = r.answers.lock().unwrap();
        assert_eq!((kept.all.len(), kept.order.len()), (MAX_KEPT, MAX_KEPT));
    }

    #[test]
    fn a_slow_name_server_goes_to_the_back() {
        let r = resolver();
        let (a, b): (SocketAddr, SocketAddr) = ("192.0.2.1:53".parse().unwrap(), "192.0.2.2:53".parse().unwrap());
        let first = || r.place.read().unwrap().servers[0];
        r.set_place(Place { servers: vec![a, b], aside: None });
        for answered in [b, b, a, b, b] {
            r.prefer(&[a, b], answered);
        }
        assert_eq!(first(), a, "never three times in a row");
        r.prefer(&[a, b], b);
        assert_eq!(first(), b);
    }

    #[test]
    fn site_names_stay_few() {
        let r = resolver();
        for i in 0..5000u32 {
            r.remember("a.example", vec![Ipv4Addr::from_bits(0x0A00_0000 + i).into()]);
        }
        assert_eq!(r.sites.lock().unwrap().names.len(), MAX_SITES);
        assert_eq!(r.sites(&[Ipv4Addr::from_bits(0x0A00_0000 + 4999).into()])[0].1, "a.example");
        assert!(r.sites(&[Ipv4Addr::from_bits(0x0A00_0000).into()]).is_empty());
    }
}
