// SPDX-License-Identifier: GPL-3.0-only
//! Decides about each lookup: refuse it, or pass it on and hand back the answer.

use crate::message::{self, Question};
use ld_core::blocklist::{ListSize, NameList, normalize};
use ld_ipc::guard::{HEALTH_NAME, secure_host};
use ld_win::http::Client;
use ld_win::net::readable;
use std::collections::{HashMap, VecDeque};
use std::hash::{BuildHasher, Hasher, RandomState};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicU8, Ordering};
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
    public: RwLock<(NameList, ListSize)>,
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
            public: RwLock::default(),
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
        *self.own.write().unwrap() = NameList::new(block.iter().map(String::as_str), allow.iter().map(String::as_str));
        self.public.write().unwrap().0.set_allow(allow.iter().map(String::as_str));
    }

    pub fn set_public(&self, mut list: NameList, size: ListSize, allow: &[String]) {
        list.set_allow(allow.iter().map(String::as_str));
        *self.public.write().unwrap() = (list, size);
    }

    pub fn public_size(&self) -> ListSize {
        self.public.read().unwrap().1
    }

    pub fn names_loaded(&self) -> usize {
        self.own.read().unwrap().len() + self.public.read().unwrap().0.len()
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

    /// The list that has this name on it. Pauses do not matter here.
    pub fn blocked_by(&self, name: &str) -> Option<String> {
        if self.own.read().unwrap().is_blocked(name) {
            return Some("your own list".into());
        }
        let p = self.public.read().unwrap();
        p.0.is_blocked(name).then(|| format!("HaGeZi Threat Intelligence Feeds ({:?})", p.1))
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
        if self.paused_until().is_none() && self.place.read().unwrap().aside.is_none() && self.blocked_by(&q.name).is_some() {
            return Step::Answer(message::refuse(query, &q));
        }
        let answers = self.answers.lock().unwrap();
        if let Some((a, age)) = answers.find(&message::key(query, &q)) {
            return Step::Answer(message::again(a, &q, query, age));
        }
        Step::Ask(q)
    }

    /// Asks the network's name server, or the encrypted one, and waits for the answer.
    pub fn ask(&self, query: &[u8], q: &Question) -> Vec<u8> {
        let answer = if self.goes_encrypted(&q.name) { self.ask_encrypted(query, q) } else { self.ask_network(query, q) };
        match answer {
            Some(mut a) => {
                self.remember(&q.name, message::addresses(&a, q));
                // It only came this far because of a pause, a VPN or a sign-in page.
                if self.blocked_by(&q.name).is_some() {
                    message::forget_soon(&mut a, q);
                } else {
                    self.keep(query, q, &a);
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
        !local && secure_host(&e.url) != Some(name) && self.place.read().unwrap().aside.is_none()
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
    use crate::message::tests::ask;

    fn resolver() -> Resolver {
        Resolver::new(std::sync::mpsc::channel().0)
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
        r.set_public(NameList::new(["listed.example"], []), ListSize::Mini, &["ok.listed.example".into()]);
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
        r.set_public(NameList::new(["listed.example"], []), ListSize::Mini, &[]);
        assert!(refused(&r, "listed.example"));
        r.set_own(&[], &["listed.example".into()]);
        assert!(!refused(&r, "listed.example"));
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
