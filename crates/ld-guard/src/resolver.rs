// SPDX-License-Identifier: GPL-3.0-only
//! Decides about each lookup: refuse it, or pass it on and hand back the answer.

use crate::message::{self, Question};
use ld_core::blocklist::{ListSize, NameList, normalize};
use ld_ipc::guard::{HEALTH_NAME, secure_host};
use ld_win::http::Client;
use std::collections::{HashMap, VecDeque};
use std::hash::{BuildHasher, Hasher, RandomState};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, UdpSocket};
use std::sync::mpsc::Sender;
use std::sync::{Mutex, RwLock};
use std::time::{Duration, Instant};

/// One name server gets this long before the next one is asked.
const PATIENCE: Duration = Duration::from_millis(1500);
const MAX_ANSWER: usize = 65_535;
const MAX_SITES: usize = 2048;

/// The network the PC is on now.
#[derive(Default)]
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

pub struct Resolver {
    own: RwLock<NameList>,
    public: RwLock<(NameList, ListSize)>,
    place: RwLock<Place>,
    encrypted: RwLock<Option<Encrypted>>,
    paused: Mutex<Option<(Instant, i64)>>,
    sites: Mutex<Sites>,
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
            encrypted: RwLock::default(),
            paused: Mutex::default(),
            sites: Mutex::default(),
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
            *e = if url.is_empty() { None } else { Some(Encrypted { client: Client::new(3)?, url: url.into() }) };
        }
        Ok(())
    }

    pub fn set_place(&self, p: Place) {
        *self.place.write().unwrap() = p;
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
                }
                a
            }
            None => {
                let _ = self.trouble.send(());
                message::failed(query, q)
            }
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
        let e = self.encrypted.read().unwrap();
        let e = e.as_ref()?;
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
        servers.into_iter().find_map(|s| {
            let a = over_udp(s, query, q)?;
            if message::is_cut_short(&a) { over_tcp(s, query, q).or(Some(a)) } else { Some(a) }
        })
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

fn over_udp(server: SocketAddr, query: &[u8], q: &Question) -> Option<Vec<u8>> {
    let any: IpAddr = if server.is_ipv4() { Ipv4Addr::UNSPECIFIED.into() } else { Ipv6Addr::UNSPECIFIED.into() };
    let port = || 49_152 + (random() % 16_384) as u16;
    let s = (0..4).find_map(|_| UdpSocket::bind((any, port())).ok()).or_else(|| UdpSocket::bind((any, 0)).ok())?;
    // A connected socket only takes messages from this one server.
    s.connect(server).ok()?;
    let id = (random() as u16).to_be_bytes();
    let mut m = query.to_vec();
    m[..2].copy_from_slice(&id);
    s.send(&m).ok()?;
    let (end, mut b) = (Instant::now() + PATIENCE, vec![0; 4096]);
    loop {
        s.set_read_timeout(Some(end.checked_duration_since(Instant::now()).filter(|d| !d.is_zero())?)).ok()?;
        let n = s.recv(&mut b).ok()?;
        if message::answers(&b[..n], id, query, q) {
            b.truncate(n);
            b[..2].copy_from_slice(&query[..2]);
            return Some(b);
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
