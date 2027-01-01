// SPDX-License-Identifier: GPL-3.0-only
//! Website lists. Each name is kept as an 8-byte number, so a million names take 8 MB.

use serde::{Deserialize, Serialize};
use std::hash::{BuildHasher, RandomState};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// How much of the public list of malware and scam sites to use.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ListSize {
    #[default]
    Off,
    Mini,
    Medium,
    Full,
}

/// How much of the public list of ad servers and trackers to use.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AdsLevel {
    #[default]
    Off,
    Light,
    Normal,
    Strong,
}

/// What YouTube may show.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum YouTube {
    #[default]
    Open,
    Moderate,
    Strict,
}

/// What a public list is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Topic {
    Threats,
    Ads,
    Adult,
    Gambling,
    Social,
    /// Search engines that cannot leave adult results out.
    Search,
    /// Encrypted name servers, with which a program goes around every list.
    Around,
}

impl Topic {
    pub fn name(self) -> &'static str {
        match self {
            Self::Threats => "scam and malware sites",
            Self::Ads => "ads and trackers",
            Self::Adult => "adult sites",
            Self::Gambling => "gambling sites",
            Self::Social => "social media",
            Self::Search => "search engines without safe search",
            Self::Around => "ways around blocking",
        }
    }

    /// What somebody tried to open there is nobody's business, so it is never written down or shown.
    pub fn is_private(self) -> bool {
        matches!(self, Self::Adult | Self::Gambling)
    }
}

/// Names that browsers contact by themselves without encryption: to see whether the network works, whether a
/// certificate is still good, what time it is, and for their own updates. Kaspersky's programs add a script of
/// theirs to each page. Nobody opened such a page, so nobody has to hear that it was stopped.
pub fn asked_by_itself(name: &str) -> bool {
    const PARENTS: [&str; 26] = [
        "detectportal.firefox.com", "gstatic.com", "gvt1.com", "clients2.google.com", "edge-http.microsoft.com", "msftconnecttest.com", "msftncsi.com", "delivery.mp.microsoft.com", "windowsupdate.com",
        "redirector.brave.com", "go-updater.brave.com", "msocsp.com", "oneocsp.microsoft.com", "lencr.org", "pki.goog", "digicert.com", "globalsign.com", "sectigo.com", "usertrust.com", "comodoca.com",
        "amazontrust.com", "entrust.net", "identrust.com", "ss2.us", "edge.microsoft.com", "kaspersky-labs.com",
    ];
    let name = normalize(name);
    ["ocsp", "crl"].iter().any(|p| name.starts_with(p)) || domains(&name).any(|d| PARENTS.contains(&d))
}

/// A name that a public list refused a moment ago.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Refused {
    pub site: String,
    pub topic: Topic,
    pub at: i64,
}

/// Names on the lists, and the user's own exceptions.
#[derive(Default)]
pub struct NameList {
    /// A key drawn at each load, so nobody can craft a name that collides with a good one.
    key: RandomState,
    block: Vec<u64>,
    allow: Vec<u64>,
}

impl NameList {
    pub fn new<'a>(block: impl IntoIterator<Item = &'a str>, allow: impl IntoIterator<Item = &'a str>) -> Self {
        let mut list = Self::default();
        list.block = list.hashes(block);
        list.allow = list.hashes(allow);
        list
    }

    /// Reads a list line by line, so a long one never sits in memory as text.
    /// Also returns how many lines were neither a name nor a comment.
    pub fn read(mut from: impl std::io::BufRead) -> std::io::Result<(Self, usize)> {
        let (mut list, mut bad, mut line) = (Self::default(), 0, Vec::new());
        while from.read_until(b'\n', &mut line)? > 0 {
            let text = String::from_utf8_lossy(&line);
            match parse_names(&text).next() {
                Some(name) => list.block.push(list.hash(&normalize(name))),
                None if text.trim().is_empty() || text.trim_start().starts_with(['#', '!']) => {}
                None => bad += 1,
            }
            line.clear();
        }
        list.block.sort_unstable();
        list.block.dedup();
        list.block.shrink_to_fit();
        Ok((list, bad))
    }

    fn hash(&self, name: &str) -> u64 {
        self.key.hash_one(name)
    }

    fn hashes<'a>(&self, names: impl IntoIterator<Item = &'a str>) -> Vec<u64> {
        let mut v: Vec<u64> = names.into_iter().map(|n| self.hash(&normalize(n))).collect();
        v.sort_unstable();
        v.dedup();
        v.shrink_to_fit();
        v
    }

    pub fn len(&self) -> usize {
        self.block.len()
    }

    pub fn is_empty(&self) -> bool {
        self.block.is_empty()
    }

    pub fn set_allow<'a>(&mut self, allow: impl IntoIterator<Item = &'a str>) {
        self.allow = self.hashes(allow);
    }

    /// Checks the name and each parent domain. The user's allow list always wins.
    pub fn is_blocked(&self, name: &str) -> bool {
        let name = normalize(name);
        let mut blocked = false;
        for domain in domains(&name) {
            let h = self.hash(domain);
            if self.allow.binary_search(&h).is_ok() {
                return false;
            }
            blocked |= self.block.binary_search(&h).is_ok();
        }
        blocked
    }

    /// True when the user allows this name or one of its parent domains.
    pub fn is_allowed(&self, name: &str) -> bool {
        domains(&normalize(name)).any(|d| self.allow.binary_search(&self.hash(d)).is_ok())
    }
}

/// The name itself and each parent domain that still has a dot.
fn domains(name: &str) -> impl Iterator<Item = &str> {
    std::iter::successors(Some(name), |n| n.split_once('.').map(|x| x.1).filter(|parent| parent.contains('.')))
}

/// Every IPv4 address on the internet, as ranges from the first to the last one. Home networks, this PC,
/// sign-in networks behind a provider (100.64.0.0/10) and group addresses are left out.
pub const PUBLIC: [(Ipv4Addr, Ipv4Addr); 7] = [
    (Ipv4Addr::new(1, 0, 0, 0), Ipv4Addr::new(9, 255, 255, 255)),
    (Ipv4Addr::new(11, 0, 0, 0), Ipv4Addr::new(100, 63, 255, 255)),
    (Ipv4Addr::new(100, 128, 0, 0), Ipv4Addr::new(126, 255, 255, 255)),
    (Ipv4Addr::new(128, 0, 0, 0), Ipv4Addr::new(169, 253, 255, 255)),
    (Ipv4Addr::new(169, 255, 0, 0), Ipv4Addr::new(172, 15, 255, 255)),
    (Ipv4Addr::new(172, 32, 0, 0), Ipv4Addr::new(192, 167, 255, 255)),
    (Ipv4Addr::new(192, 169, 0, 0), Ipv4Addr::new(223, 255, 255, 255)),
];

/// Every IPv6 address on the internet, and the IPv4 ones that a phone network reaches through IPv6.
const PUBLIC6: [(Ipv6Addr, Ipv6Addr); 2] = [
    (Ipv6Addr::new(0x64, 0xff9b, 0, 0, 0, 0, 0, 0), Ipv6Addr::new(0x64, 0xff9b, 0, 0, 0, 0, 0xffff, 0xffff)),
    (Ipv6Addr::new(0x2000, 0, 0, 0, 0, 0, 0, 0), Ipv6Addr::new(0x3fff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff)),
];

/// A network that this PC is part of: its first address, and how many bits all addresses in it share.
pub type Near = (IpAddr, u8);

/// A first and a last address, as numbers.
type Span = (u128, u128);

/// The same with real addresses, in order.
type Ranges<A> = Vec<(A, A)>;

/// Whether a network is small enough to be one at home: up to 4096 IPv4 addresses, or one IPv6 network. Each
/// network tells its own size, and one that claims to be huge must not make half of the internet look near.
pub fn near_ok(n: &Near) -> bool {
    match n.0 {
        IpAddr::V4(_) => (20..32).contains(&n.1),
        IpAddr::V6(_) => (64..128).contains(&n.1),
    }
}

/// The networks around these addresses whose devices look like the internet, because their addresses are
/// public. A usual home network has none.
pub fn near_networks(addresses: impl IntoIterator<Item = (IpAddr, u8)>) -> Vec<Near> {
    let mut all: Vec<Near> = addresses
        .into_iter()
        .filter(|n| near_ok(n) && is_public(&n.0))
        .map(|n| {
            let first = span(&n).0;
            (if n.0.is_ipv4() { Ipv4Addr::from_bits(first as u32).into() } else { Ipv6Addr::from_bits(first).into() }, n.1)
        })
        .collect();
    all.sort_unstable();
    all.dedup();
    all.truncate(16);
    all
}

/// Whether this address belongs to the internet, and not to a home network or to this PC.
pub fn is_public(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => PUBLIC.iter().any(|(from, to)| (from..=to).contains(&a)),
        IpAddr::V6(a) => PUBLIC6.iter().any(|(from, to)| (from..=to).contains(&a)),
    }
}

fn span(n: &Near) -> Span {
    let (ip, size) = match n.0 {
        IpAddr::V4(a) => (a.to_bits().into(), 32),
        IpAddr::V6(a) => (a.to_bits(), 128),
    };
    // `near_ok` keeps this at 64 bits or fewer.
    let rest = (1 << (size - n.1)) - 1;
    (ip & !rest, ip | rest)
}

/// What is left of `all` without `holes`.
fn without(all: Vec<Span>, holes: &[Span]) -> Vec<Span> {
    holes.iter().fold(all, |left, &(from, to)| {
        left.into_iter()
            .flat_map(|(a, b)| {
                if to < a || b < from {
                    return [Some((a, b)), None];
                }
                [(a < from).then(|| (a, from - 1)), (to < b).then(|| (to + 1, b))]
            })
            .flatten()
            .collect()
    })
}

/// Every public IPv4 and IPv6 address except the ones near this PC and the ones of some websites, as ranges from
/// the first to the last one.
pub fn internet(near: &[Near], sites: &[IpAddr]) -> (Ranges<Ipv4Addr>, Ranges<Ipv6Addr>) {
    let single = |ip: &IpAddr| match ip {
        IpAddr::V4(a) => (a.to_bits().into(), a.to_bits().into()),
        IpAddr::V6(a) => (a.to_bits(), a.to_bits()),
    };
    let holes = |v4: bool| {
        let networks = near.iter().filter(|n| n.0.is_ipv4() == v4 && near_ok(n)).map(span);
        networks.chain(sites.iter().filter(|a| a.is_ipv4() == v4).map(single)).collect::<Vec<_>>()
    };
    let four = without(PUBLIC.iter().map(|(a, b)| (a.to_bits().into(), b.to_bits().into())).collect(), &holes(true));
    let six = without(PUBLIC6.iter().map(|(a, b)| (a.to_bits(), b.to_bits())).collect(), &holes(false));
    (
        four.into_iter().map(|(a, b)| (Ipv4Addr::from_bits(a as u32), Ipv4Addr::from_bits(b as u32))).collect(),
        six.into_iter().map(|(a, b)| (Ipv6Addr::from_bits(a), Ipv6Addr::from_bits(b))).collect(),
    )
}

pub fn normalize(name: &str) -> String {
    name.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// A name that can be looked up: labels of 1 to 63 letters, digits, `-` or `_`, with at least one dot.
/// The website name in what somebody typed or pasted, such as `https://example.com/page`.
pub fn site_name(text: &str) -> Option<String> {
    let t = text.trim();
    let name = normalize(t.split_once("://").map_or(t, |x| x.1).split(['/', ':', '?', '#']).next().unwrap_or_default());
    valid_name(&name).then_some(name)
}

/// Whether one of these websites is `name`, or stands above it as example.com does for www.example.com.
pub fn covers(sites: &[String], name: &str) -> bool {
    sites.iter().any(|s| name.strip_suffix(s.as_str()).is_some_and(|rest| rest.is_empty() || rest.ends_with('.')))
}

pub fn valid_name(name: &str) -> bool {
    let n = name.trim_end_matches('.');
    n.len() <= 253
        && n.contains('.')
        && n.split('.').all(|l| {
            (1..=63).contains(&l.len())
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
        && n.parse::<Ipv4Addr>().is_err()
}

/// Reads plain, hosts-file and `*.name` lists. Anything else on a line is skipped.
pub fn parse_names(text: &str) -> impl Iterator<Item = &str> {
    text.lines().filter_map(|line| {
        let line = line.split(['#', '!']).next().unwrap_or("").trim();
        let mut words = line.split_whitespace();
        let first = words.next()?;
        let name = match words.next() {
            Some(second) if first.parse::<std::net::IpAddr>().is_ok() => second,
            Some(_) => return None,
            None => first,
        };
        let name = name.strip_prefix("*.").unwrap_or(name);
        valid_name(name).then_some(name)
    })
}

/// An IPv4 range such as `203.0.113.0/24`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Range {
    pub base: Ipv4Addr,
    pub prefix: u8,
}

impl Range {
    pub fn mask(self) -> u32 {
        if self.prefix == 0 { 0 } else { u32::MAX << (32 - self.prefix) }
    }

    pub fn contains(self, ip: Ipv4Addr) -> bool {
        ip.to_bits() & self.mask() == self.base.to_bits() & self.mask()
    }
}

impl std::fmt::Display for Range {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.base, self.prefix)
    }
}

impl std::str::FromStr for Range {
    type Err = &'static str;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        const BAD: &str = "Write an address such as 203.0.113.7 or a range such as 203.0.113.0/24.";
        let (ip, prefix) = s.trim().split_once('/').unwrap_or((s.trim(), "32"));
        let base: Ipv4Addr = ip.parse().map_err(|_| BAD)?;
        let prefix: u8 = prefix.parse().map_err(|_| BAD)?;
        // A wider range than /8 would cut off a large part of the internet by mistake.
        if !(8..=32).contains(&prefix) {
            return Err("A range must be between /8 and /32.");
        }
        let r = Self { base, prefix };
        Ok(Self { base: Ipv4Addr::from_bits(base.to_bits() & r.mask()), prefix })
    }
}

/// Reads Spamhaus DROP, both the old text form and the JSON-lines form.
pub fn parse_ranges(text: &str) -> Vec<Range> {
    let mut out: Vec<Range> = text
        .lines()
        .filter_map(|line| {
            let line = line.trim();
            let cidr = match line.find("\"cidr\":\"") {
                Some(at) => line[at + 8..].split('"').next()?,
                None => line.split([';', '#', ' ']).next()?,
            };
            cidr.parse().ok()
        })
        .collect();
    out.sort_unstable();
    out.dedup();
    out
}

/// A new version is refused when it is empty, or its size changed too much to be true.
pub fn accept_update(old: usize, new: usize) -> Result<(), &'static str> {
    match (old, new) {
        (_, 0) => Err("The new list is empty, so the old one stays in use."),
        (0, _) => Ok(()),
        (o, n) if n < o / 2 => Err("The new list is less than half the size of the last one, so the old one stays in use."),
        (o, n) if n > o.saturating_mul(2) => {
            Err("The new list is more than twice the size of the last one, so the old one stays in use.")
        }
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_list_reads_line_by_line() {
        let (l, bad) = NameList::read(&b"# title\r\nbad.example\r\n\n*.worse.example\nbad.example\n<html>\n\xff\xfe\n"[..]).unwrap();
        assert_eq!((l.len(), bad), (2, 2));
        assert!(l.is_blocked("x.worse.example") && l.is_blocked("bad.example"));
    }

    #[test]
    fn parents_block_children_and_allow_always_wins() {
        let l = NameList::new(["bad.example", "ads.shop.test"], ["good.bad.example"]);
        assert!(l.is_blocked("bad.example"));
        assert!(l.is_blocked("x.y.BAD.example."));
        assert!(!l.is_blocked("good.bad.example"));
        assert!(!l.is_blocked("deep.good.bad.example"));
        assert!(!l.is_blocked("notbad.example"));
        assert!(!l.is_blocked("shop.test"));
        assert!(!l.is_blocked("example"));
        assert!(!l.is_blocked(""));
    }

    #[test]
    fn an_exception_counts_for_everything_below_it() {
        let l = NameList::new([], ["google.com"]);
        assert!(l.is_allowed("www.google.com") && l.is_allowed("GOOGLE.com."));
        assert!(!l.is_allowed("notgoogle.com") && !l.is_allowed("com") && !l.is_allowed(""));
    }

    #[test]
    fn the_home_network_is_not_public() {
        let public = |a: &str| {
            let a: Ipv4Addr = a.parse().unwrap();
            PUBLIC.iter().any(|(from, to)| (*from..=*to).contains(&a))
        };
        for a in ["1.1.1.1", "8.8.8.8", "93.184.216.34", "100.63.255.255", "100.128.0.0", "172.15.0.1", "172.32.0.1", "192.167.1.1", "192.169.1.1", "223.255.255.255"] {
            assert!(public(a), "{a}");
        }
        for a in ["0.0.0.0", "10.0.0.1", "100.64.0.1", "127.0.0.1", "169.254.1.1", "172.16.0.1", "172.31.255.255", "192.168.1.1", "224.0.0.251", "255.255.255.255"] {
            assert!(!public(a), "{a}");
        }
        assert!(PUBLIC.windows(2).all(|w| w[0].1 < w[1].0), "in order, and none overlaps the next");
        assert!(PUBLIC6.windows(2).all(|w| w[0].1 < w[1].0));
    }

    #[test]
    fn devices_near_this_pc_are_not_the_internet() {
        let n = |a: &str, p| (a.parse::<IpAddr>().unwrap(), p);
        let near = near_networks([n("192.168.1.20", 24), n("203.0.113.76", 24), n("203.0.113.77", 24), n("fe80::1", 64), n("2001:db8:1:2::77", 64), n("2001:db8:1:2::77", 128), n("198.51.100.7", 8)]);
        assert_eq!(near, [n("203.0.113.0", 24), n("2001:db8:1:2::", 64)], "only public ones, each once, and none that claims to be huge");

        let (four, six) = internet(&near, &[]);
        let public = |a: &str| match a.parse().unwrap() {
            IpAddr::V4(a) => four.iter().any(|(from, to)| (*from..=*to).contains(&a)),
            IpAddr::V6(a) => six.iter().any(|(from, to)| (*from..=*to).contains(&a)),
        };
        for a in ["203.0.113.0", "203.0.113.1", "203.0.113.255", "192.168.1.1", "2001:db8:1:2::", "2001:db8:1:2:ffff:ffff:ffff:ffff", "fe80::1", "fd00::1"] {
            assert!(!public(a), "{a}");
        }
        for a in ["203.0.112.255", "203.0.114.0", "1.0.0.0", "223.255.255.255", "2001:db8:1:1:ffff:ffff:ffff:ffff", "2001:db8:1:3::", "2000::", "3fff:ffff::1", "64:ff9b::102:304"] {
            assert!(public(a), "{a}");
        }
    }

    #[test]
    fn a_network_at_the_edge_leaves_whole_ranges() {
        let near = |a: &str, p| vec![(a.parse::<IpAddr>().unwrap(), p)];
        assert_eq!(internet(&[], &[]).0, PUBLIC);
        assert_eq!(internet(&[], &[]).1, PUBLIC6);
        let first = internet(&near("1.0.0.0", 24), &[]).0;
        assert_eq!((first.len(), first[0].0), (PUBLIC.len(), Ipv4Addr::new(1, 0, 1, 0)));
        let last = internet(&near("223.255.240.0", 20), &[]).0;
        assert_eq!((last.len(), last[6].1), (PUBLIC.len(), Ipv4Addr::new(223, 255, 239, 255)));
        assert_eq!(internet(&near("10.0.0.0", 24), &[]).0, PUBLIC, "a network that is no part of the internet changes nothing");
        assert_eq!(internet(&near("203.0.113.0", 4), &[]).0, PUBLIC, "neither does one that is too large");
        assert_eq!(without(vec![(5, 9)], &[(0, 20)]), [], "nothing is left");
    }

    #[test]
    fn a_website_that_may_open_is_one_address_and_no_more() {
        let ip = |a: &str| a.parse::<IpAddr>().unwrap();
        let (four, six) = internet(&[(ip("203.0.113.0"), 24)], &[ip("198.51.100.7"), ip("198.51.100.8"), ip("203.0.113.9"), ip("2001:db8::5"), ip("127.0.0.1")]);
        let open = |a: &str| !match ip(a) {
            IpAddr::V4(a) => four.iter().any(|(from, to)| (*from..=*to).contains(&a)),
            IpAddr::V6(a) => six.iter().any(|(from, to)| (*from..=*to).contains(&a)),
        };
        assert!(["198.51.100.7", "198.51.100.8", "203.0.113.9", "203.0.113.200", "2001:db8::5"].into_iter().all(open));
        assert!(!["198.51.100.6", "198.51.100.9", "203.0.114.1", "2001:db8::4", "2001:db8::6"].into_iter().any(open));
        assert!(four.windows(2).all(|w| w[0].1 < w[1].0), "still in order");
        assert!(is_public(&ip("198.51.100.7")) && is_public(&ip("2001:db8::5")));
        assert!(!is_public(&ip("192.168.1.1")) && !is_public(&ip("::1")) && !is_public(&ip("0.0.0.0")));
    }

    #[test]
    fn a_website_is_found_in_what_was_pasted() {
        for t in ["Old.Example", "http://old.example/page?x=1", "old.example.", " old.example:80 ", "old.example?x"] {
            assert_eq!(site_name(t).as_deref(), Some("old.example"), "{t}");
        }
        for t in ["", "http://", "two words.example", "-"] {
            assert_eq!(site_name(t), None, "{t}");
        }
        let sites = ["old.example".to_string()];
        assert!(covers(&sites, "old.example") && covers(&sites, "www.old.example"));
        assert!(!covers(&sites, "bold.example") && !covers(&sites, "example") && !covers(&[], "old.example"));
    }

    #[test]
    fn what_browsers_do_by_themselves_is_no_page() {
        for name in ["detectportal.firefox.com", "www.gstatic.com", "r10.o.lencr.org", "OCSP.digicert.com.", "ocsp2.globalsign.com", "crl3.example", "edgedl.me.gvt1.com", "www.msftconnecttest.com", "edge.microsoft.com", "gc.kis.v2.scr.kaspersky-labs.com"] {
            assert!(asked_by_itself(name), "{name}");
        }
        for name in ["example.com", "gstatic.com.example", "notdigicert.com", "www.google.com", "firefox.com", ""] {
            assert!(!asked_by_itself(name), "{name}");
        }
    }

    #[test]
    fn list_formats() {
        let text = "# title\n0.0.0.0 one.test\n127.0.0.1\ttwo.test # why\n*.three.test\nfour.test\nbad name here\n-x.test\n1.2.3.4\n! note\nnodot\n";
        assert_eq!(parse_names(text).collect::<Vec<_>>(), ["one.test", "two.test", "three.test", "four.test"]);
    }

    #[test]
    fn ranges() {
        let text = "; Spamhaus\n1.10.16.0/20 ; SBL1\n{\"cidr\":\"2.56.192.0/22\",\"sblid\":\"S\"}\n1.10.16.0/20 ; again\njunk\n0.0.0.0/0 ; no\n";
        let r = parse_ranges(text);
        assert_eq!(r.len(), 2);
        assert!(r[0].contains("1.10.31.255".parse().unwrap()) && !r[0].contains("1.10.32.0".parse().unwrap()));
        assert_eq!("10.1.2.3/8".parse::<Range>().unwrap().to_string(), "10.0.0.0/8");
        assert!("0.0.0.0/0".parse::<Range>().is_err());
    }

    #[test]
    fn broken_updates_are_refused() {
        assert!(accept_update(1000, 0).is_err());
        assert!(accept_update(1000, 499).is_err());
        assert!(accept_update(1000, 2001).is_err());
        assert!(accept_update(1000, 900).is_ok());
        assert!(accept_update(0, 877_274).is_ok());
    }

    #[test]
    fn a_large_list_stays_small_and_quick() {
        let names: Vec<String> = (0..877_274).map(|i| format!("host{i}.example{}.test", i % 977)).collect();
        let list = NameList::new(names.iter().map(String::as_str), []);
        assert_eq!(list.len() * 8, 877_274 * 8);
        let start = std::time::Instant::now();
        let hits = (0..100_000).filter(|i| list.is_blocked(&format!("www.host{i}.example{}.test", i % 977))).count();
        assert_eq!(hits, 100_000);
        // Generous, because this also runs unoptimised. The target is a small part of the 0.5 ms lookup budget.
        assert!(start.elapsed().as_micros() / 100_000 < 100);
    }
}
