// SPDX-License-Identifier: GPL-3.0-only
//! Website lists. Each name is kept as an 8-byte number, so a million names take 8 MB.

use serde::{Deserialize, Serialize};
use std::hash::{BuildHasher, RandomState};
use std::net::Ipv4Addr;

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
        let mut rest = name.as_str();
        let mut blocked = false;
        loop {
            let h = self.hash(rest);
            if self.allow.binary_search(&h).is_ok() {
                return false;
            }
            blocked |= self.block.binary_search(&h).is_ok();
            match rest.split_once('.') {
                Some((_, parent)) if parent.contains('.') => rest = parent,
                _ => return blocked,
            }
        }
    }
}

pub fn normalize(name: &str) -> String {
    name.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// A name that can be looked up: labels of 1 to 63 letters, digits, `-` or `_`, with at least one dot.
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
