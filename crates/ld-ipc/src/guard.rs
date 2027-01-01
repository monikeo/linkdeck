// SPDX-License-Identifier: GPL-3.0-only
//! Messages between the agent and the guard.

use ld_core::{Code, LdError, Result};
use ld_core::blocklist::{AdsLevel, ListSize, Range, Refused, YouTube, valid_name};
use ld_core::command::GuardStatus;
use ld_core::traffic::Bytes;
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, UdpSocket};
use std::time::Duration;

/// What the guard does. It keeps its own copy, so blocking also works before anyone signs in.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub traffic: bool,
    pub websites: bool,
    pub threats: ListSize,
    pub ads: AdsLevel,
    pub adult: bool,
    pub gambling: bool,
    pub social: bool,
    pub safe_search: bool,
    pub youtube: YouTube,
    /// Refuse encrypted name servers, with which a browser would go around the lists.
    pub around: bool,
    pub bad_networks: bool,
    /// The user's own names.
    pub block: Vec<String>,
    pub allow: Vec<String>,
    /// Empty for the network's own name server, or the address of an encrypted one.
    pub name_server: String,
    /// LinkDeck's numbers for the filters about pages without encryption. What they stop is told to the agent.
    pub http_filters: Vec<u64>,
}

/// A page without encryption that Windows has just stopped in a browser.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Stopped {
    pub site: String,
    pub ip: IpAddr,
}

impl Config {
    /// The guard trusts nobody's spelling, not even the agent's.
    pub fn check(&self) -> Result<()> {
        let bad = |m: String| Err(LdError::new(Code::BadRequest, m));
        if self.block.len() > 10_000 || self.allow.len() > 10_000 {
            return bad("Your own lists can hold 10,000 names each.".into());
        }
        if let Some(n) = self.block.iter().chain(&self.allow).find(|n| !valid_name(n)) {
            return bad(format!("“{n}” is not a website name. Use a name such as example.com."));
        }
        // The settings file holds no larger number.
        if self.http_filters.len() > 8 || self.http_filters.iter().any(|f| i64::try_from(*f).is_err()) {
            return bad("These are not the filters of one rule.".into());
        }
        if self.name_server.is_empty() || secure_host(&self.name_server).is_some() {
            Ok(())
        } else {
            bad("An encrypted name server has an address such as https://dns.quad9.net/dns-query.".into())
        }
    }
}

/// The host in `https://host/path`, or nothing when the address has any other form.
pub fn secure_host(url: &str) -> Option<&str> {
    let (host, path) = url.strip_prefix("https://")?.split_once('/')?;
    let path_ok = !path.is_empty() && path.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_./~".contains(&b));
    (url.len() <= 200 && valid_name(host) && path_ok).then_some(host)
}

/// The sender's major version travels with every request.
pub type Call = (u16, Request);

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum Request {
    /// Bytes per program since the last such call on this connection.
    Rates,
    /// The same, but the answer waits until a new program goes online or the time is up. With 0 seconds it comes at once.
    Next { seconds: u32 },
    Status,
    Configure(Config),
    Pause { seconds: u64 },
    Resume,
    /// Fetch the public lists now.
    UpdateLists,
    /// The published list of bad networks, for one rule in the broker.
    BadNetworks,
    /// Which list refuses this name, if any.
    Check(String),
    /// What the public lists refused lately.
    Recent,
    /// The site names behind these addresses, from lookups the guard answered since it started.
    Sites(Vec<IpAddr>),
    /// Waits until Windows stops a page without encryption, or until the time is up.
    Stopped { seconds: u32 },
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum Answer {
    Done,
    Rates {
        millis: u64,
        programs: Vec<(String, Bytes)>,
        /// Programs never seen by this guard process before, and the first address they contacted.
        fresh: Vec<(String, IpAddr)>,
    },
    Status(GuardStatus),
    BadNetworks(Vec<Range>),
    Blocked(Option<String>),
    Recent(Vec<Refused>),
    Sites(Vec<(IpAddr, String)>),
    Stopped(Vec<Stopped>),
    Updated { names: u64, networks: u64, note: Option<String> },
}

pub type Response = Result<Answer>;

/// The guard answers this name itself. No name server on the internet knows it.
pub const HEALTH_NAME: &str = "guard.linkdeck.invalid";

/// The question for `HEALTH_NAME`, as a complete lookup message.
pub fn health_question(id: u16) -> Vec<u8> {
    let mut m = id.to_be_bytes().to_vec();
    m.extend([1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in HEALTH_NAME.split('.') {
        m.push(label.len() as u8);
        m.extend(label.as_bytes());
    }
    m.extend([0, 0, 1, 0, 1]);
    m
}

/// True when the guard answers on this PC. Checked before any lookup is sent its way.
pub fn answers(v6: bool) -> bool {
    let ip: IpAddr = if v6 { Ipv6Addr::LOCALHOST.into() } else { Ipv4Addr::LOCALHOST.into() };
    let try_once = |id: u16| -> std::io::Result<bool> {
        let s = UdpSocket::bind((ip, 0))?;
        s.set_read_timeout(Some(Duration::from_millis(500)))?;
        s.connect((ip, 53))?;
        s.send(&health_question(id))?;
        let mut b = [0; 512];
        let n = s.recv(&mut b)?;
        // The same ID, marked as an answer, and with one address in it.
        Ok(n > 12 && b[..2] == id.to_be_bytes() && b[2] & 0x80 != 0 && b[3] & 0xF == 0 && b[7] == 1)
    };
    (1..=3).any(|i| try_once(0x4C00 + i).unwrap_or(false))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_are_checked() {
        let with = |f: fn(&mut Config)| {
            let mut c = Config::default();
            f(&mut c);
            c.check().is_ok()
        };
        assert!(with(|_| {}));
        assert!(with(|c| c.block = vec!["bad.example".into()]));
        assert!(!with(|c| c.allow = vec!["a b".into()]));
        assert!(with(|c| c.http_filters = vec![70_001, 70_002]) && !with(|c| c.http_filters = vec![u64::MAX]));
        assert!(with(|c| c.name_server = "https://dns.quad9.net/dns-query".into()));
        for url in ["http://dns.quad9.net/dns-query", "https://dns.quad9.net", "https://1.1.1.1/dns-query", "https://a.example/x?y=1", "https://a.example@b.example/x", "https://a.example:8443/x"] {
            assert_eq!(secure_host(url), None, "{url}");
        }
    }

    #[test]
    fn the_health_question_is_a_valid_message() {
        let q = health_question(0x1234);
        assert_eq!(&q[..6], [0x12, 0x34, 1, 0, 0, 1]);
        assert_eq!(q.len(), 12 + HEALTH_NAME.len() + 2 + 4);
    }
}