// SPDX-License-Identifier: GPL-3.0-only
//! The broker's fixed list of ten actions. There is no way to pass it a command line.

use ld_core::blocklist::{Near, Range, is_public, near_ok, valid_name};
use ld_core::ethernet::AddressSettings;
use ld_core::{Code, LdError, Result};
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr};

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Request {
    pub major: u16,
    pub action: Action,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum FixedService {
    Wifi,
    Bluetooth,
    Audio,
}

impl FixedService {
    pub fn name(self) -> &'static str {
        match self {
            Self::Wifi => "WlanSvc",
            Self::Bluetooth => "bthserv",
            Self::Audio => "Audiosrv",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum Rule {
    App(String),
    Address(IpAddr),
    Range(Range),
    /// The daily list of known bad networks, as one rule.
    BadNetworks(Vec<Range>),
    /// Stops these browsers from opening pages without encryption on the internet. The networks in `near` are
    /// not part of it, although their addresses look like it. `sites` are the addresses of websites that the
    /// person allows.
    Http { browsers: Vec<String>, near: Vec<Near>, sites: Vec<IpAddr> },
}

/// The programs that the rule about pages without encryption may name. Any other program needs such pages
/// for good reasons: Windows checks certificates and fetches updates that way.
const BROWSERS: [&str; 17] = [
    "chrome.exe", "msedge.exe", "firefox.exe", "brave.exe", "opera.exe", "vivaldi.exe", "iexplore.exe", "librewolf.exe", "waterfox.exe", "floorp.exe", "zen.exe", "arc.exe", "duckduckgo.exe",
    "chromium.exe", "thorium.exe", "palemoon.exe", "browser.exe",
];

/// Enough for 30 websites that have several addresses each.
pub const MAX_SITE_ADDRESSES: usize = 128;

pub fn is_browser(path: &str) -> bool {
    path.rsplit('\\').next().is_some_and(|name| BROWSERS.iter().any(|b| b.eq_ignore_ascii_case(name)))
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum AdapterChange {
    /// Fixed or automatic address and name servers. The old settings are saved first.
    Address { adapter: String, settings: AddressSettings },
    /// Sends the PC's name lookups to the guard, after saving the current servers.
    GuardNames { adapter: String },
    /// Puts the settings from before a test back. Safe at any time, so it needs no prompt.
    Restore,
    /// Gives name lookups back to the servers from before the guard. Also safe at any time.
    RestoreNames,
    /// Empties the name cache of Windows, which only an administrator can do. Harmless, so it needs no prompt.
    ClearNames,
    /// Keeps the new settings and forgets the saved ones.
    Keep,
    Priority { adapter: String, metric: Option<u32> },
}

/// The ten actions of the design, and nothing else.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum Action {
    RestartDevice { instance: String },
    SetDeviceEnabled { instance: String, on: bool },
    RollBackDriver { instance: String },
    RestartService(FixedService),
    SetPowerSaving { instance: String, on: bool },
    VolumeOffline { letter: char },
    AddRule(Rule),
    RemoveRules(RemoveRules),
    Guard { on: bool },
    Adapter(AdapterChange),
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum RemoveRules {
    These(Vec<u64>),
    All,
    /// Overrules every rule for a while. They return by themselves, even if the broker stops.
    Pause { seconds: u64 },
    Resume,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum Answer {
    Done,
    /// IDs of the new rules in the Windows filter.
    Rules(Vec<u64>),
    Removed(u32),
    RestartNeeded(bool),
}

pub type Response = Result<Answer>;

/// `PCI\VEN_14C3&DEV_0616&...` : letters, digits and a few signs, with at least one backslash.
fn instance_ok(id: &str) -> bool {
    (5..=200).contains(&id.len())
        && id.contains('\\')
        && !id.contains("..")
        && id.bytes().all(|b| b.is_ascii_alphanumeric() || b"\\&_-.{}#()".contains(&b))
        && ["PCI\\", "USB\\", "BTH", "SWD\\", "HID\\"].iter().any(|p| id.to_ascii_uppercase().starts_with(p))
}

/// An absolute path to a program on a local drive, without tricks.
pub fn program_path_ok(path: &str) -> bool {
    let b = path.as_bytes();
    (7..=1000).contains(&b.len())
        && b[0].is_ascii_alphabetic()
        && &b[1..3] == b":\\"
        && !path[2..].contains(':')
        && !path.contains("/")
        && !path.split('\\').any(|p| p == ".." || p == ".")
        && !path.chars().any(|c| c.is_control() || "<>\"|?*".contains(c))
        && path.to_ascii_lowercase().ends_with(".exe")
}

fn adapter_ok(id: &str) -> bool {
    let b = id.as_bytes();
    b.len() == 38
        && b[0] == b'{'
        && b[37] == b'}'
        && b[1..37].iter().enumerate().all(|(i, c)| if matches!(i, 8 | 13 | 18 | 23) { *c == b'-' } else { c.is_ascii_hexdigit() })
}

fn address_ok(ip: IpAddr) -> bool {
    // Blocking the PC itself or everything at once would only break Windows.
    !(ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() || ip == IpAddr::V4(Ipv4Addr::BROADCAST))
}

impl Request {
    pub fn new(action: Action) -> Self {
        Self { major: crate::MAJOR, action }
    }

    /// Every value is checked again here, whoever sent it.
    pub fn check(&self) -> Result<()> {
        if self.major != crate::MAJOR {
            return Err(LdError::new(Code::Protocol, "LinkDeck was updated. Restart it to finish."));
        }
        let ok = match &self.action {
            Action::RestartDevice { instance } | Action::SetDeviceEnabled { instance, .. } | Action::RollBackDriver { instance } | Action::SetPowerSaving { instance, .. } => instance_ok(instance),
            Action::VolumeOffline { letter } => letter.is_ascii_alphabetic(),
            Action::AddRule(Rule::App(p)) => program_path_ok(p),
            Action::AddRule(Rule::Address(ip)) => address_ok(*ip),
            Action::AddRule(Rule::Range(r)) => (8..=32).contains(&r.prefix) && address_ok(IpAddr::V4(r.base)),
            Action::AddRule(Rule::BadNetworks(v)) => (1..=20_000).contains(&v.len()) && v.iter().all(|r| (8..=32).contains(&r.prefix) && address_ok(IpAddr::V4(r.base)) && !r.base.is_private()),
            Action::AddRule(Rule::Http { browsers, near, sites }) => {
                let named = (1..=40).contains(&browsers.len()) && browsers.iter().all(|p| program_path_ok(p) && is_browser(p));
                named && near.len() <= 16 && near.iter().all(near_ok) && sites.len() <= MAX_SITE_ADDRESSES && sites.iter().all(is_public)
            }
            Action::RemoveRules(RemoveRules::These(ids)) => (1..=1000).contains(&ids.len()),
            Action::RemoveRules(RemoveRules::Pause { seconds }) => (1..=86_400).contains(seconds),
            Action::Adapter(AdapterChange::Address { adapter, settings }) => {
                settings.check().map_err(|m| LdError::new(Code::BadRequest, m))?;
                adapter_ok(adapter) && settings.name_servers.len() <= 4
            }
            Action::Adapter(AdapterChange::GuardNames { adapter }) => adapter_ok(adapter),
            Action::Adapter(AdapterChange::Priority { adapter, metric }) => adapter_ok(adapter) && metric.is_none_or(|m| (1..=9999).contains(&m)),
            Action::RestartService(_) | Action::RemoveRules(RemoveRules::All | RemoveRules::Resume) | Action::Guard { .. } | Action::Adapter(AdapterChange::Restore | AdapterChange::RestoreNames | AdapterChange::ClearNames | AdapterChange::Keep) => true,
        };
        if ok { Ok(()) } else { Err(LdError::new(Code::BadRequest, "The broker refused that request because a value in it is not valid.")) }
    }

    /// The question the broker asks on its own, for actions that a hostile program could misuse.
    /// `None` means the action needs no extra question.
    pub fn question(&self) -> Option<String> {
        Some(match &self.action {
            Action::AddRule(Rule::App(p)) => format!("Block all network access of this program?\n\n{p}{}", if protects_windows(p) { "\n\nThis program protects your PC or keeps it up to date. Blocking it makes your PC less safe." } else { "" }),
            Action::RollBackDriver { instance } => format!("Return to the previous driver for this device?\n\n{instance}"),
            Action::SetDeviceEnabled { instance, on: false } => format!("Switch this device off? If it is your only keyboard, mouse or network adapter, you lose it until you switch it on again.\n\n{instance}"),
            Action::VolumeOffline { letter } => format!("Take drive {letter}: offline so it can be unplugged?"),
            Action::Guard { on: true } => "Turn on the LinkDeck guard? It counts traffic per program, and can block websites on this PC.".into(),
            Action::Adapter(AdapterChange::Address { settings, .. }) => {
                let servers = if settings.name_servers.is_empty() { "automatic".into() } else { settings.name_servers.iter().map(ToString::to_string).collect::<Vec<_>>().join(", ") };
                let address = settings.fixed.as_ref().map_or("automatic".into(), |f| format!("{}/{}", f.address, f.prefix));
                format!("Change this network adapter?\n\nAddress: {address}\nName servers: {servers}\n\nLinkDeck puts the old settings back after 20 seconds unless you keep the new ones.")
            }
            Action::Adapter(AdapterChange::GuardNames { .. }) => "Send this PC's website lookups through LinkDeck, so it can refuse names on your block lists?".into(),
            _ => return None,
        })
    }
}

/// How long the broker's question stays on the screen, in seconds. Windows' own administrator prompt waits as
/// long. The question does not take the focus, so somebody who types elsewhere needs time to notice it.
pub const ANSWER_TIME: u32 = 120;

/// Programs that keep Windows safe. Blocking one always shows an extra warning.
pub fn protects_windows(path: &str) -> bool {
    let p = path.to_ascii_lowercase();
    let name = p.rsplit('\\').next().unwrap_or("");
    const NAMES: [&str; 16] = [
        "svchost.exe", "msmpeng.exe", "nissrv.exe", "mpcmdrun.exe", "smartscreen.exe", "securityhealthservice.exe", "usoclient.exe", "mousocoreworker.exe", "wuauclt.exe", "tiworker.exe",
        "lsass.exe", "avp.exe", "avastsvc.exe", "avgsvc.exe", "mbamservice.exe", "bdservicehost.exe",
    ];
    NAMES.contains(&name) || p.contains("\\windows defender") || p.contains("\\antivirus") || p.contains("\\endpoint security") || p.starts_with("c:\\windows\\system32\\") || name.starts_with("ld-")
}

/// Site names are kept by the guard. They pass the same strict test everywhere.
pub fn site_ok(name: &str) -> bool {
    valid_name(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn refused(a: Action) -> bool {
        Request::new(a).check().is_err()
    }

    #[test]
    fn hostile_values_are_refused() {
        for bad in [r"PCI\VEN & calc.exe", r"..\..\x", "PCI", "", r"ROOT\SYSTEM\0000", "PCI\\\0"] {
            assert!(refused(Action::RestartDevice { instance: bad.into() }), "{bad}");
        }
        for bad in [r"notepad.exe", r"C:\a\..\b.exe", r"\\server\x.exe", r"C:\a.exe:evil.exe", r"C:\x.dll", "C:\\a\n.exe", r"\\?\C:\a.exe", r"C:/a.exe"] {
            assert!(refused(Action::AddRule(Rule::App(bad.into()))), "{bad}");
        }
        for bad in ["127.0.0.1", "0.0.0.0", "255.255.255.255", "::1", "224.0.0.1"] {
            assert!(refused(Action::AddRule(Rule::Address(bad.parse().unwrap()))), "{bad}");
        }
        assert!(refused(Action::VolumeOffline { letter: '\\' }));
        assert!(refused(Action::Adapter(AdapterChange::GuardNames { adapter: "{x}".into() })));
        assert!(refused(Action::AddRule(Rule::BadNetworks(vec!["192.168.0.0/16".parse().unwrap()]))), "a list may not cut off the home network");
        let http = |p: &str| Action::AddRule(Rule::Http { browsers: vec![p.into()], near: vec![], sites: vec![] });
        let chrome = r"C:\Program Files\Google\Chrome\Application\Chrome.exe";
        assert!(Request::new(http(chrome)).check().is_ok());
        let near = |a: &str, prefix| Action::AddRule(Rule::Http { browsers: vec![chrome.into()], near: vec![(a.parse().unwrap(), prefix)], sites: vec![] });
        let sites = |a: &str, n: usize| Action::AddRule(Rule::Http { browsers: vec![chrome.into()], near: vec![], sites: vec![a.parse().unwrap(); n] });
        assert!(!refused(sites("198.51.100.7", 1)) && !refused(sites("2001:db8::1", MAX_SITE_ADDRESSES)));
        assert!(refused(sites("127.0.0.1", 1)) && refused(sites("0.0.0.0", 1)) && refused(sites("198.51.100.7", MAX_SITE_ADDRESSES + 1)));
        assert!(!refused(near("203.0.113.0", 24)) && !refused(near("2001:db8::", 64)));
        assert!(refused(near("0.0.0.0", 0)) && refused(near("203.0.0.0", 8)) && refused(near("2000::", 3)), "nobody can call the internet near");
        for bad in [r"C:\Windows\System32\svchost.exe", r"C:\Program Files\Antivirus\update.exe", r"C:\a\chrome.exe\update.exe", "chrome.exe"] {
            assert!(refused(http(bad)), "only a browser may lose pages without encryption: {bad}");
        }
        assert!(refused(Action::AddRule(Rule::Http { browsers: vec![], near: vec![], sites: vec![] })));
        assert!(Request { major: 99, action: Action::Guard { on: false } }.check().is_err());
    }

    #[test]
    fn real_values_pass() {
        for a in [
            Action::RestartDevice { instance: r"PCI\VEN_14C3&DEV_0616&SUBSYS_E0C61A3B&REV_00\4&1D81E16&0&00E0".into() },
            Action::SetPowerSaving { instance: r"USB\VID_13D3&PID_3563\000000000".into(), on: false },
            Action::AddRule(Rule::App(r"C:\Program Files\Tool (x64)\x.exe".into())),
            Action::AddRule(Rule::Range("203.0.113.0/24".parse().unwrap())),
            Action::Adapter(AdapterChange::GuardNames { adapter: "{01234567-89AB-CDEF-0123-456789ABCDEF}".into() }),
        ] {
            assert_eq!(Request::new(a.clone()).check(), Ok(()), "{a:?}");
        }
    }

    #[test]
    fn risky_actions_ask_and_undoing_does_not() {
        let q = |a| Request::new(a).question();
        assert!(q(Action::AddRule(Rule::App(r"C:\ProgramData\Microsoft\Windows Defender\Platform\1\MsMpEng.exe".into()))).unwrap().contains("less safe"));
        assert!(!q(Action::AddRule(Rule::App(r"C:\Tools\x.exe".into()))).unwrap().contains("less safe"));
        assert!(q(Action::Adapter(AdapterChange::Address { adapter: String::new(), settings: AddressSettings::default() })).is_some());
        assert!(q(Action::Adapter(AdapterChange::Restore)).is_none());
        assert!(q(Action::Adapter(AdapterChange::RestoreNames)).is_none());
        assert!(q(Action::Adapter(AdapterChange::ClearNames)).is_none() && !refused(Action::Adapter(AdapterChange::ClearNames)));
        assert!(q(Action::RemoveRules(RemoveRules::All)).is_none());
        assert!(q(Action::Guard { on: false }).is_none());
    }
}
