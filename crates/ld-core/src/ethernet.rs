// SPDX-License-Identifier: GPL-3.0-only
//! Slow links, unstable cables and network profiles.

use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::net::Ipv4Addr;

/// Causes of a slow cable link, most likely first.
pub const SLOW_LINK_CAUSES: [&str; 4] =
    ["the cable", "the plug", "the port on the router", "the adapter's speed setting"];

/// A gigabit adapter running at 100 Mbps or less.
pub fn slow_link(link_mbps: u64, max_mbps: Option<u64>) -> Option<String> {
    (link_mbps > 0 && link_mbps <= 100 && max_mbps? >= 1000).then(|| {
        format!(
            "This cable link runs at {link_mbps} Mbps but the adapter can do {} Mbps or more. Check, in order: {}.",
            max_mbps.unwrap_or(1000),
            SLOW_LINK_CAUSES.join(", ")
        )
    })
}

/// Reads the top speed from an adapter's name, such as “2.5GbE” or “Gigabit”.
pub fn speed_from_name(name: &str) -> Option<u64> {
    let n = name.to_lowercase().replace(' ', "");
    const HINTS: [(&str, u64); 11] = [
        ("10gb", 10_000),
        ("5gb", 5_000),
        ("2.5g", 2_500),
        ("i225", 2_500),
        ("i226", 2_500),
        ("gigabit", 1_000),
        ("gbe", 1_000),
        ("1gb", 1_000),
        ("i219", 1_000),
        ("i210", 1_000),
        ("fastethernet", 100),
    ];
    // "2.5GbE" also contains "5gb", so the longer hint is tried first.
    if n.contains("2.5g") {
        return Some(2_500);
    }
    HINTS.iter().find(|(h, _)| n.contains(h)).map(|(_, s)| *s)
}

/// More than 3 drops in 10 minutes means an unstable cable or dock.
#[derive(Default)]
pub struct DropCounter {
    at: VecDeque<i64>,
}

impl DropCounter {
    pub fn dropped(&mut self, now: i64) -> bool {
        self.at.push_back(now);
        self.unstable(now)
    }

    pub fn unstable(&mut self, now: i64) -> bool {
        while self.at.front().is_some_and(|t| now - t > 600) {
            self.at.pop_front();
        }
        self.at.len() > 3
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum WhenCabled {
    /// Wi-Fi stays connected but the cable wins, so Wi-Fi takes over at once if it is pulled.
    #[default]
    StepBack,
    StayOn,
    SwitchOff,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddressSettings {
    /// `None` means automatic (DHCP).
    pub fixed: Option<FixedAddress>,
    /// Empty means automatic.
    pub name_servers: Vec<std::net::IpAddr>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FixedAddress {
    pub address: Ipv4Addr,
    pub prefix: u8,
    pub gateway: Option<Ipv4Addr>,
}

impl AddressSettings {
    /// Rejects settings that could never work, before anything is changed.
    pub fn check(&self) -> Result<(), &'static str> {
        if self.name_servers.iter().any(|s| s.is_unspecified() || s.is_multicast()) {
            return Err("One of the name servers is not a usable address.");
        }
        let Some(f) = &self.fixed else { return Ok(()) };
        if !(1..=30).contains(&f.prefix) {
            return Err("The network size must be between /1 and /30.");
        }
        let mask = u32::MAX << (32 - f.prefix);
        let ip = f.address.to_bits();
        if f.address.is_loopback() || f.address.is_multicast() || f.address.is_unspecified() {
            return Err("That address is reserved and cannot be given to an adapter.");
        }
        if ip & !mask == 0 || ip & !mask == !mask {
            return Err("That address is the first or last one of its network, which no device can use.");
        }
        match f.gateway {
            Some(g) if g == f.address => Err("The router and this PC cannot share one address."),
            Some(g) if g.to_bits() & mask != ip & mask => Err("The router is not on the same network as this address."),
            _ => Ok(()),
        }
    }
}

/// `192.168.1.20/24 192.168.1.1 dns 1.1.1.1 9.9.9.9`, or `auto dns 1.1.1.1`. One line, for storage.
impl std::fmt::Display for AddressSettings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.fixed {
            None => f.write_str("auto")?,
            Some(x) => {
                write!(f, "{}/{}", x.address, x.prefix)?;
                if let Some(g) = x.gateway {
                    write!(f, " {g}")?;
                }
            }
        }
        if !self.name_servers.is_empty() {
            f.write_str(" dns")?;
            for n in &self.name_servers {
                write!(f, " {n}")?;
            }
        }
        Ok(())
    }
}

impl std::str::FromStr for AddressSettings {
    type Err = &'static str;
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        const BAD: &str = "The saved address settings cannot be read.";
        let (address, servers) = text.split_once(" dns").unwrap_or((text, ""));
        let name_servers = servers.split_whitespace().map(str::parse).collect::<Result<_, _>>().map_err(|_| BAD)?;
        let mut parts = address.split_whitespace();
        let fixed = match parts.next().ok_or(BAD)? {
            "auto" => None,
            first => {
                let (ip, prefix) = first.split_once('/').ok_or(BAD)?;
                let gateway = parts.next().map(str::parse).transpose().map_err(|_| BAD)?;
                Some(FixedAddress { address: ip.parse().map_err(|_| BAD)?, prefix: prefix.parse().map_err(|_| BAD)?, gateway })
            }
        };
        Ok(Self { fixed, name_servers })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_survive_as_text() {
        for text in ["auto", "auto dns 1.1.1.1", "192.168.1.20/24 192.168.1.1 dns 1.1.1.1 2606:4700:4700::1111", "10.0.0.5/8"] {
            assert_eq!(text.parse::<AddressSettings>().unwrap().to_string(), text);
        }
        for bad in ["", "banana", "1.2.3.4", "1.2.3.4/x", "auto dns nope"] {
            assert!(bad.parse::<AddressSettings>().is_err(), "{bad}");
        }
    }
    #[test]
    fn slow_link_only_when_the_adapter_can_do_more() {
        assert!(slow_link(100, Some(1000)).unwrap().contains("the cable"));
        assert!(slow_link(1000, Some(1000)).is_none());
        assert!(slow_link(100, Some(100)).is_none());
        assert!(slow_link(100, None).is_none());
        assert!(slow_link(0, Some(1000)).is_none());
    }

    #[test]
    fn speed_hints() {
        assert_eq!(speed_from_name("Realtek Gaming 2.5GbE Family Controller"), Some(2500));
        assert_eq!(speed_from_name("Intel(R) Ethernet Controller I225-V"), Some(2500));
        assert_eq!(speed_from_name("Realtek PCIe GbE Family Controller"), Some(1000));
        assert_eq!(speed_from_name("Mystery NIC"), None);
    }

    #[test]
    fn four_drops_in_ten_minutes_is_unstable() {
        let mut c = DropCounter::default();
        assert!(!c.dropped(0) && !c.dropped(60) && !c.dropped(120));
        assert!(c.dropped(180));
        assert!(!c.unstable(2_000));
    }

    #[test]
    fn impossible_addresses_are_refused() {
        let with = |a: [u8; 4], prefix, g: Option<[u8; 4]>| AddressSettings {
            fixed: Some(FixedAddress { address: a.into(), prefix, gateway: g.map(Into::into) }),
            name_servers: vec![],
        };
        assert!(with([192, 168, 1, 20], 24, Some([192, 168, 1, 1])).check().is_ok());
        assert!(with([192, 168, 1, 20], 24, Some([192, 168, 2, 1])).check().is_err());
        assert!(with([192, 168, 1, 255], 24, None).check().is_err());
        assert!(with([192, 168, 1, 0], 24, None).check().is_err());
        assert!(with([192, 168, 1, 1], 24, Some([192, 168, 1, 1])).check().is_err());
        assert!(with([192, 168, 1, 1], 0, None).check().is_err());
    }
}
