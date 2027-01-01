// SPDX-License-Identifier: GPL-3.0-only
//! What the user chose. The agent keeps it in a file, and every window sees it as part of the state.

use crate::blocklist::{AdsLevel, ListSize, Near, YouTube};
use crate::bluetooth::QualityChoice;
use crate::ethernet::WhenCabled;
use crate::blocklist::valid_name;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::IpAddr;

/// How many websites may open without encryption while such pages are blocked. Each one is looked up again on
/// every network.
pub const MAX_HTTP_SITES: usize = 30;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub start_with_windows: bool,
    /// Win + Shift + a letter opens LinkDeck.
    pub shortcut: bool,
    /// The letter, from A to Z.
    pub shortcut_key: char,
    pub notices: bool,
    /// The user has seen the first-run offer.
    pub welcomed: bool,
    pub when_cabled: WhenCabled,
    /// Keep the hotspot on with nobody connected.
    pub hotspot_always_on: bool,
    /// The idle setting LinkDeck found before it changed it, to put back later.
    pub hotspot_idle_before: Option<bool>,
    /// Below this battery level, “always on” rests.
    pub hotspot_min_battery: u8,
    /// Traffic per program. Needs the guard.
    pub traffic: bool,
    /// Website blocking. Needs the guard.
    pub websites: bool,
    /// Malware and scam sites: off, mini, medium or full.
    pub threat_list: ListSize,
    /// Ad servers and trackers: off, light, normal or strong.
    pub ads_list: AdsLevel,
    /// Refuses adult sites (18+).
    pub adult_sites: bool,
    /// Refuses gambling and betting sites.
    pub gambling_sites: bool,
    /// Refuses social media. YouTube and messengers such as WhatsApp stay open.
    pub social_sites: bool,
    /// Google, Bing and DuckDuckGo leave adult results out, and search engines that cannot are refused.
    pub safe_search: bool,
    /// What YouTube may show: open, moderate or strict.
    pub youtube: YouTube,
    /// Refuses encrypted name servers, with which a browser would go around the lists.
    pub ways_around: bool,
    /// Browsers may not open pages without encryption (http) from the internet.
    pub http_pages: bool,
    /// The browsers that Windows' rule about such pages names now, to notice a new or a removed one.
    pub http_browsers: Vec<String>,
    /// The networks with public addresses that this rule leaves open now, because this PC is part of them.
    pub http_near: Vec<Near>,
    /// Websites that browsers may open without encryption all the same.
    pub http_sites: Vec<String>,
    /// The addresses of those websites that the rule leaves open now.
    pub http_site_ips: Vec<IpAddr>,
    /// The published list of address ranges run by criminals.
    pub bad_networks: bool,
    /// Websites that are never blocked, whatever a list says.
    pub allow_sites: Vec<String>,
    /// Where the guard passes lookups to: empty for the network's own name server, or an https:// address.
    pub name_server: String,
    /// Devices to reconnect after sleep, in this order.
    pub favourites: Vec<String>,
    /// Sound devices, best first. The highest one that is present becomes the default.
    pub outputs: Vec<String>,
    pub microphones: Vec<String>,
    /// Asks GitHub once a day whether there is a new version of LinkDeck.
    pub update_check: bool,
    /// The newest version that a notice told about, so it comes once.
    pub update_told: String,
    /// What to do when a call pulls a headset out of stereo, per device.
    pub headsets: BTreeMap<String, QualityChoice>,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            start_with_windows: false,
            shortcut: true,
            shortcut_key: 'K',
            notices: true,
            welcomed: false,
            when_cabled: WhenCabled::default(),
            hotspot_always_on: false,
            hotspot_idle_before: None,
            hotspot_min_battery: 20,
            traffic: false,
            websites: false,
            threat_list: ListSize::Off,
            ads_list: AdsLevel::Off,
            adult_sites: false,
            gambling_sites: false,
            social_sites: false,
            safe_search: false,
            youtube: YouTube::Open,
            ways_around: false,
            http_pages: false,
            http_browsers: vec![],
            http_near: vec![],
            http_sites: vec![],
            http_site_ips: vec![],
            bad_networks: false,
            allow_sites: vec![],
            name_server: String::new(),
            favourites: vec![],
            outputs: vec![],
            microphones: vec![],
            update_check: false,
            update_told: String::new(),
            headsets: BTreeMap::new(),
        }
    }
}

impl Settings {
    /// The shortcut in words, or `None` while it is off.
    pub fn shortcut_text(&self) -> Option<String> {
        self.shortcut.then(|| format!("Win + Shift + {}", self.shortcut_key))
    }

    /// Whether any choice only has an effect while website blocking is on.
    pub fn uses_lists(&self) -> bool {
        let lists = self.threat_list != ListSize::Off || self.ads_list != AdsLevel::Off || self.adult_sites || self.gambling_sites || self.social_sites;
        lists || self.safe_search || self.youtube != YouTube::Open || self.ways_around
    }

    /// Whether LinkDeck has to hear about each page without encryption that Windows stops: to tell about it, or to
    /// notice that a website which may open has another address now. The name behind an address is known only
    /// while website blocking answers the lookups.
    pub fn hears_of_stops(&self) -> bool {
        self.http_pages && self.websites && (self.notices || !self.http_sites.is_empty())
    }

    /// Whether the person gets a notice about such a page.
    pub fn tells_of_stops(&self) -> bool {
        self.http_pages && self.websites && self.notices
    }

    /// Switches off everything that blocks something.
    pub fn block_nothing(&mut self) {
        (self.threat_list, self.ads_list, self.youtube) = (ListSize::Off, AdsLevel::Off, YouTube::Open);
        (self.adult_sites, self.gambling_sites, self.social_sites) = (false, false, false);
        (self.safe_search, self.ways_around) = (false, false);
        self.bad_networks = false;
        self.forget_http_rule();
    }

    /// Windows has no rule about pages without encryption any more. The websites that the person allowed stay.
    pub fn forget_http_rule(&mut self) {
        self.http_pages = false;
        self.http_browsers.clear();
        self.http_near.clear();
        self.http_site_ips.clear();
    }

    /// Refuses values that have the right type and still make no sense.
    pub fn check(&self) -> Result<(), &'static str> {
        if !self.shortcut_key.is_ascii_uppercase() {
            return Err("The shortcut needs one letter from A to Z.");
        }
        if self.hotspot_min_battery > 100 {
            return Err("A battery level is a number from 0 to 100.");
        }
        if self.http_sites.len() > MAX_HTTP_SITES {
            return Err("At most 30 websites can open without encryption while such pages are blocked.");
        }
        if !self.http_sites.iter().all(|n| valid_name(n)) {
            return Err("That is not a website name. Use a name such as example.com.");
        }
        Ok(())
    }
}
