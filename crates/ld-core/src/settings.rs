// SPDX-License-Identifier: GPL-3.0-only
//! What the user chose. The agent keeps it in a file, and every window sees it as part of the state.

use crate::blocklist::ListSize;
use crate::bluetooth::QualityChoice;
use crate::ethernet::WhenCabled;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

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
            bad_networks: false,
            allow_sites: vec![],
            name_server: String::new(),
            favourites: vec![],
            outputs: vec![],
            microphones: vec![],
            headsets: BTreeMap::new(),
        }
    }
}

impl Settings {
    /// The shortcut in words, or `None` while it is off.
    pub fn shortcut_text(&self) -> Option<String> {
        self.shortcut.then(|| format!("Win + Shift + {}", self.shortcut_key))
    }

    /// Refuses values that have the right type and still make no sense.
    pub fn check(&self) -> Result<(), &'static str> {
        if !self.shortcut_key.is_ascii_uppercase() {
            return Err("The shortcut needs one letter from A to Z.");
        }
        if self.hotspot_min_battery > 100 {
            return Err("A battery level is a number from 0 to 100.");
        }
        Ok(())
    }
}
