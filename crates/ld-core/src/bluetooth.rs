// SPDX-License-Identifier: GPL-3.0-only
//! Connection policy and the headset quality guard, without any Windows call.

use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};

use crate::model::{DeviceId, Policy};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PolicyAction {
    Leave,
    AskUser,
    Disconnect,
    /// Three automatic disconnects in 10 minutes: stop fighting and ask.
    StopAndAsk,
}

#[derive(Default)]
pub struct PolicyGuard {
    recent: HashMap<DeviceId, VecDeque<i64>>,
}

impl PolicyGuard {
    /// Called when a device connects by itself. A connection the user asked for is always left alone.
    pub fn on_connect(&mut self, id: &DeviceId, policy: Policy, by_user: bool, now: i64) -> PolicyAction {
        match policy {
            _ if by_user => PolicyAction::Leave,
            Policy::Always => PolicyAction::Leave,
            Policy::Ask => PolicyAction::AskUser,
            Policy::Never => {
                let times = self.recent.entry(id.clone()).or_default();
                while times.front().is_some_and(|t| now - t > 600) {
                    times.pop_front();
                }
                if times.len() >= 3 {
                    return PolicyAction::StopAndAsk;
                }
                times.push_back(now);
                PolicyAction::Disconnect
            }
        }
    }
}

/// The three answers to “music turned muffled” (P7).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum QualityChoice {
    /// Stereo stays on the headset; apps listen through another microphone.
    OtherMicrophone,
    /// The hands-free service is off, so no app can trigger the drop.
    MusicOnly,
    KeepCallMode,
}

impl QualityChoice {
    pub fn default_for(other_microphone_present: bool) -> Self {
        if other_microphone_present { Self::OtherMicrophone } else { Self::KeepCallMode }
    }
}

/// `AA:BB:CC:DD:EE:FF`, also without separators or with dashes.
pub fn parse_address(text: &str) -> Option<u64> {
    let hex: String = text.chars().filter(|c| !matches!(c, ':' | '-')).collect();
    (hex.len() == 12 && hex.bytes().all(|b| b.is_ascii_hexdigit()))
        .then(|| u64::from_str_radix(&hex, 16).ok())
        .flatten()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn never_devices_are_dropped_three_times_then_the_user_is_asked() {
        let (mut g, id) = (PolicyGuard::default(), DeviceId("bt:1".into()));
        for t in 0..3 {
            assert_eq!(g.on_connect(&id, Policy::Never, false, t * 60), PolicyAction::Disconnect);
        }
        assert_eq!(g.on_connect(&id, Policy::Never, false, 200), PolicyAction::StopAndAsk);
        assert_eq!(g.on_connect(&id, Policy::Never, false, 2_000), PolicyAction::Disconnect);
    }

    #[test]
    fn a_connection_the_user_asked_for_is_left_alone() {
        let (mut g, id) = (PolicyGuard::default(), DeviceId("bt:1".into()));
        assert_eq!(g.on_connect(&id, Policy::Never, true, 0), PolicyAction::Leave);
        assert_eq!(g.on_connect(&id, Policy::Always, false, 0), PolicyAction::Leave);
        assert_eq!(g.on_connect(&id, Policy::Ask, false, 0), PolicyAction::AskUser);
    }

    #[test]
    fn addresses() {
        assert_eq!(parse_address("AA:BB:CC:DD:EE:FF"), Some(0xAABB_CCDD_EEFF));
        assert_eq!(parse_address("aabbccddeeff"), Some(0xAABB_CCDD_EEFF));
        assert_eq!(parse_address("AA:BB"), None);
        assert_eq!(parse_address("+ABBCCDDEEFF"), None);
    }
}
