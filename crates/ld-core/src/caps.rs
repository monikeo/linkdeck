// SPDX-License-Identifier: GPL-3.0-only
//! What this PC can do. Filled by testing each feature, never by reading the Windows version.

use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Caps {
    pub realtime_quality: bool,
    pub scan_needs_location: bool,
    pub le_audio: bool,
    pub hotspot_timeout: bool,
    pub default_device_switch: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum QualitySource {
    Realtime,
    Classic,
    Unavailable,
}

/// Windows 11 24H2 has the new query. Older systems use the classic calls, which need no consent there.
pub fn quality_source(caps: Caps, location_allowed: bool) -> QualitySource {
    if caps.realtime_quality {
        QualitySource::Realtime
    } else if !caps.scan_needs_location || location_allowed {
        QualitySource::Classic
    } else {
        QualitySource::Unavailable
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limited_mode_still_reads_quality_on_new_windows() {
        let new = Caps { realtime_quality: true, scan_needs_location: true, ..Caps::default() };
        assert_eq!(quality_source(new, false), QualitySource::Realtime);
        let old = Caps::default();
        assert_eq!(quality_source(old, false), QualitySource::Classic);
        let odd = Caps { scan_needs_location: true, ..Caps::default() };
        assert_eq!(quality_source(odd, false), QualitySource::Unavailable);
    }
}
