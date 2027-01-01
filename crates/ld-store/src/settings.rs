// SPDX-License-Identifier: GPL-3.0-only
//! Settings live in one readable TOML file, so they are easy to look at and back up.

use ld_core::settings::Settings;
use ld_core::{Code, LdError, Result};
use std::path::Path;

/// Reading, writing and changing the settings as text.
pub trait SettingsFile: Sized {
    /// Reads the file. A broken one is kept next to it for the user, and the defaults apply.
    fn load(folder: &Path) -> Self;
    /// Writes a new file and then swaps it in, so a crash never leaves half a file.
    fn save(&self, folder: &Path) -> Result<()>;
    fn text(&self) -> String;
    /// Changes one setting from text, for example `notices` to `false`. The type must fit.
    fn set(&mut self, key: &str, value: &str) -> Result<()>;
}

const FILE: &str = "settings.toml";

fn storage(e: impl std::fmt::Display) -> LdError {
    LdError::new(Code::Storage, format!("The settings could not be saved ({e})."))
}

impl SettingsFile for Settings {
    fn load(folder: &Path) -> Self {
        let path = folder.join(FILE);
        let Ok(text) = std::fs::read_to_string(&path) else { return Self::default() };
        toml::from_str(&text).ok().filter(|s: &Self| s.check().is_ok()).unwrap_or_else(|| {
            let _ = std::fs::rename(&path, folder.join("settings.broken.toml"));
            Self::default()
        })
    }

    fn save(&self, folder: &Path) -> Result<()> {
        std::fs::create_dir_all(folder).map_err(storage)?;
        let new = folder.join("settings.new");
        std::fs::write(&new, self.text()).map_err(storage)?;
        std::fs::rename(&new, folder.join(FILE)).map_err(storage)
    }

    fn text(&self) -> String {
        toml::to_string(self).unwrap_or_default()
    }

    fn set(&mut self, key: &str, value: &str) -> Result<()> {
        let bad = |m: String| LdError::new(Code::BadRequest, m);
        let mut table = toml::Table::try_from(&*self).map_err(storage)?;
        let old = table.get(key).ok_or_else(|| bad(format!("There is no setting called “{key}”. Run “ld settings” to see them all.")))?;
        let new = match old {
            toml::Value::Boolean(_) => match value.trim().to_lowercase().as_str() {
                "true" | "on" | "yes" | "1" => true.into(),
                "false" | "off" | "no" | "0" => false.into(),
                _ => return Err(bad(format!("“{key}” is either on or off."))),
            },
            toml::Value::Integer(_) => value.trim().parse::<i64>().map_err(|_| bad(format!("“{key}” is a number.")))?.into(),
            toml::Value::Array(_) => value.split(',').map(str::trim).filter(|s| !s.is_empty()).map(toml::Value::from).collect::<Vec<_>>().into(),
            toml::Value::String(_) if key == "shortcut_key" => value.trim().to_uppercase().into(),
            toml::Value::String(_) => value.trim().into(),
            _ => return Err(bad(format!("“{key}” cannot be changed this way."))),
        };
        table.insert(key.into(), new);
        let new: Self = table.try_into().map_err(|_| bad(format!("“{value}” is not a value that “{key}” can have.")))?;
        new.check().map_err(|m| bad(m.into()))?;
        *self = new;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ld_core::blocklist::{AdsLevel, ListSize, YouTube};
    use ld_core::bluetooth::QualityChoice;
    use ld_core::ethernet::WhenCabled;

    #[test]
    fn one_setting_changes_and_the_type_is_checked() {
        let mut s = Settings::default();
        s.set("notices", "off").unwrap();
        s.set("threat_list", "mini").unwrap();
        s.set("allow_sites", "bad.example, worse.example").unwrap();
        s.set("when_cabled", "StayOn").unwrap();
        s.set("hotspot_min_battery", "35").unwrap();
        s.set("shortcut_key", "j").unwrap();
        assert!(!s.notices);
        assert_eq!((s.threat_list, s.when_cabled, s.hotspot_min_battery, s.allow_sites.len()), (ListSize::Mini, WhenCabled::StayOn, 35, 2));
        assert_eq!(s.shortcut_text().as_deref(), Some("Win + Shift + J"));
        let before = s.clone();
        let wrong = [
            ("nope", "1"),
            ("notices", "maybe"),
            ("threat_list", "huge"),
            ("hotspot_min_battery", "-4"),
            ("hotspot_min_battery", "101"),
            ("shortcut_key", "F1"),
            ("shortcut_key", "é"),
            ("headsets", "x"),
        ];
        for (k, v) in wrong {
            assert_eq!(s.set(k, v).unwrap_err().code, Code::BadRequest, "{k}");
        }
        assert_eq!(s, before);
    }

    #[test]
    fn a_network_survives_the_file() {
        let s = Settings { http_near: vec![("203.0.113.0".parse().unwrap(), 24), ("2001:db8::".parse().unwrap(), 64)], ..Default::default() };
        let text = toml::to_string(&s).unwrap();
        assert_eq!(toml::from_str::<Settings>(&text).unwrap(), s, "{text}");
    }

    #[test]
    fn every_kind_of_blocking_is_off_until_somebody_chooses_it() {
        let mut s = Settings::default();
        assert!(!s.uses_lists() && !s.http_pages && !s.websites);
        for (k, v) in [("ads_list", "normal"), ("adult_sites", "on"), ("safe_search", "on"), ("youtube", "strict"), ("ways_around", "on")] {
            let mut one = Settings::default();
            one.set(k, v).unwrap();
            assert!(one.uses_lists(), "{k}");
            s.set(k, v).unwrap();
        }
        s.set("http_pages", "on").unwrap();
        assert_eq!((s.ads_list, s.youtube), (AdsLevel::Normal, YouTube::Strict));
        assert_eq!(s.set("ads_list", "huge").unwrap_err().code, Code::BadRequest);
        s.block_nothing();
        assert_eq!(s, Settings::default());
    }

    #[test]
    fn files_survive_a_round_trip_and_a_broken_one_is_kept() {
        let folder = std::env::temp_dir().join(format!("linkdeck-settings-{}", std::process::id()));
        let mut s = Settings { traffic: true, ..Settings::default() };
        s.headsets.insert("bt:AA".into(), QualityChoice::MusicOnly);
        s.save(&folder).unwrap();
        assert_eq!(Settings::load(&folder), s);
        // An older file without the newer keys still loads.
        std::fs::write(folder.join(FILE), "notices = false\nfrom_the_future = 1\n").unwrap();
        assert!(!Settings::load(&folder).notices);
        std::fs::write(folder.join(FILE), "notices = [[[").unwrap();
        assert_eq!(Settings::load(&folder), Settings::default());
        assert!(folder.join("settings.broken.toml").exists());
        std::fs::remove_dir_all(&folder).unwrap();
    }
}
