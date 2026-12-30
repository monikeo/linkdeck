// SPDX-License-Identifier: GPL-3.0-only
//! Access points: bands, grouping, the move advisor, and spotting lag on a fixed cycle.

use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Band {
    G2,
    G5,
    G6,
}

impl Band {
    pub fn from_khz(khz: u32) -> Option<Self> {
        match khz / 1000 {
            2400..=2500 => Some(Self::G2),
            4900..=5900 => Some(Self::G5),
            5925..=7125 => Some(Self::G6),
            _ => None,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::G2 => "2.4 GHz",
            Self::G5 => "5 GHz",
            Self::G6 => "6 GHz",
        }
    }
}

pub fn channel(khz: u32) -> u32 {
    let mhz = khz / 1000;
    match mhz {
        2484 => 14,
        2412..=2472 => (mhz - 2407) / 5,
        4900..=5895 => mhz.saturating_sub(5000) / 5,
        5935 => 2,
        5955..=7115 => (mhz - 5950) / 5,
        _ => 0,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Auth {
    Open,
    Owe,
    Wep,
    Wpa2,
    Wpa3,
    Enterprise,
    Unknown,
}

impl Auth {
    pub fn label(self) -> &'static str {
        match self {
            Self::Open => "Open, not protected",
            Self::Owe => "Open, encrypted",
            Self::Wep => "WEP, unsafe",
            Self::Wpa2 => "WPA2",
            Self::Wpa3 => "WPA3",
            Self::Enterprise => "Work or school sign-in",
            Self::Unknown => "Unknown protection",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessPoint {
    pub bssid: [u8; 6],
    pub ssid: String,
    pub khz: u32,
    pub width_mhz: u32,
    pub rssi: i32,
    pub auth: Auth,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Network {
    pub ssid: String,
    pub auth: Auth,
    pub saved: bool,
    pub connected: bool,
    /// Strongest first.
    pub points: Vec<AccessPoint>,
}

/// Access points with the same name become one network. Hidden ones share one entry at the end.
pub fn group(points: Vec<AccessPoint>, saved: &[String], connected: Option<&str>) -> Vec<Network> {
    let mut out: Vec<Network> = Vec::new();
    for p in points {
        match out.iter_mut().find(|n| n.ssid == p.ssid) {
            Some(n) => n.points.push(p),
            None => out.push(Network {
                saved: saved.contains(&p.ssid),
                connected: connected == Some(p.ssid.as_str()),
                ssid: p.ssid.clone(),
                auth: p.auth,
                points: vec![p],
            }),
        }
    }
    for n in &mut out {
        n.points.sort_by_key(|p| std::cmp::Reverse(p.rssi));
        n.auth = n.points[0].auth;
    }
    out.sort_by_key(|n| (!n.connected, n.ssid.is_empty(), !n.saved, std::cmp::Reverse(n.points[0].rssi)));
    out
}

pub fn signal_text(rssi: i32) -> &'static str {
    match rssi {
        -55.. => "strong signal",
        -67..=-56 => "good signal",
        -75..=-68 => "weak signal",
        _ => "very weak signal",
    }
}

/// Starting values, to be tuned in the beta.
pub const ADVISE_MIN_GAIN_DB: i32 = 8;
/// A 5 or 6 GHz move that ends a radio clash must still be usable.
pub const ADVISE_MIN_RSSI: i32 = -72;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum MoveReason {
    Stronger { gain_db: i32 },
    EndsBluetoothClash,
}

/// Suggests another access point of the same network, only when it is clearly better.
pub fn advise<'a>(
    network: &'a Network,
    current: &[u8; 6],
    bluetooth_audio: bool,
) -> Option<(&'a AccessPoint, MoveReason)> {
    let now = network.points.iter().find(|p| p.bssid == *current)?;
    if bluetooth_audio && Band::from_khz(now.khz) == Some(Band::G2) {
        let away = network
            .points
            .iter()
            .filter(|p| matches!(Band::from_khz(p.khz), Some(Band::G5 | Band::G6)))
            .filter(|p| p.rssi >= ADVISE_MIN_RSSI)
            .max_by_key(|p| p.rssi);
        if let Some(p) = away {
            return Some((p, MoveReason::EndsBluetoothClash));
        }
    }
    let best = network.points.iter().max_by_key(|p| p.rssi)?;
    let gain = best.rssi - now.rssi;
    (gain >= ADVISE_MIN_GAIN_DB).then_some((best, MoveReason::Stronger { gain_db: gain }))
}

/// Finds lag that returns at even intervals. `samples` are (seconds, delay in microseconds).
/// Returns the period in seconds.
pub fn lag_cycle(samples: &[(u32, u32)]) -> Option<u32> {
    if samples.len() < 10 {
        return None;
    }
    let mut delays: Vec<u32> = samples.iter().map(|s| s.1).collect();
    delays.sort_unstable();
    let median = delays[delays.len() / 2].max(500);
    let limit = median.saturating_mul(4).max(median + 20_000);
    // Neighbouring slow samples are one spike.
    let mut spikes: Vec<u32> = Vec::new();
    let mut last_slow = None;
    for (at, delay) in samples {
        if *delay >= limit {
            if last_slow.is_none_or(|t| at - t > 5) {
                spikes.push(*at);
            }
            last_slow = Some(*at);
        }
    }
    if spikes.len() < 4 {
        return None;
    }
    let gaps: Vec<u32> = spikes.windows(2).map(|w| w[1] - w[0]).collect();
    let mean = gaps.iter().sum::<u32>() / gaps.len() as u32;
    let even = gaps.iter().all(|g| g.abs_diff(mean) <= (mean / 5).max(2));
    (even && mean >= 10).then_some(mean)
}

/// The reason Windows gives for a failed connection, in plain words.
pub fn reason_text(code: u32) -> &'static str {
    match code {
        0 => "Connected.",
        0x0002_8001 => "The network turned this PC away.",
        0x0002_8002 | 0x0002_8003 => "The network's settings do not match the saved profile. Forget it and join again.",
        0x0003_8001..=0x0003_8003 => "The network did not answer. Move closer or check that it is on.",
        0x0004_800F | 0x0004_8013 | 0x0004_8014 => "The password seems to be wrong. Enter it again.",
        0x0005_0001..=0x0005_FFFF => "The work or school sign-in was refused. Ask your IT team.",
        _ => "Windows could not join the network. Try again, or forget the network and join it again.",
    }
}

fn xml(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

/// Builds a Windows profile for a home network. Work networks need their own set-up.
pub fn profile_xml(ssid: &str, auth: Auth, password: &str) -> Result<String, &'static str> {
    if ssid.is_empty() || ssid.len() > 32 {
        return Err("A network name has 1 to 32 characters.");
    }
    let (method, cipher) = match auth {
        Auth::Open => ("open", "none"),
        Auth::Owe => ("OWE", "AES"),
        Auth::Wpa2 | Auth::Unknown => ("WPA2PSK", "AES"),
        Auth::Wpa3 => ("WPA3SAE", "AES"),
        Auth::Wep => return Err("WEP can be broken in minutes, so LinkDeck does not set it up. Update the router."),
        Auth::Enterprise => return Err("Work and school networks need the settings from your IT team. Join them once in Windows."),
    };
    let key = match auth {
        Auth::Open | Auth::Owe => String::new(),
        _ if !(8..=63).contains(&password.len()) => return Err("A Wi-Fi password has 8 to 63 characters."),
        _ => format!(
            "<sharedKey><keyType>passPhrase</keyType><protected>false</protected><keyMaterial>{}</keyMaterial></sharedKey>",
            xml(password)
        ),
    };
    let hex: String = ssid.bytes().map(|b| format!("{b:02X}")).collect();
    let name = xml(ssid);
    Ok(format!(
        "<?xml version=\"1.0\"?><WLANProfile xmlns=\"http://www.microsoft.com/networking/WLAN/profile/v1\">\
         <name>{name}</name><SSIDConfig><SSID><hex>{hex}</hex><name>{name}</name></SSID></SSIDConfig>\
         <connectionType>ESS</connectionType><connectionMode>auto</connectionMode><MSM><security>\
         <authEncryption><authentication>{method}</authentication><encryption>{cipher}</encryption>\
         <useOneX>false</useOneX></authEncryption>{key}</security></MSM></WLANProfile>"
    ))
}

/// True when a saved profile signs in with MS-CHAPv2, the method blocked by the October 2026 update (P1).
pub fn uses_mschapv2(profile_xml: &str) -> bool {

    let x = profile_xml.to_ascii_lowercase();
    x.contains("<useonex>true") && (x.contains("mschapv2") || x.contains(">26</type>") || x.contains(">26</eaptype>"))
}

/// One value of a saved profile, for example `auto` for `connectionMode`.
pub fn profile_value<'a>(profile_xml: &'a str, tag: &str) -> Option<&'a str> {
    let (_, rest) = profile_xml.split_once(&format!("<{tag}>"))?;
    Some(rest.split_once('<')?.0.trim())
}

/// How a saved network is protected, without asking Windows about the connection.
pub fn profile_security(profile_xml: &str) -> Option<String> {
    let name = match profile_value(profile_xml, "authentication")? {
        "open" if profile_value(profile_xml, "encryption") == Some("WEP") => return Some("WEP (old and weak)".into()),
        "open" => return Some("Open, not protected".into()),
        "WPAPSK" => "WPA",
        "WPA2PSK" => "WPA2",
        "WPA3SAE" => "WPA3",
        "OWE" => "Enhanced Open",
        "WPA" => "WPA for organizations",
        "WPA2" => "WPA2 for organizations",
        "WPA3" | "WPA3ENT" | "WPA3ENT192" => "WPA3 for organizations",
        other => other,
    };
    Some(crate::text::join([name.into(), profile_value(profile_xml, "encryption").unwrap_or_default().into()]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_profile_tells_how_it_is_protected() {
        let xml = profile_xml("Home", Auth::Wpa2, "correct horse").unwrap();
        assert_eq!(profile_security(&xml).as_deref(), Some("WPA2, AES"));
        assert!(profile_value(&xml, "connectionMode").is_some());
        assert_eq!(profile_security("<broken"), None);
        assert_eq!(profile_value("<a>unfinished", "a"), None);
    }

    fn ap(last: u8, khz: u32, rssi: i32) -> AccessPoint {
        AccessPoint { bssid: [0, 0, 0, 0, 0, last], ssid: "Home".into(), khz, width_mhz: 80, rssi, auth: Auth::Wpa2 }
    }

    #[test]
    fn bands_and_channels() {
        assert_eq!((Band::from_khz(2_437_000), channel(2_437_000)), (Some(Band::G2), 6));
        assert_eq!((Band::from_khz(5_180_000), channel(5_180_000)), (Some(Band::G5), 36));
        assert_eq!((Band::from_khz(5_955_000), channel(5_955_000)), (Some(Band::G6), 1));
        assert_eq!(channel(2_484_000), 14);
        assert_eq!(Band::from_khz(0), None);
    }

    #[test]
    fn grouping_puts_the_connected_network_first() {
        let mut other = ap(9, 5_180_000, -40);
        other.ssid = "Cafe".into();
        let n = group(vec![other, ap(1, 2_437_000, -70), ap(2, 5_180_000, -60)], &["Home".into()], Some("Home"));
        assert_eq!(n.len(), 2);
        assert_eq!((n[0].ssid.as_str(), n[0].points[0].bssid[5], n[0].saved), ("Home", 2, true));
    }

    #[test]
    fn advisor_needs_a_clear_gain() {
        let n = group(vec![ap(1, 5_180_000, -60), ap(2, 5_500_000, -53)], &[], None).remove(0);
        assert!(advise(&n, &[0, 0, 0, 0, 0, 1], false).is_none());
        let n = group(vec![ap(1, 5_180_000, -62), ap(2, 5_500_000, -53)], &[], None).remove(0);
        assert_eq!(advise(&n, &[0, 0, 0, 0, 0, 1], false).unwrap().1, MoveReason::Stronger { gain_db: 9 });
    }

    #[test]
    fn advisor_ends_a_bluetooth_clash_even_when_weaker() {
        let n = group(vec![ap(1, 2_437_000, -45), ap(2, 5_180_000, -65)], &[], None).remove(0);
        let (p, why) = advise(&n, &[0, 0, 0, 0, 0, 1], true).unwrap();
        assert_eq!((p.bssid[5], why), (2, MoveReason::EndsBluetoothClash));
        let far = group(vec![ap(1, 2_437_000, -45), ap(2, 5_180_000, -85)], &[], None).remove(0);
        assert!(advise(&far, &[0, 0, 0, 0, 0, 1], true).is_none());
    }

    #[test]
    fn a_fixed_cycle_is_found_and_noise_is_not() {
        let cycle: Vec<_> = (0..600).map(|t| (t, if t % 60 < 2 { 180_000 } else { 3_000 })).collect();
        assert_eq!(lag_cycle(&cycle), Some(60));
        let calm: Vec<_> = (0..600).map(|t| (t, 3_000 + t % 7 * 100)).collect();
        assert_eq!(lag_cycle(&calm), None);
        let random = [10, 31, 150, 420, 433, 590];
        let noise: Vec<_> = (0..600).map(|t| (t, if random.contains(&t) { 200_000 } else { 3_000 })).collect();
        assert_eq!(lag_cycle(&noise), None);
    }

    #[test]
    fn profiles_escape_their_input() {
        let x = profile_xml("A<b>&\"", Auth::Wpa3, "pass<word>&1").unwrap();
        assert!(x.contains("A&lt;b&gt;&amp;&quot;") && x.contains("pass&lt;word&gt;&amp;1") && x.contains("WPA3SAE"));
        assert!(profile_xml("Home", Auth::Wpa2, "short").is_err());
        assert!(profile_xml("Home", Auth::Wep, "12345678").is_err());
        assert!(profile_xml(&"x".repeat(33), Auth::Open, "").is_err());
    }

    #[test]
    fn work_sign_in_method_is_recognised() {
        assert!(uses_mschapv2("<useOneX>true</useOneX><Type>25</Type><Type xmlns='x'>26</Type>"));
        assert!(!uses_mschapv2("<useOneX>true</useOneX><Type>13</Type>"));
        assert!(!uses_mschapv2("<useOneX>false</useOneX><Type>26</Type>"));
    }
}
