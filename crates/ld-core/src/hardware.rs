// SPDX-License-Identifier: GPL-3.0-only
//! The numbers that hardware reports about itself, in words people know. A number without a known name
//! gives `None`, and then the screen leaves it out or shows the number itself.

use serde::{Deserialize, Serialize};

/// Hardware beside the four kinds LinkDeck controls. It is shown with all details, and LinkDeck does
/// not change it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Part {
    Display,
    WirelessDisplay,
    Mobile,
    Camera,
    Controller,
    Nfc,
    Usb4,
    CardReader,
    SignIn,
}

impl Part {
    pub fn label(self) -> &'static str {
        match self {
            Self::Display => "Display",
            Self::WirelessDisplay => "Wireless display",
            Self::Mobile => "Mobile data",
            Self::Camera => "Camera",
            Self::Controller => "Game controller",
            Self::Nfc => "NFC",
            Self::Usb4 => "Thunderbolt and USB4",
            Self::CardReader => "Card reader",
            Self::SignIn => "Fingerprint or face sign-in",
        }
    }
}

// ---- Wi-Fi -------------------------------------------------------------------------------------

/// `DOT11_PHY_TYPE`.
pub fn wifi_standard(phy: i32) -> Option<&'static str> {
    Some(match phy {
        4 => "802.11a",
        5 => "802.11b",
        6 => "802.11g",
        7 => "Wi-Fi 4 (802.11n)",
        8 => "Wi-Fi 5 (802.11ac)",
        9 => "WiGig (802.11ad)",
        10 => "Wi-Fi 6 (802.11ax)",
        11 => "Wi-Fi 7 (802.11be)",
        _ => return None,
    })
}

/// `DOT11_AUTH_ALGORITHM` and `DOT11_CIPHER_ALGORITHM` in one phrase.
pub fn wifi_security(auth: i32, cipher: i32) -> Option<String> {
    let auth = match auth {
        1 => return Some("Open, not protected".into()),
        2 => "Shared key",
        3 => "WPA for organizations",
        4 => "WPA",
        6 => "WPA2 for organizations",
        7 => "WPA2",
        8 => "WPA3 for organizations, 192 bit",
        9 => "WPA3",
        10 => "Enhanced Open",
        11 => "WPA3 for organizations",
        _ => return None,
    };
    let cipher = match cipher {
        1 | 5 | 257 => ", WEP",
        2 => ", TKIP (old and weak)",
        4 => ", AES (CCMP)",
        8 => ", AES (GCMP)",
        9 => ", AES 256 bit (GCMP)",
        10 => ", AES 256 bit (CCMP)",
        _ => "",
    };
    Some(format!("{auth}{cipher}"))
}

// ---- Bluetooth ---------------------------------------------------------------------------------

/// The link manager version, from the Bluetooth assigned numbers.
pub fn bluetooth_version(lmp: u8) -> Option<&'static str> {
    const NAMES: [&str; 17] = ["1.0b", "1.1", "1.2", "2.0", "2.1", "3.0", "4.0", "4.1", "4.2", "5.0", "5.1", "5.2", "5.3", "5.4", "6.0", "6.1", "6.2"];
    NAMES.get(usize::from(lmp)).copied()
}

/// Makers of Bluetooth chips, from the assigned company identifiers. Only common ones.
pub fn bluetooth_maker(id: u16) -> Option<&'static str> {
    Some(match id {
        0 => "Ericsson",
        1 => "Nokia",
        2 => "Intel",
        6 => "Microsoft",
        10 => "Qualcomm (CSR)",
        13 => "Texas Instruments",
        15 => "Broadcom",
        18 => "Zeevo",
        29 => "Qualcomm",
        48 => "STMicroelectronics",
        57 => "Integrated System Solution",
        69 | 70 => "MediaTek",
        72 => "Marvell",
        76 => "Apple",
        89 => "Nordic Semiconductor",
        93 => "Realtek",
        117 => "Samsung",
        224 => "Google",
        305 => "Infineon (Cypress)",
        301 => "Sony",
        _ => return None,
    })
}

/// What a classic device says it is, from its class of device.
pub fn bluetooth_class(class: u32) -> Option<&'static str> {
    let minor = (class >> 2) & 0x3F;
    Some(match (class >> 8) & 0x1F {
        1 => "Computer",
        2 => "Phone",
        3 => "Network access point",
        4 => match minor {
            1 => "Headset",
            2 => "Hands-free kit",
            4 => "Microphone",
            5 => "Loudspeaker",
            6 => "Headphones",
            7 => "Portable speaker",
            8 => "Car audio",
            _ => "Sound or video device",
        },
        5 => match (minor >> 4, minor & 0xF) {
            (1, _) => "Keyboard",
            (2, _) => "Mouse",
            (3, _) => "Keyboard with pointer",
            (_, 1) => "Joystick",
            (_, 2) => "Game controller",
            (_, 3) => "Remote control",
            _ => "Input device",
        },
        6 => "Printer, scanner or camera",
        7 => "Wearable",
        8 => "Toy",
        9 => "Health device",
        _ => return None,
    })
}

/// A service by the short number in its UUID. Only services that mean something to people.
pub fn bluetooth_service(short: u16) -> Option<&'static str> {
    Some(match short {
        0x1101 => "Serial port",
        0x1103 => "Dial-up network",
        0x1104 | 0x1133 => "Sync",
        0x1105 => "Receive files",
        0x1106 => "File transfer",
        0x1108 | 0x1112 => "Headset calls",
        0x110A => "Sends music (A2DP)",
        0x110B => "Plays music (A2DP)",
        0x110C | 0x110E | 0x110F => "Media buttons (AVRCP)",
        0x1115..=0x1117 => "Network over Bluetooth",
        0x111E | 0x111F => "Hands-free calls",
        0x1122 | 0x1123 | 0x1126 => "Printing",
        0x1124 | 0x1812 => "Keyboard, mouse or controller (HID)",
        0x112F => "Phone book",
        0x1132 | 0x1134 => "Messages",
        0x180D => "Heart rate",
        0x180F => "Battery level",
        0x184E..=0x1850 | 0x1853 => "LE Audio",
        _ => return None,
    })
}

// ---- USB ---------------------------------------------------------------------------------------

/// `0x0210` is version 2.1.
pub fn usb_version(bcd: u16) -> String {
    let (major, minor, sub) = (bcd >> 8, (bcd >> 4) & 0xF, bcd & 0xF);
    if sub == 0 { format!("{major:x}.{minor:x}") } else { format!("{major:x}.{minor:x}.{sub:x}") }
}

pub fn usb_class(class: u8) -> Option<&'static str> {
    Some(match class {
        0x01 => "Sound",
        0x02 | 0x0A => "Network or modem",
        0x03 => "Keyboard, mouse or controller",
        0x06 => "Camera or scanner",
        0x07 => "Printer",
        0x08 => "Storage",
        0x09 => "Hub",
        0x0B => "Smart card",
        0x0E => "Video",
        0x0F => "Health device",
        0x10 => "Sound and video",
        0x11 => "Billboard for an adapter",
        0xE0 => "Wireless controller",
        0xEF => "Several functions in one",
        0xFE | 0xFF => "Defined by its maker",
        // 0 means that each part of the device says for itself what it is.
        _ => return None,
    })
}

// ---- Displays ----------------------------------------------------------------------------------

/// How a picture gets to its display: `DISPLAYCONFIG_VIDEO_OUTPUT_TECHNOLOGY`.
pub fn display_link(kind: i32) -> &'static str {
    match kind {
        i32::MIN | 6 | 11 | 13 => "Built in",
        0 => "VGA",
        1..=3 | 8 | 9 | 14 => "TV cable",
        4 => "DVI",
        5 => "HDMI",
        10 => "DisplayPort",
        12 => "UDI",
        15 => "Wireless (Miracast)",
        16 => "USB display adapter",
        17 => "Virtual",
        18 => "DisplayPort over USB4",
        _ => "Unknown connection",
    }
}

/// What a display says about itself.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Edid {
    /// The three letters of the maker.
    pub maker: String,
    pub made: u32,
    /// Width and height of the picture in centimetres. Projectors say 0.
    pub size_cm: (u8, u8),
    pub name: Option<String>,
    pub serial: Option<String>,
}

impl Edid {
    /// The diagonal, the way displays are sold.
    pub fn inches(&self) -> Option<f64> {
        let (w, h) = (f64::from(self.size_cm.0), f64::from(self.size_cm.1));
        (w > 0.0 && h > 0.0).then(|| w.hypot(h) / 2.54)
    }
}

/// Reads the first 128 bytes. Anything that is not an EDID gives `None`.
pub fn edid(b: &[u8]) -> Option<Edid> {
    const HEAD: [u8; 8] = [0, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0];
    let b = b.get(..128)?;
    if b[..8] != HEAD || b.iter().fold(0u8, |a, x| a.wrapping_add(*x)) != 0 {
        return None;
    }
    let id = u16::from_be_bytes([b[8], b[9]]);
    let letter = |shift: u16| char::from(b'A' + ((id >> shift) & 0x1F).saturating_sub(1).min(25) as u8);
    let mut out = Edid { maker: [letter(10), letter(5), letter(0)].iter().collect(), made: 1990 + u32::from(b[17]), size_cm: (b[21], b[22]), name: None, serial: None };
    // Four blocks of 18 bytes. The ones that start with three zeros hold text.
    for d in b[54..126].as_chunks::<18>().0.iter().filter(|d| d[..3] == [0, 0, 0]) {
        let text: String = d[5..].iter().take_while(|c| **c != 0x0A).map(|c| char::from(*c)).filter(|c| !c.is_control()).collect();
        let text = Some(text.trim().to_string()).filter(|t| !t.is_empty());
        match d[3] {
            0xFC => out.name = text,
            0xFF => out.serial = text,
            _ => {}
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_read_as_people_write_them() {
        assert_eq!((usb_version(0x0200), usb_version(0x0320), usb_version(0x0201)), ("2.0".into(), "3.2".into(), "2.0.1".into()));
        assert_eq!((bluetooth_version(9), bluetooth_version(14), bluetooth_version(200)), (Some("5.0"), Some("6.0"), None));
        assert_eq!(wifi_standard(10), Some("Wi-Fi 6 (802.11ax)"));
        assert_eq!(wifi_security(7, 4).as_deref(), Some("WPA2, AES (CCMP)"));
        assert_eq!(wifi_security(1, 0).as_deref(), Some("Open, not protected"));
    }

    #[test]
    fn a_class_of_device_names_the_device() {
        assert_eq!(bluetooth_class(0x240404), Some("Headset"));
        assert_eq!(bluetooth_class(0x240418), Some("Headphones"));
        assert_eq!(bluetooth_class(0x002540), Some("Keyboard"));
        assert_eq!(bluetooth_class(0x002508), Some("Game controller"));
        assert_eq!(bluetooth_class(0x5A020C), Some("Phone"));
        assert_eq!(bluetooth_class(0), None);
    }

    fn sample() -> [u8; 128] {
        let mut b = [0u8; 128];
        b[..8].copy_from_slice(&[0, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0]);
        // D is 4, E is 5, L is 12.
        b[8..10].copy_from_slice(&((4u16 << 10) | (5 << 5) | 12).to_be_bytes());
        (b[17], b[21], b[22]) = (33, 60, 34);
        b[54..59].copy_from_slice(&[0, 0, 0, 0xFC, 0]);
        b[59..72].copy_from_slice(b"DELL U2723QE\n");
        b[127] = 0u8.wrapping_sub(b[..127].iter().fold(0, |a, x| a.wrapping_add(*x)));
        b
    }

    #[test]
    fn a_display_tells_its_name_age_and_size() {
        let e = edid(&sample()).unwrap();
        assert_eq!((e.maker.as_str(), e.made, e.name.as_deref()), ("DEL", 2023, Some("DELL U2723QE")));
        assert_eq!(e.inches().unwrap().round(), 27.0);
    }

    #[test]
    fn a_damaged_display_answer_is_refused() {
        let mut b = sample();
        b[60] ^= 1;
        assert_eq!(edid(&b), None);
        assert_eq!(edid(&b[..40]), None);
        assert_eq!(edid(&[]), None);
    }
}
