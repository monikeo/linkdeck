// SPDX-License-Identifier: GPL-3.0-only
//! Reads what an access point says about itself. Anyone nearby can send these bytes,
//! so this is safe Rust that checks every length.

use crate::wifi::Auth;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Beacon {
    pub auth: Auth,
    pub width_mhz: u32,
}

/// `ies` is the list of information elements: one byte for the kind, one for the length, then the body.
pub fn parse(ies: &[u8], privacy: bool) -> Beacon {
    let mut out = Beacon { auth: if privacy { Auth::Wep } else { Auth::Open }, width_mhz: 20 };
    let mut rest = ies;
    while let [id, len, tail @ ..] = rest {
        let Some((body, next)) = tail.split_at_checked(*len as usize) else { break };
        rest = next;
        match (id, body) {
            // RSN: WPA2, WPA3, OWE or work sign-in.
            (48, body) => out.auth = rsn(body),
            // The original WPA, sent as a vendor element. RSN wins when both are present.
            (221, [0x00, 0x50, 0xF2, 0x01, ..]) if out.auth == Auth::Wep => out.auth = Auth::Wpa2,
            // HT operation: a secondary channel means 40 MHz.
            (61, [_, info, ..]) if info & 0b11 != 0 => out.width_mhz = out.width_mhz.max(40),
            // VHT operation: 80 MHz, or 160 when the two segment centres are 8 or more than 16 apart.
            (192, [width, seg0, seg1, ..]) if *width >= 1 => {
                let gap = seg0.abs_diff(*seg1);
                let wide = *width >= 2 || (*seg1 != 0 && (gap == 8 || gap > 16));
                out.width_mhz = out.width_mhz.max(if wide { 160 } else { 80 });
            }
            // HE operation (extension 36). The 6 GHz block holds the width when its flag is set.
            (255, [36, params @ ..]) => {
                if let Some(w) = he_width(params) {
                    out.width_mhz = out.width_mhz.max(w);
                }
            }
            // EHT operation (extension 106): width in the low 3 bits of the control byte.
            (255, [106, flags, _, _, _, _, control, ..]) if flags & 1 != 0 => {
                out.width_mhz = out.width_mhz.max(20 << (control & 0b111).min(4));
            }
            _ => {}
        }
    }
    out
}

fn he_width(p: &[u8]) -> Option<u32> {
    // 3 bytes of parameters, 1 of colour, 2 of rates, then the optional blocks.
    let flags = u32::from(*p.get(1)?) | u32::from(*p.get(2)?) << 8;
    let mut at = 6;
    at += if flags & (1 << 6) != 0 { 3 } else { 0 }; // VHT block
    at += if flags & (1 << 7) != 0 { 1 } else { 0 }; // co-hosted block
    (flags & (1 << 9) != 0).then(|| p.get(at + 1).map(|c| 20 << (c & 0b11)))?
}

fn rsn(b: &[u8]) -> Auth {
    let word = |at: usize| b.get(at..at + 2).map(|w| usize::from(u16::from_le_bytes([w[0], w[1]])));
    // Version, group cipher, then counted pairwise ciphers, then counted sign-in methods.
    let Some(ciphers) = word(6) else { return Auth::Unknown };
    let at = 8 + ciphers * 4;
    let Some(count) = word(at) else { return Auth::Unknown };
    let mut best = Auth::Unknown;
    for i in 0..count.min(16) {
        let Some([0x00, 0x0F, 0xAC, kind]) = b.get(at + 2 + i * 4..at + 6 + i * 4) else { continue };
        match kind {
            1 | 3 | 5 | 11 | 12 | 13 => return Auth::Enterprise,
            8 | 9 | 24 | 25 => best = Auth::Wpa3,
            18 => best = Auth::Owe,
            2 | 4 | 6 if best != Auth::Wpa3 => best = Auth::Wpa2,
            _ => {}
        }
    }
    best
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rsn_ie(akms: &[u8]) -> Vec<u8> {
        let mut b = vec![1, 0, 0, 0x0F, 0xAC, 4, 1, 0, 0, 0x0F, 0xAC, 4, akms.len() as u8, 0];
        for a in akms {
            b.extend([0, 0x0F, 0xAC, *a]);
        }
        let mut ie = vec![48, b.len() as u8];
        ie.extend(b);
        ie
    }

    #[test]
    fn sign_in_methods() {
        assert_eq!(parse(&rsn_ie(&[2]), true).auth, Auth::Wpa2);
        assert_eq!(parse(&rsn_ie(&[2, 8]), true).auth, Auth::Wpa3);
        assert_eq!(parse(&rsn_ie(&[8, 2]), true).auth, Auth::Wpa3);
        assert_eq!(parse(&rsn_ie(&[1]), true).auth, Auth::Enterprise);
        assert_eq!(parse(&rsn_ie(&[18]), true).auth, Auth::Owe);
        assert_eq!(parse(&[], true).auth, Auth::Wep);
        assert_eq!(parse(&[], false).auth, Auth::Open);
    }

    #[test]
    fn widths() {
        assert_eq!(parse(&[61, 2, 6, 1], false).width_mhz, 40);
        assert_eq!(parse(&[192, 5, 1, 42, 0, 0, 0], false).width_mhz, 80);
        assert_eq!(parse(&[192, 5, 1, 42, 50, 0, 0], false).width_mhz, 160);
        assert_eq!(parse(&[], false).width_mhz, 20);
    }

    /// Every possible cut and many random inputs must return without a panic.
    #[test]
    fn hostile_bytes_never_panic() {
        let mut good = rsn_ie(&[2, 8]);
        good.extend([192, 5, 1, 42, 50, 0, 0, 255, 9, 36, 0, 0, 2, 0, 0, 0, 1, 3]);
        for cut in 0..=good.len() {
            parse(&good[..cut], true);
        }
        let mut seed = 1u64;
        for _ in 0..200_000 {
            seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
            let mut bytes = Vec::new();
            for i in 0..(seed >> 58) {
                bytes.push((seed.rotate_left(i as u32 * 7) ^ (i * 31)) as u8);
            }
            if let Some(b) = bytes.first_mut() {
                *b = [48, 61, 192, 221, 255][(seed % 5) as usize];
            }
            parse(&bytes, seed & 1 == 0);
        }
    }
}
