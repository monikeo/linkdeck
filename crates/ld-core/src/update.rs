// SPDX-License-Identifier: GPL-3.0-only
//! New versions of LinkDeck: which one is newer, and what the signed list of a release says about it.

use serde::{Deserialize, Serialize};
use std::fmt;

/// Where the releases are, on GitHub.
pub const PROJECT: &str = "monikeo/linkdeck";

/// The public half of the key that signs releases, as 128 hexadecimal digits. `scripts/sign-release.ps1` makes the
/// key. A test build, or somebody who publishes versions of their own, can set another one. With an empty one,
/// LinkDeck only tells about a new version and leaves the installation to the person.
pub const KEY: &str = match option_env!("LINKDECK_UPDATE_KEY") {
    Some(key) => key,
    None => "ddba2414c23043335f6765e716ac40ccabe9300c450041d0cd7dedf4381eeaccafaab5670fb050c83dc2b72fd2b3520dcf586bd96fffca9a861d2619b73e3dee",
};

/// The checksums of every file of a release, and the signature over them.
pub const SUMS: &str = "SHA256SUMS.txt";
pub const SIGNATURE: &str = "SHA256SUMS.txt.sig";

/// What an update replaces. `scripts/install.ps1` copies the same files.
pub const FILES: [&str; 7] = ["ld-ui.exe", "ld-agent.exe", "ld.exe", "ld-broker.exe", "ld-guard.exe", "LICENSE", "uninstall.ps1"];

const KIND: &str = if cfg!(target_arch = "aarch64") { "arm64" } else { "x64" };

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Version([u32; 3]);

impl Version {
    /// Exactly three numbers, such as 0.2.0.
    pub fn parse(text: &str) -> Option<Self> {
        let mut parts = text.split('.').map(|p| (1..=6).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_digit())).zip(text.split('.'));
        let mut next = || parts.next().filter(|p| p.0)?.1.parse().ok();
        let v = Self([next()?, next()?, next()?]);
        parts.next().is_none().then_some(v)
    }

    /// The version of this program.
    pub fn own() -> Self {
        Self::parse(env!("CARGO_PKG_VERSION")).unwrap_or(Self([0; 3]))
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let [a, b, c] = self.0;
        write!(f, "{a}.{b}.{c}")
    }
}

/// A version that is newer than this one.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Newer {
    pub version: String,
    /// LinkDeck can install it by itself. Otherwise it only opens the page.
    pub installs: bool,
}

/// The file with the programs for this kind of PC.
pub fn zip_name(v: Version) -> String {
    format!("LinkDeck-v{v}-{KIND}.zip")
}

/// The version in the list of checksums, and the checksum of its programs for this kind of PC. The name comes
/// from the signed list and not from the download page, so an old version cannot pose as a new one. A list with
/// one line that is not exactly as `sha256sum` writes it does not count at all.
pub fn offered(sums: &str) -> Option<(Version, [u8; 32])> {
    let mut found = None;
    for line in sums.lines() {
        let (sum, name) = line.split_at_checked(64)?;
        let sum: [u8; 32] = hex(sum)?.try_into().ok()?;
        let name = name.strip_prefix("  ").or_else(|| name.strip_prefix(" *"))?;
        let name = name.strip_prefix("./").unwrap_or(name);
        if name.contains(char::is_whitespace) {
            return None;
        }
        let of = name.strip_prefix("LinkDeck-v").and_then(|n| n.strip_suffix(".zip")?.strip_suffix(KIND)?.strip_suffix('-'));
        if let Some(v) = of.and_then(Version::parse)
            && found.replace((v, sum)).is_some()
        {
            return None;
        }
    }
    found
}

pub fn hex(text: &str) -> Option<Vec<u8>> {
    let b = text.as_bytes();
    (b.len().is_multiple_of(2) && b.iter().all(u8::is_ascii_hexdigit)).then(|| b.chunks(2).filter_map(|c| u8::from_str_radix(std::str::from_utf8(c).ok()?, 16).ok()).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_compare_as_numbers() {
        let v = |t| Version::parse(t).unwrap();
        assert!(v("0.10.0") > v("0.9.9") && v("1.0.0") > v("0.99.99") && v("0.1.0") == v("0.1.0"));
        assert_eq!(v("0.2.10").to_string(), "0.2.10");
        for bad in ["", "1", "1.2", "1.2.3.4", "1.2.x", "1.2.-3", "+1.2.3", "1..3", "v1.2.3", "1.2.3-beta", "1.2.99999999999"] {
            assert_eq!(Version::parse(bad), None, "{bad}");
        }
        assert_ne!(Version::own(), Version([0; 3]));
    }

    #[test]
    fn the_signed_list_says_which_version_it_is() {
        let (own, other) = (zip_name(Version([0, 2, 0])), zip_name(Version([0, 2, 0])).replace(KIND, "mips"));
        let (a, b) = ("ab".repeat(32), "cd".repeat(32));
        // The two ways in which sha256sum writes a line.
        for name in [format!("  ./{own}"), format!(" *{own}")] {
            let sums = format!("{b}  ./{other}\n{a}{name}\n{b}  ./LinkDeck-v0.2.0-source.zip\n");
            assert_eq!(offered(&sums), Some((Version([0, 2, 0]), [0xAB; 32])));
        }
        assert_eq!(offered(&format!("{b}  ./{other}\n")), None, "nothing for this kind of PC");
        assert_eq!(offered(&format!("{a}  {own}\n{b}  {own}\n")), None, "two answers are none");
        assert_eq!(offered(&format!("abc  {own}\n")), None);
        let good = format!("{a}  {own}\n");
        assert!(offered(&good).is_some());
        for odd in [format!("{b} {own}"), format!("{b}  {own} "), format!("{b}\t{own}"), "# note".into(), " ".into(), "é".repeat(40)] {
            assert_eq!(offered(&format!("{good}{odd}\n")), None, "{odd}");
        }
        assert_eq!(offered(""), None);
    }

    #[test]
    fn the_key_is_whole() {
        assert!(KEY.is_empty() || hex(KEY).is_some_and(|k| k.len() == 64), "one wrong digit, and nobody gets updates");
    }

    #[test]
    fn hexadecimal_digits_are_read_strictly() {
        assert_eq!(hex("00ffA0"), Some(vec![0, 255, 160]));
        for bad in ["0", "0g", "+1", "é"] {
            assert_eq!(hex(bad), None, "{bad}");
        }
    }
}