// SPDX-License-Identifier: GPL-3.0-only
//! Machine-wide values under HKLM\SOFTWARE\LinkDeck. Everyone may read them, only administrators can write,
//! so a program of the user cannot plant a false “saved network setting” for the broker to restore.

use ld_core::Result;
use windows::Win32::System::Registry::*;
use windows::core::{HSTRING, PWSTR, h};

use crate::util::{from_wide, wide, win32};

const ROOT: &HSTRING = h!(r"SOFTWARE\LinkDeck");
const INSTALL: &str = "install";

pub fn read(name: &str) -> Option<String> {
    text(HKEY_LOCAL_MACHINE, ROOT, name)
}

/// A text value of Windows itself.
pub(crate) fn machine(key: &str, name: &str) -> Option<String> {
    text(HKEY_LOCAL_MACHINE, &HSTRING::from(key), name)
}

/// A value of Windows itself that is plain bytes.
pub(crate) fn machine_bytes(key: &str, name: &str) -> Vec<u8> {
    let (key, name) = (HSTRING::from(key), HSTRING::from(name));
    let (mut b, mut size) = (vec![0u8; 1024], 1024);
    // SAFETY: the buffer has the size that is given, and Windows says how much of it was filled.
    let rc = unsafe { RegGetValueW(HKEY_LOCAL_MACHINE, &key, &name, RRF_RT_REG_BINARY, None, Some(b.as_mut_ptr().cast()), Some(&mut size)) };
    b.truncate(if rc.0 == 0 { size as usize } else { 0 });
    b
}

/// The program of every browser that is installed for this PC or for this user.
pub fn browsers() -> Vec<String> {
    const LIST: &str = r"SOFTWARE\Clients\StartMenuInternet";
    let mut all = Vec::new();
    for root in [HKEY_LOCAL_MACHINE, HKEY_CURRENT_USER] {
        for name in keys_below(root, LIST) {
            let command = text(root, &HSTRING::from(format!(r"{LIST}\{name}\shell\open\command")), "");
            all.extend(command.and_then(|c| program_of(&c)));
        }
    }
    all.sort_unstable_by_key(|p| p.to_lowercase());
    all.dedup_by(|a, b| a.eq_ignore_ascii_case(b));
    all
}

/// The program in a command line, which can stand in quotes and have options behind it.
fn program_of(command: &str) -> Option<String> {
    let c = command.trim();
    let end = c.to_ascii_lowercase().find(".exe")? + 4;
    let path = c.strip_prefix('"').and_then(|r| r.split('"').next()).unwrap_or(&c[..end]);
    Some(path.trim().into())
}

fn keys_below(root: HKEY, key: &str) -> Vec<String> {
    let (mut h, mut all) = (HKEY::default(), Vec::new());
    // SAFETY: the key is closed below. Each call gets a fresh buffer and its length.
    unsafe {
        if RegOpenKeyExW(root, &HSTRING::from(key), None, KEY_READ, &mut h).0 != 0 {
            return all;
        }
        for i in 0..200 {
            let (mut b, mut n) = ([0u16; 256], 256);
            if RegEnumKeyExW(h, i, Some(PWSTR(b.as_mut_ptr())), &mut n, None, None, None, None).0 != 0 {
                break;
            }
            all.push(from_wide(&b));
        }
        let _ = RegCloseKey(h);
    }
    all
}

fn text(root: HKEY, key: &HSTRING, name: &str) -> Option<String> {
    let mut size = 0;
    let name = HSTRING::from(name);
    // SAFETY: the first call reads the size, the second fills a buffer of that size.
    unsafe {
        if RegGetValueW(root, key, &name, RRF_RT_REG_SZ, None, None, Some(&mut size)).0 != 0 {
            return None;
        }
        let mut b = vec![0u16; size as usize / 2 + 1];
        size = (b.len() * 2) as u32;
        (RegGetValueW(root, key, &name, RRF_RT_REG_SZ, None, Some(b.as_mut_ptr().cast()), Some(&mut size)).0 == 0).then(|| from_wide(&b))
    }
}

/// A number for this installation of the services. It is 0 for a portable copy, and new after an uninstall.
pub fn install_number() -> i64 {
    read(INSTALL).and_then(|n| n.parse().ok()).unwrap_or(0)
}

/// Draws the number, unless this is an update of an installation that has one.
pub fn number_install() -> Result<()> {
    if install_number() != 0 {
        return Ok(());
    }
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
    write(INSTALL, &(now.as_micros() as i64).max(1).to_string())
}

/// Writes the version of this program where “Installed apps” shows it. Nothing happens without that entry.
pub fn note_version(version: &str) -> Result<()> {
    const ENTRY: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\LinkDeck";
    if machine(ENTRY, "DisplayName").is_none() {
        return Ok(());
    }
    let data = wide(version);
    // SAFETY: the data length is given in bytes and includes the NUL.
    let rc = unsafe { RegSetKeyValueW(HKEY_LOCAL_MACHINE, &HSTRING::from(ENTRY), h!("DisplayVersion"), REG_SZ.0, Some(data.as_ptr().cast()), (data.len() * 2) as u32) };
    win32(rc.0, "note the new version")
}

pub fn write(name: &str, value: &str) -> Result<()> {
    let data = wide(value);
    // SAFETY: the data length is given in bytes and includes the NUL.
    let rc = unsafe { RegSetKeyValueW(HKEY_LOCAL_MACHINE, ROOT, &HSTRING::from(name), REG_SZ.0, Some(data.as_ptr().cast()), (data.len() * 2) as u32) };
    win32(rc.0, "save LinkDeck's system settings")
}

pub fn delete(name: &str) -> Result<()> {
    match unsafe { RegDeleteKeyValueW(HKEY_LOCAL_MACHINE, ROOT, &HSTRING::from(name)) }.0 {
        2 => Ok(()),
        rc => win32(rc, "remove LinkDeck's system settings"),
    }
}

/// Whether the agent starts when this user signs in. A normal entry the user can see in Task Manager.
pub fn start_at_sign_in(program: Option<&std::path::Path>) -> Result<()> {
    let key = h!(r"Software\Microsoft\Windows\CurrentVersion\Run");
    let rc = match program {
        Some(p) => {
            let data = wide(&format!("\"{}\" --background", p.display()));
            // SAFETY: the data length is given in bytes and includes the NUL.
            unsafe { RegSetKeyValueW(HKEY_CURRENT_USER, key, h!("LinkDeck"), REG_SZ.0, Some(data.as_ptr().cast()), (data.len() * 2) as u32) }
        }
        None => unsafe { RegDeleteKeyValueW(HKEY_CURRENT_USER, key, h!("LinkDeck")) },
    };
    if rc.0 == 2 { Ok(()) } else { win32(rc.0, "change what starts at sign-in") }
}

/// Removes every value, for the uninstaller.
pub fn delete_all() -> Result<()> {
    match unsafe { RegDeleteTreeW(HKEY_LOCAL_MACHINE, ROOT) }.0 {
        2 => Ok(()),
        rc => win32(rc, "remove LinkDeck's system settings"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_program_of_a_command() {
        let p = |c: &str| program_of(c).unwrap();
        assert_eq!(p(r#""C:\Program Files\Mozilla Firefox\firefox.exe""#), r"C:\Program Files\Mozilla Firefox\firefox.exe");
        assert_eq!(p(r#""C:\Program Files\X\x.exe" --start "C:\y.exe""#), r"C:\Program Files\X\x.exe");
        assert_eq!(p(r"C:\Program Files\Internet Explorer\IEXPLORE.EXE -nohome"), r"C:\Program Files\Internet Explorer\IEXPLORE.EXE");
        assert_eq!(program_of("rundll32"), None);
        assert_eq!(program_of(""), None);
    }

    #[test]
    fn windows_always_has_a_browser() {
        let all = browsers();
        assert!(all.iter().any(|p| p.to_lowercase().ends_with(".exe")), "{all:?}");
    }
}
