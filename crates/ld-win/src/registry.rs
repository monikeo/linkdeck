// SPDX-License-Identifier: GPL-3.0-only
//! Machine-wide values under HKLM\SOFTWARE\LinkDeck. Everyone may read them, only administrators can write,
//! so a program of the user cannot plant a false “saved network setting” for the broker to restore.

use ld_core::Result;
use windows::Win32::System::Registry::*;
use windows::core::{HSTRING, h};

use crate::util::{from_wide, wide, win32};

const ROOT: &HSTRING = h!(r"SOFTWARE\LinkDeck");
const INSTALL: &str = "install";

pub fn read(name: &str) -> Option<String> {
    text(ROOT, name)
}

/// A text value of Windows itself.
pub(crate) fn machine(key: &str, name: &str) -> Option<String> {
    text(&HSTRING::from(key), name)
}

fn text(key: &HSTRING, name: &str) -> Option<String> {
    let mut size = 0;
    let name = HSTRING::from(name);
    // SAFETY: the first call reads the size, the second fills a buffer of that size.
    unsafe {
        if RegGetValueW(HKEY_LOCAL_MACHINE, key, &name, RRF_RT_REG_SZ, None, None, Some(&mut size)).0 != 0 {
            return None;
        }
        let mut b = vec![0u16; size as usize / 2 + 1];
        size = (b.len() * 2) as u32;
        (RegGetValueW(HKEY_LOCAL_MACHINE, key, &name, RRF_RT_REG_SZ, None, Some(b.as_mut_ptr().cast()), Some(&mut size)).0 == 0).then(|| from_wide(&b))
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
