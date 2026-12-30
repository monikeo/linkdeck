// SPDX-License-Identifier: GPL-3.0-only
use ld_core::{Code, LdError, Result};
use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::core::PWSTR;

pub const ACCESS_DENIED: u32 = 5;

/// Turns a Win32 return code into a sentence. `what` completes “Windows could not …”.
pub fn win32(rc: u32, what: &str) -> Result<()> {
    match rc {
        0 => Ok(()),
        ACCESS_DENIED => Err(LdError {
            code: Code::NeedsAdmin,
            message: format!("Windows did not allow LinkDeck to {what}. It needs administrator rights."),
            windows: Some(rc),
        }),
        _ => Err(LdError::windows(rc, format!("Windows could not {what}."))),
    }
}

pub trait Ctx<T> {
    fn ctx(self, what: &str) -> Result<T>;
}

impl<T> Ctx<T> for windows::core::Result<T> {
    fn ctx(self, what: &str) -> Result<T> {
        self.map_err(|e| {
            let raw = e.code().0 as u32;
            // HRESULT_FROM_WIN32 keeps the Win32 code in the low word.
            let code = if raw >> 16 == 0x8007 { raw & 0xFFFF } else { raw };
            win32(code.max(1), what).unwrap_err()
        })
    }
}

/// A kernel handle that closes itself.
#[derive(Debug)]
pub struct Handle(pub HANDLE);

// SAFETY: kernel handles may be used from any thread.
unsafe impl Send for Handle {}
unsafe impl Sync for Handle {}

impl Drop for Handle {
    fn drop(&mut self) {
        if !self.0.is_invalid() && !self.0.0.is_null() {
            // SAFETY: this type owns the handle and closes it once.
            let _ = unsafe { CloseHandle(self.0) };
        }
    }
}

/// Text up to the first NUL.
pub fn from_wide(buffer: &[u16]) -> String {
    let end = buffer.iter().position(|c| *c == 0).unwrap_or(buffer.len());
    String::from_utf16_lossy(&buffer[..end])
}

pub fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

/// Reads a string Windows allocated. The caller still frees it.
///
/// # Safety
/// `p` is null or points to a NUL-terminated string.
pub unsafe fn read_pwstr(p: PWSTR) -> String {
    if p.is_null() { String::new() } else { unsafe { p.to_string() }.unwrap_or_default() }
}

/// Views the variable-length array at the end of a Windows list.
///
/// # Safety
/// `first` points to `count` valid items that live as long as `'a`.
pub unsafe fn items<'a, T>(first: *const T, count: u32) -> &'a [T] {
    if first.is_null() || count == 0 { &[] } else { unsafe { std::slice::from_raw_parts(first, count as usize) } }
}

/// A buffer aligned for any Windows struct.
pub fn aligned(bytes: usize) -> Vec<u64> {
    vec![0; bytes.div_ceil(8)]
}

pub fn guid_text(g: &windows::core::GUID) -> String {
    format!("{{{g:?}}}").to_lowercase()
}

/// Parses `{8-4-4-4-12}` without panicking on bad input.
pub fn parse_guid(text: &str) -> Option<windows::core::GUID> {
    let hex: String = text.trim_matches(['{', '}']).split('-').collect();
    (hex.len() == 32 && hex.bytes().all(|b| b.is_ascii_hexdigit()))
        .then(|| u128::from_str_radix(&hex, 16).ok())
        .flatten()
        .map(windows::core::GUID::from_u128)
}

pub fn mac_text(mac: &[u8]) -> String {
    mac.iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(":")
}

/// COM for every thread of this process that has not chosen something else, multithreaded.
///
/// It is asked for once and never given back. When each thread asks for itself, Windows shuts COM down and
/// unloads its libraries as soon as the last of these threads ends. The `windows` crate still holds pointers
/// into them then, and the next call crashes the program.
pub fn com() {
    static KEPT: std::sync::Once = std::sync::Once::new();
    KEPT.call_once(|| {
        // SAFETY: a plain call. The ticket is dropped on purpose, which leaves COM on until the process ends.
        let _ = unsafe { windows::Win32::System::Com::CoIncrementMTAUsage() };
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guids_round_trip() {
        let g = windows::core::GUID::from_u128(0x7dd42a49_5329_4832_8dfd_43d979153a88);
        assert_eq!(guid_text(&g), "{7dd42a49-5329-4832-8dfd-43d979153a88}");
        assert_eq!(parse_guid(&guid_text(&g)), Some(g));
        assert_eq!(parse_guid("{nonsense}"), None);
    }
}
