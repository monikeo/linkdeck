// SPDX-License-Identifier: GPL-3.0-only
//! Programs: where they are, who signed them, and closing them politely.

use ld_core::{Code, LdError, Result};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use windows::Win32::Foundation::*;
use windows::Win32::Security::Cryptography::*;
use windows::Win32::Security::WinTrust::*;
use windows::Win32::Storage::FileSystem::QueryDosDeviceW;
use windows::Win32::System::RemoteDesktop::{WTSEnumerateProcessesW, WTSFreeMemory};
use windows::Win32::System::Threading::*;
use windows::Win32::UI::WindowsAndMessaging::*;
use windows::core::{BOOL, HSTRING, PCWSTR, PWSTR};

use crate::util::{Handle, from_wide};

/// Drive letters by their kernel names, such as `\Device\HarddiskVolume3` for C.
fn drives() -> Vec<(String, String)> {
    (b'A'..=b'Z')
        .filter_map(|l| {
            let letter = format!("{}:", l as char);
            let mut b = [0u16; 260];
            let n = unsafe { QueryDosDeviceW(&HSTRING::from(&letter), Some(&mut b)) };
            (n > 0).then(|| (from_wide(&b), letter))
        })
        .collect()
}

/// The path of any process, also one this account may not open. The guard has limited rights, so it needs this.
/// Windows does not document this query, so every failure simply means “unknown”.
fn path_by_id(pid: u32) -> Option<PathBuf> {
    #[repr(C)]
    struct Query {
        pid: usize,
        length: u16,
        room: u16,
        buffer: *mut u16,
    }
    windows_core::link!("ntdll.dll" "system" fn NtQuerySystemInformation(class: u32, data: *mut Query, size: u32, got: *mut u32) -> i32);
    const PROCESS_PATH: u32 = 88;
    let mut b = vec![0u16; 16_384];
    let mut q = Query { pid: pid as usize, length: 0, room: (b.len() * 2 - 2) as u16, buffer: b.as_mut_ptr() };
    // SAFETY: the struct has the layout of the kernel's own, and the buffer is as long as it says.
    if unsafe { NtQuerySystemInformation(PROCESS_PATH, &mut q, size_of::<Query>() as u32, std::ptr::null_mut()) } < 0 || q.length == 0 {
        return None;
    }
    let native = String::from_utf16_lossy(&b[..usize::from(q.length) / 2]);
    let known = DRIVES.get_or_init(drives);
    let find = |list: &[(String, String)]| list.iter().find_map(|(device, letter)| native.strip_prefix(device.as_str()).filter(|r| r.starts_with('\\')).map(|r| PathBuf::from(format!("{letter}{r}"))));
    // A drive that was plugged in later is looked up again.
    find(known).or_else(|| find(&drives()))
}

static DRIVES: std::sync::OnceLock<Vec<(String, String)>> = std::sync::OnceLock::new();

pub fn path_of(pid: u32) -> Option<PathBuf> {
    open_path(pid).or_else(|| path_by_id(pid))
}

fn open_path(pid: u32) -> Option<PathBuf> {
    // SAFETY: limited query rights only; the buffer length is passed and updated.
    unsafe {
        let p = Handle(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?);
        let mut b = vec![0u16; 32_768];
        let mut n = b.len() as u32;
        QueryFullProcessImageNameW(p.0, PROCESS_NAME_WIN32, PWSTR(b.as_mut_ptr()), &mut n).ok()?;
        Some(PathBuf::from(from_wide(&b)))
    }
}

/// File names of every running program. Windows gives these even where it hides the path.
fn names() -> HashMap<u32, String> {
    let (mut list, mut n) = (std::ptr::null_mut(), 0);
    // SAFETY: Windows allocates the list, whose names are NUL-terminated, and it is freed here.
    unsafe {
        if WTSEnumerateProcessesW(None, 0, 1, &mut list, &mut n).is_err() || list.is_null() {
            return HashMap::new();
        }
        let out = std::slice::from_raw_parts(list, n as usize).iter().filter(|p| !p.pProcessName.is_null()).map(|p| (p.ProcessId, p.pProcessName.to_string().unwrap_or_default())).collect();
        WTSFreeMemory(list.cast());
        out
    }
}

/// Process paths, remembered so that a long connection list asks Windows once per program.
#[derive(Default)]
pub struct NameCache(HashMap<u32, String>, Option<HashMap<u32, String>>);

impl NameCache {
    pub fn path(&mut self, pid: u32) -> String {
        let (paths, all) = (&mut self.0, &mut self.1);
        paths
            .entry(pid)
            .or_insert_with(|| match pid {
                0 => "Closed program".into(),
                4 => "System".into(),
                _ => path_of(pid).map(|p| p.display().to_string()).or_else(|| all.get_or_insert_with(names).get(&pid).filter(|n| !n.is_empty()).cloned()).unwrap_or_else(|| "Closed program".into()),
            })
            .clone()
    }

    pub fn clear(&mut self) {
        self.0.clear();
        self.1 = None;
    }
}

/// The publisher in a valid signature inside the file. `None` when there is none.
/// Windows' own files are often signed in a catalogue instead, so the Windows folder counts as signed.
pub fn publisher(path: &Path) -> Option<String> {
    let file = HSTRING::from(path.as_os_str());
    let mut info = WINTRUST_FILE_INFO { cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32, pcwszFilePath: PCWSTR(file.as_ptr()), ..Default::default() };
    let mut data = WINTRUST_DATA {
        cbStruct: size_of::<WINTRUST_DATA>() as u32,
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwUnionChoice: WTD_CHOICE_FILE,
        dwStateAction: WTD_STATEACTION_VERIFY,
        // Never go online for this: the check must be quick and must not add traffic of its own.
        dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL,
        ..Default::default()
    };
    data.Anonymous.pFile = &mut info;
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    // SAFETY: the structs outlive both calls. The second call releases what the first one opened.
    unsafe {
        let valid = WinVerifyTrust(HWND(INVALID_HANDLE_VALUE.0), &mut action, (&raw mut data).cast()) == 0;
        let name = valid.then(|| {
            let chain = WTHelperGetProvSignerFromChain(WTHelperProvDataFromStateData(data.hWVTStateData), 0, false, 0);
            let cert = if chain.is_null() { std::ptr::null_mut() } else { WTHelperGetProvCertFromChain(chain, 0) };
            if cert.is_null() {
                return "a verified publisher".to_string();
            }
            let mut b = [0u16; 256];
            CertGetNameStringW((*cert).pCert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, None, Some(&mut b));
            ld_core::text::clean_name(&from_wide(&b))
        });
        data.dwStateAction = WTD_STATEACTION_CLOSE;
        WinVerifyTrust(HWND(INVALID_HANDLE_VALUE.0), &mut action, (&raw mut data).cast());
        name.or_else(|| in_windows_folder(path).then(|| "Microsoft Windows".to_string()))
    }
}

/// Folders that only administrators can write to. System32 has a few subfolders that any user can
/// write to, so only files directly inside it count, plus two subfolders known to be protected.
pub fn in_windows_folder(path: &Path) -> bool {
    let root = std::env::var_os("SystemRoot").map_or_else(|| PathBuf::from(r"C:\Windows"), PathBuf::from);
    let low = |p: &Path| p.to_string_lossy().to_lowercase();
    let (p, r) = (low(path), low(&root));
    let Some(inside) = p.strip_prefix(&format!("{r}\\")) else { return false };
    if inside.contains("..") {
        return false;
    }
    let direct = |folder: &str| inside.strip_prefix(folder).is_some_and(|file| !file.contains('\\'));
    inside == "explorer.exe"
        || direct("system32\\")
        || direct("syswow64\\")
        || direct("system32\\wbem\\")
        || inside.starts_with("system32\\driverstore\\")
        || inside.starts_with("systemapps\\")
}

/// Asks a program to close, as its own close button does, so unsaved work still prompts.
pub fn close(pid: u32) -> Result<()> {
    struct Search {
        pid: u32,
        sent: u32,
    }
    unsafe extern "system" fn each(window: HWND, param: LPARAM) -> BOOL {
        // SAFETY: `param` is the `Search` below, alive for the whole enumeration.
        unsafe {
            let s = &mut *(param.0 as *mut Search);
            let mut owner = 0;
            GetWindowThreadProcessId(window, Some(&mut owner));
            if owner == s.pid && IsWindowVisible(window).as_bool() && PostMessageW(Some(window), WM_CLOSE, WPARAM(0), LPARAM(0)).is_ok() {
                s.sent += 1;
            }
        }
        true.into()
    }
    let mut s = Search { pid, sent: 0 };
    let _ = unsafe { EnumWindows(Some(each), LPARAM(&raw mut s as isize)) };
    if s.sent > 0 {
        Ok(())
    } else {
        Err(LdError::new(Code::Unsupported, "That program has no window to close. Stop it in Task Manager if you are sure."))
    }
}

/// Waits for a program to end.
pub fn wait_exit(pid: u32, time: std::time::Duration) -> bool {
    match unsafe { OpenProcess(PROCESS_SYNCHRONIZE, false, pid) } {
        Ok(h) => unsafe { WaitForSingleObject(Handle(h).0, time.as_millis() as u32) == WAIT_OBJECT_0 },
        Err(_) => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn own_path_and_signatures() {
        let me = path_of(std::process::id()).unwrap();
        assert_eq!(me.canonicalize().unwrap(), std::env::current_exe().unwrap().canonicalize().unwrap());
        assert!(publisher(&me).is_none(), "a test build has no signature");
        let system = PathBuf::from(std::env::var_os("SystemRoot").unwrap()).join(r"System32\kernel32.dll");
        assert!(publisher(&system).unwrap().contains("Microsoft"));
    }

    #[test]
    fn only_the_real_windows_folder_counts() {
        assert!(in_windows_folder(Path::new(r"C:\Windows\System32\svchost.exe")));
        assert!(!in_windows_folder(Path::new(r"C:\Windows\Temp\bad.exe")));
        assert!(!in_windows_folder(Path::new(r"C:\Windows\System32\spool\drivers\color\bad.exe")));
        assert!(!in_windows_folder(Path::new(r"C:\Windows\System32\..\Temp\bad.exe")));
        assert!(!in_windows_folder(Path::new(r"D:\Windows\System32\bad.exe")));
    }
}
