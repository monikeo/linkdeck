// SPDX-License-Identifier: GPL-3.0-only
//! Writes a crash down before the program ends, so its cause can be found later.

use ld_core::crash::{FILE, careful_line, gave_up, line, recent, short_place};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU32, Ordering};
use windows::Win32::Foundation::HMODULE;
use windows::Win32::System::Diagnostics::Debug::{EXCEPTION_POINTERS, SetUnhandledExceptionFilter};
use windows::Win32::System::EventLog::*;
use windows::Win32::System::LibraryLoader::*;
use windows::Win32::System::Threading::{GetCurrentProcess, GetCurrentThreadId, TerminateProcess};
use windows::core::{HSTRING, PCWSTR, h};

const MAX: u64 = 64 * 1024;

struct Watched {
    program: &'static str,
    /// Services have no folder of their own that a person could read. They write to the Windows event log.
    folder: Option<PathBuf>,
    after: fn(usize),
}

static WATCHED: OnceLock<Watched> = OnceLock::new();

/// From now on, a crash of this program is written down. Then `after` runs, with the number of crashes in the
/// last ten minutes, this one included.
pub fn watch(program: &'static str, folder: Option<PathBuf>, after: fn(usize)) {
    if WATCHED.set(Watched { program, folder, after }).is_err() {
        return;
    }
    let before = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        // For the ones with a console.
        before(info);
        let place = info.location().map_or("unknown".into(), |l| format!("{}:{}", short_place(l.file()), l.line()));
        let p = info.payload();
        crashed(&place, p.downcast_ref::<&str>().copied().or_else(|| p.downcast_ref::<String>().map(String::as_str)).unwrap_or_default());
        if cfg!(panic = "abort") && WATCHED.get().is_some_and(|w| w.folder.is_some()) {
            // Windows would keep the program for four to five seconds to write a memory dump, and the new
            // one would wait. The line above already names the exact place.
            // SAFETY: ends this process and nothing else.
            let _ = unsafe { TerminateProcess(GetCurrentProcess(), 101) };
        }
    }));
    // SAFETY: the filter stays valid for the life of the process.
    unsafe { SetUnhandledExceptionFilter(Some(fault)) };
}

/// A fault outside of Rust, such as a bad address in a driver's or the toolkit's library.
unsafe extern "system" fn fault(info: *const EXCEPTION_POINTERS) -> i32 {
    // SAFETY: Windows passes valid pointers, or none.
    if let Some(r) = unsafe { info.as_ref().and_then(|i| i.ExceptionRecord.as_ref()) } {
        let at = r.ExceptionAddress as usize;
        let place = module(at).map_or(format!("{at:#x}"), |(name, start)| format!("{name}+{:#x}", at - start));
        crashed(&place, &format!("Windows error {:#010x}", r.ExceptionCode.0));
    }
    // Windows goes on with its own report.
    0
}

/// The file a piece of code came from, and where that file begins in memory.
fn module(at: usize) -> Option<(String, usize)> {
    let (mut m, mut b) = (HMODULE::default(), [0u16; 512]);
    // SAFETY: only looks the address up, and does not keep the module.
    unsafe {
        GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, PCWSTR(at as *const u16), &mut m).ok()?;
        GetModuleFileNameW(Some(m), &mut b);
    }
    let path = crate::util::from_wide(&b);
    Some((path.rsplit('\\').next()?.to_string(), m.0 as usize))
}

fn crashed(place: &str, message: &str) {
    static BY: AtomicU32 = AtomicU32::new(0);
    let Some(w) = WATCHED.get() else { return };
    // SAFETY: only asks for the number of this thread.
    let me = unsafe { GetCurrentThreadId() };
    match BY.compare_exchange(0, me, Ordering::SeqCst, Ordering::SeqCst) {
        Ok(_) => {}
        // A crash while a crash is written down would go round in circles.
        Err(by) if by == me => return,
        // Two threads crashed at once. The first one ends the program, after it wrote everything down and
        // started a new one. If this one went on now, the program would end before that.
        Err(_) => return std::thread::sleep(std::time::Duration::from_secs(10)),
    }
    let now = crate::system::now();
    let text = line(now, w.program, env!("CARGO_PKG_VERSION"), place, message);
    let many = match &w.folder {
        Some(f) => {
            add(f, &text);
            recent(&read(f), w.program, now)
        }
        None => {
            to_windows_log(&format!("The LinkDeck {} crashed at {place}: {message}", w.program));
            1
        }
    };
    (w.after)(many);
}

/// The written list of crashes.
pub fn read(folder: &Path) -> String {
    std::fs::read_to_string(folder.join(FILE)).unwrap_or_default()
}

fn add(folder: &Path, text: &str) {
    let path = folder.join(FILE);
    if std::fs::metadata(&path).is_ok_and(|m| m.len() > MAX) {
        let _ = std::fs::remove_file(&path);
    }
    let _ = std::fs::create_dir_all(folder);
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(path) {
        let _ = f.write_all(text.as_bytes());
    }
}

/// True for the one start after `program` had crashed too often to come back by itself.
pub fn start_carefully(program: &str, folder: &Path) -> bool {
    let careful = gave_up(&read(folder), program);
    if careful {
        add(folder, &careful_line(crate::system::now(), program, env!("CARGO_PKG_VERSION")));
    }
    careful
}

fn to_windows_log(text: &str) {
    let text = HSTRING::from(text);
    // SAFETY: the text outlives the call, and the source is closed once.
    unsafe {
        if let Ok(log) = RegisterEventSourceW(PCWSTR::null(), h!("LinkDeck")) {
            let _ = ReportEventW(log, EVENTLOG_ERROR_TYPE, 0, 1, None, 0, Some(&[PCWSTR(text.as_ptr())]), None);
            let _ = DeregisterEventSource(log);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ld_core::crash::for_report;

    #[test]
    fn a_crash_is_written_down_and_counted() {
        // This test program crashes in a thread. Tests unwind, so the program itself goes on.
        static COUNT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let folder = std::env::temp_dir().join(format!("linkdeck-crash-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&folder);
        watch("test", Some(folder.clone()), |n| COUNT.store(n, Ordering::SeqCst));
        assert!(std::thread::spawn(|| panic!("on purpose")).join().is_err());
        assert_eq!(COUNT.load(Ordering::SeqCst), 1);
        let all = for_report(&read(&folder), 5);
        assert!(all.len() == 1 && all[0].1.contains("ld-win/src/crash.rs:"), "{all:?}");
        assert!(read(&folder).contains("on purpose"));

        assert!(!start_carefully("test", &folder));
        for _ in 0..3 {
            add(&folder, &line(crate::system::now(), "test", "1", "x", ""));
        }
        assert!(start_carefully("test", &folder));
        assert!(!start_carefully("test", &folder), "only once");
        std::fs::remove_dir_all(&folder).unwrap();
    }

    #[test]
    fn an_address_names_its_file() {
        let (name, start) = module(an_address_names_its_file as fn() as usize).unwrap();
        assert!(name.ends_with(".exe") && start > 0);
        assert!(module(1).is_none());
    }
}
