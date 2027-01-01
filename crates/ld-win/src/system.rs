// SPDX-License-Identifier: GPL-3.0-only
//! Thread pool, sleep and resume, efficiency mode, clock, and the broker's own prompt.

use ld_core::{Code, LdError, Result};
use std::ffi::c_void;
use std::time::{SystemTime, UNIX_EPOCH};
use windows::Win32::Foundation::HANDLE;
use windows::Win32::System::Power::*;
use windows::Win32::System::Registry::*;
use windows::Win32::System::RemoteDesktop::*;
use windows::Win32::System::Threading::*;
use windows::Win32::UI::WindowsAndMessaging::*;
use windows::core::{HSTRING, PWSTR, h};

use crate::util::Ctx;

/// Whether this person is at the PC now, and not another one who signed in as well.
pub fn is_at_the_screen() -> bool {
    let (mut p, mut n) = (PWSTR::null(), 0);
    // SAFETY: Windows allocates the answer, which is read once and then freed.
    unsafe {
        if WTSQuerySessionInformationW(None, WTS_CURRENT_SESSION, WTSConnectState, &mut p, &mut n).is_err() {
            return true;
        }
        let state = p.0.cast::<WTS_CONNECTSTATE_CLASS>().read_unaligned();
        WTSFreeMemory(p.0.cast());
        state == WTSActive
    }
}

pub fn now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64)
}

/// `2026-12-29`, in UTC, without a date library.
pub fn date_text(unix: i64) -> String {
    let z = unix.div_euclid(86_400) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let (d, m) = (doy - (153 * mp + 2) / 5 + 1, if mp < 10 { mp + 3 } else { mp - 9 });
    format!("{:04}-{m:02}-{d:02}", yoe + era * 400 + i64::from(m <= 2))
}

/// How far the user's clock is from UTC at that moment, in seconds. Summer time counts.
fn local_offset(unix: i64) -> i64 {
    use windows::Win32::Foundation::{FILETIME, SYSTEMTIME};
    use windows::Win32::System::Time::{FileTimeToSystemTime, SystemTimeToFileTime, SystemTimeToTzSpecificLocalTime};
    const TICKS: i64 = 10_000_000;
    let ticks = (unix + 11_644_473_600) * TICKS;
    let (mut utc, mut local, mut out) = (SYSTEMTIME::default(), SYSTEMTIME::default(), FILETIME::default());
    // SAFETY: every pointer is valid for its call.
    let done = unsafe {
        FileTimeToSystemTime(&FILETIME { dwLowDateTime: ticks as u32, dwHighDateTime: (ticks >> 32) as u32 }, &mut utc)
            .and_then(|()| SystemTimeToTzSpecificLocalTime(None, &utc, &mut local))
            .and_then(|()| SystemTimeToFileTime(&local, &mut out))
    };
    done.map_or(0, |()| ((i64::from(out.dwHighDateTime) << 32 | i64::from(out.dwLowDateTime)) - ticks) / TICKS)
}

/// A moment on the user's own clock: `Today 14:05`, `Yesterday 09:30`, or the date and the time.
pub fn local_text(unix: i64) -> String {
    let at = |t: i64| t + local_offset(t);
    let (then, today) = (at(unix), at(now()).div_euclid(86_400));
    let s = then.rem_euclid(86_400);
    let day = match then.div_euclid(86_400) - today {
        0 => "Today".into(),
        -1 => "Yesterday".into(),
        1 => "Tomorrow".into(),
        _ => date_text(then),
    };
    format!("{day} {:02}:{:02}", s / 3600, s / 60 % 60)
}

/// The same moment inside a sentence: `today 14:05`.
pub fn local_text_inside(unix: i64) -> String {
    let mut s = local_text(unix);
    s[..1].make_ascii_lowercase();
    s
}

type Job = Box<dyn FnOnce() + Send>;

unsafe extern "system" fn run_job(_: PTP_CALLBACK_INSTANCE, context: *mut c_void) {
    // SAFETY: `context` is the box made in `spawn`, taken back exactly once.
    let job = unsafe { Box::from_raw(context.cast::<Job>()) };
    job();
}

/// Runs blocking work on the Windows thread pool, never on the state thread.
pub fn spawn(job: impl FnOnce() + Send + 'static) {
    let context = Box::into_raw(Box::new(Box::new(job) as Job));
    if unsafe { TrySubmitThreadpoolCallback(Some(run_job), Some(context.cast()), None) }.is_err() {
        // SAFETY: Windows did not take the job, so this is still the only owner.
        let job = unsafe { Box::from_raw(context) };
        std::thread::spawn(*job);
    }
}

/// A named signal between LinkDeck's own programs in one Windows session, for example “show the window”.
pub struct Signal(crate::util::Handle);

impl Signal {
    pub fn create(name: &str) -> Result<Self> {
        unsafe { CreateEventW(None, false, false, &HSTRING::from(format!("Local\\{name}"))) }.map(|h| Self(crate::util::Handle(h))).ctx("make a signal")
    }

    /// Makes a signal that stands for “I am running”. `None` when another copy has it already.
    pub fn claim(name: &str) -> Result<Option<Self>> {
        let made = Self::create(name)?;
        // SAFETY: reads the code that `CreateEventW` set on this thread, with no call in between.
        let taken = unsafe { windows::Win32::Foundation::GetLastError() } == windows::Win32::Foundation::ERROR_ALREADY_EXISTS;
        Ok((!taken).then_some(made))
    }

    pub fn exists(name: &str) -> bool {
        unsafe { OpenEventW(EVENT_MODIFY_STATE, false, &HSTRING::from(format!("Local\\{name}"))) }.map(crate::util::Handle).is_ok()
    }

    /// The signal stays raised until somebody waits for it, also somebody who starts only later.
    pub fn raise(&self) {
        let _ = unsafe { SetEvent(self.0.0) };
    }

    /// Waits for the signal. False when `time` passed first.
    pub fn wait(&self, time: Option<std::time::Duration>) -> bool {
        let ms = time.map_or(INFINITE, |t| t.as_millis() as u32);
        unsafe { WaitForSingleObject(self.0.0, ms) == windows::Win32::Foundation::WAIT_OBJECT_0 }
    }
}

/// Tells Windows this process is background work: slower clock, less power.
pub fn efficiency_mode(on: bool) {
    let state = PROCESS_POWER_THROTTLING_STATE {
        Version: PROCESS_POWER_THROTTLING_CURRENT_VERSION,
        ControlMask: PROCESS_POWER_THROTTLING_EXECUTION_SPEED,
        StateMask: if on { PROCESS_POWER_THROTTLING_EXECUTION_SPEED } else { 0 },
    };
    // SAFETY: the struct matches the class and its size is given. Older versions ignore it.
    unsafe {
        let me = GetCurrentProcess();
        let _ = SetProcessInformation(me, ProcessPowerThrottling, (&raw const state).cast(), size_of_val(&state) as u32);
        let _ = SetPriorityClass(me, if on { IDLE_PRIORITY_CLASS } else { NORMAL_PRIORITY_CLASS });
    }
}

/// Lets LinkDeck's window come to the front after a click on the tray icon or in the Start menu.
pub fn allow_window_in_front() {
    let _ = unsafe { AllowSetForegroundWindow(ASFW_ANY) };
}

type PowerSink = Box<dyn Fn(bool) + Send + Sync>;

unsafe extern "system" fn power_changed(context: *const c_void, kind: u32, _: *const c_void) -> u32 {
    let awake = match kind {
        PBT_APMSUSPEND => false,
        PBT_APMRESUMEAUTOMATIC => true,
        _ => return 0,
    };
    // SAFETY: the sink is never freed once registered.
    unsafe { (*context.cast::<PowerSink>())(awake) };
    0
}

/// Calls back with `false` before sleep and `true` after it, for the life of the process.
pub fn on_power(sink: impl Fn(bool) + Send + Sync + 'static) -> Result<()> {
    let sink: PowerSink = Box::new(sink);
    let sink: &'static PowerSink = Box::leak(Box::new(sink));
    let p: &'static mut DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS =
        Box::leak(Box::new(DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS { Callback: Some(power_changed), Context: std::ptr::from_ref(sink).cast_mut().cast() }));
    let mut registration = std::ptr::null_mut();
    // SAFETY: both the parameters and the sink live for ever.
    let rc = unsafe { PowerRegisterSuspendResumeNotification(DEVICE_NOTIFY_CALLBACK, HANDLE(std::ptr::from_mut(p).cast()), &mut registration) };
    crate::util::win32(rc.0, "watch for sleep and resume")
}

type BatterySink = Box<dyn Fn() + Send + Sync>;

unsafe extern "system" fn battery_changed(context: *const c_void, _: u32, _: *const c_void) -> u32 {
    // SAFETY: the sink is freed only after both registrations are gone.
    unsafe { (*context.cast::<BatterySink>())() };
    0
}

/// Calls back when the battery level or the charger changes, until dropped. The first call comes at once.
pub struct BatteryWatch {
    handles: [HPOWERNOTIFY; 2],
    sink: *mut BatterySink,
}

// SAFETY: the handles and the boxed sink may be used and released from any thread.
unsafe impl Send for BatteryWatch {}

impl BatteryWatch {
    pub fn new(sink: impl Fn() + Send + Sync + 'static) -> Result<Self> {
        let sink: *mut BatterySink = Box::into_raw(Box::new(Box::new(sink)));
        let mut this = Self { handles: Default::default(), sink };
        let p = DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS { Callback: Some(battery_changed), Context: sink.cast() };
        for (slot, what) in this.handles.iter_mut().zip([windows::Win32::System::SystemServices::GUID_BATTERY_PERCENTAGE_REMAINING, windows::Win32::System::SystemServices::GUID_ACDC_POWER_SOURCE]) {
            let mut h = std::ptr::null_mut();
            // SAFETY: Windows copies the parameters, and the sink outlives the registration.
            let rc = unsafe { PowerSettingRegisterNotification(&what, DEVICE_NOTIFY_CALLBACK, HANDLE((&raw const p).cast_mut().cast()), &mut h) };
            crate::util::win32(rc.0, "watch the battery")?;
            *slot = HPOWERNOTIFY(h as isize);
        }
        Ok(this)
    }
}

impl Drop for BatteryWatch {
    fn drop(&mut self) {
        // SAFETY: Windows waits for running callbacks, so the sink is free afterwards.
        unsafe {
            for h in self.handles.iter().filter(|h| h.0 != 0) {
                let _ = PowerSettingUnregisterNotification(*h);
            }
            drop(Box::from_raw(self.sink));
        }
    }
}

/// Battery percent, only while the PC runs on battery.
pub fn on_battery() -> Option<u8> {
    let mut s = SYSTEM_POWER_STATUS::default();
    unsafe { GetSystemPowerStatus(&mut s) }.ok()?;
    (s.ACLineStatus == 0 && s.BatteryLifePercent <= 100).then_some(s.BatteryLifePercent)
}

/// `26300.10251`. Used in the driver journal and reports, never to decide what works.
pub fn os_build() -> String {
    let key = h!(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion");
    let mut ubr = 0u32;
    let mut size = 4;
    let mut b = [0u16; 32];
    let mut n = size_of_val(&b) as u32;
    // SAFETY: each buffer is passed with its size in bytes.
    unsafe {
        let _ = RegGetValueW(HKEY_LOCAL_MACHINE, key, h!("CurrentBuild"), RRF_RT_REG_SZ, None, Some(b.as_mut_ptr().cast()), Some(&mut n));
        let _ = RegGetValueW(HKEY_LOCAL_MACHINE, key, h!("UBR"), RRF_RT_REG_DWORD, None, Some((&raw mut ubr).cast()), Some(&mut size));
    }
    format!("{}.{ubr}", crate::util::from_wide(&b))
}

/// Asks the person at the screen of `session`, from a service that has no window of its own.
/// Programs of the user cannot click it, because the prompt belongs to a system process.
pub fn ask_user(session: u32, title: &str, question: &str, seconds: u32) -> Result<()> {
    let (t, q) = (HSTRING::from(title), HSTRING::from(question));
    let mut answer = MESSAGEBOX_RESULT(0);
    let style = MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2 | MB_SETFOREGROUND | MB_TOPMOST;
    // SAFETY: lengths are in bytes, as documented for this call.
    unsafe { WTSSendMessageW(None, session, &t, (t.len() * 2) as u32, &q, (q.len() * 2) as u32, style, seconds, &mut answer, true) }.ctx("ask for your permission")?;
    match answer {
        IDYES => Ok(()),
        IDNO => Err(LdError::new(Code::Cancelled, "You said no, so nothing was changed.")),
        _ => Err(LdError::new(Code::Timeout, "Nobody answered the question, so nothing was changed.")),
    }
}

/// Asks Windows for a restore point before a driver change. False when Windows does not make one,
/// for example because system protection is off.
pub fn restore_point(title: &str) -> bool {
    use windows::Win32::System::Restore::*;
    let mut p = RESTOREPOINTINFOW { dwEventType: BEGIN_SYSTEM_CHANGE, dwRestorePtType: DEVICE_DRIVER_INSTALL, ..Default::default() };
    let mut text = [0u16; 256];
    for (to, from) in text.iter_mut().zip(title.encode_utf16().take(63)) {
        *to = from;
    }
    p.szDescription = text;
    let mut status = STATEMGRSTATUS::default();
    // SAFETY: both structs live until the calls return.
    unsafe {
        let made = SRSetRestorePointW(&p, &mut status).as_bool();
        if made {
            p.dwEventType = END_SYSTEM_CHANGE;
            p.llSequenceNumber = status.llSequenceNumber;
            let _ = SRSetRestorePointW(&p, &mut status);
        }
        made
    }
}

/// True when this process holds administrator rights.
pub fn is_admin() -> bool {
    use windows::Win32::Security::*;
    let mut t = HANDLE::default();
    // SAFETY: the token is closed by `Handle`, and the struct matches the class.
    unsafe {
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut t).is_err() {
            return false;
        }
        let t = crate::util::Handle(t);
        let (mut e, mut n) = (TOKEN_ELEVATION::default(), 0);
        GetTokenInformation(t.0, TokenElevation, Some((&raw mut e).cast()), size_of::<TOKEN_ELEVATION>() as u32, &mut n).is_ok() && e.TokenIsElevated != 0
    }
}

/// Starts a program with administrator rights, after Windows asked the person, and waits for its end. Returns
/// its exit code.
pub fn run_as_admin(program: &std::path::Path, arguments: &str) -> Result<u32> {
    use windows::Win32::UI::Shell::*;
    let (file, arguments) = (HSTRING::from(program), HSTRING::from(arguments));
    let mut info = SHELLEXECUTEINFOW {
        cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC | SEE_MASK_FLAG_NO_UI,
        // Without the window that the person just used, the question could wait behind it.
        hwnd: unsafe { GetForegroundWindow() },
        lpVerb: windows::core::PCWSTR(h!("runas").as_ptr()),
        lpFile: windows::core::PCWSTR(file.as_ptr()),
        lpParameters: windows::core::PCWSTR(arguments.as_ptr()),
        nShow: SW_HIDE.0,
        ..Default::default()
    };
    // SAFETY: the texts outlive the call, and the process handle is closed by `Handle`.
    unsafe {
        match ShellExecuteExW(&mut info) {
            // 1223: the person said no, or nobody answered.
            Err(e) if e.code().0 as u32 & 0xFFFF == 1223 => return Err(LdError::new(Code::Cancelled, "Windows did not get your permission, so nothing was changed.")),
            r => r.ctx("start a program with administrator rights")?,
        }
        let process = crate::util::Handle(info.hProcess);
        WaitForSingleObject(process.0, INFINITE);
        let mut code = 0;
        GetExitCodeProcess(process.0, &mut code).ctx("learn how the program ended")?;
        Ok(code)
    }
}

/// Reads a password without showing it. From a file or another program it reads one line.
pub fn read_secret(prompt: &str) -> Result<ld_core::command::Secret> {
    use windows::Win32::System::Console::*;
    eprint!("{prompt}");
    let console = unsafe { GetStdHandle(STD_INPUT_HANDLE) }.ok().and_then(|h| {
        let mut mode = CONSOLE_MODE::default();
        unsafe { GetConsoleMode(h, &mut mode) }.ok().map(|()| (h, mode))
    });
    if let Some((h, mode)) = console {
        unsafe { SetConsoleMode(h, mode & !ENABLE_ECHO_INPUT) }.ctx("hide the password while you type")?;
    }
    let mut line = String::new();
    let read = std::io::stdin().read_line(&mut line);
    if let Some((h, mode)) = console {
        let _ = unsafe { SetConsoleMode(h, mode) };
        eprintln!();
    }
    read.map_err(|e| LdError::new(Code::BadRequest, format!("Nothing could be read ({e}).")))?;
    let secret = ld_core::command::Secret::new(line.trim_end_matches(['\r', '\n']));
    // The line itself must not stay in memory either.
    drop(ld_core::command::Secret::new(line));
    Ok(secret)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates() {
        assert_eq!(date_text(0), "1970-01-01");
        assert_eq!(date_text(951_782_400), "2000-02-29");
        assert_eq!(date_text(1_798_588_800), "2026-12-30");
        assert_eq!(date_text(-86_400), "1969-12-31");
    }

    #[test]
    fn jobs_run_on_the_pool() {
        let (tx, rx) = std::sync::mpsc::channel();
        for i in 0..20 {
            let tx = tx.clone();
            spawn(move || tx.send(i).unwrap());
        }
        let mut got: Vec<i32> = (0..20).map(|_| rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap()).collect();
        got.sort_unstable();
        assert_eq!(got, (0..20).collect::<Vec<_>>());
    }

    #[test]
    fn a_signal_waits_for_a_listener_that_starts_later() {
        let name = format!("LinkDeck.test.{}", std::process::id());
        let ours = Signal::claim(&name).unwrap().expect("nobody else has it");
        assert!(Signal::claim(&name).unwrap().is_none() && Signal::exists(&name));
        ours.raise();
        let later = Signal::create(&name).unwrap();
        let soon = Some(std::time::Duration::from_millis(1));
        assert!(later.wait(soon));
        assert!(!later.wait(soon), "one raise wakes one listener");
        drop((ours, later));
        assert!(!Signal::exists(&name));
    }

    #[test]
    fn the_battery_watch_reports_at_once() {
        let (tx, rx) = std::sync::mpsc::channel();
        let _w = BatteryWatch::new(move || {
            let _ = tx.send(());
        })
        .unwrap();
        rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap();
    }

    #[test]
    fn the_build_number_is_real() {
        assert!(os_build().split('.').next().unwrap().parse::<u32>().unwrap() >= 19_044);
    }
}
