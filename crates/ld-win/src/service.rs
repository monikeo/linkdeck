// SPDX-License-Identifier: GPL-3.0-only
//! Windows services: installing LinkDeck's two, running as one, and restarting the three the repairs need.

use ld_core::{Code, LdError, Result};
use std::path::Path;
use std::sync::OnceLock;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::time::{Duration, Instant};
use windows::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
use windows::Win32::Security::{DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR};
use windows::Win32::System::Services::*;
use windows::core::{HSTRING, PCWSTR, PWSTR};

use crate::util::{Ctx, wide};

pub const BROKER: &str = "LinkDeckBroker";
pub const GUARD: &str = "LinkDeckGuard";

struct Sc(SC_HANDLE);
impl Drop for Sc {
    fn drop(&mut self) {
        // SAFETY: opened by the service manager and closed once.
        let _ = unsafe { CloseServiceHandle(self.0) };
    }
}

fn manager(access: u32) -> Result<Sc> {
    unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), access) }.map(Sc).ctx("open the service manager")
}

fn open(name: &str, access: u32) -> Result<Sc> {
    let m = manager(SC_MANAGER_CONNECT)?;
    unsafe { OpenServiceW(m.0, &HSTRING::from(name), access) }.map(Sc).map_err(|e| match e.code().0 as u32 & 0xFFFF {
        1060 => LdError::new(Code::NotFound, format!("The service {name} is not installed.")),
        5 => LdError::new(Code::NeedsAdmin, "Changing a Windows service needs administrator rights."),
        c => LdError::windows(c, format!("Windows could not open the service {name}.")),
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Missing,
    Stopped,
    Running,
    Changing,
}

fn state(s: &Sc) -> Status {
    let mut st = SERVICE_STATUS::default();
    if unsafe { QueryServiceStatus(s.0, &mut st) }.is_err() {
        return Status::Missing;
    }
    match st.dwCurrentState {
        SERVICE_RUNNING => Status::Running,
        SERVICE_STOPPED => Status::Stopped,
        _ => Status::Changing,
    }
}

pub fn status(name: &str) -> Status {
    open(name, SERVICE_QUERY_STATUS).map_or(Status::Missing, |s| state(&s))
}

fn wait(s: &Sc, want: Status, time: Duration) -> Result<()> {
    let end = Instant::now() + time;
    while state(s) != want {
        if Instant::now() > end {
            return Err(LdError::new(Code::Timeout, "The Windows service did not answer in time."));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    Ok(())
}

pub fn start(name: &str) -> Result<()> {
    let s = open(name, SERVICE_START | SERVICE_QUERY_STATUS)?;
    match unsafe { StartServiceW(s.0, None) } {
        // 1056: it is running already.
        Err(e) if e.code().0 as u32 & 0xFFFF == 1056 => return Ok(()),
        r => r.ctx("start the service")?,
    }
    wait(&s, Status::Running, Duration::from_secs(10))
}

pub fn stop(name: &str) -> Result<()> {
    let s = open(name, SERVICE_STOP | SERVICE_QUERY_STATUS)?;
    match unsafe { ControlService(s.0, SERVICE_CONTROL_STOP, &mut SERVICE_STATUS::default()) } {
        // 1062: it is stopped already.
        Err(e) if e.code().0 as u32 & 0xFFFF == 1062 => return Ok(()),
        r => r.ctx("stop the service")?,
    }
    wait(&s, Status::Stopped, Duration::from_secs(15))
}

/// Installs the broker (system rights, started on demand) and the guard (limited rights, off).
/// Both files must sit in a folder that ordinary users cannot change, or any program could
/// swap them and gain system rights.
pub fn install(folder: &Path) -> Result<()> {
    protected_folder(folder)?;
    let m = manager(SC_MANAGER_CREATE_SERVICE | SC_MANAGER_CONNECT)?;
    let make = |name: &str, title: &str, about: &str, exe: &str, account: Option<&str>| -> Result<Sc> {
        let path = HSTRING::from(format!("\"{}\"", folder.join(exe).display()));
        let account = account.map(HSTRING::from);
        let created = unsafe {
            CreateServiceW(
                m.0,
                &HSTRING::from(name),
                &HSTRING::from(title),
                SERVICE_ALL_ACCESS,
                SERVICE_WIN32_OWN_PROCESS,
                SERVICE_DEMAND_START,
                SERVICE_ERROR_NORMAL,
                &path,
                PCWSTR::null(),
                None,
                PCWSTR::null(),
                account.as_ref().map_or(PCWSTR::null(), |a| PCWSTR(a.as_ptr())),
                PCWSTR::null(),
            )
        };
        let s = match created {
            Ok(s) => Sc(s),
            // 1073: it exists from an earlier install.
            Err(e) if e.code().0 as u32 & 0xFFFF == 1073 => open(name, SERVICE_ALL_ACCESS)?,
            Err(e) => return Err(e).ctx("install the service"),
        };
        let mut about = wide(about);
        let d = SERVICE_DESCRIPTIONW { lpDescription: PWSTR(about.as_mut_ptr()) };
        unsafe { ChangeServiceConfig2W(s.0, SERVICE_CONFIG_DESCRIPTION, Some((&raw const d).cast())) }.ctx("describe the service")?;
        Ok(s)
    };

    let broker = make(BROKER, "LinkDeck Broker", "Runs LinkDeck's ten fixed administrator actions, then exits.", "ld-broker.exe", None)?;
    // Signed-in users and LocalService may start it. The broker then checks who is calling.
    let sddl = HSTRING::from("D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWRPLORC;;;IU)(A;;CCLCSWRPLORC;;;LS)");
    let mut sd = PSECURITY_DESCRIPTOR::default();
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(&sddl, 1, &mut sd, None).ctx("protect the service")?;
        SetServiceObjectSecurity(broker.0, DACL_SECURITY_INFORMATION, sd).ctx("protect the service")?;
    }

    let guard = make(GUARD, "LinkDeck Guard", "Counts traffic per program and refuses names on your block lists. Off until you turn it on.", "ld-guard.exe", Some(r"NT AUTHORITY\LocalService"))?;
    // An identity of its own, so a right can go to the guard alone and not to every service of this account.
    let own = SERVICE_SID_INFO { dwServiceSidType: SERVICE_SID_TYPE_UNRESTRICTED };
    unsafe { ChangeServiceConfig2W(guard.0, SERVICE_CONFIG_SERVICE_SID_INFO, Some((&raw const own).cast())) }.ctx("give the guard its own identity")?;
    // Two quick restarts, then a command that asks the broker to put the old name servers back.
    // Windows runs that command under the guard's own limited account, so it cannot do it itself.
    let mut command = wide(&format!("\"{}\" ask-restore", folder.join("ld-broker.exe").display()));
    let mut actions = [
        SC_ACTION { Type: SC_ACTION_RESTART, Delay: 500 },
        SC_ACTION { Type: SC_ACTION_RESTART, Delay: 500 },
        SC_ACTION { Type: SC_ACTION_RUN_COMMAND, Delay: 0 },
    ];
    let f = SERVICE_FAILURE_ACTIONSW { dwResetPeriod: 60, lpRebootMsg: PWSTR::null(), lpCommand: PWSTR(command.as_mut_ptr()), cActions: 3, lpsaActions: actions.as_mut_ptr() };
    unsafe { ChangeServiceConfig2W(guard.0, SERVICE_CONFIG_FAILURE_ACTIONS, Some((&raw const f).cast())) }.ctx("set what happens when the guard fails")?;
    // Also count a stop with an error code, not only a crash.
    let flag = SERVICE_FAILURE_ACTIONS_FLAG { fFailureActionsOnNonCrashFailures: true.into() };
    unsafe { ChangeServiceConfig2W(guard.0, SERVICE_CONFIG_FAILURE_ACTIONS_FLAG, Some((&raw const flag).cast())) }.ctx("set what happens when the guard fails")
}

/// Whether the guard starts with Windows. It does while it counts traffic or blocks websites.
pub fn set_auto_start(name: &str, on: bool) -> Result<()> {
    let s = open(name, SERVICE_CHANGE_CONFIG)?;
    let null = PCWSTR::null();
    let kind = if on { SERVICE_AUTO_START } else { SERVICE_DEMAND_START };
    unsafe { ChangeServiceConfigW(s.0, ENUM_SERVICE_TYPE(SERVICE_NO_CHANGE), kind, SERVICE_ERROR(SERVICE_NO_CHANGE), null, null, None, null, null, null, null) }
        .ctx("change how the service starts")
}

pub fn uninstall(name: &str) -> Result<()> {
    if status(name) == Status::Missing {
        return Ok(());
    }
    let _ = stop(name);
    let s = open(name, 0x0001_0000)?; // DELETE
    unsafe { DeleteService(s.0) }.ctx("remove the service")
}

/// Fails for a folder that programs of the person could change.
pub fn protected_folder(folder: &Path) -> Result<()> {
    let refuse = || {
        LdError::new(Code::Blocked, "The services can only be installed from a folder under Program Files, because other programs could change files elsewhere. Run scripts\\install.ps1, which copies them there.")
    };
    let real = folder.canonicalize().map_err(|_| refuse())?;
    let ok = ["ProgramFiles", "ProgramW6432"]
        .iter()
        .filter_map(|v| Path::new(&std::env::var_os(v)?).canonicalize().ok())
        .any(|root| real.starts_with(&root) && real != root);
    if ok { Ok(()) } else { Err(refuse()) }
}

// ---- Running as a service ----------------------------------------------------------------------

struct Runner {
    name: &'static str,
    body: fn(Receiver<()>) -> u32,
}
static RUNNER: OnceLock<Runner> = OnceLock::new();
static STOP: OnceLock<Sender<()>> = OnceLock::new();

unsafe extern "system" fn control(code: u32, _: u32, _: *mut std::ffi::c_void, _: *mut std::ffi::c_void) -> u32 {
    match code {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
            if let Some(s) = STOP.get() {
                let _ = s.send(());
            }
            0
        }
        SERVICE_CONTROL_INTERROGATE => 0,
        _ => 120, // not implemented
    }
}

unsafe extern "system" fn main_entry(_: u32, _: *mut PWSTR) {
    let Some(r) = RUNNER.get() else { return };
    let (tx, rx) = channel();
    let _ = STOP.set(tx);
    let Ok(h) = (unsafe { RegisterServiceCtrlHandlerExW(&HSTRING::from(r.name), Some(control), None) }) else { return };
    let report = |state, exit: u32| {
        let s = SERVICE_STATUS {
            dwServiceType: SERVICE_WIN32_OWN_PROCESS,
            dwCurrentState: state,
            dwControlsAccepted: if state == SERVICE_RUNNING { SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN } else { 0 },
            dwWin32ExitCode: exit,
            ..Default::default()
        };
        // SAFETY: the status handle stays valid for the life of the service.
        let _ = unsafe { SetServiceStatus(h, &s) };
    };
    report(SERVICE_RUNNING, 0);
    let exit = (r.body)(rx);
    report(SERVICE_STOPPED, exit);
}

/// Hands this process to the service manager. Returns an error when it was started by hand.
pub fn run(name: &'static str, body: fn(Receiver<()>) -> u32) -> Result<()> {
    let _ = RUNNER.set(Runner { name, body });
    let mut n = wide(name);
    let table = [SERVICE_TABLE_ENTRYW { lpServiceName: PWSTR(n.as_mut_ptr()), lpServiceProc: Some(main_entry) }, SERVICE_TABLE_ENTRYW::default()];
    // SAFETY: the table ends with an empty entry and outlives the call.
    unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) }
        .map_err(|_| LdError::new(Code::BadRequest, "This program is a Windows service. LinkDeck starts it when needed."))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn services_are_never_installed_from_a_folder_users_can_change() {
        assert_eq!(protected_folder(&std::env::temp_dir()).unwrap_err().code, Code::Blocked);
        let pf = std::env::var_os("ProgramFiles").unwrap();
        assert!(protected_folder(Path::new(&pf)).is_err(), "the root itself is not LinkDeck's folder");
        assert!(protected_folder(&Path::new(&pf).join("Common Files")).is_ok());
        assert!(protected_folder(&Path::new(&pf).join(r"..\Users")).is_err());
    }

    #[test]
    fn status_of_known_services() {
        assert_eq!(status("LinkDeckNoSuchService"), Status::Missing);
        assert_eq!(status("EventLog"), Status::Running);
    }
}
