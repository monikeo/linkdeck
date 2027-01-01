// SPDX-License-Identifier: GPL-3.0-only
//! Named pipes. Reads and writes are overlapped so one side can send while the other listens.

use ld_core::{Code, LdError, Result};
use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use windows::Win32::Foundation::*;
use windows::Win32::Security::Authorization::*;
use windows::Win32::Security::*;
use windows::Win32::Storage::FileSystem::*;
use windows::Win32::System::IO::*;
use windows::Win32::System::Pipes::*;
use windows::Win32::System::RemoteDesktop::ProcessIdToSessionId;
use windows::Win32::System::Threading::*;
use windows::core::{HSTRING, PWSTR};

use crate::util::{Ctx, Handle, aligned, items, read_pwstr};

pub const BROKER: &str = r"\\.\pipe\LinkDeck.broker";
pub const GUARD: &str = r"\\.\pipe\LinkDeck.guard";

/// One agent per Windows session.
pub fn agent_name() -> String {
    format!(r"\\.\pipe\LinkDeck.agent.{}", session_id(std::process::id()).unwrap_or(0))
}

pub fn session_id(pid: u32) -> Option<u32> {
    let mut s = 0;
    unsafe { ProcessIdToSessionId(pid, &mut s) }.ok().map(|()| s)
}

/// Who may open a pipe.
#[derive(Clone, Copy, Debug)]
pub enum Access {
    /// Only the current sign-in session.
    ThisLogon,
    /// Any signed-in user. The server then checks the calling program itself.
    LocalUsers,
}

struct Descriptor(PSECURITY_DESCRIPTOR);
impl Drop for Descriptor {
    fn drop(&mut self) {
        // SAFETY: allocated by the conversion call below.
        unsafe { LocalFree(Some(HLOCAL(self.0.0))) };
    }
}

fn token(process: HANDLE) -> Result<Handle> {
    let mut t = HANDLE::default();
    unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut t) }.ctx("read its own sign-in")?;
    Ok(Handle(t))
}

fn sid_text(sid: PSID) -> Option<String> {
    let mut text = PWSTR::null();
    unsafe { ConvertSidToStringSidW(sid, &mut text) }.ok()?;
    // SAFETY: Windows returned a NUL-terminated string that is freed right after.
    unsafe {
        let s = read_pwstr(text);
        LocalFree(Some(HLOCAL(text.0.cast())));
        Some(s)
    }
}

/// The SID of the current sign-in session, which other users and other sessions do not hold.
fn logon_sid() -> Result<String> {
    let token = token(unsafe { GetCurrentProcess() })?;
    let mut size = 0;
    let _ = unsafe { GetTokenInformation(token.0, TokenGroups, None, 0, &mut size) };
    let mut buffer = aligned(size as usize);
    unsafe { GetTokenInformation(token.0, TokenGroups, Some(buffer.as_mut_ptr().cast()), size, &mut size) }.ctx("read its own sign-in")?;
    // SAFETY: Windows filled `GroupCount` entries.
    let groups = unsafe { let g = &*buffer.as_ptr().cast::<TOKEN_GROUPS>(); items(g.Groups.as_ptr(), g.GroupCount) };
    const LOGON_ID: u32 = 0xC000_0000;
    groups
        .iter()
        .find(|g| g.Attributes & LOGON_ID == LOGON_ID)
        .and_then(|g| sid_text(g.Sid))
        .ok_or_else(|| LdError::new(Code::Windows, "Windows did not say which sign-in session this is."))
}

fn descriptor(access: Access) -> Result<Descriptor> {
    let sddl = match access {
        Access::ThisLogon => format!("D:P(A;;GA;;;{})", logon_sid()?),
        // Users may read and write, but not create another instance (FILE_CREATE_PIPE_INSTANCE is 0x4).
        Access::LocalUsers => "D:P(D;;GA;;;NU)(A;;GA;;;SY)(A;;GA;;;LS)(A;;GA;;;BA)(A;;0x0012019B;;;IU)".into(),
    };
    let mut sd = PSECURITY_DESCRIPTOR::default();
    unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(&HSTRING::from(sddl), 1, &mut sd, None) }.ctx("protect the pipe")?;
    Ok(Descriptor(sd))
}

/// One end of a connected pipe. Clones share the connection.
#[derive(Clone)]
pub struct Pipe {
    handle: Arc<Handle>,
    server: bool,
    /// A read or write that takes longer fails, so a silent peer cannot hold a thread for ever.
    pub timeout: Option<Duration>,
}

impl Pipe {
    fn transfer(&self, start: impl FnOnce(*mut OVERLAPPED) -> windows::core::Result<()>) -> io::Result<usize> {
        let event = Handle(unsafe { CreateEventW(None, true, false, None) }.map_err(io::Error::from)?);
        let mut o = OVERLAPPED { hEvent: event.0, ..Default::default() };
        if let Err(e) = start(&mut o)
            && e.code() != ERROR_IO_PENDING.to_hresult() {
                return Err(e.into());
            }
        let wait = self.timeout.map_or(INFINITE, |t| t.as_millis().min(u128::from(INFINITE - 1)) as u32);
        // SAFETY: `o`, its event and the caller's buffer stay alive until the operation has ended:
        // on a timeout it is cancelled, and the last call waits for that to finish.
        unsafe {
            let late = WaitForSingleObject(event.0, wait) != WAIT_OBJECT_0;
            if late {
                let _ = CancelIoEx(self.handle.0, Some(&o));
            }
            let mut n = 0;
            let done = GetOverlappedResult(self.handle.0, &o, &mut n, true);
            match done {
                Ok(()) => Ok(n as usize),
                Err(_) if late => Err(io::ErrorKind::TimedOut.into()),
                Err(e) => Err(e.into()),
            }
        }
    }

    /// Ends the connection for every clone, which wakes a blocked reader.
    pub fn close(&self) {
        // SAFETY: only pending operations on this pipe are affected.
        unsafe {
            let _ = CancelIoEx(self.handle.0, None);
            if self.server {
                let _ = DisconnectNamedPipe(self.handle.0);
            }
        }
    }

    /// The program at the other end.
    pub fn peer(&self) -> Result<Peer> {
        let mut pid = 0;
        unsafe { if self.server { GetNamedPipeClientProcessId(self.handle.0, &mut pid) } else { GetNamedPipeServerProcessId(self.handle.0, &mut pid) } }
            .ctx("see which program is calling")?;
        // The pipe itself knows the session. Asking for the one of the process needs rights that the guard lacks.
        let mut session = 0;
        unsafe { if self.server { GetNamedPipeClientSessionId(self.handle.0, &mut session) } else { GetNamedPipeServerSessionId(self.handle.0, &mut session) } }
            .ctx("see who is calling")?;
        Ok(Peer { pid, session, path: crate::process::path_of(pid) })
    }

    /// True when Windows itself, or LocalService, owns the pipe. A user's program cannot forge that.
    pub fn owned_by_service(&self) -> bool {
        let (mut owner, mut sd) = (PSID::default(), PSECURITY_DESCRIPTOR::default());
        // SAFETY: `owner` points into `sd`, which is freed after use.
        unsafe {
            let rc = GetSecurityInfo(self.handle.0, SE_KERNEL_OBJECT, OWNER_SECURITY_INFORMATION, Some(&mut owner), None, None, None, Some(&mut sd));
            let _sd = Descriptor(sd);
            rc.0 == 0 && matches!(sid_text(owner).as_deref(), Some("S-1-5-18" | "S-1-5-19" | "S-1-5-32-544"))
        }
    }
}

#[derive(Clone, Debug)]
pub struct Peer {
    pub pid: u32,
    pub session: u32,
    pub path: Option<PathBuf>,
}

impl Peer {
    /// True when the peer runs from LinkDeck's own folder and has one of these names.
    pub fn is_ours(&self, names: &[&str]) -> bool {
        let own = std::env::current_exe().ok().and_then(|p| Some(p.canonicalize().ok()?.parent()?.to_path_buf()));
        let Some((own, path)) = own.zip(self.path.as_ref().and_then(|p| p.canonicalize().ok())) else { return false };
        path.parent() == Some(own.as_path())
            && path.file_name().is_some_and(|f| names.iter().any(|n| f.eq_ignore_ascii_case(n)))
    }

    /// A signed release only talks to programs with the same signature. A build of your own has none,
    /// and then the protected install folder is what counts.
    pub fn same_publisher(&self) -> bool {
        let own = std::env::current_exe().ok().and_then(|p| crate::process::publisher(&p));
        own.is_none() || self.path.as_deref().and_then(crate::process::publisher) == own
    }
}

impl Read for Pipe {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let handle = self.handle.0;
        match self.transfer(|o| unsafe { ReadFile(handle, Some(buf), None, Some(o)) }) {
            // The other side left: a normal end of the stream.
            Err(e) if matches!(e.raw_os_error().map(|c| c as u32 & 0xFFFF), Some(109 | 233 | 995)) => Ok(0),
            other => other,
        }
    }
}

impl Write for Pipe {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let handle = self.handle.0;
        self.transfer(|o| unsafe { WriteFile(handle, Some(buf), None, Some(o)) })
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Listens on one pipe name. The first instance claims the name, so nobody can stand in front of it.
pub struct Listener {
    name: HSTRING,
    sd: Descriptor,
    next: Option<Handle>,
}

// SAFETY: the descriptor is only read.
unsafe impl Send for Listener {}

impl Listener {
    pub fn bind(name: &str, access: Access) -> Result<Self> {
        let mut this = Self { name: name.into(), sd: descriptor(access)?, next: None };
        this.next = Some(this.instance(true)?);
        Ok(this)
    }

    fn instance(&self, first: bool) -> Result<Handle> {
        let sa = SECURITY_ATTRIBUTES { nLength: size_of::<SECURITY_ATTRIBUTES>() as u32, lpSecurityDescriptor: self.sd.0.0, bInheritHandle: false.into() };
        let mut mode = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED;
        if first {
            mode |= FILE_FLAG_FIRST_PIPE_INSTANCE;
        }
        // SAFETY: the name and the attributes are valid for the call.
        let h = unsafe {
            CreateNamedPipeW(&self.name, mode, PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS, PIPE_UNLIMITED_INSTANCES, 64 * 1024, 64 * 1024, 0, Some(&sa))
        };
        if h.is_invalid() {
            let e = windows::core::Error::from_thread();
            return Err(LdError {
                code: Code::Busy,
                message: "Another program already uses LinkDeck's name. If LinkDeck is running, close it first.".into(),
                windows: Some(e.code().0 as u32),
            });
        }
        Ok(Handle(h))
    }

    /// Waits for the next caller. `None` when `patience` passed without one.
    pub fn accept(&mut self, patience: Option<Duration>) -> Result<Option<Pipe>> {
        let end = patience.map(|p| Instant::now() + p);
        loop {
            let handle = match self.next.take() {
                Some(h) => h,
                None => self.instance(false)?,
            };
            let pipe = Pipe { handle: Arc::new(handle), server: true, timeout: end.map(|e| e.saturating_duration_since(Instant::now())) };
            let h = pipe.handle.0;
            let joined = pipe.transfer(|o| match unsafe { ConnectNamedPipe(h, Some(o)) } {
                // The caller arrived between creation and this call.
                Err(e) if e.code() == ERROR_PIPE_CONNECTED.to_hresult() => {
                    // SAFETY: the event belongs to this operation, and nothing else will signal it.
                    unsafe { (*o).Internal = 0; SetEvent((*o).hEvent) }
                }
                other => other,
            });
            match joined {
                Ok(_) => {
                    self.next = Some(self.instance(false)?);
                    return Ok(Some(Pipe { timeout: None, ..pipe }));
                }
                Err(e) if e.kind() == io::ErrorKind::TimedOut => {
                    self.next = Arc::try_unwrap(pipe.handle).ok();
                    return Ok(None);
                }
                // This caller left before its turn. Any program can do that, so it must not end the service. The
                // new instance exists before the old one goes, so nobody else can take the name in between.
                Err(e) if matches!(e.raw_os_error().map(|c| c as u32 & 0xFFFF), Some(109 | 232 | 233)) => self.next = Some(self.instance(false)?),
                Err(e) => return Err(LdError::new(Code::Windows, format!("The pipe stopped working ({e})."))),
            }
        }
    }
}

/// Opens a pipe as a client, waiting for it to appear when `patience` allows.
pub fn connect(name: &str, patience: Duration) -> io::Result<Pipe> {
    let (name, start) = (HSTRING::from(name), Instant::now());
    loop {
        // SECURITY_IDENTIFICATION keeps the server from acting as this user.
        let opened = unsafe {
            CreateFileW(&name, GENERIC_READ.0 | GENERIC_WRITE.0, FILE_SHARE_NONE, None, OPEN_EXISTING, FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, None)
        };
        match opened {
            Ok(h) => return Ok(Pipe { handle: Arc::new(Handle(h)), server: false, timeout: None }),
            Err(e) if start.elapsed() < patience && (e.code() == ERROR_FILE_NOT_FOUND.to_hresult() || e.code() == ERROR_PIPE_BUSY.to_hresult()) => {
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(e) => return Err(e.into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_directions_and_the_first_instance_rule() {
        let name = format!(r"\\.\pipe\LinkDeck.test.{}", std::process::id());
        let mut l = Listener::bind(&name, Access::ThisLogon).unwrap();
        assert!(Listener::bind(&name, Access::ThisLogon).is_err(), "a second server must not take the name");
        let client = std::thread::spawn({
            let name = name.clone();
            move || {
                let mut p = connect(&name, Duration::from_secs(2)).unwrap();
                p.write_all(b"ping").unwrap();
                let mut b = [0; 4];
                p.read_exact(&mut b).unwrap();
                assert_eq!(&b, b"pong");
                let (own, peer) = (std::process::id(), p.peer().unwrap());
        assert_eq!((peer.pid, Some(peer.session)), (own, session_id(own)));
            }
        });
        let mut s = l.accept(Some(Duration::from_secs(2))).unwrap().unwrap();
        let mut b = [0; 4];
        s.read_exact(&mut b).unwrap();
        assert_eq!(&b, b"ping");
        let (own, peer) = (std::process::id(), s.peer().unwrap());
        assert_eq!((peer.pid, Some(peer.session)), (own, session_id(own)));
        s.write_all(b"pong").unwrap();
        client.join().unwrap();
        assert_eq!(s.read(&mut b).unwrap(), 0, "a departed client is a clean end");
        assert!(l.accept(Some(Duration::from_millis(50))).unwrap().is_none());
    }

    #[test]
    fn a_reader_can_block_while_the_other_clone_writes() {
        let name = format!(r"\\.\pipe\LinkDeck.duplex.{}", std::process::id());
        let mut l = Listener::bind(&name, Access::ThisLogon).unwrap();
        let mut c = connect(&name, Duration::from_secs(2)).unwrap();
        let s = l.accept(Some(Duration::from_secs(2))).unwrap().unwrap();
        let mut reader = s.clone();
        let blocked = std::thread::spawn(move || reader.read(&mut [0; 4]).unwrap());
        std::thread::sleep(Duration::from_millis(30));
        let mut writer = s.clone();
        writer.write_all(b"push").unwrap();
        let mut b = [0; 4];
        c.read_exact(&mut b).unwrap();
        assert_eq!(&b, b"push");
        drop(c);
        assert_eq!(blocked.join().unwrap(), 0);
    }

    #[test]
    fn a_caller_that_leaves_at_once_does_not_stop_the_listener() {
        let name = format!(r"\\.\pipe\LinkDeck.hasty.{}", std::process::id());
        let mut l = Listener::bind(&name, Access::ThisLogon).unwrap();
        for _ in 0..3 {
            drop(connect(&name, Duration::from_secs(2)).unwrap());
            assert!(l.accept(Some(Duration::from_millis(50))).unwrap().is_none());
        }
        let _c = connect(&name, Duration::from_secs(2)).unwrap();
        assert!(l.accept(Some(Duration::from_secs(2))).unwrap().is_some());
    }

    #[test]
    fn a_silent_peer_times_out() {
        let name = format!(r"\\.\pipe\LinkDeck.quiet.{}", std::process::id());
        let mut l = Listener::bind(&name, Access::ThisLogon).unwrap();
        let mut c = connect(&name, Duration::from_secs(2)).unwrap();
        let _s = l.accept(Some(Duration::from_secs(2))).unwrap().unwrap();
        c.timeout = Some(Duration::from_millis(50));
        assert_eq!(c.read(&mut [0; 4]).unwrap_err().kind(), io::ErrorKind::TimedOut);
    }
}
