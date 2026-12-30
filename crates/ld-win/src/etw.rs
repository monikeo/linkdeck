// SPDX-License-Identifier: GPL-3.0-only
//! Bytes per program from the Windows kernel network trace. LinkDeck uses exactly one session.

use ld_core::Result;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, UdpSocket};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;
use windows::Win32::Foundation::{ERROR_ALREADY_EXISTS, ERROR_SUCCESS};
use windows::Win32::System::Diagnostics::Etw::*;
use windows::core::{GUID, HSTRING, PWSTR, h};

use crate::util::{wide, win32};

const KERNEL_NETWORK: GUID = GUID::from_u128(0x7dd42a49_5329_4832_8dfd_43d979153a88);
const SESSION: &HSTRING = h!("LinkDeck-Traffic");

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Packet {
    pub pid: u32,
    pub bytes: u32,
    pub sent: bool,
    pub remote: IpAddr,
}

/// Reads one event of the kernel network provider. The payload starts with the process ID,
/// the size and the two addresses. Traffic that stays inside the PC is skipped: it uses `127.0.0.1`, or the
/// PC's own address at both ends.
pub fn decode(id: u16, data: &[u8]) -> Option<Packet> {
    let (sent, v6) = match id {
        10 | 42 => (true, false),
        11 | 43 => (false, false),
        26 | 58 => (true, true),
        27 | 59 => (false, true),
        _ => return None,
    };
    let word = |at: usize| data.get(at..at + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]));
    let (pid, bytes) = (word(0)?, word(4)?);
    let size = if v6 { 16 } else { 4 };
    if data.get(8..8 + size)? == data.get(8 + size..8 + 2 * size)? {
        return None;
    }
    let remote = if v6 {
        IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(data.get(8..24)?).ok()?))
    } else {
        IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(data.get(8..12)?).ok()?))
    };
    (!remote.is_loopback()).then_some(Packet { pid, bytes, sent, remote })
}

/// Marks in the recording. A message from this socket to itself never leaves the PC, but Windows records it like
/// any other. Once a mark has come out of the recording, so has everything from before it.
pub struct Marks {
    socket: UdpSocket,
    port: u16,
    next: AtomicU32,
    last: Mutex<u16>,
    news: Condvar,
}

/// The number of a mark is the size of its message, from 1 to this. Then it starts again.
const MARKS: u16 = 1024;

/// Reads the number of a mark. The same address and port at both ends belong to nothing else.
fn mark(id: u16, data: &[u8], port: u16) -> Option<u16> {
    let p = port.to_be_bytes();
    let ends = [127, 0, 0, 1, 127, 0, 0, 1, p[0], p[1], p[0], p[1]];
    (id == 42 && data.get(8..20)? == ends).then(|| u16::from_le_bytes([data[4], data[5]]))
}

/// True when `last` is mark number `n` or a later one.
fn passed(last: u16, n: u16) -> bool {
    (last + MARKS - n) % MARKS < MARKS / 2
}

impl Marks {
    fn new() -> std::io::Result<Self> {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
        let port = socket.local_addr()?.port();
        socket.connect((Ipv4Addr::LOCALHOST, port))?;
        socket.set_nonblocking(true)?;
        Ok(Self { socket, port, next: AtomicU32::new(0), last: Mutex::new(0), news: Condvar::new() })
    }

    fn set(&self) -> Option<u16> {
        let mut b = [0; MARKS as usize];
        // Nobody else reads the old ones.
        while self.socket.recv(&mut b).is_ok() {}
        let n = (self.next.fetch_add(1, Ordering::Relaxed) % u32::from(MARKS)) as u16 + 1;
        self.socket.send(&b[..n.into()]).ok().map(|_| n)
    }

    fn heard(&self, n: u16) {
        *self.last.lock().unwrap() = n;
        self.news.notify_all();
    }

    /// Returns once everything from before this call has been counted, or `false` after half a second.
    /// By itself, Windows hands the recording over in bursts, about once a second.
    pub fn catch_up(&self) -> bool {
        let Some(n) = self.set() else { return false };
        (0..20).any(|_| {
            let mut p = properties();
            // SAFETY: the properties include room for the session name, as `LoggerNameOffset` says.
            let _ = unsafe { ControlTraceW(CONTROLTRACE_HANDLE::default(), SESSION, &mut p.head, EVENT_TRACE_CONTROL_FLUSH) };
            let last = self.last.lock().unwrap();
            !self.news.wait_timeout_while(last, Duration::from_millis(25), |l| !passed(*l, n)).unwrap().1.timed_out()
        })
    }
}

type Sink = Box<dyn FnMut(Packet) + Send>;

struct Reader {
    sink: Sink,
    marks: Arc<Marks>,
}

unsafe extern "system" fn received(record: *mut EVENT_RECORD) {
    // SAFETY: Windows passes a valid record. The context is the reader, used by this one thread only.
    unsafe {
        let r = &*record;
        if r.EventHeader.ProviderId != KERNEL_NETWORK || r.UserData.is_null() {
            return;
        }
        let data = std::slice::from_raw_parts(r.UserData.cast::<u8>(), r.UserDataLength as usize);
        let (id, reader) = (r.EventHeader.EventDescriptor.Id, &mut *r.UserContext.cast::<Reader>());
        if let Some(p) = decode(id, data) {
            (reader.sink)(p);
        } else if let Some(n) = mark(id, data, reader.marks.port) {
            reader.marks.heard(n);
        }
    }
}

#[repr(C)]
struct Properties {
    head: EVENT_TRACE_PROPERTIES,
    name: [u16; 64],
}

fn properties() -> Properties {
    let mut p = Properties { head: EVENT_TRACE_PROPERTIES::default(), name: [0; 64] };
    p.head.Wnode.BufferSize = size_of::<Properties>() as u32;
    p.head.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
    p.head.Wnode.ClientContext = 1;
    p.head.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
    p.head.BufferSize = 64;
    p.head.MinimumBuffers = 4;
    p.head.MaximumBuffers = 16;
    p.head.FlushTimer = 1;
    p.head.LoggerNameOffset = std::mem::offset_of!(Properties, name) as u32;
    p
}

/// Ends the session, also one left behind by a crash.
pub fn stop() {
    let mut p = properties();
    let _ = unsafe { ControlTraceW(CONTROLTRACE_HANDLE::default(), SESSION, &mut p.head, EVENT_TRACE_CONTROL_STOP) };
}

pub struct Trace {
    thread: Option<std::thread::JoinHandle<()>>,
    marks: Arc<Marks>,
}

fn not_started(e: std::io::Error) -> ld_core::LdError {
    ld_core::LdError::new(ld_core::Code::Windows, format!("The traffic reader could not start ({e})."))
}

impl Trace {
    pub fn marks(&self) -> Arc<Marks> {
        self.marks.clone()
    }

    /// Needs LocalService, the Performance Log Users group, or an administrator.
    pub fn start(sink: impl FnMut(Packet) + Send + 'static) -> Result<Self> {
        let marks = Arc::new(Marks::new().map_err(not_started)?);
        let mut session = CONTROLTRACE_HANDLE::default();
        let mut p = properties();
        // SAFETY: the properties include room for the session name, as `LoggerNameOffset` says.
        let mut rc = unsafe { StartTraceW(&mut session, SESSION, &mut p.head) };
        if rc == ERROR_ALREADY_EXISTS {
            stop();
            p = properties();
            rc = unsafe { StartTraceW(&mut session, SESSION, &mut p.head) };
        }
        win32(rc.0, "start measuring traffic per program")?;
        // Keywords 0x10 and 0x20 are the IPv4 and IPv6 events.
        let rc = unsafe { EnableTraceEx2(session, &KERNEL_NETWORK, EVENT_CONTROL_CODE_ENABLE_PROVIDER.0, 4, 0x30, 0, 0, None) };
        if rc != ERROR_SUCCESS {
            stop();
            win32(rc.0, "read the network trace")?;
        }
        let reader = Reader { sink: Box::new(sink), marks: marks.clone() };
        let thread = std::thread::Builder::new()
            .name("trace".into())
            .spawn(move || {
                let mut reader = reader;
                let mut name = wide("LinkDeck-Traffic");
                let mut log = EVENT_TRACE_LOGFILEW { LoggerName: PWSTR(name.as_mut_ptr()), Context: (&raw mut reader).cast(), ..Default::default() };
                log.Anonymous1.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
                log.Anonymous2.EventRecordCallback = Some(received);
                // SAFETY: the name and the reader live on this stack until ProcessTrace returns,
                // which happens when `stop` ends the session.
                unsafe {
                    let h = OpenTraceW(&mut log);
                    if h.Value != u64::MAX {
                        let _ = ProcessTrace(&[h], None, None);
                        let _ = CloseTrace(h);
                    }
                }
            })
            .map_err(not_started)?;
        Ok(Self { thread: Some(thread), marks })
    }
}

impl Drop for Trace {
    fn drop(&mut self) {
        stop();
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn marks_are_told_apart_and_counted_in_a_circle() {
        let event = |size: u32, from: u16, to: u16| {
            let mut d = 4321u32.to_le_bytes().to_vec();
            d.extend(size.to_le_bytes());
            d.extend([127, 0, 0, 1, 127, 0, 0, 1]);
            d.extend([to.to_be_bytes(), from.to_be_bytes()].concat());
            d
        };
        assert_eq!(mark(42, &event(7, 50_000, 50_000), 50_000), Some(7));
        assert!(decode(42, &event(7, 50_000, 50_000)).is_none(), "a mark is no traffic");
        assert!(mark(43, &event(7, 50_000, 50_000), 50_000).is_none(), "it counts when sent, not again when received");
        assert!(mark(42, &event(7, 53, 50_000), 50_000).is_none(), "an answer to a lookup is no mark");
        assert!(mark(42, &event(7, 50_000, 50_000)[..19], 50_000).is_none());

        assert!(!passed(0, 1) && passed(1, 1) && passed(2, 1) && !passed(5, 6));
        assert!(passed(1, MARKS) && passed(3, MARKS - 3) && !passed(MARKS, 1));
        let m = Marks::new().unwrap();
        let numbers: Vec<_> = (0..3000).map(|_| m.set().expect("the message was sent")).collect();
        assert_eq!((numbers[0], numbers[1023], numbers[1024]), (1, 1024, 1));
    }

    #[test]
    fn events_decode_and_local_traffic_is_skipped() {
        let mut d = Vec::new();
        d.extend(4321u32.to_le_bytes());
        d.extend(1500u32.to_le_bytes());
        d.extend([93, 184, 216, 34, 192, 168, 1, 2]);
        let p = decode(11, &d).unwrap();
        assert_eq!((p.pid, p.bytes, p.sent, p.remote.to_string().as_str()), (4321, 1500, false, "93.184.216.34"));
        assert!(decode(10, &d).unwrap().sent);
        assert!(decode(99, &d).is_none());
        for cut in 0..16 {
            assert!(decode(10, &d[..cut]).is_none());
        }
        let mut own = d.clone();
        own[8..12].copy_from_slice(&[192, 168, 1, 2]);
        assert!(decode(10, &own).is_none() && decode(11, &own).is_none(), "the PC talks to itself over its own address");
        d[8..12].copy_from_slice(&[127, 0, 0, 1]);
        assert!(decode(11, &d).is_none());
        assert!(decode(26, &d).is_none(), "an IPv6 event needs 40 bytes");
    }
}
