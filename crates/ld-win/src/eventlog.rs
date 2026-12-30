// SPDX-License-Identifier: GPL-3.0-only
//! Reads the few Windows log entries that name a cause.

use windows::Win32::System::EventLog::*;
use windows::core::{HSTRING, h};

struct Log(EVT_HANDLE);
impl Drop for Log {
    fn drop(&mut self) {
        // SAFETY: opened by the event log and closed once.
        let _ = unsafe { EvtClose(self.0) };
    }
}

/// The newest entries that match `query`, as XML.
fn newest(channel: &HSTRING, query: &str, limit: usize) -> Vec<String> {
    let flags = EvtQueryChannelPath.0 | EvtQueryReverseDirection.0;
    let Ok(found) = (unsafe { EvtQuery(None, channel, &HSTRING::from(query), flags) }) else { return vec![] };
    let found = Log(found);
    let mut out = Vec::new();
    while out.len() < limit {
        let (mut one, mut n) = ([0isize; 1], 0);
        if unsafe { EvtNext(found.0, &mut one, 1000, 0, &mut n) }.is_err() || n == 0 {
            break;
        }
        let event = Log(EVT_HANDLE(one[0]));
        let (mut used, mut count) = (0, 0);
        let mut b = vec![0u16; 16 * 1024];
        // SAFETY: the buffer length is given in bytes.
        let ok = unsafe { EvtRender(None, event.0, EvtRenderEventXml.0, (b.len() * 2) as u32, Some(b.as_mut_ptr().cast()), &mut used, &mut count) };
        if ok.is_ok() {
            out.push(crate::util::from_wide(&b));
        }
    }
    out
}

fn field<'a>(xml: &'a str, name: &str) -> Option<&'a str> {
    ['\'', '"'].into_iter().find_map(|q| {
        let start = xml.find(&format!("Name={q}{name}{q}>"))? + name.len() + 8;
        xml[start..].split('<').next()
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Blocker {
    pub pid: u32,
    pub program: String,
}

/// The program that refused an eject in the last seconds: event 225 from the kernel's device manager.
pub fn eject_blocker(seconds: u32) -> Option<Blocker> {
    let q = format!(
        "*[System[Provider[@Name='Microsoft-Windows-Kernel-PnP'] and EventID=225 and TimeCreated[timediff(@SystemTime) <= {}]]]",
        u64::from(seconds) * 1000
    );
    parse_blocker(newest(h!("System"), &q, 1).first()?)
}

fn parse_blocker(xml: &str) -> Option<Blocker> {
    let raw = field(xml, "ProcessName")?;
    // The log writes kernel paths such as \Device\HarddiskVolume3\Program Files\x.exe.
    Some(Blocker { pid: field(xml, "ProcessId")?.trim().parse().ok()?, program: ld_core::traffic::short_name(raw).to_string() })
}

/// Failed work or school Wi-Fi sign-ins in the last day (event 12013 of the Wi-Fi log).
pub fn wifi_sign_in_failures() -> u32 {
    let q = "*[System[EventID=12013 and TimeCreated[timediff(@SystemTime) <= 86400000]]]";
    newest(h!("Microsoft-Windows-WLAN-AutoConfig/Operational"), q, 20).len() as u32
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_blocker_is_read_from_event_225() {
        let xml = "<Event><EventData><Data Name='ProcessId'>4321</Data><Data Name='ProcessNameLength'>9</Data>\
                   <Data Name='ProcessName'>\\Device\\HarddiskVolume3\\Apps\\Photos.exe</Data></EventData></Event>";
        assert_eq!(parse_blocker(xml), Some(Blocker { pid: 4321, program: "Photos.exe".into() }));
        assert_eq!(parse_blocker("<Event/>"), None);
        assert_eq!(parse_blocker("<Data Name=\"ProcessId\">x</Data><Data Name=\"ProcessName\">y</Data>"), None);
    }
}
