// SPDX-License-Identifier: GPL-3.0-only
//! Radio switches for Wi-Fi, Bluetooth and mobile.

use ld_core::{Code, LdError, RadioKind, RadioState, Result};
use windows::Devices::Radios as w;
use windows::Foundation::TypedEventHandler;

use crate::util::{Ctx, com};

fn kind(r: &w::Radio) -> Option<RadioKind> {
    match r.Kind().ok()? {
        w::RadioKind::WiFi => Some(RadioKind::Wifi),
        w::RadioKind::Bluetooth => Some(RadioKind::Bluetooth),
        w::RadioKind::MobileBroadband => Some(RadioKind::Mobile),
        _ => None,
    }
}

fn state(r: &w::Radio) -> RadioState {
    match r.State() {
        Ok(w::RadioState::On) => RadioState::On,
        Ok(w::RadioState::Off) => RadioState::Off,
        _ => RadioState::Blocked,
    }
}

fn all() -> Result<Vec<w::Radio>> {
    com();
    let read = || -> windows::core::Result<Vec<w::Radio>> { Ok(w::Radio::GetRadiosAsync()?.join()?.into_iter().collect()) };
    read().ctx("list the radios")
}

pub fn list() -> Result<Vec<(RadioKind, RadioState)>> {
    Ok(all()?.iter().filter_map(|r| Some((kind(r)?, state(r)))).collect())
}

pub fn set(which: RadioKind, on: bool) -> Result<()> {
    let radio = all()?.into_iter().find(|r| kind(r) == Some(which)).ok_or_else(|| LdError::new(Code::NotFound, "This PC has no such radio."))?;
    if state(&radio) == RadioState::Blocked {
        return Err(LdError::new(Code::Blocked, "A hardware switch or your company's policy keeps this radio off."));
    }
    let target = if on { w::RadioState::On } else { w::RadioState::Off };
    let run = || -> windows::core::Result<w::RadioAccessStatus> { radio.SetStateAsync(target)?.join() };
    match run().ctx("switch the radio")? {
        w::RadioAccessStatus::Allowed => Ok(()),
        _ => Err(LdError::new(Code::Blocked, "Windows does not let apps switch radios. Allow it under Settings, Privacy, Radios.")),
    }
}

/// Reports every change of a radio while held.
pub struct Watch(Vec<(w::Radio, i64)>);

impl Watch {
    pub fn new(sink: impl Fn(RadioKind, RadioState) + Send + Sync + Clone + 'static) -> Result<Self> {
        let mut out = Vec::new();
        for r in all()? {
            let Some(k) = kind(&r) else { continue };
            let s = sink.clone();
            let handler = TypedEventHandler::new(move |r: windows::core::Ref<w::Radio>, _| {
                if let Some(r) = r.as_ref() {
                    s(k, state(r));
                }
                Ok(())
            });
            if let Ok(token) = r.StateChanged(&handler) {
                out.push((r, token));
            }
        }
        Ok(Self(out))
    }
}

impl Drop for Watch {
    fn drop(&mut self) {
        for (r, token) in &self.0 {
            let _ = r.RemoveStateChanged(*token);
        }
    }
}
