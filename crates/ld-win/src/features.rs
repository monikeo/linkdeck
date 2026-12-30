// SPDX-License-Identifier: GPL-3.0-only
//! Tests for features, never for a version number.

use ld_core::caps::Caps;
use ld_core::{Code, LdError, Result};
use windows::Devices::Geolocation::{GeolocationAccessStatus, Geolocator};
use windows::Foundation::Metadata::ApiInformation;
use windows::Security::Authorization::AppCapabilityAccess::{AppCapability, AppCapabilityAccessStatus};
use windows::Win32::UI::Shell::ShellExecuteW;
use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
use windows::core::{HSTRING, PCWSTR, h};

use crate::util::{Ctx, com};
use crate::wlan::Wlan;

/// True when this Windows version has the hotspot idle setting (Windows 10 version 2004 or later).
pub fn hotspot_timeout() -> bool {
    ApiInformation::IsMethodPresent(
        &"Windows.Networking.NetworkOperators.NetworkOperatorTetheringManager".into(),
        &"DisableNoConnectionsTimeout".into(),
    )
    .unwrap_or(false)
}

/// LE Audio arrived together with this type, in Windows 11.
fn le_audio() -> bool {
    ApiInformation::IsTypePresent(&"Windows.Devices.Bluetooth.BluetoothLEConnectionPhy".into()).unwrap_or(false)
}

pub fn detect(wlan: Option<&Wlan>) -> Caps {
    let iface = wlan.and_then(|w| Some((w, w.interfaces().ok()?.into_iter().next()?)));
    let needs_location = iface.as_ref().is_some_and(|(w, i)| matches!(w.access_points(&i.guid), Err(e) if e.code == Code::NeedsLocation));
    Caps {
        realtime_quality: iface.as_ref().is_some_and(|(w, i)| w.has_realtime(&i.guid)),
        scan_needs_location: needs_location,
        le_audio: le_audio(),
        hotspot_timeout: hotspot_timeout(),
        default_device_switch: crate::audio::can_set_default(),
    }
}

/// Whether Windows lets LinkDeck use location, which gates the network list on newer versions.
pub fn location_allowed() -> Option<bool> {
    com();
    let status = AppCapability::Create(h!("location")).and_then(|c| c.CheckAccess()).ok()?;
    Some(status == AppCapabilityAccessStatus::Allowed)
}

/// Shows the Windows prompt. LinkDeck never reads a position.
pub fn ask_for_location() -> Result<bool> {
    com();
    let ask = || -> windows::core::Result<GeolocationAccessStatus> { Geolocator::RequestAccessAsync()?.join() };
    Ok(ask().ctx("ask for location access")? == GeolocationAccessStatus::Allowed)
}

/// Opens a Windows settings page or a web page. Only these two kinds of address are accepted.
pub fn open(address: &str) -> Result<()> {
    if !address.starts_with("ms-settings:") && !address.starts_with("ms-settings-connectabledevices:") && !address.starts_with("https://") && !address.starts_with("http://") {
        return Err(LdError::new(Code::BadRequest, "LinkDeck only opens settings pages and web pages."));
    }
    // SAFETY: a plain shell call with valid strings.
    let r = unsafe { ShellExecuteW(None, h!("open"), &HSTRING::from(address), PCWSTR::null(), PCWSTR::null(), SW_SHOWNORMAL) };
    if r.0 as usize > 32 { Ok(()) } else { Err(LdError::new(Code::Windows, "Windows could not open that page.")) }
}
