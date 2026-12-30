// SPDX-License-Identifier: GPL-3.0-only
//! The Windows hotspot, with its idle shut-off as a switch (P12).

use ld_core::{Code, Hotspot, HotspotClient, LdError, Result};
use windows::Networking::Connectivity::NetworkInformation;
use windows::Networking::NetworkOperators::*;

use crate::util::{Ctx, com};

fn manager() -> Result<NetworkOperatorTetheringManager> {
    com();
    let profile = NetworkInformation::GetInternetConnectionProfile()
        .map_err(|_| LdError::new(Code::NotFound, "The hotspot shares an internet connection, and there is none now. Connect first."))?;
    NetworkOperatorTetheringManager::CreateFromConnectionProfile(&profile).ctx("open the hotspot")
}

pub fn read() -> Hotspot {
    let Ok(m) = manager() else { return Hotspot::default() };
    let clients = m.GetTetheringClients().map(|list| {
        list.into_iter()
            .map(|c| {
                let name = c.HostNames().ok().and_then(|n| n.into_iter().next()).and_then(|n| n.DisplayName().ok());
                HotspotClient {
                    name: ld_core::text::clean_name(&name.unwrap_or_default().to_string_lossy()),
                    address: c.MacAddress().unwrap_or_default().to_string_lossy(),
                }
            })
            .collect()
    });
    Hotspot {
        supported: true,
        on: m.TetheringOperationalState().is_ok_and(|s| s == TetheringOperationalState::On),
        always_on: crate::features::hotspot_timeout() && !NetworkOperatorTetheringManager::IsNoConnectionsTimeoutEnabled().unwrap_or(true),
        name: m.GetCurrentAccessPointConfiguration().and_then(|c| c.Ssid()).unwrap_or_default().to_string_lossy(),
        clients: clients.unwrap_or_default(),
    }
}

/// The idle setting applies to the whole PC, so the caller keeps the old value and puts it back later.
pub fn set_idle_shutoff(on: bool) -> Result<()> {
    if !crate::features::hotspot_timeout() {
        return Err(LdError::new(Code::Unsupported, "This Windows version has no setting to keep the hotspot on."));
    }
    let run = || {
        if on { NetworkOperatorTetheringManager::EnableNoConnectionsTimeout() } else { NetworkOperatorTetheringManager::DisableNoConnectionsTimeout() }
    };
    run().ctx("change the hotspot's idle setting")
}

pub fn set(on: bool) -> Result<()> {
    let m = manager()?;
    let run = || -> windows::core::Result<TetheringOperationStatus> {
        let op = if on { m.StartTetheringAsync()? } else { m.StopTetheringAsync()? };
        // A finished call can still report that the hotspot did not start.
        op.join()?.Status()
    };
    let why = match run().ctx("switch the hotspot")? {
        TetheringOperationStatus::Success => return Ok(()),
        TetheringOperationStatus::WiFiDeviceOff => "Wi-Fi is off. Turn it on, then start the hotspot.",
        TetheringOperationStatus::BluetoothDeviceOff => "Bluetooth is off. Turn it on, then start the hotspot.",
        TetheringOperationStatus::MobileBroadbandDeviceOff => "Mobile data is off. Turn it on, then start the hotspot.",
        TetheringOperationStatus::EntitlementCheckTimeout | TetheringOperationStatus::EntitlementCheckFailure => {
            "Your mobile provider does not allow sharing this connection."
        }
        TetheringOperationStatus::OperationInProgress => "The hotspot is already changing. Wait a moment.",
        TetheringOperationStatus::NetworkLimitedConnectivity => "The connection has no internet to share.",
        _ => "Windows could not switch the hotspot. Turn Wi-Fi off and on, then try again.",
    };
    Err(LdError::new(Code::Windows, why))
}
