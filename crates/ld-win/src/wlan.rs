// SPDX-License-Identifier: GPL-3.0-only
//! Wi-Fi: one client handle for as long as the Wi-Fi service runs, fed by notifications.

use ld_core::beacon;
use ld_core::command::{Facts, Secret};
use ld_core::hardware::{wifi_security, wifi_standard};
use ld_core::wifi::{AccessPoint, Auth};
use ld_core::{Code, LdError, Result};
use std::ffi::c_void;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use windows::Win32::Foundation::HANDLE;
use windows::Win32::NetworkManagement::WiFi::*;
use windows::core::{BOOL, GUID, HSTRING, PCWSTR, PWSTR};

use crate::util::{ACCESS_DENIED, from_wide, guid_text, items, mac_text, read_pwstr, win32};

/// `wlan_intf_opcode_realtime_connection_quality`, missing from the `windows` crate.
/// Microsoft's documented enum places it one after `secondary_sta_synchronized_connections` (18).
const REALTIME_QUALITY: WLAN_INTF_OPCODE = WLAN_INTF_OPCODE(19);

/// `WLAN_REALTIME_CONNECTION_QUALITY_LINK_INFO` as documented in wlanapi.h.
#[repr(C)]
#[derive(Clone, Copy)]
struct RealtimeLink {
    link_id: u8,
    frequency: u32,
    bandwidth: u32,
    rssi: i32,
    rates: WLAN_RATE_SET,
}

/// `WLAN_REALTIME_CONNECTION_QUALITY` as documented in wlanapi.h.
#[repr(C)]
struct Realtime {
    phy: i32,
    quality: u32,
    rx_rate: u32,
    tx_rate: u32,
    is_mlo: BOOL,
    links: u32,
    first: [RealtimeLink; 1],
}

#[derive(Clone, Debug, PartialEq)]
pub enum WlanEvent {
    ScanDone,
    ScanFailed,
    Connected,
    ConnectFailed { reason: u32 },
    Disconnected { reason: u32 },
    AdapterChanged,
    /// The signal changed. Comes only after `watch_signal(true)`.
    Signal,
}

type Sink = Arc<dyn Fn(WlanEvent) + Send + Sync>;

#[derive(Clone, Debug)]
pub struct Interface {
    pub guid: GUID,
    pub name: String,
    pub connected: bool,
}

impl Interface {
    pub fn id(&self) -> String {
        guid_text(&self.guid)
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Quality {
    pub percent: u8,
    pub rx_mbps: u32,
    pub tx_mbps: u32,
    /// One entry per radio link: frequency in kHz, signal in dBm. Wi-Fi 7 can have several.
    pub links: Vec<(u32, i32)>,
    /// The width of each link in MHz, or 0.
    pub widths: Vec<u32>,
    pub phy: i32,
}

#[derive(Clone, Debug)]
pub struct Current {
    pub profile: String,
    pub ssid: String,
    pub bssid: [u8; 6],
    pub quality: Quality,
}

pub struct Wlan {
    client: HANDLE,
    sink: *mut Sink,
    lost: AtomicBool,
}

/// What Windows answers when the Wi-Fi service stopped or restarted, and the line to it is dead: a handle it
/// does not know, a service that does not run, or nobody at the other end.
fn line_is_dead(rc: u32) -> bool {
    matches!(rc, 6 | 1062 | 1702 | 1717 | 1722 | 1726 | 1727 | 1753)
}

// SAFETY: a WLAN client handle may be used from any thread, and the sink is only freed on drop.
unsafe impl Send for Wlan {}
unsafe impl Sync for Wlan {}

unsafe extern "system" fn notified(data: *mut L2_NOTIFICATION_DATA, context: *mut c_void) {
    // SAFETY: Windows passes a valid record, and `context` is the boxed sink that outlives the registration.
    let (data, sink) = unsafe { (&*data, &*context.cast::<Sink>()) };
    let reason = || {
        if data.pData.is_null() || (data.dwDataSize as usize) < std::mem::offset_of!(WLAN_CONNECTION_NOTIFICATION_DATA, dwFlags) {
            return 0;
        }
        // SAFETY: the size was checked just above.
        unsafe { (&raw const (*data.pData.cast::<WLAN_CONNECTION_NOTIFICATION_DATA>()).wlanReasonCode).read_unaligned() }
    };
    if data.NotificationSource == WLAN_NOTIFICATION_SOURCE_MSM {
        // `wlan_notification_msm_signal_quality_change`, the only code of this source that matters here.
        if data.NotificationCode == 8 {
            sink(WlanEvent::Signal);
        }
        return;
    }
    // Codes of WLAN_NOTIFICATION_ACM.
    let event = match data.NotificationCode {
        7 => WlanEvent::ScanDone,
        8 => WlanEvent::ScanFailed,
        10 => match reason() {
            0 => WlanEvent::Connected,
            reason => WlanEvent::ConnectFailed { reason },
        },
        11 => WlanEvent::ConnectFailed { reason: reason() },
        13 | 14 => WlanEvent::AdapterChanged,
        21 => WlanEvent::Disconnected { reason: reason() },
        _ => return,
    };
    sink(event);
}

fn location_error() -> LdError {
    LdError {
        code: Code::NeedsLocation,
        message: "Windows needs location access before it lists Wi-Fi networks. Allow it under Settings, Privacy, Location. LinkDeck never reads your position.".into(),
        windows: Some(ACCESS_DENIED),
    }
}

/// Memory from the WLAN service, freed on drop.
struct Owned<T>(*mut T);
impl<T> Drop for Owned<T> {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: allocated by the WLAN service and freed once.
            unsafe { WlanFreeMemory(self.0.cast()) };
        }
    }
}

fn ssid_text(s: &DOT11_SSID) -> String {
    String::from_utf8_lossy(&s.ucSSID[..(s.uSSIDLength as usize).min(32)]).into_owned()
}

impl Wlan {
    pub fn open(on_event: impl Fn(WlanEvent) + Send + Sync + 'static) -> Result<Self> {
        let (mut client, mut version) = (HANDLE::default(), 0);
        // SAFETY: both out-pointers are valid for the call.
        win32(unsafe { WlanOpenHandle(2, None, &mut version, &mut client) }, "open the Wi-Fi service")?;
        let sink: *mut Sink = Box::into_raw(Box::new(Arc::new(on_event)));
        let this = Self { client, sink, lost: AtomicBool::new(false) };
        this.watch_signal(false)?;
        Ok(this)
    }

    /// Windows tells every change of the signal, which nobody needs while no window shows it.
    pub fn watch_signal(&self, on: bool) -> Result<()> {
        let sources = if on { WLAN_NOTIFICATION_SOURCE_ACM | WLAN_NOTIFICATION_SOURCE_MSM } else { WLAN_NOTIFICATION_SOURCE_ACM };
        // SAFETY: the sink lives until `drop` closes the handle, which ends all callbacks first.
        let rc = unsafe { WlanRegisterNotification(self.client, sources, true, Some(notified), Some(self.sink.cast()), None, None) };
        if on && rc == ACCESS_DENIED {
            // Connects and drops are still told. The signal counts as a hint of the user's location.
            self.watch_signal(false)?;
            return Err(LdError { code: Code::NeedsLocation, message: "Windows tells changes of the signal only with location access.".into(), windows: Some(rc) });
        }
        win32(rc, "watch for Wi-Fi changes")
    }

    pub fn interfaces(&self) -> Result<Vec<Interface>> {
        let mut list = std::ptr::null_mut();
        let rc = unsafe { WlanEnumInterfaces(self.client, None, &mut list) };
        if line_is_dead(rc) {
            self.lost.store(true, Ordering::Relaxed);
        }
        win32(rc, "list Wi-Fi adapters")?;
        let list = Owned(list);
        // SAFETY: Windows filled `dwNumberOfItems` entries.
        let found = unsafe { items((*list.0).InterfaceInfo.as_ptr(), (*list.0).dwNumberOfItems) };
        Ok(found
            .iter()
            .map(|i| Interface {
                guid: i.InterfaceGuid,
                name: from_wide(&i.strInterfaceDescription),
                connected: i.isState == wlan_interface_state_connected,
            })
            .collect())
    }

    /// The service restarted since this was opened. Nothing works with it any more, and no event comes.
    pub fn lost(&self) -> bool {
        self.lost.load(Ordering::Relaxed)
    }

    /// Starts a scan. The result arrives as `ScanDone`, or after 4 seconds at most.
    pub fn scan(&self, iface: &GUID) -> Result<()> {
        match unsafe { WlanScan(self.client, iface, None, None, None) } {
            ACCESS_DENIED => Err(location_error()),
            rc => win32(rc, "scan for networks"),
        }
    }

    pub fn access_points(&self, iface: &GUID) -> Result<Vec<AccessPoint>> {
        let mut list = std::ptr::null_mut();
        let rc = unsafe { WlanGetNetworkBssList(self.client, iface, None, dot11_BSS_type_any, false, None, &mut list) };
        if rc == ACCESS_DENIED {
            return Err(location_error());
        }
        win32(rc, "list networks in range")?;
        let list = Owned(list);
        // SAFETY: Windows filled `dwNumberOfItems` entries.
        let entries = unsafe { items((*list.0).wlanBssEntries.as_ptr(), (*list.0).dwNumberOfItems) };
        Ok(entries
            .iter()
            .map(|e| {
                // SAFETY: the information elements sit at this offset from the entry, inside the same allocation.
                let ies = unsafe { items((&raw const *e).cast::<u8>().add(e.ulIeOffset as usize), e.ulIeSize) };
                let b = beacon::parse(ies, e.usCapabilityInformation & 0x10 != 0);
                AccessPoint {
                    bssid: e.dot11Bssid,
                    ssid: ssid_text(&e.dot11Ssid),
                    khz: e.ulChCenterFrequency,
                    width_mhz: b.width_mhz,
                    rssi: e.lRssi,
                    auth: b.auth,
                }
            })
            .collect())
    }

    /// Saved networks in priority order. This works without location access.
    pub fn saved(&self, iface: &GUID) -> Result<Vec<String>> {
        let mut list = std::ptr::null_mut();
        win32(unsafe { WlanGetProfileList(self.client, iface, None, &mut list) }, "list saved networks")?;
        let list = Owned(list);
        // SAFETY: Windows filled `dwNumberOfItems` entries.
        let found = unsafe { items((*list.0).ProfileInfo.as_ptr(), (*list.0).dwNumberOfItems) };
        Ok(found.iter().map(|p| from_wide(&p.strProfileName)).collect())
    }

    /// The profile as XML. Windows leaves the password encrypted in it.
    pub fn profile(&self, iface: &GUID, name: &str) -> Result<String> {
        let mut xml = PWSTR::null();
        win32(unsafe { WlanGetProfile(self.client, iface, &HSTRING::from(name), None, &mut xml, None, None) }, "read the saved network")?;
        let owned = Owned(xml.0);
        Ok(unsafe { read_pwstr(PWSTR(owned.0)) })
    }

    /// Starts a connection to a saved network. ssid asks for one access point of it.
    pub fn connect(&self, iface: &GUID, profile: &str, bssid: Option<[u8; 6]>) -> Result<()> {
        if !self.saved(iface)?.iter().any(|p| p == profile) {
            return Err(LdError::new(Code::NotFound, format!("“{profile}” is not a saved network. Join it with its password first.")));
        }
        let name = HSTRING::from(profile);
        let mut wanted = DOT11_BSSID_LIST { uNumOfEntries: 1, uTotalNumOfEntries: 1, BSSIDs: bssid.unwrap_or_default(), ..Default::default() };
        wanted.Header = windows::Win32::NetworkManagement::Ndis::NDIS_OBJECT_HEADER { Type: 0x80, Revision: 1, Size: size_of::<DOT11_BSSID_LIST>() as u16 };
        let p = WLAN_CONNECTION_PARAMETERS {
            pDesiredBssidList: if bssid.is_some() { &mut wanted } else { std::ptr::null_mut() },
            wlanConnectionMode: wlan_connection_mode_profile,
            strProfile: PCWSTR(name.as_ptr()),
            dot11BssType: dot11_BSS_type_any,
            ..Default::default()
        };
        win32(unsafe { WlanConnect(self.client, iface, &p, None) }, "start the connection")
    }

    /// Saves a new network. The password goes straight to Windows, and every copy made here is wiped.
    pub fn save(&self, iface: &GUID, ssid: &str, auth: Auth, password: &Secret) -> Result<()> {
        let xml = ld_core::wifi::profile_xml(ssid, auth, password.expose()).map_err(|m| LdError::new(Code::BadRequest, m))?;
        let mut wide = crate::util::wide(&xml);
        drop(Secret::new(xml));
        let mut reason = 0;
        // Flag 0 stores the profile for all users, as Windows itself does.
        let rc = unsafe { WlanSetProfile(self.client, iface, 0, PCWSTR(wide.as_ptr()), PCWSTR::null(), true, None, &mut reason) };
        wide.fill(0);
        std::hint::black_box(&wide);
        win32(rc, "save the network. Check the name and password")
    }

    pub fn disconnect(&self, iface: &GUID) -> Result<()> {
        win32(unsafe { WlanDisconnect(self.client, iface, None) }, "disconnect Wi-Fi")
    }

    pub fn forget(&self, iface: &GUID, profile: &str) -> Result<()> {
        win32(unsafe { WlanDeleteProfile(self.client, iface, &HSTRING::from(profile), None) }, "forget the network")
    }

    pub fn set_priority(&self, iface: &GUID, profile: &str, position: u32) -> Result<()> {
        win32(unsafe { WlanSetProfilePosition(self.client, iface, &HSTRING::from(profile), position, None) }, "change the network order")
    }

    /// Runs `read` on the data of one interface query.
    fn query<T>(&self, iface: &GUID, opcode: WLAN_INTF_OPCODE, read: impl FnOnce(*const u8, usize) -> Option<T>) -> std::result::Result<T, u32> {
        let (mut size, mut data) = (0, std::ptr::null_mut());
        let rc = unsafe { WlanQueryInterface(self.client, iface, opcode, None, &mut size, &mut data, None) };
        if rc != 0 {
            return Err(rc);
        }
        let owned = Owned(data);
        read(owned.0.cast(), size as usize).ok_or(13)
    }

    fn attributes(&self, iface: &GUID) -> std::result::Result<WLAN_CONNECTION_ATTRIBUTES, u32> {
        self.query(iface, wlan_intf_opcode_current_connection, |p, n| {
            // SAFETY: the size covers the struct.
            (n >= size_of::<WLAN_CONNECTION_ATTRIBUTES>()).then(|| unsafe { p.cast::<WLAN_CONNECTION_ATTRIBUTES>().read_unaligned() })
        })
    }

    /// The whole connection, and what the radio can do.
    pub fn facts(&self, iface: &GUID) -> Vec<Facts> {
        let live = self.realtime(iface).ok();
        let full = self.attributes(iface).ok().filter(|a| a.isState == wlan_interface_state_connected);
        let mut f = Facts::new("Connection");
        // The name of the network is known without location access, and the access point is not.
        let name = full.as_ref().map(|a| ssid_text(&a.wlanAssociationAttributes.dot11Ssid)).or_else(|| live.as_ref().and_then(|_| crate::net::wifi_name()));
        f.maybe("Network", name.clone());
        let phy = live.as_ref().map(|l| l.phy).or_else(|| full.as_ref().map(|a| a.wlanAssociationAttributes.dot11PhyType.0));
        f.maybe("Standard", phy.and_then(wifi_standard).map(Into::into));
        let profile = name.as_ref().and_then(|n| self.profile(iface, n).ok()).unwrap_or_default();
        let safety = match &full {
            Some(a) => wifi_security(a.wlanSecurityAttributes.dot11AuthAlgorithm.0, a.wlanSecurityAttributes.dot11CipherAlgorithm.0),
            None => ld_core::wifi::profile_security(&profile),
        };
        f.maybe("Security", safety);
        f.maybe("Access point", full.as_ref().map(|a| mac_text(&a.wlanAssociationAttributes.dot11Bssid)));
        let links = live.as_ref().map(|l| l.links.as_slice()).unwrap_or_default();
        for (i, (khz, rssi)) in links.iter().enumerate() {
            let width = live.as_ref().and_then(|l| l.widths.get(i)).copied().filter(|w| *w > 0);
            let band = ld_core::wifi::Band::from_khz(*khz).map_or("", |b| b.label());
            let text = ld_core::text::join([band.into(), format!("channel {}", ld_core::wifi::channel(*khz)), width.map(|w| format!("{w} MHz wide")).unwrap_or_default()]);
            // Wi-Fi 7 can use several radio links at the same time.
            let nth = if links.len() > 1 { format!(" {}", i + 1) } else { String::new() };
            f.add(&format!("Channel{nth}"), text);
            f.add(&format!("Signal{nth}"), format!("{rssi} dBm, {}", ld_core::wifi::signal_text(*rssi)));
        }
        if let Some(l) = &live {
            f.add("Link quality", format!("{}%", l.percent));
            f.add("Speed", format!("{} Mbps down, {} Mbps up", l.rx_mbps, l.tx_mbps));
        }
        if !profile.is_empty() {
            let yes = |tag: &str, is: &str| ld_core::wifi::profile_value(&profile, tag).is_some_and(|v| v.eq_ignore_ascii_case(is));
            f.add("Connects by itself", if yes("connectionMode", "auto") { "Yes" } else { "No" });
            f.add("Random address", if yes("enableRandomization", "true") { "On, networks cannot follow this PC" } else { "Off" });
        }

        let mut r = Facts::new("Radio");
        r.maybe("Can use", self.standards(iface));
        r.maybe("Sent again", self.sent_again(iface));
        vec![f, r]
    }

    /// Every Wi-Fi generation of the radio, for example “Wi-Fi 4, Wi-Fi 5, Wi-Fi 6”.
    fn standards(&self, iface: &GUID) -> Option<String> {
        let mut c = std::ptr::null_mut();
        if unsafe { WlanGetInterfaceCapability(self.client, iface, None, &mut c) } != 0 {
            return None;
        }
        let c = Owned(c);
        // SAFETY: Windows filled the struct, and the count is limited to its fixed list.
        let mut phys: Vec<i32> = unsafe { (&(*c.0).dot11PhyTypes)[..((*c.0).dwNumberOfSupportedPhys as usize).min(64)].iter().map(|p| p.0).collect() };
        phys.sort_unstable();
        phys.dedup();
        let names: Vec<&str> = phys.into_iter().filter(|p| *p >= 7).filter_map(wifi_standard).map(|n| n.split(" (").next().unwrap_or(n)).collect();
        (!names.is_empty()).then(|| names.join(", "))
    }

    /// How many packets had to be sent more than once. Many of them mean a weak or crowded channel.
    fn sent_again(&self, iface: &GUID) -> Option<String> {
        let (sent, again) = self
            .query(iface, wlan_intf_opcode_statistics, |p, n| {
                const HEAD: usize = std::mem::offset_of!(WLAN_STATISTICS, PhyCounters);
                if n < HEAD {
                    return None;
                }
                // SAFETY: the size covers the fixed head.
                let count = unsafe { (&raw const (*p.cast::<WLAN_STATISTICS>()).dwNumberOfPhys).read_unaligned() } as usize;
                let count = count.min((n - HEAD) / size_of::<WLAN_PHY_FRAME_STATISTICS>());
                // SAFETY: the count was limited by the returned size.
                let of = |i: usize| unsafe { p.add(HEAD).cast::<WLAN_PHY_FRAME_STATISTICS>().add(i).read_unaligned() };
                Some((0..count).map(of).fold((0u64, 0u64), |t, c| (t.0.saturating_add(c.ullTransmittedFrameCount), t.1.saturating_add(c.ullRetryCount))))
            })
            .ok()?;
        // Some drivers never count. An exact zero would look like a perfect connection.
        (again > 0 && again <= sent).then(|| format!("{:.1}% of {} packets", again as f64 * 100.0 / sent as f64, ld_core::text::counted(sent)))
    }

    /// The current connection. Newer Windows versions refuse this without location access.
    pub fn current(&self, iface: &GUID) -> Result<Option<Current>> {
        match self.attributes(iface) {
            Ok(a) if a.isState == wlan_interface_state_connected => {
                let s = a.wlanAssociationAttributes;
                Ok(Some(Current {
                    profile: from_wide(&a.strProfileName),
                    ssid: ssid_text(&s.dot11Ssid),
                    bssid: s.dot11Bssid,
                    quality: Quality {
                        percent: s.wlanSignalQuality.min(100) as u8,
                        rx_mbps: s.ulRxRate / 1000,
                        tx_mbps: s.ulTxRate / 1000,
                        phy: s.dot11PhyType.0,
                        ..Quality::default()
                    },
                }))
            }
            // 5023: the interface is not connected.
            Ok(_) | Err(5023) => Ok(None),
            Err(ACCESS_DENIED) => Err(location_error()),
            Err(rc) => Err(win32(rc, "read the current connection").unwrap_err()),
        }
    }

    /// Per-link quality. Needs no location consent, but exists only on newer Windows versions.
    pub fn realtime(&self, iface: &GUID) -> Result<Quality> {
        let read = |p: *const u8, n: usize| {
            const HEAD: usize = std::mem::offset_of!(Realtime, first);
            if n < HEAD {
                return None;
            }
            // SAFETY: only the fixed head is read here, and the size covers it.
            let (phy, quality, rx, tx, links) = unsafe {
                let r = p.cast::<Realtime>();
                ((&raw const (*r).phy).read_unaligned(), (&raw const (*r).quality).read_unaligned(), (&raw const (*r).rx_rate).read_unaligned(), (&raw const (*r).tx_rate).read_unaligned(), (&raw const (*r).links).read_unaligned())
            };
            // Never trust the count beyond the bytes that were returned.
            let count = (links as usize).min((n - HEAD) / size_of::<RealtimeLink>()).min(8);
            let (links, widths) = (0..count)
                .map(|i| {
                    // SAFETY: `count` was limited by the returned size.
                    let l = unsafe { p.add(HEAD).cast::<RealtimeLink>().add(i).read_unaligned() };
                    // The documentation names the unit both MHz and kHz, so the size of the number decides.
                    let khz = if l.frequency < 100_000 { l.frequency * 1000 } else { l.frequency };
                    ((khz, l.rssi), if l.bandwidth < 1000 { l.bandwidth } else { l.bandwidth / 1000 })
                })
                .unzip();
            Some(Quality { percent: quality.min(100) as u8, rx_mbps: rx / 1000, tx_mbps: tx / 1000, links, widths, phy })
        };
        self.query(iface, REALTIME_QUALITY, read).map_err(|rc| win32(rc, "read the live signal quality").unwrap_err())
    }

    /// True when this Windows version knows the real-time query, whether or not Wi-Fi is connected.
    pub fn has_realtime(&self, iface: &GUID) -> bool {
        // 87 invalid parameter and 50 not supported mean the opcode is unknown.
        !matches!(self.query(iface, REALTIME_QUALITY, |_, _| Some(())), Err(87 | 50))
    }

    fn set_flag(&self, iface: &GUID, opcode: WLAN_INTF_OPCODE, on: bool) -> Result<()> {
        let value = BOOL::from(on);
        let rc = unsafe { WlanSetInterface(self.client, iface, opcode, size_of::<BOOL>() as u32, (&raw const value).cast(), None) };
        win32(rc, "change the Wi-Fi scan setting")
    }

    pub fn get_flag(&self, iface: &GUID, opcode: Flag) -> Option<bool> {
        let read = |p: *const u8, n: usize| (n >= 4).then(|| unsafe { p.cast::<u32>().read_unaligned() } != 0);
        self.query(iface, opcode.code(), read).ok()
    }
}

#[derive(Clone, Copy)]
pub enum Flag {
    BackgroundScan,
    Streaming,
}

impl Flag {
    fn code(self) -> WLAN_INTF_OPCODE {
        match self {
            Self::BackgroundScan => wlan_intf_opcode_background_scan_enabled,
            Self::Streaming => wlan_intf_opcode_media_streaming_mode,
        }
    }
}

impl Drop for Wlan {
    fn drop(&mut self) {
        // SAFETY: closing the handle waits for running callbacks, so the sink is unused afterwards.
        unsafe {
            WlanCloseHandle(self.client, None);
            drop(Box::from_raw(self.sink));
        }
    }
}

/// Low-latency mode for one Wi-Fi interface. Windows clears it on every disconnect,
/// so the agent makes a new guard after each reconnect. Dropping it restores the defaults.
pub struct LatencyGuard {
    wlan: Arc<Wlan>,
    iface: GUID,
}

impl LatencyGuard {
    pub fn engage(wlan: Arc<Wlan>, iface: GUID) -> Result<Self> {
        let guard = Self { wlan, iface };
        guard.wlan.set_flag(&iface, wlan_intf_opcode_background_scan_enabled, false)?;
        guard.wlan.set_flag(&iface, wlan_intf_opcode_media_streaming_mode, true)?;
        Ok(guard)
    }
}

impl Drop for LatencyGuard {
    fn drop(&mut self) {
        let _ = self.wlan.set_flag(&self.iface, wlan_intf_opcode_media_streaming_mode, false);
        let _ = self.wlan.set_flag(&self.iface, wlan_intf_opcode_background_scan_enabled, true);
    }
}
