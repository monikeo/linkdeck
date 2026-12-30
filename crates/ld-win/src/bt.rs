// SPDX-License-Identifier: GPL-3.0-only
//! Bluetooth: paired devices as push events, disconnect, removal, pairing and battery.

use ld_core::command::{Facts, NearbyDevice, Secret};
use ld_core::hardware::{bluetooth_class, bluetooth_maker, bluetooth_service, bluetooth_version};
use ld_core::{Code, LdError, Result};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use windows::Devices::Bluetooth::GenericAttributeProfile::*;
use windows::Devices::Bluetooth::{BluetoothConnectionStatus, BluetoothLEDevice};
use windows::Devices::Enumeration::*;
use windows::Foundation::{IPropertyValue, TypedEventHandler};
use windows::Storage::Streams::DataReader;
use windows::Win32::Devices::Bluetooth::*;
use windows::Win32::Foundation::HANDLE;
use windows::Win32::System::IO::DeviceIoControl;
use windows::core::{GUID, HSTRING, IInspectable, Interface};

use crate::util::{Ctx, Handle, com, from_wide, guid_text, mac_text, win32};

/// Missing from the `windows` crate: CTL_CODE(FILE_DEVICE_BLUETOOTH, 0x03, METHOD_BUFFERED, FILE_ANY_ACCESS).
const IOCTL_BTH_DISCONNECT_DEVICE: u32 = 0x41000C;
/// The same family, functions 0 and 1: facts about this PC's radio, and about the radio of a connected device.
const IOCTL_BTH_GET_LOCAL_INFO: u32 = 0x410000;
const IOCTL_BTH_GET_RADIO_INFO: u32 = 0x410004;
/// Device Information, 0x180A on the Bluetooth base UUID.
const DEVICE_INFORMATION: GUID = GUID::from_u128(0x0000180A_0000_1000_8000_00805F9B34FB);
/// Hands-Free service, 0x111E on the Bluetooth base UUID.
const HANDS_FREE: GUID = GUID::from_u128(0x0000111E_0000_1000_8000_00805F9B34FB);
const HEADSET: GUID = GUID::from_u128(0x00001108_0000_1000_8000_00805F9B34FB);
const BATTERY_SERVICE: GUID = GUID::from_u128(0x0000180F_0000_1000_8000_00805F9B34FB);
const BATTERY_LEVEL: GUID = GUID::from_u128(0x00002A19_0000_1000_8000_00805F9B34FB);

const CLASSIC: &str = "{e0cbf06c-cd8b-4647-bb8a-263b43f0f974}";
const LOW_ENERGY: &str = "{bb7bb05e-5972-42b5-94fc-76eaa7084d49}";

const P_CONNECTED: &str = "System.Devices.Aep.IsConnected";
const P_ADDRESS: &str = "System.Devices.Aep.DeviceAddress";
const P_CONTAINER: &str = "System.Devices.Aep.ContainerId";
const P_SIGNAL: &str = "System.Devices.Aep.SignalStrength";
const P_CATEGORY: &str = "System.Devices.Aep.Category";

#[derive(Clone, Debug, PartialEq)]
pub struct BtDevice {
    /// The Windows ID, needed for pairing and removal.
    pub windows_id: String,
    pub address: u64,
    pub name: String,
    pub le: bool,
    pub connected: bool,
    pub container: Option<String>,
    pub audio: bool,
    pub input: bool,
}

#[derive(Clone, Debug)]
pub enum BtEvent {
    Seen(BtDevice),
    Link { windows_id: String, connected: bool },
    Gone { windows_id: String },
    /// The first full list has arrived.
    Ready,
}

type Props = windows::Foundation::Collections::IMapView<HSTRING, IInspectable>;

fn value(p: &Props, key: &str) -> Option<IPropertyValue> {
    p.Lookup(&HSTRING::from(key)).ok()?.cast().ok()
}

fn bool_of(p: &Props, key: &str) -> Option<bool> {
    value(p, key)?.GetBoolean().ok()
}

fn text_of(p: &Props, key: &str) -> Option<String> {
    Some(value(p, key)?.GetString().ok()?.to_string_lossy())
}

fn describe(d: &DeviceInformation) -> Option<BtDevice> {
    let (id, p) = (d.Id().ok()?.to_string_lossy(), d.Properties().ok()?);
    let address = ld_core::bluetooth::parse_address(&text_of(&p, P_ADDRESS)?)?;
    let mut categories = windows::core::Array::new();
    if let Some(v) = value(&p, P_CATEGORY) {
        let _ = v.GetStringArray(&mut categories);
    }
    let has = |word: &str| categories.iter().any(|c| c.to_string_lossy().to_lowercase().contains(word));
    Some(BtDevice {
        le: id.contains("BluetoothLE"),
        windows_id: id,
        address,
        name: d.Name().map(|n| n.to_string_lossy()).unwrap_or_default(),
        connected: bool_of(&p, P_CONNECTED).unwrap_or(false),
        container: value(&p, P_CONTAINER).and_then(|v| v.GetGuid().ok()).map(|g| guid_text(&g)),
        audio: has("audio") || has("headset") || has("headphone") || has("speaker"),
        input: has("input") || has("keyboard") || has("mouse") || has("gam"),
    })
}

fn properties() -> windows::Foundation::Collections::IIterable<HSTRING> {
    let v: Vec<HSTRING> = [P_CONNECTED, P_ADDRESS, P_CONTAINER, P_SIGNAL, P_CATEGORY].iter().map(|s| HSTRING::from(*s)).collect();
    v.into()
}

fn selector(paired: bool) -> HSTRING {
    let state = if paired { "True" } else { "False" };
    format!(
        "(System.Devices.Aep.ProtocolId:=\"{CLASSIC}\" OR System.Devices.Aep.ProtocolId:=\"{LOW_ENERGY}\") AND System.Devices.Aep.IsPaired:=System.StructuredQueryType.Boolean#{state}"
    )
    .into()
}

/// Watches paired devices until dropped. Windows pushes every change, so nothing is polled.
pub struct Watcher(DeviceWatcher);

impl Watcher {
    pub fn paired(sink: impl Fn(BtEvent) + Send + Sync + 'static) -> Result<Self> {
        Self::new(true, Arc::new(sink))
    }

    fn new(paired: bool, sink: Arc<dyn Fn(BtEvent) + Send + Sync>) -> Result<Self> {
        com();
        let build = || -> windows::core::Result<DeviceWatcher> {
            let w = DeviceInformation::CreateWatcherWithKindAqsFilterAndAdditionalProperties(
                &selector(paired),
                &properties(),
                DeviceInformationKind::AssociationEndpoint,
            )?;
            let s = sink.clone();
            w.Added(&TypedEventHandler::new(move |_, d: windows::core::Ref<DeviceInformation>| {
                if let Some(d) = d.as_ref().and_then(describe) {
                    s(BtEvent::Seen(d));
                }
                Ok(())
            }))?;
            let s = sink.clone();
            w.Updated(&TypedEventHandler::new(move |_, u: windows::core::Ref<DeviceInformationUpdate>| {
                if let Some(u) = u.as_ref()
                    && let Some(connected) = u.Properties().ok().and_then(|p| bool_of(&p, P_CONNECTED)) {
                        s(BtEvent::Link { windows_id: u.Id()?.to_string_lossy(), connected });
                    }
                Ok(())
            }))?;
            let s = sink.clone();
            w.Removed(&TypedEventHandler::new(move |_, u: windows::core::Ref<DeviceInformationUpdate>| {
                if let Some(u) = u.as_ref() {
                    s(BtEvent::Gone { windows_id: u.Id()?.to_string_lossy() });
                }
                Ok(())
            }))?;
            let s = sink.clone();
            w.EnumerationCompleted(&TypedEventHandler::new(move |_, _| {
                s(BtEvent::Ready);
                Ok(())
            }))?;
            w.Start()?;
            Ok(w)
        };
        build().map(Self).ctx("watch Bluetooth devices")
    }
}

impl Drop for Watcher {
    fn drop(&mut self) {
        let _ = self.0.Stop();
    }
}

/// New devices nearby, strongest first.
pub fn scan(time: Duration) -> Result<Vec<NearbyDevice>> {
    let found: Arc<Mutex<Vec<NearbyDevice>>> = Arc::default();
    let sink = found.clone();
    com();
    let start = || -> windows::core::Result<DeviceWatcher> {
        let w = DeviceInformation::CreateWatcherWithKindAqsFilterAndAdditionalProperties(&selector(false), &properties(), DeviceInformationKind::AssociationEndpoint)?;
        w.Added(&TypedEventHandler::new(move |_, d: windows::core::Ref<DeviceInformation>| {
            if let Some((d, b)) = d.as_ref().and_then(|d| Some((d, describe(d)?))) {
                let rssi = d.Properties().ok().and_then(|p| value(&p, P_SIGNAL)?.GetInt32().ok());
                sink.lock().unwrap().push(NearbyDevice { id: b.windows_id, name: ld_core::text::clean_name(&b.name), le: b.le, rssi });
            }
            Ok(())
        }))?;
        // Windows reports additions only when an update handler exists too.
        w.Updated(&TypedEventHandler::new(|_, _: windows::core::Ref<DeviceInformationUpdate>| Ok(())))?;
        w.Start()?;
        Ok(w)
    };
    let watcher = Watcher(start().ctx("look for Bluetooth devices")?);
    std::thread::sleep(time);
    drop(watcher);
    let mut list = std::mem::take(&mut *found.lock().unwrap());
    list.sort_by_key(|d| (d.name == "Unnamed device", std::cmp::Reverse(d.rssi.unwrap_or(-127))));
    Ok(list)
}

/// Pairs with one device found by `scan`. `ask` shows the PIN and returns the user's answer.
pub fn pair(windows_id: &str, pin: Option<Secret>, ask: Sender<String>) -> Result<()> {
    com();
    let run = || -> windows::core::Result<DevicePairingResultStatus> {
        let info = DeviceInformation::CreateFromIdAsync(&HSTRING::from(windows_id))?.join()?;
        let custom = info.Pairing()?.Custom()?;
        custom.PairingRequested(&TypedEventHandler::new(move |_, a: windows::core::Ref<DevicePairingRequestedEventArgs>| {
            let Some(a) = a.as_ref() else { return Ok(()) };
            match a.PairingKind()? {
                DevicePairingKinds::ProvidePin => match &pin {
                    Some(p) => a.AcceptWithPin(&HSTRING::from(p.expose()))?,
                    None => {
                        let _ = ask.send("This device needs its PIN. Try again and give the PIN printed on it.".into());
                    }
                },
                DevicePairingKinds::DisplayPin | DevicePairingKinds::ConfirmPinMatch => {
                    let _ = ask.send(format!("PIN shown for this device: {}", a.Pin()?.display()));
                    a.Accept()?;
                }
                _ => a.Accept()?,
            }
            Ok(())
        }))?;
        let kinds = DevicePairingKinds::ConfirmOnly | DevicePairingKinds::ProvidePin | DevicePairingKinds::ConfirmPinMatch | DevicePairingKinds::DisplayPin;
        custom.PairAsync(kinds)?.join()?.Status()
    };
    match run().ctx("pair with the device")? {
        DevicePairingResultStatus::Paired | DevicePairingResultStatus::AlreadyPaired => Ok(()),
        DevicePairingResultStatus::ConnectionRejected | DevicePairingResultStatus::RejectedByHandler => {
            Err(LdError::new(Code::Cancelled, "The device or the PIN was refused. Try again and check the PIN."))
        }
        DevicePairingResultStatus::AuthenticationTimeout => Err(LdError::new(Code::Timeout, "Nobody confirmed the pairing in time. Try again.")),
        s => Err(LdError::windows(s.0 as u32, "The device did not pair. Put it in pairing mode, keep it close and try again.")),
    }
}

/// Removes the pairing. LinkDeck keeps its own settings for the device.
pub fn remove(d: &BtDevice) -> Result<()> {
    com();
    if d.le {
        let run = || -> windows::core::Result<DeviceUnpairingResultStatus> {
            DeviceInformation::CreateFromIdAsync(&HSTRING::from(&d.windows_id))?.join()?.Pairing()?.UnpairAsync()?.join()?.Status()
        };
        return match run().ctx("remove the device")? {
            DeviceUnpairingResultStatus::Unpaired | DeviceUnpairingResultStatus::AlreadyUnpaired => Ok(()),
            s => Err(LdError::windows(s.0 as u32, "Windows did not remove the device. Turn Bluetooth off and on, then try again.")),
        };
    }
    let address = BLUETOOTH_ADDRESS { Anonymous: BLUETOOTH_ADDRESS_0 { ullLong: d.address } };
    win32(unsafe { BluetoothRemoveDevice(&address) }, "remove the device")
}

fn radio() -> Result<Handle> {
    let p = BLUETOOTH_FIND_RADIO_PARAMS { dwSize: size_of::<BLUETOOTH_FIND_RADIO_PARAMS>() as u32 };
    let mut h = HANDLE::default();
    match unsafe { BluetoothFindFirstRadio(&p, &mut h) } {
        Ok(find) => {
            let _ = unsafe { BluetoothFindRadioClose(find) };
            Ok(Handle(h))
        }
        Err(_) => Err(LdError::new(Code::NotFound, "Bluetooth is off or missing. Turn it on and try again.")),
    }
}

fn classic_info(radio: &Handle, address: u64) -> Option<BLUETOOTH_DEVICE_INFO> {
    let mut info = BLUETOOTH_DEVICE_INFO { dwSize: size_of::<BLUETOOTH_DEVICE_INFO>() as u32, ..Default::default() };
    info.Address.Anonymous.ullLong = address;
    (unsafe { BluetoothGetDeviceInfo(Some(radio.0), &mut info) } == 0).then_some(info)
}

fn address_text(address: u64) -> String {
    mac_text(&address.to_be_bytes()[2..])
}

/// Runs a query of the Bluetooth driver. Returns the bytes it wrote.
fn ask(radio: &Handle, code: u32, address: Option<u64>) -> Option<Vec<u8>> {
    let mut b = vec![0u8; 512];
    let mut n = 0;
    let input = address.as_ref().map(|a| std::ptr::from_ref(a).cast());
    // SAFETY: the input is the 8-byte address the driver expects, or nothing, and the output's size is passed with it.
    unsafe { DeviceIoControl(radio.0, code, input, if address.is_some() { 8 } else { 0 }, Some(b.as_mut_ptr().cast()), 512, Some(&mut n), None) }.ok()?;
    b.truncate(n as usize);
    Some(b)
}

/// Reads `BTH_RADIO_INFO`: 8 bytes of features, the maker, a build number, and the version.
fn chip(b: &[u8]) -> Option<(Option<&'static str>, Option<&'static str>)> {
    Some((bluetooth_version(*b.get(12)?), bluetooth_maker(u16::from_le_bytes([b[8], b[9]]))))
}

/// The Bluetooth radio of this PC.
pub fn radio_facts() -> Result<Facts> {
    let r = radio()?;
    let mut f = Facts::new("This PC's Bluetooth");
    let mut info = BLUETOOTH_RADIO_INFO { dwSize: size_of::<BLUETOOTH_RADIO_INFO>() as u32, ..Default::default() };
    if unsafe { BluetoothGetRadioInfo(r.0, &mut info) } == 0 {
        f.add("Name others see", from_wide(&info.szName));
        // SAFETY: both readings of the union are plain bytes.
        f.add("Address", address_text(unsafe { info.address.Anonymous.ullLong }));
        f.maybe("Chip from", bluetooth_maker(info.manufacturer).map(Into::into));
    }
    // The answer ends with `BTH_RADIO_INFO`: 284 bytes when the fields are packed, 296 when they are aligned.
    let local = ask(&r, IOCTL_BTH_GET_LOCAL_INFO, None).unwrap_or_default();
    let at = match local.len() {
        284 => Some(271),
        296 => Some(280),
        _ => None,
    };
    f.maybe("Bluetooth version", at.and_then(|at| chip(&local[at..])?.0).map(Into::into));
    com();
    if let Some(a) = windows::Devices::Bluetooth::BluetoothAdapter::GetDefaultAsync().ok().and_then(|a| a.join().ok()) {
        let yes = |x: windows::core::Result<bool>, name: &str| if x.unwrap_or(false) { name.to_string() } else { String::new() };
        f.add("Can use", ld_core::text::join([yes(a.IsClassicSupported(), "Bluetooth"), yes(a.IsLowEnergySupported(), "Bluetooth LE"), yes(a.IsExtendedAdvertisingSupported(), "long-range LE")]));
    }
    Ok(f)
}

/// What Windows and the radio know about one paired device. A device that speaks both kinds of
/// Bluetooth is in the list twice.
pub fn facts(same: &[BtDevice]) -> Vec<Facts> {
    let Some(first) = same.first() else { return vec![] };
    let (classic, le) = (same.iter().any(|d| !d.le), same.iter().find(|d| d.le));
    let mut f = Facts::new("Bluetooth");
    f.add("Type", match (classic, le.is_some()) {
        (true, true) => "Bluetooth and Bluetooth LE",
        (true, false) => "Bluetooth",
        _ => "Bluetooth LE",
    });
    f.add("Address", address_text(first.address));
    if radio().is_err() {
        f.add("More", "Turn Bluetooth on to see its version and what it can do.");
    }
    if let Some((r, info)) = radio().ok().filter(|_| classic).and_then(|r| classic_info(&r, first.address).map(|i| (r, i))) {
        f.maybe("Kind", bluetooth_class(info.ulClassofDevice).map(Into::into));
        f.maybe("Last used", when(&info.stLastUsed));
        // Only a connected device answers this one.
        let (version, maker) = ask(&r, IOCTL_BTH_GET_RADIO_INFO, Some(first.address)).as_deref().and_then(chip).unwrap_or_default();
        f.maybe("Bluetooth version", version.map(Into::into));
        f.maybe("Chip from", maker.map(Into::into));
        f.add("Can do", services(&r, &info).join("\n"));
    }
    let mut all = vec![f];
    if let Some(d) = le.filter(|d| d.connected) {
        // A device that is about to leave can hold up this question for half a minute.
        let (tx, rx) = std::sync::mpsc::channel();
        let address = d.address;
        std::thread::spawn(move || tx.send(le_facts(address)));
        all.extend(rx.recv_timeout(Duration::from_secs(4)).ok().flatten());
    }
    all
}

fn when(t: &windows::Win32::Foundation::SYSTEMTIME) -> Option<String> {
    let mut f = windows::Win32::Foundation::FILETIME::default();
    // SAFETY: both structures are valid.
    unsafe { windows::Win32::System::Time::SystemTimeToFileTime(t, &mut f) }.ok()?;
    let unix = ((u64::from(f.dwHighDateTime) << 32 | u64::from(f.dwLowDateTime)) / 10_000_000) as i64 - 11_644_473_600;
    // Windows says 1601 for “never”.
    (unix > 0).then(|| crate::system::local_text(unix))
}

/// What the device offers, for example music and calls, without the technical services.
fn services(radio: &Handle, info: &BLUETOOTH_DEVICE_INFO) -> Vec<&'static str> {
    let mut ids = [GUID::zeroed(); 64];
    let mut n = ids.len() as u32;
    // SAFETY: the count says how many entries there is room for.
    let rc = unsafe { BluetoothEnumerateInstalledServices(Some(radio.0), info, &mut n, Some(ids.as_mut_ptr())) };
    let known = ids.iter().take(if rc == 0 { n as usize } else { 0 }).filter(|g| g.data1 <= 0xFFFF);
    let mut names: Vec<&str> = known.filter_map(|g| bluetooth_service(g.data1 as u16)).collect();
    names.sort_unstable();
    names.dedup();
    names
}

fn le_facts(address: u64) -> Option<Facts> {
    com();
    let d = BluetoothLEDevice::FromBluetoothAddressAsync(address).ok()?.join().ok()?;
    let mut f = Facts::new("Bluetooth LE");
    f.maybe("Protected pairing", d.WasSecureConnectionUsedForPairing().ok().map(|y| if y { "Yes" } else { "No, an older method" }.into()));
    // The interval counts in steps of 1.25 ms.
    f.maybe("Answers every", d.GetConnectionParameters().and_then(|p| p.ConnectionInterval()).ok().map(|i| format!("{:.1} ms", f64::from(i) * 1.25)));
    let read = || d.GetGattServicesForUuidAsync(DEVICE_INFORMATION).ok()?.join().ok()?.Services().ok()?.GetAt(0).ok()?.GetCharacteristicsAsync().ok()?.join().ok()?.Characteristics().ok();
    for c in read().into_iter().flatten() {
        let name = match c.Uuid().map_or(0, |u| u.data1) {
            0x2A29 => "Maker",
            0x2A24 => "Model",
            0x2A25 => "Serial number",
            0x2A26 => "Firmware",
            0x2A27 => "Hardware version",
            0x2A28 => "Software",
            _ => continue,
        };
        let text = || {
            let r = DataReader::FromBuffer(&c.ReadValueAsync().ok()?.join().ok()?.Value().ok()?).ok()?;
            let mut b = vec![0u8; r.UnconsumedBufferLength().ok()? as usize];
            r.ReadBytes(&mut b).ok()?;
            Some(ld_core::text::clean_name(String::from_utf8_lossy(&b).trim_end_matches('\0')))
        };
        f.maybe(name, text());
    }
    Some(f)
}

/// Asks the radio itself whether the link exists. This is what turns “reported” into “verified” (P5).
pub fn verify(address: u64, le: bool) -> Option<bool> {
    if le {
        com();
        let d = BluetoothLEDevice::FromBluetoothAddressAsync(address).ok()?.join().ok()?;
        return Some(d.ConnectionStatus().ok()? == BluetoothConnectionStatus::Connected);
    }
    Some(classic_info(&radio().ok()?, address)?.fConnected.as_bool())
}

/// Drops the link of a classic device, such as a controller.
pub fn disconnect(address: u64) -> Result<()> {
    let radio = radio()?;
    // SAFETY: the input is the 8-byte address the driver expects.
    unsafe { DeviceIoControl(radio.0, IOCTL_BTH_DISCONNECT_DEVICE, Some((&raw const address).cast()), 8, None, 0, Some(&mut 0), None) }
        .ctx("disconnect the device")
}

/// “Music only”: with the hands-free service off, no app can pull the headset out of stereo.
pub fn set_hands_free(address: u64, on: bool) -> Result<()> {
    let radio = radio()?;
    let info = classic_info(&radio, address).ok_or_else(|| LdError::new(Code::NotFound, "This headset is not paired over classic Bluetooth."))?;
    let flag = if on { BLUETOOTH_SERVICE_ENABLE } else { BLUETOOTH_SERVICE_DISABLE };
    let rc = unsafe { BluetoothSetServiceState(Some(radio.0), &info, &HANDS_FREE, flag) };
    // Older headsets offer the headset service too. Its absence is not an error.
    let _ = unsafe { BluetoothSetServiceState(Some(radio.0), &info, &HEADSET, flag) };
    // 87: the service is already in this state.
    if rc == 87 { Ok(()) } else { win32(rc, "change the headset's call mode") }
}

/// A battery subscription for one LE device. Dropping it ends the subscription.
pub struct Battery {
    _device: BluetoothLEDevice,
    _service: GattDeviceService,
    level: GattCharacteristic,
    token: i64,
}

fn level_in(buffer: &windows::Storage::Streams::IBuffer) -> Option<u8> {
    DataReader::FromBuffer(buffer).ok()?.ReadByte().ok().filter(|p| *p <= 100)
}

impl Battery {
    /// Reads the level once, then reports each change. Fails quietly on devices without the service.
    pub fn watch(address: u64, sink: impl Fn(u8) + Send + Sync + 'static) -> Option<Self> {
        com();
        let device = BluetoothLEDevice::FromBluetoothAddressAsync(address).ok()?.join().ok()?;
        let service = device.GetGattServicesForUuidAsync(BATTERY_SERVICE).ok()?.join().ok()?.Services().ok()?.GetAt(0).ok()?;
        let level = service.GetCharacteristicsForUuidAsync(BATTERY_LEVEL).ok()?.join().ok()?.Characteristics().ok()?.GetAt(0).ok()?;
        if let Some(p) = level.ReadValueAsync().ok().and_then(|r| level_in(&r.join().ok()?.Value().ok()?)) {
            sink(p);
        }
        let token = level
            .ValueChanged(&TypedEventHandler::new(move |_, a: windows::core::Ref<GattValueChangedEventArgs>| {
                if let Some(p) = a.as_ref().and_then(|a| level_in(&a.CharacteristicValue().ok()?)) {
                    sink(p);
                }
                Ok(())
            }))
            .ok()?;
        let _ = level
            .WriteClientCharacteristicConfigurationDescriptorAsync(GattClientCharacteristicConfigurationDescriptorValue::Notify)
            .and_then(|r| r.join());
        Some(Self { _device: device, _service: service, level, token })
    }
}

impl Drop for Battery {
    fn drop(&mut self) {
        let _ = self.level.RemoveValueChanged(self.token);
    }
}

/// Keeps an LE favourite connected while held.
pub struct Hold(GattSession);

impl Hold {
    pub fn new(address: u64) -> Result<Self> {
        com();
        let open = || -> windows::core::Result<GattSession> {
            let d = BluetoothLEDevice::FromBluetoothAddressAsync(address)?.join()?;
            let s = GattSession::FromDeviceIdAsync(&d.BluetoothDeviceId()?)?.join()?;
            s.SetMaintainConnection(true)?;
            Ok(s)
        };
        open().map(Self).ctx("connect the device")
    }
}

impl Drop for Hold {
    fn drop(&mut self) {
        let _ = self.0.SetMaintainConnection(false);
        let _ = self.0.Close();
    }
}
