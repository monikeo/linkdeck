// SPDX-License-Identifier: GPL-3.0-only
//! The device tree: what is plugged in where, how fast it runs, and what blocks an eject.

use ld_core::model::UsbSpeed;
use ld_core::{Code, LdError, Result};
use std::collections::HashMap;
use std::ffi::c_void;
use windows::Win32::Devices::DeviceAndDriverInstallation::*;
use windows::Win32::Media::Audio::{DEVINTERFACE_AUDIO_CAPTURE, DEVINTERFACE_AUDIO_RENDER};
use windows::Win32::Devices::Display::GUID_DEVINTERFACE_MONITOR;
use windows::Win32::Devices::Properties::*;
use windows::Win32::Devices::Usb::*;
use windows::Win32::Foundation::*;
use windows::Win32::Storage::FileSystem::*;
use windows::Win32::System::IO::DeviceIoControl;
use windows::Win32::System::Ioctl::{GUID_DEVINTERFACE_DISK, IOCTL_STORAGE_GET_DEVICE_NUMBER, STORAGE_DEVICE_NUMBER};
use windows::core::{GUID, HSTRING, PCWSTR};

use crate::util::{Ctx, Handle, aligned, from_wide, guid_text};

/// A set of devices from SetupAPI, freed on drop.
struct Set(HDEVINFO);
impl Drop for Set {
    fn drop(&mut self) {
        // SAFETY: created by SetupDiGetClassDevsW and destroyed once.
        let _ = unsafe { SetupDiDestroyDeviceInfoList(self.0) };
    }
}

pub(crate) fn raw(devinst: u32, key: &DEVPROPKEY) -> Option<Vec<u8>> {
    let (mut kind, mut size) = (DEVPROPTYPE::default(), 0);
    // SAFETY: the first call reads the size, the second fills a buffer of that size.
    unsafe {
        CM_Get_DevNode_PropertyW(devinst, key, &mut kind, None, &mut size, 0);
        if size == 0 {
            return None;
        }
        let mut b = vec![0u8; size as usize];
        (CM_Get_DevNode_PropertyW(devinst, key, &mut kind, Some(b.as_mut_ptr()), &mut size, 0) == CR_SUCCESS).then_some(b)
    }
}

pub(crate) fn text(devinst: u32, key: &DEVPROPKEY) -> Option<String> {
    let b = raw(devinst, key)?;
    let w: Vec<u16> = b.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    Some(from_wide(&w)).filter(|s| !s.is_empty())
}

pub(crate) fn number(devinst: u32, key: &DEVPROPKEY) -> Option<u32> {
    raw(devinst, key)?.first_chunk::<4>().map(|b| u32::from_le_bytes(*b))
}

fn container(devinst: u32) -> Option<String> {
    let b = raw(devinst, &DEVPKEY_Device_ContainerId)?;
    let b = b.first_chunk::<16>()?;
    let g = GUID::from_values(
        u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
        u16::from_le_bytes([b[4], b[5]]),
        u16::from_le_bytes([b[6], b[7]]),
        [b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]],
    );
    Some(guid_text(&g))
}

fn date(devinst: u32) -> Option<String> {
    let t = u64::from_le_bytes(*raw(devinst, &DEVPKEY_Device_DriverDate)?.first_chunk::<8>()?);
    Some(crate::system::date_text((t / 10_000_000) as i64 - 11_644_473_600))
}

pub(crate) fn instance_id(devinst: u32) -> String {
    let mut b = [0u16; 512];
    // SAFETY: the buffer length is passed with it.
    unsafe { CM_Get_Device_IDW(devinst, &mut b, 0) };
    from_wide(&b)
}

fn find(instance: &str, how: CM_LOCATE_DEVNODE_FLAGS) -> Result<u32> {
    let mut d = 0;
    match unsafe { CM_Locate_DevNodeW(&mut d, &HSTRING::from(instance), how) } {
        CR_SUCCESS => Ok(d),
        _ => Err(LdError::new(Code::NotFound, "That device is no longer connected.")),
    }
}

pub(crate) fn locate(instance: &str) -> Result<u32> {
    find(instance, CM_LOCATE_DEVNODE_NORMAL)
}

/// Also finds a device that is away now. Windows remembers what it knew about it.
pub(crate) fn remembered(instance: &str) -> Result<u32> {
    find(instance, CM_LOCATE_DEVNODE_PHANTOM)
}

/// Device nodes of one bus or class that are present now.
pub(crate) fn present(class: Option<&GUID>, bus: Option<&str>) -> Vec<u32> {
    nodes(class, bus, DIGCF_PRESENT)
}

fn nodes(class: Option<&GUID>, bus: Option<&str>, mut flags: SETUP_DI_GET_CLASS_DEVS_FLAGS) -> Vec<u32> {
    if class.is_none() {
        flags |= DIGCF_ALLCLASSES;
    }
    let bus = bus.map(HSTRING::from);
    let bus = bus.as_ref().map_or(PCWSTR::null(), |b| PCWSTR(b.as_ptr()));
    let Ok(set) = (unsafe { SetupDiGetClassDevsW(class.map(std::ptr::from_ref), bus, None, flags) }) else { return vec![] };
    let set = Set(set);
    (0..)
        .map_while(|i| {
            let mut d = SP_DEVINFO_DATA { cbSize: size_of::<SP_DEVINFO_DATA>() as u32, ..Default::default() };
            unsafe { SetupDiEnumDeviceInfo(set.0, i, &mut d) }.ok().map(|()| d.DevInst)
        })
        .collect()
}

pub(crate) fn children(devinst: u32) -> Vec<u32> {
    let mut out = Vec::new();
    let mut d = 0;
    // SAFETY: plain tree walk over device handles.
    unsafe {
        if CM_Get_Child(&mut d, devinst, 0) == CR_SUCCESS {
            loop {
                out.push(d);
                let mut n = 0;
                if CM_Get_Sibling(&mut n, d, 0) != CR_SUCCESS {
                    break;
                }
                d = n;
            }
        }
    }
    out
}

pub(crate) fn parent(devinst: u32) -> Option<u32> {
    let mut p = 0;
    (unsafe { CM_Get_Parent(&mut p, devinst, 0) } == CR_SUCCESS).then_some(p)
}

#[derive(Clone, Debug)]
pub struct UsbDevice {
    pub devinst: u32,
    pub instance: String,
    pub container: Option<String>,
    pub name: String,
    pub port: String,
    pub driver: String,
    pub speed: Option<UsbSpeed>,
    pub capable: Option<UsbSpeed>,
    pub removable: bool,
    pub storage: bool,
    pub problem: Option<String>,
}

/// Windows problem codes in plain sentences.
pub fn problem_text(code: u32) -> Option<String> {
    Some(match code {
        0 => return None,
        1 | 18 | 28 => "Windows has no working driver for this device. Install one from its maker.".into(),
        3 | 12 => "The PC has too few resources for this device. Unplug another one and try again.".into(),
        10 | 43 => "The device reported a fault and was stopped. Unplug it, wait ten seconds and plug it in again.".into(),
        14 | 21 | 38 | 47 | 54 => "Restart the PC to finish the change to this device.".into(),
        19 | 32 | 37 | 39 | 48 | 52 => "The driver could not be loaded. Install a newer one from the device's maker.".into(),
        22 => "The device is switched off in Windows. Enable it to use it.".into(),
        24 | 45 => "The device is no longer connected.".into(),
        c => format!("Windows reports a problem with this device (code {c})."),
    })
}

pub(crate) fn problem(devinst: u32) -> Option<String> {
    let (mut status, mut code) = (CM_DEVNODE_STATUS_FLAGS::default(), CM_PROB::default());
    let rc = unsafe { CM_Get_DevNode_Status(&mut status, &mut code, devinst, 0) };
    (rc == CR_SUCCESS && status.0 & DN_HAS_PROBLEM.0 != 0).then(|| problem_text(code.0)).flatten()
}

/// Paths of every hub, by device instance.
pub(crate) fn hub_paths() -> HashMap<String, String> {
    let mut out = HashMap::new();
    let Ok(set) = (unsafe { SetupDiGetClassDevsW(Some(&GUID_DEVINTERFACE_USB_HUB), PCWSTR::null(), None, DIGCF_PRESENT | DIGCF_DEVICEINTERFACE) }) else { return out };
    let set = Set(set);
    for i in 0.. {
        let mut iface = SP_DEVICE_INTERFACE_DATA { cbSize: size_of::<SP_DEVICE_INTERFACE_DATA>() as u32, ..Default::default() };
        if unsafe { SetupDiEnumDeviceInterfaces(set.0, None, &GUID_DEVINTERFACE_USB_HUB, i, &mut iface) }.is_err() {
            break;
        }
        let mut b = aligned(2048);
        let detail = b.as_mut_ptr().cast::<SP_DEVICE_INTERFACE_DETAIL_DATA_W>();
        let mut dev = SP_DEVINFO_DATA { cbSize: size_of::<SP_DEVINFO_DATA>() as u32, ..Default::default() };
        // SAFETY: the buffer is larger than the header, whose size field Windows checks. The path is NUL-terminated.
        unsafe {
            (*detail).cbSize = size_of::<SP_DEVICE_INTERFACE_DETAIL_DATA_W>() as u32;
            if SetupDiGetDeviceInterfaceDetailW(set.0, &iface, Some(detail), 2048, None, Some(&mut dev)).is_ok() {
                let path = PCWSTR((&raw const (*detail).DevicePath).cast()).to_string().unwrap_or_default();
                out.insert(instance_id(dev.DevInst), path);
            }
        }
    }
    out
}

pub(crate) fn open_hub(path: &str) -> Option<Handle> {
    unsafe { CreateFileW(&HSTRING::from(path), GENERIC_WRITE.0, FILE_SHARE_WRITE, None, OPEN_EXISTING, FILE_FLAGS_AND_ATTRIBUTES(0), None) }.ok().map(Handle)
}

/// What the hub knows about the device in a port.
pub(crate) fn connection(hub: &Handle, port: u32) -> Option<USB_NODE_CONNECTION_INFORMATION_EX> {
    let mut info = USB_NODE_CONNECTION_INFORMATION_EX { ConnectionIndex: port, ..Default::default() };
    let n = size_of_val(&info) as u32;
    // SAFETY: the request uses its documented struct for input and output.
    unsafe { DeviceIoControl(hub.0, IOCTL_USB_GET_NODE_CONNECTION_INFORMATION_EX, Some((&raw const info).cast()), n, Some((&raw mut info).cast()), n, Some(&mut 0), None) }.ok()?;
    Some(info)
}

/// Asks the hub how fast a port runs and how fast its device could run.
fn port_speed(hub: &str, port: u32) -> Option<(UsbSpeed, UsbSpeed)> {
    let h = open_hub(hub)?;
    let speed = connection(&h, port)?.Speed;
    let mut v2 = USB_NODE_CONNECTION_INFORMATION_EX_V2 { ConnectionIndex: port, Length: size_of::<USB_NODE_CONNECTION_INFORMATION_EX_V2>() as u32, ..Default::default() };
    v2.SupportedUsbProtocols.ul = 0b111; // USB 1.1, 2.0 and 3.x
    let n2 = size_of_val(&v2) as u32;
    // SAFETY: the request uses its documented struct for input and output.
    let flags = unsafe {
        let ok = DeviceIoControl(h.0, IOCTL_USB_GET_NODE_CONNECTION_INFORMATION_EX_V2, Some((&raw const v2).cast()), n2, Some((&raw mut v2).cast()), n2, Some(&mut 0), None).is_ok();
        if ok { v2.Flags.ul } else { 0 }
    };
    // Bits: 0 runs at SuperSpeed, 1 could, 2 runs at SuperSpeedPlus, 3 could.
    let now = match (speed, flags) {
        (_, f) if f & 0b0100 != 0 => UsbSpeed::SuperPlus,
        (_, f) if f & 0b0001 != 0 => UsbSpeed::Super,
        (0, _) => UsbSpeed::Low,
        (1, _) => UsbSpeed::Full,
        (2, _) => UsbSpeed::High,
        _ => UsbSpeed::Super,
    };
    let could = match flags {
        f if f & 0b1000 != 0 => UsbSpeed::SuperPlus,
        f if f & 0b0010 != 0 => UsbSpeed::Super,
        _ => now,
    };
    Some((now, could.max(now)))
}

pub fn devices() -> Vec<UsbDevice> {
    let hubs = hub_paths();
    present(None, Some("USB"))
        .into_iter()
        .filter_map(|d| {
            let instance = instance_id(d);
            let service = text(d, &DEVPKEY_Device_Service).unwrap_or_default().to_lowercase();
            // Hubs are the tree itself, and `MI_` nodes are parts of a device that is listed already.
            if instance.contains("&MI_") || instance.contains("ROOT_HUB") || service.starts_with("usbhub") {
                return None;
            }
            let storage = matches!(service.as_str(), "usbstor" | "uaspstor");
            let disk = storage.then(|| children(d).into_iter().find_map(|c| text(c, &DEVPKEY_Device_FriendlyName))).flatten();
            let name = disk
                .or_else(|| text(d, &DEVPKEY_Device_FriendlyName))
                .or_else(|| text(d, &DEVPKEY_Device_BusReportedDeviceDesc))
                .or_else(|| text(d, &DEVPKEY_Device_DeviceDesc))
                .unwrap_or_default();
            let speeds = parent(d).and_then(|p| port_speed(hubs.get(&instance_id(p))?, number(d, &DEVPKEY_Device_Address)?));
            let version = text(d, &DEVPKEY_Device_DriverVersion).unwrap_or_default();
            Some(UsbDevice {
                devinst: d,
                container: container(d),
                name: ld_core::text::clean_name(&name),
                port: ld_core::text::usb_port(&text(d, &DEVPKEY_Device_LocationInfo).unwrap_or_default()),
                driver: date(d).map_or(version.clone(), |t| format!("{version}, {t}")),
                speed: speeds.map(|s| s.0),
                capable: speeds.map(|s| s.1),
                // 1 no removal, 2 expect orderly removal, 3 expect surprise removal. A mouse receiver says that
                // it can be pulled at any time (0x80), and Windows does not offer to eject it either.
                removable: number(d, &DEVPKEY_Device_RemovalPolicy).is_some_and(|p| p >= 2) && (storage || number(d, &DEVPKEY_Device_Capabilities).is_none_or(|c| c & 0x80 == 0)),
                storage,
                problem: problem(d),
                instance,
            })
        })
        .collect()
}

/// The battery level Windows keeps for a classic Bluetooth headset, by container.
pub fn classic_battery(wanted: &str) -> Option<u8> {
    // Windows shows this value in its own settings, but the headers do not name it.
    const BATTERY: DEVPROPKEY = DEVPROPKEY { fmtid: GUID::from_u128(0x104ea319_6ee2_4701_bd47_8ddbf425bbe5), pid: 2 };
    present(None, Some("BTHENUM"))
        .into_iter()
        .filter(|d| container(*d).is_some_and(|c| c.eq_ignore_ascii_case(wanted)))
        .find_map(|d| raw(d, &BATTERY)?.first().copied())
        .filter(|p| *p <= 100)
}

/// The device node of a paired device. A device that speaks both kinds of Bluetooth has two, and the
/// classic one comes first.
pub fn bluetooth_instance(address: u64) -> Option<String> {
    let mark = format!("DEV_{address:012X}");
    // With Bluetooth off, these nodes are away, so the ones Windows remembers count too.
    ["BTHENUM", "BTHLE"].iter().find_map(|bus| nodes(None, Some(bus), SETUP_DI_GET_CLASS_DEVS_FLAGS(0)).into_iter().map(instance_id).find(|i| i.to_ascii_uppercase().contains(&mark)))
}

/// True when switching Bluetooth off would leave this PC without a mouse or without a keyboard.
pub fn bluetooth_input_only() -> bool {
    // Every Bluetooth input device carries the Bluetooth base number in its name.
    let radio = |i: &String| i.to_ascii_uppercase().contains("00805F9B34FB");
    // Buttons and remote-control parts also count as keyboards for Windows, but nobody can type on them.
    let real = |i: &String| !i.starts_with("ROOT\\") && !i.contains("ConvertedDevice") && !i.contains("VIRTUAL");
    [GUID_DEVCLASS_KEYBOARD, GUID_DEVCLASS_MOUSE].iter().any(|class| {
        let all: Vec<String> = present(Some(class), None).into_iter().map(instance_id).filter(real).collect();
        all.iter().any(radio) && all.iter().all(radio)
    })
}

fn disk_number(path: &str) -> Option<u32> {
    let h = Handle(unsafe { CreateFileW(&HSTRING::from(path), 0, FILE_SHARE_READ | FILE_SHARE_WRITE, None, OPEN_EXISTING, FILE_FLAGS_AND_ATTRIBUTES(0), None) }.ok()?);
    let mut n = STORAGE_DEVICE_NUMBER::default();
    // SAFETY: the output buffer is the documented struct for this request.
    unsafe { DeviceIoControl(h.0, IOCTL_STORAGE_GET_DEVICE_NUMBER, None, 0, Some((&raw mut n).cast()), size_of_val(&n) as u32, Some(&mut 0), None) }.ok()?;
    // Windows counts disks and CD drives apart, so CD drive 0 is not disk 0.
    const DISK: u32 = 7;
    (n.DeviceType == DISK).then_some(n.DeviceNumber)
}

/// The number Windows gives a disk, from its device node.
pub(crate) fn disk_of(disk: u32) -> Option<u32> {
    let (id, mut size) = (HSTRING::from(instance_id(disk)), 0);
    // SAFETY: the first call gives the length for the second.
    unsafe {
        CM_Get_Device_Interface_List_SizeW(&mut size, &GUID_DEVINTERFACE_DISK, &id, CM_GET_DEVICE_INTERFACE_LIST_PRESENT);
        let mut b = vec![0u16; size as usize];
        if size == 0 || CM_Get_Device_Interface_ListW(&GUID_DEVINTERFACE_DISK, &id, &mut b, CM_GET_DEVICE_INTERFACE_LIST_PRESENT) != CR_SUCCESS {
            return None;
        }
        disk_number(&from_wide(&b))
    }
}

/// Drive letters on a USB drive.
pub fn letters(devinst: u32) -> Vec<char> {
    letters_of(&children(devinst).into_iter().filter_map(disk_of).collect::<Vec<_>>())
}

pub(crate) fn letters_of(numbers: &[u32]) -> Vec<char> {
    if numbers.is_empty() {
        return vec![];
    }
    // Asking a network drive whose server is away would take many seconds.
    const NETWORK: u32 = 4;
    let local = |l: &char| unsafe { GetDriveTypeW(&HSTRING::from(format!(r"{l}:\"))) } != NETWORK;
    let mask = unsafe { GetLogicalDrives() };
    (0..26u8).filter(|i| mask & (1 << i) != 0).map(|i| (b'A' + i) as char).filter(local).filter(|l| disk_number(&format!(r"\\.\{l}:")).is_some_and(|n| numbers.contains(&n))).collect()
}

/// A quiet note for a device that could run faster than its port or cable allows.
pub fn slow_port(d: &UsbDevice) -> Option<String> {
    let (now, could) = (d.speed?, d.capable?);
    (now < UsbSpeed::Super && could >= UsbSpeed::Super)
        .then(|| format!("Slow port: running at {}. Try a blue or “SS” port, or another cable.", now.label()))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Eject {
    Done,
    Blocked { kind: i32, by: String },
    Failed(u32),
}

pub fn eject(devinst: u32) -> Eject {
    let mut kind = PNP_VETO_TYPE::default();
    let mut name = [0u16; 260];
    let rc = unsafe { CM_Request_Device_EjectW(devinst, Some(&mut kind), Some(&mut name), 0) };
    match rc {
        CR_SUCCESS if kind.0 == 0 => Eject::Done,
        CR_SUCCESS | CR_REMOVE_VETOED => Eject::Blocked { kind: kind.0, by: from_wide(&name) },
        other => Eject::Failed(other.0),
    }
}

// ---- Drivers and device actions ----------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct Driver {
    pub instance: String,
    pub name: String,
    pub version: String,
    pub inf: String,
    /// The interface GUID of a network adapter, or the class name otherwise.
    pub class: String,
}

/// Drivers of real network and Bluetooth adapters, for the driver journal.
pub fn radio_drivers() -> Vec<Driver> {
    let net = present(Some(&GUID_DEVCLASS_NET), None).into_iter().map(|d| (d, "net"));
    let bt = present(Some(&GUID_DEVCLASS_BLUETOOTH), None).into_iter().map(|d| (d, "bluetooth"));
    net.chain(bt)
        .filter_map(|(d, class)| {
            let instance = instance_id(d);
            // Real radios sit on PCI or USB. The rest are software parts of Windows and VPN adapters.
            if !instance.starts_with("PCI\\") && !instance.starts_with("USB\\") {
                return None;
            }
            Some(Driver {
                name: text(d, &DEVPKEY_Device_FriendlyName).or_else(|| text(d, &DEVPKEY_Device_DeviceDesc))?,
                version: text(d, &DEVPKEY_Device_DriverVersion)?,
                inf: text(d, &DEVPKEY_Device_DriverInfPath).unwrap_or_default(),
                class: class.into(),
                instance,
            })
        })
        .collect()
}

/// Turns a device off or on. Broker only.
pub fn set_enabled(instance: &str, on: bool) -> Result<()> {
    let d = locate(instance)?;
    let rc = unsafe { if on { CM_Enable_DevNode(d, 0) } else { CM_Disable_DevNode(d, 0) } };
    match rc {
        CR_SUCCESS => Ok(()),
        CR_ACCESS_DENIED => Err(LdError::new(Code::NeedsAdmin, "Changing a device needs administrator rights.")),
        c => Err(LdError::windows(c.0, "Windows refused to change this device. Restart the PC and try again.")),
    }
}

pub fn restart(instance: &str) -> Result<()> {
    set_enabled(instance, false)?;
    std::thread::sleep(std::time::Duration::from_millis(500));
    // Leaving a device switched off would be worse than the fault, so try more than once.
    (0..3)
        .find_map(|_| {
            let r = set_enabled(instance, true);
            if r.is_err() {
                std::thread::sleep(std::time::Duration::from_secs(1));
            }
            r.ok()
        })
        .ok_or_else(|| LdError::new(Code::Windows, "The device was stopped but did not start again. Restart the PC."))
}

/// Returns to the driver version Windows kept. Broker only.
pub fn roll_back(instance: &str) -> Result<bool> {
    // Exported by newdev.dll and documented by Microsoft, but missing from the `windows` crate.
    windows_core::link!("newdev.dll" "system" fn DiRollbackDriver(set: HDEVINFO, data: *const SP_DEVINFO_DATA, parent: HWND, flags: u32, reboot: *mut windows_core::BOOL) -> windows_core::BOOL);
    const NO_UI: u32 = 1;
    let set = Set(unsafe { SetupDiCreateDeviceInfoList(None, None) }.ctx("open the device")?);
    let mut data = SP_DEVINFO_DATA { cbSize: size_of::<SP_DEVINFO_DATA>() as u32, ..Default::default() };
    unsafe { SetupDiOpenDeviceInfoW(set.0, &HSTRING::from(instance), None, 0, Some(&mut data)) }.ctx("open the device")?;
    let mut reboot = windows_core::BOOL(0);
    // SAFETY: the set and the device entry are valid and stay open for the call.
    if unsafe { DiRollbackDriver(set.0, &data, HWND::default(), NO_UI, &mut reboot) }.as_bool() {
        return Ok(reboot.as_bool());
    }
    let e = windows::core::Error::from_thread().code().0 as u32 & 0xFFFF;
    Err(LdError::windows(e, "Windows has no earlier driver for this device. Get an older version from its maker."))
}

// ---- Change notifications ----------------------------------------------------------------------

type Callback = Box<dyn Fn() + Send + Sync>;

/// Calls back when any device arrives or leaves, until dropped.
pub struct Watch {
    handles: Vec<HCMNOTIFICATION>,
    context: *mut Callback,
}

// SAFETY: the registration may be released from any thread.
unsafe impl Send for Watch {}

unsafe extern "system" fn changed(_: HCMNOTIFICATION, context: *const c_void, action: CM_NOTIFY_ACTION, _: *const CM_NOTIFY_EVENT_DATA, _: u32) -> u32 {
    if matches!(action, CM_NOTIFY_ACTION_DEVICEINTERFACEARRIVAL | CM_NOTIFY_ACTION_DEVICEINTERFACEREMOVAL) {
        // SAFETY: the boxed callback is freed only after the registration ends.
        unsafe { (*context.cast::<Callback>())() };
    }
    0
}

impl Watch {
    pub fn new(on_change: impl Fn() + Send + Sync + 'static) -> Result<Self> {
        Self::classes(&[GUID_DEVINTERFACE_USB_DEVICE], on_change)
    }

    /// Speakers and microphones. Much quieter than the sound system's own notices, which wake a program
    /// for every write to the sound settings in the registry.
    pub fn sound(on_change: impl Fn() + Send + Sync + 'static) -> Result<Self> {
        Self::classes(&[DEVINTERFACE_AUDIO_RENDER, DEVINTERFACE_AUDIO_CAPTURE], on_change)
    }

    /// Bluetooth radios, such as a stick in a USB port.
    pub fn bluetooth(on_change: impl Fn() + Send + Sync + 'static) -> Result<Self> {
        const RADIO: GUID = GUID::from_u128(0x0850302a_b344_4fda_9be9_90576b8d46f0);
        Self::classes(&[RADIO], on_change)
    }

    /// Displays, cameras and game controllers.
    pub fn parts(on_change: impl Fn() + Send + Sync + 'static) -> Result<Self> {
        const CONTROLLER: GUID = GUID::from_u128(0xec87f1e3_c13b_4100_b5f7_8b84d54260cb);
        const CAMERA: GUID = GUID::from_u128(0xe5323777_f976_4f5b_9b55_b94699c46e44);
        Self::classes(&[GUID_DEVINTERFACE_MONITOR, CAMERA, CONTROLLER], on_change)
    }

    fn classes(classes: &[GUID], on_change: impl Fn() + Send + Sync + 'static) -> Result<Self> {
        let mut this = Self { handles: vec![], context: Box::into_raw(Box::new(Box::new(on_change))) };
        for class in classes {
            let mut filter = CM_NOTIFY_FILTER { cbSize: size_of::<CM_NOTIFY_FILTER>() as u32, FilterType: CM_NOTIFY_FILTER_TYPE_DEVICEINTERFACE, ..Default::default() };
            filter.u.DeviceInterface.ClassGuid = *class;
            let mut handle = HCMNOTIFICATION::default();
            // SAFETY: the context lives until `drop` ends the registrations, also after a failure here.
            match unsafe { CM_Register_Notification(&filter, Some(this.context.cast()), Some(changed), &mut handle) } {
                CR_SUCCESS => this.handles.push(handle),
                c => return Err(LdError::windows(c.0, "Windows could not watch for devices.")),
            }
        }
        Ok(this)
    }
}

impl Drop for Watch {
    fn drop(&mut self) {
        // SAFETY: unregistering waits for running callbacks, so the box is unused afterwards.
        unsafe {
            for h in &self.handles {
                CM_Unregister_Notification(*h);
            }
            drop(Box::from_raw(self.context));
        }
    }
}
