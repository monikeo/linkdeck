// SPDX-License-Identifier: GPL-3.0-only
//! Everything Windows knows about one piece of hardware, and the hardware LinkDeck only shows. Details
//! are read when somebody opens them, so they cost nothing the rest of the time. Nothing here changes
//! a device.

use crate::system::{date_text, local_text};
use crate::usb;
use crate::util::{Handle, aligned, from_wide};
use ld_core::command::Facts;
use ld_core::hardware::{Edid, Part, display_link, edid, usb_class, usb_version};
use ld_core::text::human_bytes;
use windows::Win32::Devices::Display::*;
use windows::Win32::Devices::Properties::*;
use windows::Win32::Devices::Usb::*;
use windows::Win32::Foundation::*;
use windows::Win32::Storage::FileSystem::*;
use windows::Win32::System::Diagnostics::Debug::{SEM_FAILCRITICALERRORS, SetThreadErrorMode, THREAD_ERROR_MODE};
use windows::Win32::System::IO::DeviceIoControl;
use windows::Win32::System::Ioctl::*;
use windows::Win32::System::Registry::{HKEY_LOCAL_MACHINE, RRF_RT_REG_BINARY, RegGetValueW};
use windows::core::{GUID, HSTRING, h};

/// Seconds since 1970 from a Windows file time.
fn unix(b: &[u8]) -> Option<i64> {
    let t = u64::from_le_bytes(*b.first_chunk::<8>()?);
    (t > 0).then(|| (t / 10_000_000) as i64 - 11_644_473_600)
}

/// The maker, the model, the power state and the driver of a device node.
pub fn node(instance: &str) -> Vec<Facts> {
    let Ok(d) = usb::remembered(instance) else { return vec![] };
    let text = |key: &DEVPROPKEY| usb::text(d, key);
    // “(Standard USB Host Controller)” is no maker, only a gap in the driver's file.
    let maker = |key: &DEVPROPKEY| text(key).filter(|t| !t.starts_with('('));
    let time = |key: &DEVPROPKEY| usb::raw(d, key).as_deref().and_then(unix).map(local_text);
    // `CM_POWER_DATA`: its size, then the state the device was in last.
    let power = usb::raw(d, &DEVPKEY_Device_PowerData).and_then(|b| b.get(4).copied()).and_then(|state| match state {
        1 => Some("On".to_string()),
        2 | 3 => Some("Resting".to_string()),
        4 => Some("Asleep to save power".to_string()),
        _ => None,
    });

    let mut device = Facts::new("Hardware");
    device.maybe("Maker", maker(&DEVPKEY_Device_Manufacturer));
    device.maybe("Model", text(&DEVPKEY_Device_BusReportedDeviceDesc).or_else(|| text(&DEVPKEY_Device_DeviceDesc)));
    device.maybe("Firmware", text(&DEVPKEY_Device_FirmwareVersion));
    device.maybe("Power", power);
    device.maybe("Last started", time(&DEVPKEY_Device_LastArrivalDate));
    device.maybe("First used here", time(&DEVPKEY_Device_FirstInstallDate));
    device.maybe("Hardware ID", text(&DEVPKEY_Device_HardwareIds));
    device.add("Windows ID", instance);

    let mut driver = Facts::new("Driver");
    driver.maybe("Name", text(&DEVPKEY_Device_DriverDesc));
    driver.maybe("From", text(&DEVPKEY_Device_DriverProvider));
    driver.maybe("Version", text(&DEVPKEY_Device_DriverVersion));
    driver.maybe("Date", usb::raw(d, &DEVPKEY_Device_DriverDate).as_deref().and_then(unix).map(date_text));
    driver.maybe("File", text(&DEVPKEY_Device_DriverInfPath));
    driver.maybe("Service", text(&DEVPKEY_Device_Service));
    vec![device, driver]
}

// ---- USB ---------------------------------------------------------------------------------------

/// The most current the device may draw, from its configuration descriptor.
fn most_power(hub: &Handle, port: u32, fast: bool) -> Option<u32> {
    // `USB_DESCRIPTOR_REQUEST`: the port, a standard “get descriptor” packet, then room for 9 bytes.
    let mut b = [0u8; 12 + 9];
    b[..4].copy_from_slice(&port.to_le_bytes());
    b[4..12].copy_from_slice(&[0x80, 6, 0, 2, 0, 0, 9, 0]);
    let (p, n) = (b.as_mut_ptr(), b.len() as u32);
    // SAFETY: the buffer holds the request and has room for the answer, and its size is passed with it.
    unsafe { DeviceIoControl(hub.0, IOCTL_USB_GET_DESCRIPTOR_FROM_NODE_CONNECTION, Some(p.cast_const().cast()), n, Some(p.cast()), n, Some(&mut 0), None) }.ok()?;
    let d = &b[12..];
    // USB 3 counts in steps of 8 mA, and older versions in steps of 2.
    (d[0] >= 9 && d[1] == 2 && d[8] > 0).then(|| u32::from(d[8]) * if fast { 8 } else { 2 })
}

/// What a USB device says about itself, and the drives on it.
pub fn usb(instance: &str) -> Vec<Facts> {
    let Ok(d) = usb::locate(instance) else { return vec![] };
    let mut f = Facts::new("USB");
    let place = usb::parent(d).zip(usb::number(d, &DEVPKEY_Device_Address));
    if let Some((parent, port)) = place {
        let asked = usb::hub_paths().get(&usb::instance_id(parent)).and_then(|path| usb::open_hub(path)).and_then(|hub| Some((usb::connection(&hub, port)?, hub)));
        if let Some((info, hub)) = asked {
            let x = info.DeviceDescriptor;
            let (vendor, product, serial) = (x.idVendor, x.idProduct, x.iSerialNumber);
            f.add("USB version", usb_version(x.bcdUSB));
            f.maybe("Kind", usb_class(x.bDeviceClass).map(Into::into));
            f.add("Maker and model", format!("{vendor:04X}:{product:04X}"));
            f.add("Device version", usb_version(x.bcdDevice));
            // Windows makes up an ID with “&” for a device without a serial number.
            let tail = instance.rsplit('\\').next().filter(|t| serial != 0 && !t.contains('&'));
            f.maybe("Serial number", tail.map(Into::into));
            f.maybe("May draw", most_power(&hub, port, info.Speed >= 3).map(|m| format!("{m} mA")));
        }
        f.add("Port", port.to_string());
        f.maybe("On hub", usb::text(parent, &DEVPKEY_Device_FriendlyName).or_else(|| usb::text(parent, &DEVPKEY_Device_DeviceDesc)));
    }
    let mut all = vec![f];
    all.extend(usb::children(d).into_iter().filter_map(usb::disk_of).map(drive));
    all
}

fn drive(number: u32) -> Facts {
    let mut f = Facts::new("Drive");
    let open = |path: &str| unsafe { CreateFileW(&HSTRING::from(path), 0, FILE_SHARE_READ | FILE_SHARE_WRITE, None, OPEN_EXISTING, FILE_FLAGS_AND_ATTRIBUTES(0), None) }.ok().map(Handle);
    if let Some(h) = open(&format!(r"\\.\PhysicalDrive{number}")) {
        let query = STORAGE_PROPERTY_QUERY { PropertyId: StorageDeviceProperty, QueryType: PropertyStandardQuery, ..Default::default() };
        let mut b = aligned(1024);
        // SAFETY: both buffers have the size that is passed with them.
        let ok = unsafe { DeviceIoControl(h.0, IOCTL_STORAGE_QUERY_PROPERTY, Some((&raw const query).cast()), size_of_val(&query) as u32, Some(b.as_mut_ptr().cast()), 1024, Some(&mut 0), None) }.is_ok();
        if ok {
            // SAFETY: the buffer is aligned for the struct and larger than it.
            let x = unsafe { b.as_ptr().cast::<STORAGE_DEVICE_DESCRIPTOR>().read() };
            // SAFETY: the same 1024 bytes, seen one by one.
            let bytes = unsafe { std::slice::from_raw_parts(b.as_ptr().cast::<u8>(), 1024) };
            // Each text starts at an offset inside the answer. 0 means that there is none.
            let text = |at: u32| {
                let from = bytes.get(at as usize..).filter(|_| at > 0)?;
                let t: String = from.iter().take_while(|c| **c != 0).map(|c| char::from(*c)).collect();
                Some(t.trim().to_string())
            };
            f.maybe("Maker", text(x.VendorIdOffset));
            f.maybe("Model", text(x.ProductIdOffset));
            f.maybe("Firmware", text(x.ProductRevisionOffset));
            f.maybe("Serial number", text(x.SerialNumberOffset));
        }
        let mut b = aligned(1024);
        // SAFETY: the answer starts with `DISK_GEOMETRY_EX`, and the buffer is larger.
        let size = unsafe {
            DeviceIoControl(h.0, IOCTL_DISK_GET_DRIVE_GEOMETRY_EX, None, 0, Some(b.as_mut_ptr().cast()), 1024, Some(&mut 0), None).ok().map(|()| b.as_ptr().cast::<DISK_GEOMETRY_EX>().read().DiskSize)
        };
        f.maybe("Size", size.filter(|s| *s > 0).map(|s| human_bytes(s as u64)));
    }
    for letter in usb::letters_of(&[number]) {
        let root = HSTRING::from(format!(r"{letter}:\"));
        let (mut label, mut system, mut free, mut whole) = ([0u16; 261], [0u16; 32], 0u64, 0u64);
        // SAFETY: each buffer's length is passed with it.
        let known = quietly(|| unsafe { GetVolumeInformationW(&root, Some(&mut label), None, None, None, Some(&mut system)).is_ok() && GetDiskFreeSpaceExW(&root, None, Some(&mut whole), Some(&mut free)).is_ok() });
        let text = if known { ld_core::text::join([from_wide(&label), from_wide(&system), format!("{} free of {}", human_bytes(free), human_bytes(whole))]) } else { "Locked or not formatted".into() };
        f.add(&format!("Drive {letter}:"), text);
    }
    f
}

/// Without this, Windows can show a message about an empty card reader and wait for somebody to answer it.
fn quietly<T>(ask: impl FnOnce() -> T) -> T {
    let mut before = THREAD_ERROR_MODE(0);
    // SAFETY: changes only this thread, and puts the old value back.
    unsafe {
        let _ = SetThreadErrorMode(SEM_FAILCRITICALERRORS, Some(&mut before));
        let answer = ask();
        let _ = SetThreadErrorMode(before, None);
        answer
    }
}

// ---- Displays ----------------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct Display {
    pub instance: String,
    pub name: String,
    pub link: i32,
    pub width: u32,
    pub height: u32,
    pub hertz: f64,
}

impl Display {
    pub fn part(&self) -> Part {
        if self.link == DISPLAYCONFIG_OUTPUT_TECHNOLOGY_MIRACAST.0 { Part::WirelessDisplay } else { Part::Display }
    }

    /// `2880 x 1800, 60 Hz`.
    pub fn picture(&self) -> String {
        format!("{} x {}, {:.0} Hz", self.width, self.height, self.hertz)
    }

    fn edid(&self) -> Option<Edid> {
        let key = HSTRING::from(format!(r"SYSTEM\CurrentControlSet\Enum\{}\Device Parameters", self.instance));
        let mut b = [0u8; 1024];
        let mut n = b.len() as u32;
        // SAFETY: the buffer's size is passed with it, and Windows returns the length it wrote.
        let rc = unsafe { RegGetValueW(HKEY_LOCAL_MACHINE, &key, h!("EDID"), RRF_RT_REG_BINARY, None, Some(b.as_mut_ptr().cast()), Some(&mut n)) };
        if rc.0 == 0 { edid(b.get(..n as usize)?) } else { None }
    }

    pub fn facts(&self) -> Facts {
        let mut f = Facts::new("Display");
        f.add("Picture", self.picture());
        f.add("Connection", display_link(self.link));
        if let Some(e) = self.edid() {
            f.maybe("Size", e.inches().map(|i| format!("{i:.1} inches")));
            f.add("Maker", e.maker);
            f.add("Made in", e.made.to_string());
            f.maybe("Serial number", e.serial);
        }
        f
    }
}

/// `\\?\DISPLAY#BOE0A1C#4&2f…#{guid}` names the device `DISPLAY\BOE0A1C\4&2f…`.
fn instance_in(path: &str) -> String {
    let path = path.strip_prefix(r"\\?\").unwrap_or(path);
    path.rsplit_once('#').map_or(path, |p| p.0).replace('#', r"\")
}

fn active() -> Option<(Vec<DISPLAYCONFIG_PATH_INFO>, Vec<DISPLAYCONFIG_MODE_INFO>)> {
    let (mut paths, mut modes) = (0, 0);
    // SAFETY: the first call gives the sizes for the second, which fails when they no longer fit.
    unsafe {
        if GetDisplayConfigBufferSizes(QDC_ONLY_ACTIVE_PATHS, &mut paths, &mut modes).0 != 0 {
            return None;
        }
        let mut p = vec![DISPLAYCONFIG_PATH_INFO::default(); paths as usize];
        let mut m = vec![DISPLAYCONFIG_MODE_INFO::default(); modes as usize];
        if QueryDisplayConfig(QDC_ONLY_ACTIVE_PATHS, &mut paths, p.as_mut_ptr(), &mut modes, m.as_mut_ptr(), None).0 != 0 {
            return None;
        }
        p.truncate(paths as usize);
        m.truncate(modes as usize);
        Some((p, m))
    }
}

/// The displays in use now, wireless ones included.
pub fn displays() -> Vec<Display> {
    // When a display comes or goes between the two calls, the second one fails, so there are more tries.
    let Some((paths, modes)) = (0..3).find_map(|_| active()) else { return vec![] };
    paths
        .iter()
        .filter_map(|p| {
            let mut n = DISPLAYCONFIG_TARGET_DEVICE_NAME::default();
            n.header = DISPLAYCONFIG_DEVICE_INFO_HEADER { r#type: DISPLAYCONFIG_DEVICE_INFO_GET_TARGET_NAME, size: size_of_val(&n) as u32, adapterId: p.targetInfo.adapterId, id: p.targetInfo.id };
            // SAFETY: the header names the struct and its size.
            if unsafe { DisplayConfigGetDeviceInfo(&mut n.header) } != 0 {
                return None;
            }
            // SAFETY: the index is one number in either reading of the union, and it is checked against the list.
            let mode = modes.get(unsafe { p.sourceInfo.Anonymous.modeInfoIdx } as usize).filter(|m| m.infoType == DISPLAYCONFIG_MODE_INFO_TYPE_SOURCE);
            // SAFETY: the type says that this is a source mode.
            let (width, height) = mode.map_or((0, 0), |m| unsafe { (m.Anonymous.sourceMode.width, m.Anonymous.sourceMode.height) });
            let rate = p.targetInfo.refreshRate;
            let link = n.outputTechnology.0;
            let name = from_wide(&n.monitorFriendlyDeviceName);
            Some(Display {
                instance: instance_in(&from_wide(&n.monitorDevicePath)),
                name: if name.is_empty() { if display_link(link) == "Built in" { "Built-in display".into() } else { "Display".into() } } else { name },
                link,
                width,
                height,
                hertz: f64::from(rate.Numerator) / f64::from(rate.Denominator.max(1)),
            })
        })
        .collect()
}

// ---- Other hardware ----------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct Found {
    pub part: Part,
    pub instance: String,
    pub name: String,
    pub problem: Option<String>,
}

/// Device classes that LinkDeck shows. The GUIDs are in Microsoft's list of setup classes.
const CLASSES: [(GUID, Part); 7] = [
    (GUID::from_u128(0xca3e7ab9_b4c3_4ae6_8251_579ef933890f), Part::Camera),
    (GUID::from_u128(0x05f5cfe2_4733_4950_a6bb_07aad01a3a84), Part::Controller),
    (GUID::from_u128(0xd61ca365_5af4_4486_998b_9db734c6ca3c), Part::Controller),
    (GUID::from_u128(0x5630831c_06c9_4856_b327_f5d32586e060), Part::Nfc),
    (GUID::from_u128(0x4d36e970_e325_11ce_bfc1_08002be10318), Part::CardReader),
    (GUID::from_u128(0x50dd5230_ba8a_11d1_bf5d_0000f805f530), Part::CardReader),
    (GUID::from_u128(0x53d29ef7_377c_4d14_864b_eb3a85769359), Part::SignIn),
];

/// Hardware that is not on USB, because everything on USB has its own row already.
pub fn parts() -> Vec<Found> {
    let classes = CLASSES.iter().flat_map(|(class, part)| usb::present(Some(class), None).into_iter().map(|d| (d, *part)));
    let usb4 = usb::present(None, Some("USB4")).into_iter().map(|d| (d, Part::Usb4));
    classes
        .chain(usb4)
        .filter_map(|(d, part)| {
            let instance = usb::instance_id(d);
            // ROOT and SWD hold software that only looks like a device, and so does a part of USB4.
            if ["USB\\", "ROOT\\", "SWD\\", "USB4\\VIRTUAL"].iter().any(|b| instance.starts_with(b)) {
                return None;
            }
            let name = usb::text(d, &DEVPKEY_Device_FriendlyName).or_else(|| usb::text(d, &DEVPKEY_Device_DeviceDesc)).unwrap_or_else(|| part.label().into());
            Some(Found { part, instance, name, problem: usb::problem(d) })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_display_path_names_its_device() {
        assert_eq!(instance_in(r"\\?\DISPLAY#BOE0A1C#4&2f1a&0&UID8388688#{e6f07b5f-ee97-4a90-b076-33f57bf4eaa7}"), r"DISPLAY\BOE0A1C\4&2f1a&0&UID8388688");
        assert_eq!(instance_in(""), "");
    }

    #[test]
    fn file_times_become_unix_times() {
        assert_eq!(unix(&116_444_736_000_000_000u64.to_le_bytes()), Some(0));
        assert_eq!(unix(&[0; 8]), None);
        assert_eq!(unix(&[1, 2]), None);
    }

    #[test]
    fn a_missing_device_has_no_details() {
        assert!(node(r"USB\VID_0000&PID_0000\nothing").is_empty());
        assert!(usb(r"USB\VID_0000&PID_0000\nothing").is_empty());
    }
}
