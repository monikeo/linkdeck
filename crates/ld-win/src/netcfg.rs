// SPDX-License-Identifier: GPL-3.0-only
//! Changes to adapters that need an administrator. Only the broker calls these.

use ld_core::ethernet::{AddressSettings, FixedAddress};
use ld_core::{Code, LdError, Result};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::thread::JoinHandle;
use windows::Win32::Foundation::*;
use windows::Win32::NetworkManagement::IpHelper::*;
use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6};
use windows::Win32::Storage::FileSystem::*;
use windows::Win32::System::IO::DeviceIoControl;
use windows::Win32::System::Ioctl::*;
use windows::Win32::System::Registry::*;
use windows::Win32::System::Threading::*;
use windows::core::{GUID, HSTRING, PCWSTR, PWSTR};

use crate::util::{Ctx, Handle, parse_guid, read_pwstr, wide, win32};

fn guid(text: &str) -> Result<GUID> {
    parse_guid(text).ok_or_else(|| LdError::new(Code::BadRequest, "That is not a network adapter."))
}

/// The name servers set by hand, comma separated. Empty means automatic.
pub fn name_servers(adapter: &str, v6: bool) -> Result<String> {
    let mut s = DNS_INTERFACE_SETTINGS { Version: 1, Flags: u64::from(if v6 { DNS_SETTING_IPV6 } else { 0 }), ..Default::default() };
    win32(unsafe { GetInterfaceDnsSettings(guid(adapter)?, &mut s) }.0, "read the name servers")?;
    // SAFETY: Windows filled the struct, and it is freed after the copy.
    unsafe {
        let text = read_pwstr(s.NameServer);
        FreeInterfaceDnsSettings(&mut s);
        Ok(text)
    }
}

pub fn set_name_servers(adapter: &str, v6: bool, servers: &str) -> Result<()> {
    let mut list = wide(servers);
    let s = DNS_INTERFACE_SETTINGS {
        Version: 1,
        Flags: u64::from(DNS_SETTING_NAMESERVER | if v6 { DNS_SETTING_IPV6 } else { 0 }),
        NameServer: PWSTR(list.as_mut_ptr()),
        ..Default::default()
    };
    win32(unsafe { SetInterfaceDnsSettings(guid(adapter)?, &s) }.0, "change the name servers")
}

/// Registry value of LinkDeck with every adapter whose lookups go to the guard.
pub const SENT_HERE: &str = "adapters";

/// Whether the lookups of any adapter go to the guard, also of one that is not plugged in now.
pub fn sent_here() -> bool {
    crate::registry::read(SENT_HERE).is_some_and(|t| !t.is_empty())
}

/// The addresses the guard itself listens on. Another program can answer lookups on the rest of 127.0.0.0/8.
pub fn is_guard(ip: &IpAddr) -> bool {
    *ip == IpAddr::V4(Ipv4Addr::LOCALHOST) || *ip == IpAddr::V6(Ipv6Addr::LOCALHOST)
}

/// The addresses in a setting of Windows, which separates them with commas or spaces.
pub fn addresses(text: &str) -> Vec<IpAddr> {
    text.split([',', ' ']).filter_map(|s| s.trim().parse().ok()).collect()
}

/// Where LinkDeck keeps the servers an adapter had before its lookups went to the guard.
pub fn saved_name_servers(adapter: &str) -> Option<Vec<IpAddr>> {
    Some(addresses(&crate::registry::read(&format!("dns.{adapter}"))?))
}

/// The settings a person chose for this adapter. The guard's own address never counts as one.
pub fn current(a: &crate::net::Adapter) -> AddressSettings {
    let fixed = a.ipv4().filter(|_| !a.dhcp).map(|(address, prefix)| FixedAddress { address, prefix, gateway: a.gateway4() });
    let by_hand = || [false, true].iter().flat_map(|v6| addresses(&name_servers(&a.guid, *v6).unwrap_or_default())).collect();
    AddressSettings { fixed, name_servers: saved_name_servers(&a.guid).unwrap_or_else(by_hand) }
}

/// The name servers the guard passes lookups to: the ones set by hand, or the ones the network handed out.
pub fn upstream(a: &crate::net::Adapter) -> Vec<IpAddr> {
    // Asking itself would never end.
    let others = |all: Vec<IpAddr>| all.into_iter().filter(|s| !is_guard(s) && !is_placeholder(s)).collect::<Vec<_>>();
    let direct = others(a.name_servers.clone());
    if !direct.is_empty() {
        return direct;
    }
    let saved = others(saved_name_servers(&a.guid).unwrap_or_default());
    if !saved.is_empty() {
        return saved;
    }
    // Windows keeps the network's own answer here, also while another server is set.
    let [v4, v6] = INTERFACES.map(|key| format!(r"{key}\{}", a.guid));
    let own = others(addresses(&crate::registry::machine(&v4, "DhcpNameServer").unwrap_or_default()));
    if !own.is_empty() {
        return own;
    }
    // A network can have a name server for IPv6 only.
    others(packed(&crate::registry::machine_bytes(&v6, "Dhcpv6DNSServers")))
}

/// IPv6 addresses as DHCP sends them: 16 bytes each, one behind the other.
fn packed(bytes: &[u8]) -> Vec<IpAddr> {
    bytes.as_chunks::<16>().0.iter().map(|b| Ipv6Addr::from(*b).into()).collect()
}

/// Where Windows keeps the settings of each adapter, for IPv4 and for IPv6.
const INTERFACES: [&str; 2] = [r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces", r"SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces"];

/// Windows lists `fec0:` addresses for an adapter without an IPv6 name server. Nothing answers there.
fn is_placeholder(ip: &IpAddr) -> bool {
    matches!(ip, IpAddr::V6(v) if v.segments()[0] & 0xFFC0 == 0xFEC0)
}

/// Whether an adapter with these name servers asks only the guard.
pub fn asks_the_guard(servers: &[IpAddr]) -> bool {
    servers.iter().filter(|s| !is_placeholder(s)).all(is_guard)
}

/// True when a person or a program chose another name server for this adapter. An empty setting is no choice:
/// it is what remains after a program put the network back to automatic.
pub fn other_server_chosen(adapter: &str) -> bool {
    let chosen = |key: &str, name: &str| {
        addresses(&crate::registry::machine(&format!(r"{key}\{adapter}"), name).unwrap_or_default()).iter().any(|ip| !is_guard(ip))
    };
    // The second value is the choice for one network only, in the settings of Windows 11.
    INTERFACES.iter().any(|key| chosen(key, "NameServer") || chosen(key, "ProfileNameServer"))
}

struct Key(HKEY);

// SAFETY: registry keys may be used and closed from any thread.
unsafe impl Send for Key {}

impl Drop for Key {
    fn drop(&mut self) {
        // SAFETY: opened once and closed once.
        let _ = unsafe { RegCloseKey(self.0) };
    }
}

/// Calls back when a setting of any adapter changes, until dropped. Windows announces new addresses, but not
/// that a program changed the name servers.
pub struct Watch {
    stop: Arc<Handle>,
    thread: Option<JoinHandle<()>>,
}

impl Watch {
    pub fn new(on_change: impl Fn() + Send + 'static) -> Result<Self> {
        Self::on(HKEY_LOCAL_MACHINE, &INTERFACES, on_change)
    }

    fn on(root: HKEY, paths: &[&str], on_change: impl Fn() + Send + 'static) -> Result<Self> {
        const WHAT: &str = "watch the network settings";
        let event = || unsafe { CreateEventW(None, false, false, PCWSTR::null()) }.map(Handle).ctx(WHAT);
        let mut keys = vec![];
        for path in paths {
            let mut key = HKEY::default();
            win32(unsafe { RegOpenKeyExW(root, &HSTRING::from(*path), None, KEY_NOTIFY, &mut key) }.0, WHAT)?;
            keys.push((Key(key), event()?));
        }
        let stop = Arc::new(event()?);
        let end = stop.clone();
        // Windows tells about one change and then forgets the request, so it is made again each time. It does
        // not belong to the thread that made it, because the first one is made here: a change right after the
        // start would otherwise be missed.
        const WHICH: REG_NOTIFY_FILTER = REG_NOTIFY_FILTER(REG_NOTIFY_CHANGE_NAME.0 | REG_NOTIFY_CHANGE_LAST_SET.0 | REG_NOTIFY_THREAD_AGNOSTIC.0);
        // SAFETY: key and event live as long as the thread below.
        let ask = |(key, event): &(Key, Handle)| unsafe { RegNotifyChangeKeyValue(key.0, true, WHICH, Some(event.0), true) }.0;
        for k in &keys {
            win32(ask(k), WHAT)?;
        }
        let run = move || {
            let events: Vec<HANDLE> = std::iter::once(end.0).chain(keys.iter().map(|k| k.1.0)).collect();
            loop {
                // SAFETY: every handle in the list is open.
                let n = unsafe { WaitForMultipleObjects(&events, false, INFINITE) }.0 as usize;
                match n.checked_sub(1).and_then(|n| keys.get(n)) {
                    Some(k) if ask(k) == 0 => on_change(),
                    _ => return,
                }
            }
        };
        let thread = std::thread::Builder::new().name("settings".into()).stack_size(64 * 1024).spawn(run);
        Ok(Self { stop, thread: Some(thread.map_err(|e| LdError::new(Code::Windows, format!("LinkDeck could not watch the network settings ({e}).")))?) })
    }
}

impl Drop for Watch {
    fn drop(&mut self) {
        let _ = unsafe { SetEvent(self.stop.0) };
        let _ = self.thread.take().map(JoinHandle::join);
    }
}

/// Runs Windows' own `netsh` by full path. Every argument is built from typed values, never from text of the caller.
fn netsh(args: &[String]) -> Result<()> {
    use std::os::windows::process::CommandExt;
    const NO_WINDOW: u32 = 0x0800_0000;
    let root = PathBuf::from(std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into()));
    let out = Command::new(root.join(r"System32\netsh.exe")).args(args).creation_flags(NO_WINDOW).output();
    match out {
        Ok(o) if o.status.success() => Ok(()),
        // DHCP that is on already is reported as a failure.
        Ok(o) if String::from_utf8_lossy(&o.stdout).contains("DHCP") && args.contains(&"source=dhcp".to_string()) => Ok(()),
        _ => Err(LdError::new(Code::Windows, "Windows did not accept the new address. The old one is still in use.")),
    }
}

fn mask(prefix: u8) -> Ipv4Addr {
    Ipv4Addr::from_bits(if prefix == 0 { 0 } else { u32::MAX << (32 - prefix.min(32)) })
}

/// Sets a fixed or automatic IPv4 address. The IP Helper calls lose the address at a restart, `netsh` keeps it.
pub fn set_address(index: u32, adapter: &str, settings: &AddressSettings) -> Result<()> {
    settings.check().map_err(|m| LdError::new(Code::BadRequest, m))?;
    let mut args: Vec<String> = ["interface", "ipv4", "set", "address"].map(String::from).to_vec();
    args.push(format!("name={index}"));
    match &settings.fixed {
        None => args.push("source=dhcp".into()),
        Some(f) => {
            args.extend(["source=static".into(), format!("address={}", f.address), format!("mask={}", mask(f.prefix))]);
            args.push(f.gateway.map_or("gateway=none".into(), |g| format!("gateway={g}")));
        }
    }
    netsh(&args)?;
    let join = |v6: bool| settings.name_servers.iter().filter(|s| s.is_ipv6() == v6).map(ToString::to_string).collect::<Vec<_>>().join(",");
    set_name_servers(adapter, false, &join(false))?;
    set_name_servers(adapter, true, &join(true))
}

/// Lower wins. `None` lets Windows decide again.
pub fn set_priority(index: u32, metric: Option<u32>) -> Result<()> {
    for family in [AF_INET, AF_INET6] {
        let mut row = MIB_IPINTERFACE_ROW::default();
        // SAFETY: the row is initialised, then names the adapter by family and index.
        unsafe {
            InitializeIpInterfaceEntry(&mut row);
            row.Family = family;
            row.InterfaceIndex = index;
            if GetIpInterfaceEntry(&mut row).0 != 0 {
                continue; // this protocol is off on the adapter
            }
            row.UseAutomaticMetric = metric.is_none().into();
            row.Metric = metric.unwrap_or(0);
            row.SitePrefixLength = 0; // Windows rejects the value it returned itself
            win32(SetIpInterfaceEntry(&mut row).0, "change which connection wins")?;
        }
    }
    Ok(())
}

/// Lets Windows switch a network or Bluetooth adapter off to save power, or not.
pub fn set_power_saving(instance: &str, on: bool) -> Result<()> {
    use windows::Win32::Devices::DeviceAndDriverInstallation::*;
    use windows::Win32::System::Registry::*;
    let d = crate::usb::locate(instance)?;
    let mut key = HKEY::default();
    // SAFETY: the driver key of an existing device is opened, one value is set, and the key is closed.
    unsafe {
        let rc = CM_Open_DevNode_Key(d, KEY_SET_VALUE.0, 0, RegDisposition_OpenExisting, &mut key, CM_REGISTRY_SOFTWARE);
        if rc != CR_SUCCESS {
            return Err(LdError::windows(rc.0, "This adapter has no power setting."));
        }
        // 0x18 clears “allow the computer to turn off this device”.
        let value: u32 = if on { 0 } else { 0x18 };
        let rc = RegSetValueExW(key, windows::core::h!("PnPCapabilities"), None, REG_DWORD, Some(&value.to_le_bytes()));
        let _ = RegCloseKey(key);
        win32(rc.0, "change the power setting")
    }
}

/// Flushes a removable drive and takes it offline, so it is safe to unplug.
/// The lock fails while a program still has files open, and then nothing is changed.
pub fn volume_offline(letter: char) -> Result<()> {
    if !letter.is_ascii_alphabetic() {
        return Err(LdError::new(Code::BadRequest, "That is not a drive letter."));
    }
    let system = std::env::var("SystemDrive").unwrap_or_default();
    if system.starts_with(letter.to_ascii_uppercase()) || system.starts_with(letter.to_ascii_lowercase()) {
        return Err(LdError::new(Code::Blocked, "That is the Windows drive, so LinkDeck does not touch it."));
    }
    let open = unsafe {
        CreateFileW(&HSTRING::from(format!(r"\\.\{letter}:")), GENERIC_READ.0 | GENERIC_WRITE.0, FILE_SHARE_READ | FILE_SHARE_WRITE, None, OPEN_EXISTING, FILE_FLAGS_AND_ATTRIBUTES(0), None)
    };
    let h = Handle(open.ctx("open the drive")?);
    // Internal disks also answer these calls, so ask the driver first.
    let mut hot = STORAGE_HOTPLUG_INFO::default();
    let n = size_of_val(&hot) as u32;
    unsafe { DeviceIoControl(h.0, IOCTL_STORAGE_GET_HOTPLUG_INFO, None, 0, Some((&raw mut hot).cast()), n, Some(&mut 0), None) }.ctx("read the drive's type")?;
    if hot.MediaRemovable == 0 && hot.DeviceHotplug == 0 {
        return Err(LdError::new(Code::Blocked, "That drive is built in, so LinkDeck does not take it offline."));
    }
    let control = |code| unsafe { DeviceIoControl(h.0, code, None, 0, None, 0, Some(&mut 0), None) };
    let _ = unsafe { FlushFileBuffers(h.0) };
    control(FSCTL_LOCK_VOLUME).map_err(|_| LdError::new(Code::Busy, "A program still has files open on this drive. Close it, or shut the PC down before unplugging."))?;
    control(FSCTL_DISMOUNT_VOLUME).ctx("take the drive offline")?;
    control(IOCTL_VOLUME_OFFLINE).ctx("take the drive offline")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masks() {
        assert_eq!(mask(24).to_string(), "255.255.255.0");
        assert_eq!(mask(30).to_string(), "255.255.255.252");
    }

    #[test]
    fn only_this_pc_is_asked() {
        let asks = |list: &[&str]| asks_the_guard(&list.iter().map(|s| s.parse().unwrap()).collect::<Vec<_>>());
        assert!(asks(&["127.0.0.1"]) && asks(&["127.0.0.1", "::1"]) && asks(&[]));
        assert!(asks(&["127.0.0.1", "fec0:0:0:ffff::1", "fec0:0:0:ffff::2"]), "placeholders are no servers");
        assert!(!asks(&["192.168.1.1"]) && !asks(&["127.0.0.1", "192.168.1.1"]) && !asks(&["127.0.0.1", "fe80::1"]));
        assert!(!asks(&["127.0.0.2"]), "that is another program on this PC");
    }

    #[test]
    fn ipv6_servers_from_the_network() {
        let one: Ipv6Addr = "2606:4700:4700::1111".parse().unwrap();
        let bytes = [one.octets(), Ipv6Addr::LOCALHOST.octets()].concat();
        assert_eq!(packed(&bytes), [IpAddr::V6(one), Ipv6Addr::LOCALHOST.into()]);
        assert!(packed(&bytes[..15]).is_empty() && packed(&[]).is_empty());
    }

    #[test]
    fn a_watch_hears_of_every_change() {
        let path = format!(r"Software\LinkDeckTest-{}", std::process::id());
        // An adapter's settings sit one level below the watched key.
        let write = |value: u32| {
            let below = HSTRING::from(format!(r"{path}\{{adapter}}"));
            // SAFETY: the value is four bytes long, and says so.
            unsafe { RegSetKeyValueW(HKEY_CURRENT_USER, &below, windows::core::w!("NameServer"), REG_DWORD.0, Some((&raw const value).cast()), 4) }.0
        };
        assert_eq!(write(0), 0);
        let (tx, heard) = std::sync::mpsc::channel();
        let watch = Watch::on(HKEY_CURRENT_USER, &[path.as_str()], move || tx.send(()).unwrap()).unwrap();
        let changes: Vec<bool> = (1..=5)
            .map(|value| {
                let news = write(value) == 0 && heard.recv_timeout(std::time::Duration::from_secs(3)).is_ok();
                while heard.recv_timeout(std::time::Duration::from_millis(20)).is_ok() {}
                news
            })
            .collect();
        drop(watch);
        // SAFETY: deletes only the key made above.
        assert_eq!(unsafe { RegDeleteTreeW(HKEY_CURRENT_USER, &HSTRING::from(&path)) }.0, 0);
        assert_eq!(changes, [true; 5]);
        assert!(heard.recv().is_err(), "the thread has ended");
    }

    #[test]
    fn a_watch_starts_and_ends() {
        let started = std::time::Instant::now();
        drop(Watch::new(|| {}).unwrap());
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
        assert!(!other_server_chosen("{00000000-0000-0000-0000-000000000000}"));
    }

    #[test]
    fn the_windows_drive_and_nonsense_are_refused() {
        assert_eq!(volume_offline('C').unwrap_err().code, Code::Blocked);
        assert_eq!(volume_offline('c').unwrap_err().code, Code::Blocked);
        assert_eq!(volume_offline('\\').unwrap_err().code, Code::BadRequest);
        assert!(guid("eth0 & calc").is_err());
    }
}
