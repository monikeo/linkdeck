// SPDX-License-Identifier: GPL-3.0-only
//! Adapters, connections, ping, neighbours, and change notifications.

use ld_core::command::{Connection, Facts, Neighbour};
use ld_core::text::counted;
use ld_core::rules::Reach;
use ld_core::text::human_bytes;
use ld_core::{Code, LdError, Result};
use std::ffi::c_void;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::os::windows::io::AsRawSocket;
use std::time::{Duration, Instant};
use windows::Networking::Connectivity::{NetworkConnectivityLevel, NetworkInformation, NetworkStatusChangedEventHandler, WwanDataClass};
use windows::Win32::Foundation::HANDLE;
use windows::Win32::NetworkManagement::IpHelper::*;
use windows::Win32::Networking::NetworkListManager::*;
use windows::Win32::Networking::WinSock::*;
use windows::Win32::System::Com::{CLSCTX_ALL, CoCreateInstance};

use crate::util::{Ctx, aligned, com, items, mac_text, read_pwstr, win32};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdapterKind {
    Wifi,
    Ethernet,
    Mobile,
    /// VPN tunnels, virtual switches and other software adapters.
    Virtual,
    Other,
}

#[derive(Clone, Debug)]
pub struct Adapter {
    pub guid: String,
    pub index: u32,
    pub name: String,
    pub description: String,
    pub kind: AdapterKind,
    pub up: bool,
    pub mac: String,
    pub link_mbps: u64,
    pub addresses: Vec<(IpAddr, u8)>,
    pub gateways: Vec<IpAddr>,
    pub name_servers: Vec<IpAddr>,
    pub received: u64,
    pub sent: u64,
    pub dhcp: bool,
    pub dhcp_server: Option<IpAddr>,
    /// Seconds until the router may take the address back.
    pub lease: u32,
    pub domain: String,
    pub mtu: u32,
    pub metric: u32,
}

impl Adapter {
    pub fn ipv4(&self) -> Option<(Ipv4Addr, u8)> {
        self.addresses.iter().find_map(|(a, p)| if let IpAddr::V4(a) = a { Some((*a, *p)) } else { None })
    }

    pub fn gateway4(&self) -> Option<Ipv4Addr> {
        self.gateways.iter().find_map(|g| if let IpAddr::V4(g) = g { Some(*g) } else { None })
    }

    /// Addresses, and what went through the adapter since it was switched on.
    pub fn facts(&self, now: i64) -> Vec<Facts> {
        let lines = |all: Vec<String>| all.join("\n");
        let mut f = Facts::new("Address");
        f.add("Address", lines(self.addresses.iter().map(|(ip, size)| format!("{ip}/{size}")).collect()));
        f.add("Router", lines(self.gateways.iter().map(ToString::to_string).collect()));
        f.add("Name servers", lines(self.name_servers.iter().map(ToString::to_string).collect()));
        if self.ipv4().is_some() {
            f.add("Comes from", match (self.dhcp, self.dhcp_server) {
                (true, Some(s)) => format!("The router (DHCP, {s})"),
                (true, None) => "The router (DHCP)".into(),
                (false, _) => "Set by hand".into(),
            });
        }
        // A lease of ten years or more is one that never ends.
        if self.dhcp && (1..315_360_000).contains(&self.lease) {
            f.add("Valid until", crate::system::local_text(now + i64::from(self.lease)));
        }
        f.add("Domain", self.domain.clone());

        let mut a = Facts::new("Adapter");
        a.add("Name", self.description.clone());
        a.add("Hardware address", self.mac.clone());
        let mut row = MIB_IF_ROW2 { InterfaceIndex: self.index, ..Default::default() };
        // SAFETY: the row is valid and names its adapter by index.
        let known = unsafe { GetIfEntry2(&mut row) }.0 == 0;
        if known {
            let own = mac_text(&row.PermanentPhysicalAddress[..(row.PhysicalAddressLength as usize).min(32)]);
            // Windows can use a random address on Wi-Fi, so that networks cannot follow the PC.
            a.maybe("Built-in address", Some(own).filter(|o| *o != self.mac && o.chars().any(|c| c.is_ascii_hexdigit() && c != '0')));
        }
        if self.up {
            a.add("Largest packet", format!("{} bytes", self.mtu));
            a.add("Priority", format!("{} (the lowest number goes first)", self.metric));
            a.add("Received", human_bytes(self.received));
            a.add("Sent", human_bytes(self.sent));
        }
        if known {
            let (errors, lost) = (row.InErrors + row.OutErrors, row.InDiscards + row.OutDiscards);
            a.maybe("Damaged packets", (errors > 0).then(|| format!("{} received, {} sent", counted(row.InErrors), counted(row.OutErrors))));
            a.maybe("Dropped packets", (lost > 0).then(|| format!("{} received, {} sent", counted(row.InDiscards), counted(row.OutDiscards))));
        }
        vec![f, a]
    }
}

/// The mobile network in use.
pub struct Mobile {
    pub name: String,
    pub bars: Option<u8>,
    pub standard: &'static str,
    pub access_point: String,
}

impl Mobile {
    pub fn about(&self) -> String {
        ld_core::text::join([self.name.clone(), self.standard.into(), self.bars.map(|b| format!("{b} of 5 bars")).unwrap_or_default()])
    }

    pub fn facts(&self) -> Facts {
        let mut f = Facts::new("Connection");
        f.add("Network", self.name.clone());
        f.add("Standard", self.standard);
        f.maybe("Signal", self.bars.map(|b| format!("{b} of 5 bars")));
        f.add("Access point name", self.access_point.clone());
        f
    }
}

/// Reads the mobile connection, when this PC has a modem and uses it.
pub fn mobile() -> Option<Mobile> {
    com();
    let p = NetworkInformation::GetConnectionProfiles().ok()?.into_iter().find(|p| p.IsWwanConnectionProfile().unwrap_or(false))?;
    let details = p.WwanConnectionProfileDetails().ok();
    let class = details.as_ref().and_then(|d| d.GetCurrentDataClass().ok()).map_or(0, |c| c.0);
    let has = |c: WwanDataClass| class & c.0 != 0;
    let standard = match () {
        () if has(WwanDataClass::NewRadioStandalone) || has(WwanDataClass::NewRadioNonStandalone) => "5G",
        () if has(WwanDataClass::LteAdvanced) => "4G (LTE)",
        () if has(WwanDataClass::Umts) || has(WwanDataClass::Hsdpa) || has(WwanDataClass::Hsupa) => "3G",
        () if has(WwanDataClass::Gprs) || has(WwanDataClass::Edge) => "2G",
        () => "",
    };
    Some(Mobile {
        name: p.ProfileName().map(|n| n.to_string_lossy()).unwrap_or_default(),
        bars: p.GetSignalBars().ok().and_then(|b| b.Value().ok()),
        standard,
        access_point: details.and_then(|d| d.AccessPointName().ok()).map(|n| n.to_string_lossy()).unwrap_or_default(),
    })
}

/// # Safety
/// `a` points to a valid socket address of its own family.
unsafe fn ip_of(a: *const SOCKADDR) -> Option<IpAddr> {
    if a.is_null() {
        return None;
    }
    // SAFETY: the family decides which layout is read.
    unsafe {
        match (*a).sa_family {
            AF_INET => Some(IpAddr::V4(Ipv4Addr::from(u32::from_be((*a.cast::<SOCKADDR_IN>()).sin_addr.S_un.S_addr)))),
            AF_INET6 => Some(IpAddr::V6(Ipv6Addr::from((*a.cast::<SOCKADDR_IN6>()).sin6_addr.u.Byte))),
            _ => None,
        }
    }
}

/// Speed and byte counters of one adapter. This is the only call the open traffic screen repeats.
pub fn counters(index: u32) -> Option<(u64, u64, u64, bool)> {
    let mut row = MIB_IF_ROW2 { InterfaceIndex: index, ..Default::default() };
    // SAFETY: the row is valid and names its adapter by index.
    (unsafe { GetIfEntry2(&mut row) }.0 == 0).then(|| {
        let speed = if row.ReceiveLinkSpeed == u64::MAX { 0 } else { row.ReceiveLinkSpeed / 1_000_000 };
        // Bit 0 of the flags marks a hardware interface.
        (row.InOctets, row.OutOctets, speed, row.InterfaceAndOperStatusFlags._bitfield & 1 != 0)
    })
}

pub fn adapters() -> Result<Vec<Adapter>> {
    let flags = GET_ADAPTERS_ADDRESSES_FLAGS(0x80 | 0x2 | 0x4); // gateways yes, anycast and multicast no
    let mut size = 32 * 1024u32;
    let mut buffer;
    loop {
        buffer = aligned(size as usize);
        // SAFETY: the buffer is aligned and `size` bytes long.
        match unsafe { GetAdaptersAddresses(0, flags, None, Some(buffer.as_mut_ptr().cast()), &mut size) } {
            111 if size < 4 << 20 => continue, // buffer too small, `size` now holds the need
            232 => return Ok(vec![]),
            rc => {
                win32(rc, "list network adapters")?;
                break;
            }
        }
    }
    let mut out = Vec::new();
    let mut next = buffer.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
    // SAFETY: Windows links the entries inside `buffer`, which outlives this loop.
    while let Some(a) = unsafe { next.as_ref() } {
        next = a.Next;
        // An adapter without IPv4 has only the second number.
        let index = Some(unsafe { a.Anonymous1.Anonymous.IfIndex }).filter(|i| *i != 0).unwrap_or(a.Ipv6IfIndex);
        let (received, sent, link_mbps, hardware) = counters(index).unwrap_or_default();
        let description = unsafe { read_pwstr(a.Description) };
        let kind = match a.IfType {
            24 => continue, // loopback
            71 if hardware => AdapterKind::Wifi,
            6 if hardware => AdapterKind::Ethernet,
            243 | 244 => AdapterKind::Mobile,
            6 | 53 | 71 | 131 => AdapterKind::Virtual,
            _ => AdapterKind::Other,
        };
        let mut adapter = Adapter {
            guid: unsafe { a.AdapterName.to_string() }.unwrap_or_default().to_lowercase(),
            index,
            name: unsafe { read_pwstr(a.FriendlyName) },
            description,
            kind,
            up: a.OperStatus.0 == 1,
            mac: mac_text(&a.PhysicalAddress[..(a.PhysicalAddressLength as usize).min(8)]),
            link_mbps,
            addresses: vec![],
            gateways: vec![],
            name_servers: vec![],
            received,
            sent,
            dhcp: unsafe { a.Anonymous2.Flags } & 0x4 != 0,
            // SAFETY: the address lies in the same buffer.
            dhcp_server: unsafe { ip_of(a.Dhcpv4Server.lpSockaddr) },
            lease: 0,
            domain: unsafe { read_pwstr(a.DnsSuffix) },
            mtu: a.Mtu,
            metric: a.Ipv4Metric,
        };
        // SAFETY: each list is a NULL-terminated chain inside `buffer`.
        unsafe {
            let mut u = a.FirstUnicastAddress;
            while let Some(x) = u.as_ref() {
                let ip = ip_of(x.Address.lpSockaddr);
                if matches!(ip, Some(IpAddr::V4(_))) {
                    adapter.lease = x.LeaseLifetime;
                }
                adapter.addresses.extend(ip.map(|ip| (ip, x.OnLinkPrefixLength)));
                u = x.Next;
            }
            let mut g = a.FirstGatewayAddress;
            while let Some(x) = g.as_ref() {
                adapter.gateways.extend(ip_of(x.Address.lpSockaddr));
                g = x.Next;
            }
            let mut d = a.FirstDnsServerAddress;
            while let Some(x) = d.as_ref() {
                adapter.name_servers.extend(ip_of(x.Address.lpSockaddr));
                d = x.Next;
            }
        }
        out.push(adapter);
    }
    Ok(out)
}

/// The adapter that carries internet traffic now.
pub fn primary() -> Option<Adapter> {
    let mut to = SOCKADDR_IN { sin_family: AF_INET, ..Default::default() };
    to.sin_addr.S_un.S_addr = u32::from_ne_bytes([1, 1, 1, 1]);
    let mut index = 0;
    // SAFETY: only the routing table is read; nothing is sent.
    let rc = unsafe { GetBestInterfaceEx((&raw const to).cast(), &mut index) };
    (rc == 0).then(|| adapters().ok()?.into_iter().find(|a| a.index == index)).flatten()
}

/// Windows' own view of the connection, so LinkDeck contacts no test server.
pub fn reach() -> Reach {
    com();
    let level = NetworkInformation::GetInternetConnectionProfile().and_then(|p| p.GetNetworkConnectivityLevel());
    match level {
        Ok(NetworkConnectivityLevel::InternetAccess) => Reach::Online,
        Ok(NetworkConnectivityLevel::ConstrainedInternetAccess) => Reach::SignInPage,
        _ => Reach::None,
    }
}

/// The name of the current network, which needs no location access.
pub fn network_name() -> Option<String> {
    com();
    let p = NetworkInformation::GetInternetConnectionProfile().ok()?;
    Some(p.ProfileName().ok()?.to_string_lossy()).filter(|n| !n.is_empty())
}

/// The name of the connected Wi-Fi network, also behind a VPN. Needs no location access either.
pub fn wifi_name() -> Option<String> {
    com();
    let all = NetworkInformation::GetConnectionProfiles().ok()?;
    let p = all.into_iter().find(|p| p.IsWlanConnectionProfile().unwrap_or(false) && p.GetNetworkConnectivityLevel().is_ok_and(|l| l != NetworkConnectivityLevel::None))?;
    Some(p.ProfileName().ok()?.to_string_lossy()).filter(|n| !n.is_empty())
}

/// True when any connected network is marked private. The device list needs that.
pub fn on_private_network() -> bool {
    com();
    let check = || -> windows::core::Result<bool> {
        // SAFETY: standard COM activation and enumeration.
        unsafe {
            let manager: INetworkListManager = CoCreateInstance(&NetworkListManager, None, CLSCTX_ALL)?;
            let list = manager.GetNetworks(NLM_ENUM_NETWORK_CONNECTED)?;
            loop {
                let (mut one, mut got) = ([None], 0);
                list.Next(&mut one, Some(&mut got))?;
                match &one[0] {
                    Some(n) if got == 1 => {
                        if n.GetCategory()? != NLM_NETWORK_CATEGORY_PUBLIC {
                            return Ok(true);
                        }
                    }
                    _ => return Ok(false),
                }
            }
        }
    };
    check().unwrap_or(false)
}

type Callback = Box<dyn Fn() + Send + Sync>;

/// Calls back on cable, address and connectivity changes, until dropped. A cable that comes or goes always
/// changes an address. `NotifyIpInterfaceChange` is left out on purpose: it also reports every change of
/// the Wi-Fi link speed, which is every second or two while Wi-Fi is in use.
pub struct Watch {
    handles: Vec<HANDLE>,
    status: Option<i64>,
    context: *mut Callback,
}

// SAFETY: the handles and the boxed callback may be used and released from any thread.
unsafe impl Send for Watch {}

unsafe extern "system" fn address_changed(context: *const c_void, _: *const MIB_UNICASTIPADDRESS_ROW, _: MIB_NOTIFICATION_TYPE) {
    // SAFETY: `context` is the boxed callback, freed only after the notification is cancelled.
    unsafe { (*context.cast::<Callback>())() }
}

impl Watch {
    pub fn new(on_change: impl Fn() + Send + Sync + Clone + 'static) -> Result<Self> {
        com();
        let context: *mut Callback = Box::into_raw(Box::new(Box::new(on_change.clone())));
        let mut this = Self { handles: vec![], status: None, context };
        let mut handle = HANDLE::default();
        // SAFETY: the context outlives the registration, which `drop` cancels.
        win32(unsafe { NotifyUnicastIpAddressChange(AF_UNSPEC, Some(address_changed), Some(context.cast()), 0, &mut handle) }.0, "watch the network addresses")?;
        this.handles.push(handle);
        this.status = NetworkInformation::NetworkStatusChanged(&NetworkStatusChangedEventHandler::new(move |_| {
            on_change();
            Ok(())
        }))
        .ok();
        Ok(this)
    }
}

impl Drop for Watch {
    fn drop(&mut self) {
        // SAFETY: cancelling waits for running callbacks, so the context can be freed afterwards.
        unsafe {
            for h in &self.handles {
                let _ = CancelMibChangeNotify2(*h);
            }
            if let Some(token) = self.status {
                let _ = NetworkInformation::RemoveNetworkStatusChanged(token);
            }
            drop(Box::from_raw(self.context));
        }
    }
}

// ---- Connections -------------------------------------------------------------------------------

fn table(get: impl Fn(Option<*mut c_void>, &mut u32) -> u32, what: &str) -> Result<Vec<u64>> {
    let mut size = 0;
    get(None, &mut size);
    for _ in 0..5 {
        // Room for connections that open between the two calls.
        size += 4096;
        let mut buffer = aligned(size as usize);
        match get(Some(buffer.as_mut_ptr().cast()), &mut size) {
            122 => continue,
            rc => return win32(rc, what).map(|()| buffer),
        }
    }
    Err(LdError::new(Code::Busy, "The list of connections changes too quickly to read. Try again."))
}

fn port(raw: u32) -> u16 {
    u16::from_be(raw as u16)
}

fn tcp_state(s: u32) -> &'static str {
    match s {
        1 => "closed",
        2 => "listening",
        3 | 4 => "opening",
        5 => "open",
        _ => "closing",
    }
}

/// Every connection and the program behind it. `listening` keeps only programs that accept connections.
pub fn connections(listening: bool) -> Result<Vec<Connection>> {
    let mut names = crate::process::NameCache::default();
    let mut out = Vec::new();
    let mut add = |protocol: &str, local: SocketAddr, remote: Option<SocketAddr>, state: &str, pid: u32| {
        out.push(Connection {
            protocol: protocol.into(),
            local: local.to_string(),
            remote: remote.map(|r| r.to_string()).unwrap_or_default(),
            state: state.into(),
            pid,
            program: names.path(pid), site: None });
    };
    let class = if listening { TCP_TABLE_OWNER_PID_LISTENER } else { TCP_TABLE_OWNER_PID_CONNECTIONS };
    let what = "list open connections";

    let t = table(|p, n| unsafe { GetExtendedTcpTable(p, n, false, u32::from(AF_INET.0), class, 0) }, what)?;
    // SAFETY: Windows filled a table of this type, with its own entry count.
    let rows = unsafe { let t = &*t.as_ptr().cast::<MIB_TCPTABLE_OWNER_PID>(); items(t.table.as_ptr(), t.dwNumEntries) };
    for r in rows {
        let local = SocketAddr::from((Ipv4Addr::from(u32::from_be(r.dwLocalAddr)), port(r.dwLocalPort)));
        let remote = SocketAddr::from((Ipv4Addr::from(u32::from_be(r.dwRemoteAddr)), port(r.dwRemotePort)));
        add("TCP", local, (!listening).then_some(remote), tcp_state(r.dwState), r.dwOwningPid);
    }
    let t = table(|p, n| unsafe { GetExtendedTcpTable(p, n, false, u32::from(AF_INET6.0), class, 0) }, what)?;
    // SAFETY: as above.
    let rows = unsafe { let t = &*t.as_ptr().cast::<MIB_TCP6TABLE_OWNER_PID>(); items(t.table.as_ptr(), t.dwNumEntries) };
    for r in rows {
        let local = SocketAddr::from((Ipv6Addr::from(r.ucLocalAddr), port(r.dwLocalPort)));
        let remote = SocketAddr::from((Ipv6Addr::from(r.ucRemoteAddr), port(r.dwRemotePort)));
        add("TCP", local, (!listening).then_some(remote), tcp_state(r.dwState), r.dwOwningPid);
    }
    if listening {
        let t = table(|p, n| unsafe { GetExtendedUdpTable(p, n, false, u32::from(AF_INET.0), UDP_TABLE_OWNER_PID, 0) }, what)?;
        // SAFETY: as above.
        let rows = unsafe { let t = &*t.as_ptr().cast::<MIB_UDPTABLE_OWNER_PID>(); items(t.table.as_ptr(), t.dwNumEntries) };
        for r in rows {
            let local = SocketAddr::from((Ipv4Addr::from(u32::from_be(r.dwLocalAddr)), port(r.dwLocalPort)));
            add("UDP", local, None, "listening", r.dwOwningPid);
        }
        let t = table(|p, n| unsafe { GetExtendedUdpTable(p, n, false, u32::from(AF_INET6.0), UDP_TABLE_OWNER_PID, 0) }, what)?;
        // SAFETY: as above.
        let rows = unsafe { let t = &*t.as_ptr().cast::<MIB_UDP6TABLE_OWNER_PID>(); items(t.table.as_ptr(), t.dwNumEntries) };
        for r in rows {
            add("UDP", SocketAddr::from((Ipv6Addr::from(r.ucLocalAddr), port(r.dwLocalPort))), None, "listening", r.dwOwningPid);
        }
    }
    Ok(out)
}

// ---- Ping --------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Echo {
    Reply { from: Ipv4Addr, micros: u32 },
    /// A router on the way answered instead.
    Expired { from: Ipv4Addr, micros: u32 },
    Lost,
}

/// One echo request. Needs no administrator rights.
pub fn ping(to: Ipv4Addr, ttl: u8, timeout: Duration) -> Result<Echo> {
    struct Icmp(HANDLE);
    impl Drop for Icmp {
        fn drop(&mut self) {
            // SAFETY: opened by IcmpCreateFile and closed once.
            let _ = unsafe { IcmpCloseHandle(self.0) };
        }
    }
    let icmp = Icmp(unsafe { IcmpCreateFile() }.ctx("send a ping")?);
    let data = [0x4Cu8; 32];
    let options = IP_OPTION_INFORMATION { Ttl: ttl, ..Default::default() };
    let mut reply = aligned(size_of::<ICMP_ECHO_REPLY>() + data.len() + 64);
    let start = Instant::now();
    // SAFETY: all buffers are valid for the length given, and the call is synchronous.
    let n = unsafe {
        IcmpSendEcho2(
            icmp.0,
            None,
            None,
            None,
            u32::from(to).to_be(),
            data.as_ptr().cast(),
            data.len() as u16,
            Some(&options),
            reply.as_mut_ptr().cast(),
            (reply.len() * 8) as u32,
            timeout.as_millis().clamp(1, 60_000) as u32,
        )
    };
    let micros = start.elapsed().as_micros() as u32;
    if n == 0 {
        return Ok(Echo::Lost);
    }
    // SAFETY: at least one reply was written.
    let r = unsafe { &*reply.as_ptr().cast::<ICMP_ECHO_REPLY>() };
    let from = Ipv4Addr::from(u32::from_be(r.Address));
    Ok(match r.Status {
        0 => Echo::Reply { from, micros },
        11013 => Echo::Expired { from, micros },
        _ => Echo::Lost,
    })
}

// ---- Local network -----------------------------------------------------------------------------

/// Asks one address for its hardware address. Works even when the device ignores pings.
pub fn arp(ip: Ipv4Addr) -> Option<[u8; 6]> {
    let (mut mac, mut len) = ([0u8; 8], 6u32);
    // SAFETY: the buffer holds `len` bytes.
    let rc = unsafe { SendARP(u32::from(ip).to_be(), 0, mac.as_mut_ptr().cast(), &mut len) };
    (rc == 0 && len == 6).then(|| [mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]])
}

/// Devices on the local network of a private connection. At most 254 addresses are asked.
pub fn neighbours(adapter: &Adapter, known: &[String]) -> Result<Vec<Neighbour>> {
    if !on_private_network() {
        return Err(LdError::new(
            Code::Blocked,
            "This network is marked public, so LinkDeck does not look for other devices on it. Mark it private in Windows if it is yours.",
        ));
    }
    let (me, prefix) = adapter.ipv4().ok_or_else(|| LdError::new(Code::NotFound, "This connection has no IPv4 address yet."))?;
    if !me.is_private() {
        return Err(LdError::new(Code::Blocked, "This is not a home or office address range, so LinkDeck does not search it."));
    }
    let mask = u32::MAX << (32 - u32::from(prefix.max(24)).min(30));
    let base = me.to_bits() & mask;
    let hosts: Vec<Ipv4Addr> = (1..!mask).map(|i| Ipv4Addr::from_bits(base | i)).filter(|ip| *ip != me).collect();
    let found = std::sync::Mutex::new(Vec::new());
    // ARP waits about 3 seconds for a silent address, so 64 threads finish a /24 in about 12 seconds.
    std::thread::scope(|s| {
        for part in 0..64 {
            let (hosts, found) = (&hosts, &found);
            let _ = std::thread::Builder::new().stack_size(128 * 1024).spawn_scoped(s, move || {
                for ip in hosts.iter().skip(part).step_by(64) {
                    if let Some(mac) = arp(*ip) {
                        found.lock().unwrap().push((*ip, mac_text(&mac)));
                    }
                }
            });
        }
    });
    let mut found = found.into_inner().unwrap();
    found.sort_unstable();
    Ok(found.into_iter().map(|(address, mac)| Neighbour { new: !known.contains(&mac), address, name: None, mac }).collect())
}

// ---- Repairs -----------------------------------------------------------------------------------

/// Which of these sockets have something to read, after `time` at most. Read timeouts are no use for short
/// waits, because Windows stretches them by up to half a second.
pub fn readable<'a>(sockets: impl Iterator<Item = &'a UdpSocket>, time: Duration) -> Vec<bool> {
    let mut all: Vec<WSAPOLLFD> = sockets.map(|s| WSAPOLLFD { fd: SOCKET(s.as_raw_socket() as usize), events: POLLRDNORM, ..Default::default() }).collect();
    // Rounded up, because the last part of a millisecond would otherwise pass in a busy loop.
    let ms = time.as_micros().div_ceil(1000).min(60_000) as i32;
    // SAFETY: the list is valid for the whole call, and its length goes along.
    unsafe { WSAPoll(all.as_mut_ptr(), all.len() as u32, ms) };
    all.iter().map(|p| p.revents.0 != 0).collect()
}

/// Clears the Windows name cache. Only the broker may call this: without administrator rights, Windows reports
/// success and keeps every entry.
pub fn flush_names() -> Result<()> {
    // Exported by dnsapi.dll and used by `ipconfig /flushdns`, but missing from the metadata.
    windows_core::link!("dnsapi.dll" "system" fn DnsFlushResolverCache() -> windows_core::BOOL);
    // SAFETY: takes no arguments.
    if unsafe { DnsFlushResolverCache() }.as_bool() {
        Ok(())
    } else {
        Err(LdError::new(Code::Windows, "Windows could not clear the name cache."))
    }
}

/// Asks the router for the address again. Windows keeps the old one if the router does not answer.
pub fn renew(index: u32) -> Result<()> {
    let mut size = 0;
    // SAFETY: the first call only reads the size.
    unsafe { GetInterfaceInfo(None, &mut size) };
    let mut buffer = aligned(size as usize + 64);
    size = (buffer.len() * 8) as u32;
    win32(unsafe { GetInterfaceInfo(Some(buffer.as_mut_ptr().cast()), &mut size) }, "list network adapters")?;
    // SAFETY: Windows filled `NumAdapters` entries.
    let maps = unsafe { let i = &*buffer.as_ptr().cast::<IP_INTERFACE_INFO>(); items(i.Adapter.as_ptr(), i.NumAdapters as u32) };
    let map = maps.iter().find(|m| m.Index == index).ok_or_else(|| LdError::new(Code::NotFound, "This adapter has no automatic address to renew."))?;
    win32(unsafe { IpRenewAddress(map) }, "renew the network address")
}

/// Wakes a sleeping PC: 6 bytes of FF, then its hardware address 16 times.
pub fn wake(mac: u64) -> Result<()> {
    let mac = &mac.to_be_bytes()[2..];
    let mut packet = vec![0xFFu8; 6];
    (0..16).for_each(|_| packet.extend_from_slice(mac));
    let send = || -> std::io::Result<()> {
        let s = std::net::UdpSocket::bind("0.0.0.0:0")?;
        s.set_broadcast(true)?;
        s.send_to(&packet, "255.255.255.255:9").map(|_| ())
    };
    send().map_err(|e| LdError::new(Code::Windows, format!("The wake-up message could not be sent ({e}).")))
}
