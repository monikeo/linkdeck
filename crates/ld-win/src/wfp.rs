// SPDX-License-Identifier: GPL-3.0-only
//! Block rules in the Windows Filtering Platform. Windows enforces them with every LinkDeck process closed.

use ld_core::blocklist::{Near, Range, internet};
use ld_core::{Code, LdError, Result};
use std::ffi::c_void;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use windows::Win32::Foundation::{HANDLE, HLOCAL, LocalFree};
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::*;
use windows::Win32::Security::Authorization::*;
use windows::Win32::Security::{ACL, DACL_SECURITY_INFORMATION, NO_INHERITANCE, PSECURITY_DESCRIPTOR};
use windows::Win32::System::Rpc::RPC_C_AUTHN_WINNT;
use windows::core::{GUID, HSTRING, PCWSTR, PWSTR};

use crate::util::{Ctx, items, wide, win32};

/// LinkDeck's own provider and sublayer. “Remove every rule” finds the rules by these.
const PROVIDER: GUID = GUID::from_u128(0x5d1c7b0e_6a53_4c1e_9f0a_2b7d3c84e611);
const SUBLAYER: GUID = GUID::from_u128(0x5d1c7b0e_6a53_4c1e_9f0a_2b7d3c84e612);
/// The start of every key that LinkDeck gives to a filter. The rest is the filter's number.
const KEYS: (u32, u16, u16) = (0x5d1c_7b0e, 0x6a53, 0x4c1f);
const ALREADY_EXISTS: u32 = 0x8032_0009;
const NOT_FOUND: [u32; 4] = [0x8032_0003, 0x8032_0005, 0x8032_0007, 0x8032_0008];

pub struct Engine(HANDLE);

// SAFETY: a filter session is a kernel object that any thread may use. Calls on it are serialised by Windows.
unsafe impl Send for Engine {}

impl Drop for Engine {
    fn drop(&mut self) {
        // SAFETY: opened below and closed once.
        unsafe { FwpmEngineClose0(self.0) };
    }
}

/// Windows also numbers each filter itself, but does not promise the same number after a restart. LinkDeck
/// remembers its own, and that one is part of the key, which stays.
fn key_of(number: u64) -> GUID {
    GUID { data1: KEYS.0, data2: KEYS.1, data3: KEYS.2, data4: number.to_be_bytes() }
}

/// `None` for a filter from version 0.1.0, which has a key that Windows made up.
fn number_of(key: &GUID) -> Option<u64> {
    ((key.data1, key.data2, key.data3) == KEYS).then(|| u64::from_be_bytes(key.data4))
}

/// A random number that also fits where only positive whole numbers do.
fn new_number() -> Result<u64> {
    Ok(u64::from_be_bytes(GUID::new().ctx("number the block rule")?.data4) >> 2)
}

fn gone(rc: u32, what: &str) -> Result<()> {
    if NOT_FOUND.contains(&rc) { Ok(()) } else { win32(rc, what) }
}

struct AppId(*mut FWP_BYTE_BLOB);

impl AppId {
    fn of(path: &str) -> Result<Self> {
        let mut app = std::ptr::null_mut();
        // SAFETY: the path lives until the call returns, and `AppId` frees the answer.
        win32(unsafe { FwpmGetAppIdFromFileName0(&HSTRING::from(path), &mut app) }, "find that program. Check the path")?;
        Ok(Self(app))
    }

    fn condition(&self) -> FWPM_FILTER_CONDITION0 {
        when(FWPM_CONDITION_ALE_APP_ID, FWP_BYTE_BLOB_TYPE, FWP_CONDITION_VALUE0_0 { byteBlob: self.0 })
    }

    /// The program that wants the connection, also when another one carries it. An antivirus or VPN program that
    /// checks web pages takes over the connections of a browser. The browser then only talks to this PC, and the
    /// connection to the website belongs to the other program.
    fn behind(&self) -> FWPM_FILTER_CONDITION0 {
        when(FWPM_CONDITION_ALE_ORIGINAL_APP_ID, FWP_BYTE_BLOB_TYPE, FWP_CONDITION_VALUE0_0 { byteBlob: self.0 })
    }
}

/// “This field of a connection has this value.” Whatever `value` points at must outlive the condition.
fn when(field: GUID, kind: FWP_DATA_TYPE, value: FWP_CONDITION_VALUE0_0) -> FWPM_FILTER_CONDITION0 {
    let matches = if kind == FWP_RANGE_TYPE { FWP_MATCH_RANGE } else { FWP_MATCH_EQUAL };
    FWPM_FILTER_CONDITION0 { fieldKey: field, matchType: matches, conditionValue: FWP_CONDITION_VALUE0 { r#type: kind, Anonymous: value } }
}

impl Drop for AppId {
    fn drop(&mut self) {
        // SAFETY: allocated by the platform and freed once.
        unsafe { FwpmFreeMemory0((&raw mut self.0).cast()) };
    }
}

/// Connections that programs on this PC open, and the ones they accept. A rule about a program or an address
/// covers both.
const OUT: [GUID; 2] = [FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6];
const IN: [GUID; 2] = [FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6];

/// While held, every LinkDeck block rule is overruled. Windows removes this by itself if the program ends.
pub struct Pause {
    _engine: Engine,
}

impl Pause {
    pub fn begin() -> Result<Self> {
        let engine = Engine::with(FWPM_SESSION_FLAG_DYNAMIC)?;
        for layer in OUT.into_iter().chain(IN) {
            let mut title = wide("LinkDeck: blocking is paused");
            let mut top = u64::MAX;
            let mut f = FWPM_FILTER0 { layerKey: layer, subLayerKey: SUBLAYER, ..Default::default() };
            f.displayData.name = PWSTR(title.as_mut_ptr());
            f.action.r#type = FWP_ACTION_PERMIT;
            f.weight = FWP_VALUE0 { r#type: FWP_UINT64, Anonymous: FWP_VALUE0_0 { uint64: &mut top } };
            // Without any rule the sublayer does not exist, and then there is nothing to pause.
            // SAFETY: the filter and all it points to live until the call returns.
            gone(unsafe { FwpmFilterAdd0(engine.0, &f, None, None) }, "pause the block rules")?;
        }
        Ok(Self { _engine: engine })
    }
}

/// Tells about each connection that some rules refuse, at the moment it happens. Windows calls by itself, so
/// nothing runs in between.
pub struct Watch {
    engine: Engine,
    events: HANDLE,
    _seen: Box<Seen>,
}

struct Seen {
    rules: Vec<u64>,
    tell: Box<dyn Fn(IpAddr) + Send + Sync>,
}

// SAFETY: like the session, the subscription is a kernel object that any thread may end.
unsafe impl Send for Watch {}

impl Watch {
    /// Hears about TCP connections to port 80 that one of these rules refuses. Administrators may do this, and the
    /// guard after `guard_may_watch` and `guard_may_read`. `tell` runs on a thread of Windows.
    pub fn new(numbers: &[u64], tell: impl Fn(IpAddr) + Send + Sync + 'static) -> Result<Self> {
        let engine = Engine::open()?;
        // Windows tells about a refusal with the number that it gave to the filter for now.
        let rules = numbers.iter().map(|n| engine.id_of(*n)).collect::<Result<_>>()?;
        let seen = Box::new(Seen { rules, tell: Box::new(tell) });
        let mut conditions = [
            when(FWPM_CONDITION_NET_EVENT_TYPE, FWP_UINT32, FWP_CONDITION_VALUE0_0 { uint32: FWPM_NET_EVENT_TYPE_CLASSIFY_DROP.0 as u32 }),
            when(FWPM_CONDITION_IP_PROTOCOL, FWP_UINT8, FWP_CONDITION_VALUE0_0 { uint8: 6 }),
            when(FWPM_CONDITION_IP_REMOTE_PORT, FWP_UINT16, FWP_CONDITION_VALUE0_0 { uint16: 80 }),
        ];
        let mut only = FWPM_NET_EVENT_ENUM_TEMPLATE0 { numFilterConditions: conditions.len() as u32, filterCondition: conditions.as_mut_ptr(), ..Default::default() };
        let wanted = FWPM_NET_EVENT_SUBSCRIPTION0 { enumTemplate: &mut only, ..Default::default() };
        let mut events = HANDLE::default();
        // SAFETY: the description lives until the call returns. The context lives in this object, and `drop` ends the
        // subscription before it goes.
        let rc = unsafe { FwpmNetEventSubscribe4(engine.0, &wanted, Some(refused), Some((&raw const *seen).cast()), &mut events) };
        win32(rc, "tell which connections are refused")?;
        Ok(Self { engine, events, _seen: seen })
    }
}

impl Drop for Watch {
    fn drop(&mut self) {
        // SAFETY: subscribed above and ended once. Windows waits here for a call that is still running.
        unsafe { FwpmNetEventUnsubscribe0(self.engine.0, self.events) };
    }
}

unsafe extern "system" fn refused(context: *mut c_void, event: *const FWPM_NET_EVENT5) {
    const KNOWN: u32 = FWPM_NET_EVENT_FLAG_IP_VERSION_SET | FWPM_NET_EVENT_FLAG_REMOTE_ADDR_SET;
    // SAFETY: Windows passes the context of a live subscription and one complete event. Its type and its flags say
    // which parts of the unions are filled.
    unsafe {
        let (seen, e) = (&*context.cast::<Seen>(), &*event);
        if e.r#type != FWPM_NET_EVENT_TYPE_CLASSIFY_DROP || e.header.flags & KNOWN != KNOWN || !seen.rules.contains(&(*e.Anonymous.classifyDrop).filterId) {
            return;
        }
        let ip = match e.header.ipVersion {
            FWP_IP_VERSION_V4 => Ipv4Addr::from_bits(e.header.Anonymous2.remoteAddrV4).into(),
            FWP_IP_VERSION_V6 => Ipv6Addr::from(e.header.Anonymous2.remoteAddrV6.byteArray16).into(),
            _ => return,
        };
        (seen.tell)(ip);
    }
}

/// Changes the guard's entry in one of the lists that say who may do what with Windows' filter. Every other entry
/// stays as it is.
fn admit_guard(rights: u32, on: bool, read: impl FnOnce(*mut *mut ACL, *mut PSECURITY_DESCRIPTOR) -> u32, write: impl FnOnce(*const ACL) -> u32) -> Result<()> {
    const WHAT: &str = "let the guard watch the network filter";
    let (mut old, mut sd, mut new) = (std::ptr::null_mut(), PSECURITY_DESCRIPTOR::default(), std::ptr::null_mut());
    let mut name = wide(&format!(r"NT SERVICE\{}", crate::service::GUARD));
    let entry = EXPLICIT_ACCESS_W {
        grfAccessPermissions: rights,
        grfAccessMode: if on { GRANT_ACCESS } else { REVOKE_ACCESS },
        grfInheritance: NO_INHERITANCE,
        Trustee: TRUSTEE_W { TrusteeForm: TRUSTEE_IS_NAME, TrusteeType: TRUSTEE_IS_UNKNOWN, ptstrName: PWSTR(name.as_mut_ptr()), ..Default::default() },
    };
    win32(read(&mut old, &mut sd), WHAT)?;
    // SAFETY: `old` points into `sd`. Both lists are freed after their last use, each the way its maker asks for.
    unsafe {
        let made = win32(SetEntriesInAclW(Some(&[entry]), Some(old), &mut new).0, WHAT);
        let done = made.and_then(|()| win32(write(new), WHAT));
        LocalFree(Some(HLOCAL(new.cast())));
        FwpmFreeMemory0((&raw mut sd.0).cast());
        done
    }
}

/// Lets the guard hear which connections Windows' filter refuses, or takes that right back. Windows keeps it for
/// administrators and a few services of its own. The guard gets nothing else, and no other program gets anything.
pub fn guard_may_watch(on: bool) -> Result<()> {
    let (e, null) = (Engine::open()?, std::ptr::null_mut());
    let part = DACL_SECURITY_INFORMATION.0;
    // SAFETY: the pointers are valid for each call.
    let read = |old, sd| unsafe { FwpmNetEventsGetSecurityInfo0(e.0, part, null, null, old, null.cast(), sd) };
    let write = |new| unsafe { FwpmNetEventsSetSecurityInfo0(e.0, part, None, None, Some(new), None) };
    admit_guard(FWPM_ACTRL_SUBSCRIBE, on, read, write)
}

impl Engine {
    pub fn open() -> Result<Self> {
        Self::with(0)
    }

    fn with(flags: u32) -> Result<Self> {
        let mut h = HANDLE::default();
        let session = FWPM_SESSION0 { flags, ..Default::default() };
        // SAFETY: the session description lives until the call returns.
        win32(unsafe { FwpmEngineOpen0(PCWSTR::null(), RPC_C_AUTHN_WINNT, None, Some(&session), &mut h) }, "open the network filter")?;
        Ok(Self(h))
    }

    /// Runs `work` as one change: either all of it applies or none of it does.
    fn transaction<T>(&self, work: impl FnOnce() -> Result<T>) -> Result<T> {
        win32(unsafe { FwpmTransactionBegin0(self.0, 0) }, "start changing the network filter")?;
        match work() {
            Ok(v) => win32(unsafe { FwpmTransactionCommit0(self.0) }, "apply the block rule").map(|()| v),
            Err(e) => {
                unsafe { FwpmTransactionAbort0(self.0) };
                Err(e)
            }
        }
    }

    fn prepare(&self) -> Result<()> {
        let mut name = wide("LinkDeck");
        let mut key = PROVIDER;
        let display = FWPM_DISPLAY_DATA0 { name: PWSTR(name.as_mut_ptr()), description: PWSTR::null() };
        let provider = FWPM_PROVIDER0 { providerKey: PROVIDER, displayData: display, flags: FWPM_PROVIDER_FLAG_PERSISTENT, ..Default::default() };
        // The provider and sublayer must be persistent too, or Windows rejects a persistent rule.
        let layer = FWPM_SUBLAYER0 { subLayerKey: SUBLAYER, displayData: display, flags: FWPM_SUBLAYER_FLAG_PERSISTENT, providerKey: &mut key, weight: 0x8000, ..Default::default() };
        // SAFETY: every pointer refers to a local that outlives the calls.
        for rc in unsafe { [FwpmProviderAdd0(self.0, &provider, None), FwpmSubLayerAdd0(self.0, &layer, None)] } {
            if rc != ALREADY_EXISTS {
                win32(rc, "set up the network filter")?;
            }
        }
        Ok(())
    }

    fn add(&self, title: &str, layer: GUID, conditions: &mut [FWPM_FILTER_CONDITION0]) -> Result<u64> {
        let (mut title, mut provider, number) = (wide(title), PROVIDER, new_number()?);
        let mut f = FWPM_FILTER0 {
            filterKey: key_of(number),
            layerKey: layer,
            subLayerKey: SUBLAYER,
            providerKey: &mut provider,
            flags: FWPM_FILTER_FLAG_PERSISTENT,
            numFilterConditions: conditions.len() as u32,
            filterCondition: conditions.as_mut_ptr(),
            ..Default::default()
        };
        f.displayData.name = PWSTR(title.as_mut_ptr());
        f.action.r#type = FWP_ACTION_BLOCK;
        // SAFETY: the filter and all it points to live until the call returns.
        win32(unsafe { FwpmFilterAdd0(self.0, &f, None, None) }, "add the block rule")?;
        Ok(number)
    }

    /// The number that Windows uses for one of LinkDeck's filters until its next start.
    fn id_of(&self, number: u64) -> Result<u64> {
        let mut f = std::ptr::null_mut();
        win32(unsafe { FwpmFilterGetByKey0(self.0, &key_of(number), &mut f) }, "find the block rule")?;
        // SAFETY: Windows returned one filter, freed right after.
        unsafe {
            let id = (*f).filterId;
            FwpmFreeMemory0((&raw mut f).cast());
            Ok(id)
        }
    }

    /// Lets the guard look at these filters, and do nothing else with them.
    pub fn guard_may_read(&self, numbers: &[u64]) -> Result<()> {
        let (part, null) = (DACL_SECURITY_INFORMATION.0, std::ptr::null_mut());
        for key in numbers.iter().map(|n| key_of(*n)) {
            // SAFETY: the pointers are valid for each call.
            let read = |old, sd| unsafe { FwpmFilterGetSecurityInfoByKey0(self.0, Some(&key), part, null, null, old, null.cast(), sd) };
            let write = |new| unsafe { FwpmFilterSetSecurityInfoByKey0(self.0, Some(&key), part, None, None, Some(new), None) };
            admit_guard(FWPM_ACTRL_READ, true, read, write)?;
        }
        Ok(())
    }

    /// Stops new connections of one program in both directions, for IPv4 and IPv6 together.
    pub fn block_app(&self, path: &str) -> Result<Vec<u64>> {
        let app = AppId::of(path)?;
        let mut condition = [app.condition()];
        self.transaction(|| {
            self.prepare()?;
            OUT.into_iter().chain(IN).map(|l| self.add("LinkDeck: block program", l, &mut condition)).collect()
        })
    }

    /// Stops these browsers from opening pages without encryption (port 80) on the internet. Everything at home
    /// stays open, and so does everything in the networks `near` this PC and at the addresses of `sites`. They are
    /// left out of the rule. A second rule that lets them through would also let a program through that the person
    /// has blocked. Conditions on one field are alternatives, and those on different fields must all be true.
    pub fn block_http(&self, browsers: &[String], near: &[Near], sites: &[IpAddr]) -> Result<Vec<u64>> {
        // A browser can be uninstalled at any moment. The others still count.
        let apps: Vec<AppId> = browsers.iter().filter_map(|p| AppId::of(p).ok()).collect();
        if apps.is_empty() {
            return Err(LdError::new(Code::NotFound, "None of these browsers is on this PC any more."));
        }
        let number = |n: u32| FWP_VALUE0 { r#type: FWP_UINT32, Anonymous: FWP_VALUE0_0 { uint32: n } };
        let (four, six) = internet(near, sites);
        let mut v4: Vec<FWP_RANGE0> = four.iter().map(|(from, to)| FWP_RANGE0 { valueLow: number(from.to_bits()), valueHigh: number(to.to_bits()) }).collect();
        let mut ends: Vec<_> = six.iter().map(|(from, to)| [from, to].map(|a| FWP_BYTE_ARRAY16 { byteArray16: a.octets() })).collect();
        let long = |a: &mut FWP_BYTE_ARRAY16| FWP_VALUE0 { r#type: FWP_BYTE_ARRAY16_TYPE, Anonymous: FWP_VALUE0_0 { byteArray16: a } };
        let mut v6: Vec<FWP_RANGE0> = ends.iter_mut().map(|[from, to]| FWP_RANGE0 { valueLow: long(from), valueHigh: long(to) }).collect();

        let mut base: Vec<_> = apps.iter().map(AppId::behind).collect();
        base.push(when(FWPM_CONDITION_IP_PROTOCOL, FWP_UINT8, FWP_CONDITION_VALUE0_0 { uint8: 6 }));
        base.push(when(FWPM_CONDITION_IP_REMOTE_PORT, FWP_UINT16, FWP_CONDITION_VALUE0_0 { uint16: 80 }));
        let mut on_v4 = base.clone();
        on_v4.extend(v4.iter_mut().map(|r| when(FWPM_CONDITION_IP_REMOTE_ADDRESS, FWP_RANGE_TYPE, FWP_CONDITION_VALUE0_0 { rangeValue: r })));
        let mut on_v6 = base;
        on_v6.extend(v6.iter_mut().map(|r| when(FWPM_CONDITION_IP_REMOTE_ADDRESS, FWP_RANGE_TYPE, FWP_CONDITION_VALUE0_0 { rangeValue: r })));
        self.transaction(|| {
            self.prepare()?;
            let title = "LinkDeck: pages without encryption";
            Ok(vec![self.add(title, OUT[0], &mut on_v4)?, self.add(title, OUT[1], &mut on_v6)?])
        })
    }

    /// Blocks IPv4 ranges. Conditions on one field are alternatives, so one rule holds a whole list.
    pub fn block_ranges(&self, title: &str, ranges: &[Range]) -> Result<Vec<u64>> {
        if ranges.is_empty() {
            return Err(LdError::new(Code::BadRequest, "There is no address to block."));
        }
        let mut masks: Vec<FWP_V4_ADDR_AND_MASK> = ranges.iter().map(|r| FWP_V4_ADDR_AND_MASK { addr: r.base.to_bits(), mask: r.mask() }).collect();
        let mut conditions: Vec<_> = masks
            .iter_mut()
            .map(|m| when(FWPM_CONDITION_IP_REMOTE_ADDRESS, FWP_V4_ADDR_MASK, FWP_CONDITION_VALUE0_0 { v4AddrMask: m }))
            .collect();
        self.transaction(|| {
            self.prepare()?;
            [OUT[0], IN[0]].into_iter().map(|l| self.add(title, l, &mut conditions)).collect()
        })
    }

    pub fn block_address(&self, ip: IpAddr) -> Result<Vec<u64>> {
        match ip {
            IpAddr::V4(base) => self.block_ranges("LinkDeck: block address", &[Range { base, prefix: 32 }]),
            IpAddr::V6(ip) => {
                let mut bytes = FWP_BYTE_ARRAY16 { byteArray16: ip.octets() };
                let mut c = [when(FWPM_CONDITION_IP_REMOTE_ADDRESS, FWP_BYTE_ARRAY16_TYPE, FWP_CONDITION_VALUE0_0 { byteArray16: &mut bytes })];
                self.transaction(|| {
                    self.prepare()?;
                    [OUT[1], IN[1]].into_iter().map(|l| self.add("LinkDeck: block address", l, &mut c)).collect()
                })
            }
        }
    }

    /// Every filter that carries LinkDeck's provider, also ones no database remembers: the number that Windows
    /// uses now, and the one that LinkDeck remembers.
    pub fn own_rules(&self) -> Result<Vec<(u64, u64)>> {
        let mut h = HANDLE::default();
        win32(unsafe { FwpmFilterCreateEnumHandle0(self.0, None, &mut h) }, "list the block rules")?;
        let mut ids = Vec::new();
        let result = loop {
            let (mut list, mut n) = (std::ptr::null_mut(), 0);
            if let Err(e) = win32(unsafe { FwpmFilterEnum0(self.0, h, 256, &mut list, &mut n) }, "list the block rules") {
                break Err(e);
            }
            // SAFETY: Windows returned `n` pointers to filters, freed together right after.
            unsafe {
                for f in items(list, n) {
                    if (**f).providerKey.as_ref() == Some(&PROVIDER) {
                        let id = (**f).filterId;
                        ids.push((id, number_of(&(**f).filterKey).unwrap_or(id)));
                    }
                }
                FwpmFreeMemory0((&raw mut list).cast());
            }
            if n < 256 {
                break Ok(());
            }
        };
        unsafe { FwpmFilterDestroyEnumHandle0(self.0, h) };
        result.map(|()| ids)
    }

    /// Removes rules by LinkDeck's own numbers, and never one that belongs to another program.
    pub fn remove(&self, numbers: &[u64]) -> Result<()> {
        let own = self.own_rules()?;
        self.transaction(|| {
            for (id, _) in own.iter().filter(|o| numbers.contains(&o.1)) {
                gone(unsafe { FwpmFilterDeleteById0(self.0, *id) }, "remove the block rule")?;
            }
            Ok(())
        })
    }

    /// Removes every trace of LinkDeck from the filter. Returns how many rules there were.
    pub fn remove_all(&self) -> Result<usize> {
        let own = self.own_rules()?;
        self.transaction(|| {
            for (id, _) in &own {
                gone(unsafe { FwpmFilterDeleteById0(self.0, *id) }, "remove the block rule")?;
            }
            // SAFETY: plain deletes by key.
            unsafe {
                gone(FwpmSubLayerDeleteByKey0(self.0, &SUBLAYER), "remove LinkDeck from the network filter")?;
                gone(FwpmProviderDeleteByKey0(self.0, &PROVIDER), "remove LinkDeck from the network filter")
            }
        })?;
        Ok(own.len())
    }
}
