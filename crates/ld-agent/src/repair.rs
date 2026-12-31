// SPDX-License-Identifier: GPL-3.0-only
//! Collects the facts for the repair rules, and carries out the steps.

use crate::engine::{Msg, Topic};
use crate::shared::Shared;
use crate::{bluetooth, other, services, wifi};
use ld_core::command::Reply;
use ld_core::ethernet::slow_link;
use ld_core::model::{Detail, DeviceId, DeviceKind, RadioKind, State};
use ld_core::repair::{Outcome, Step, repair};
use ld_core::rules::{Area, Facts, Finding, Reach, RuleId, StepKind, diagnose};
use ld_core::wifi::{ADVISE_MIN_RSSI, Band, uses_mschapv2};
use ld_core::{Code, LdError, Result};
use ld_ipc::broker::{Action, AdapterChange, FixedService};
use ld_win::net::{self, Echo};
use ld_win::service::Status;
use ld_win::system::now;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// The facts that cost next to nothing. They run after each change, never on a timer.
pub fn quick_facts(s: &Shared, state: &State, drops: (u32, u32)) -> Facts {
    let primary = net::primary();
    let interfaces = s.wlan.as_ref().and_then(|w| w.interfaces().ok());
    let service = ld_win::service::status("WlanSvc");
    let rows = wifi::read(s);
    let on_2ghz = rows.iter().any(|d| matches!(d.detail, Detail::Wifi { band: Some(Band::G2), .. }));
    let audio = state.devices.values().any(|d| d.link == ld_core::model::Link::Connected && matches!(d.detail, Detail::Bluetooth { audio: true, .. }));
    let mut f = Facts {
        link_up: primary.is_some(),
        reach: Some(net::reach()),
        wifi_expected: service != Status::Missing && s.store().knows(DeviceKind::Wifi),
        wifi_adapter: interfaces.as_ref().map(|i| !i.is_empty()),
        wlan_service_running: Some(service == Status::Running),
        wifi_on_2ghz: on_2ghz,
        bluetooth_audio_playing: audio,
        wifi_drops: drops.0,
        bluetooth_drops: drops.1,
        lag_cycle_seconds: ld_core::wifi::lag_cycle(&s.lag.lock().unwrap()),
        low_latency_on: s.latency.lock().unwrap().is_some(),
        stuck_device: bluetooth::stuck(),
        ..Facts::default()
    };
    // Windows sometimes reports no internet for a moment, so the router is asked only then.
    if f.link_up && f.reach != Some(Reach::Online) {
        f.gateway_answers = primary.as_ref().and_then(|a| a.gateway4()).map(|g| answers(g) || net::arp(g).is_some());
    }
    // Looking for a better access point needs location access, and only matters during a clash.
    if on_2ghz && audio && drops.0 > 0 && drops.1 > 0 {
        f.faster_band_available = faster_point(s).is_some();
    }
    work_sign_in(s, &mut f);
    for (id, kind, _) in other::driver_devices(s).into_iter().filter(|d| d.1 == DeviceKind::Wifi) {
        let store = s.store();
        f.driver = store.device(&id, kind, "Wi-Fi", now()).and_then(|row| store.latest_change(row)).ok().flatten().or(f.driver);
    }
    if let Some(d) = state.devices.values().find(|d| matches!(d.detail, Detail::Bluetooth { in_call_quality: true, .. })) {
        f.muffled = Some((d.id.clone(), d.name.clone(), other::microphone_user(s, &d.id)));
    }
    f.slow_cable = net::adapters().unwrap_or_default().into_iter().filter(|a| a.kind == net::AdapterKind::Ethernet && a.up).find_map(|a| {
        let why = slow_link(a.link_mbps, ld_core::ethernet::speed_from_name(&a.description))?;
        Some((DeviceId(format!("eth:{}", a.guid)), why))
    });
    if s.settings().websites {
        f.not_blocking = services::status_checked(s).broken;
    }
    if let Some((what, rule, at)) = s.own_block.lock().unwrap().as_ref()
        && now() - at < 600 {
            f.own_block = Some((what.clone(), rule.clone()));
        }
    f
}

fn answers(router: std::net::Ipv4Addr) -> bool {
    (0..2).any(|_| matches!(net::ping(router, 64, Duration::from_millis(700)), Ok(Echo::Reply { .. })))
}

/// P1: a work network that signs in with MS-CHAPv2 on a Windows version that refuses it.
fn work_sign_in(s: &Shared, f: &mut Facts) {
    f.work_sign_in_failures = ld_win::eventlog::wifi_sign_in_failures();
    if f.work_sign_in_failures < 2 {
        return;
    }
    // The block came with the October 2026 updates for Windows 11. Windows offers no switch to ask for.
    const OCTOBER_2026: i64 = 1_790_812_800;
    let build: u32 = ld_win::system::os_build().split('.').next().and_then(|b| b.parse().ok()).unwrap_or(0);
    f.blocks_mschapv2 = build >= 22_000 && now() >= OCTOBER_2026;
    if let Ok((w, i)) = s.wifi() {
        let saved = w.saved(&i.guid).unwrap_or_default();
        f.work_sign_in_mschapv2 = saved.iter().any(|n| w.profile(&i.guid, n).is_ok_and(|x| uses_mschapv2(&x)));
    }
}

/// The best 5 or 6 GHz access point of the current network.
fn faster_point(s: &Shared) -> Option<(String, [u8; 6])> {
    let list = wifi::networks(s).ok()?;
    let n = list.iter().find(|n| n.connected)?;
    let p = n.points.iter().filter(|p| matches!(Band::from_khz(p.khz), Some(Band::G5 | Band::G6)) && p.rssi >= ADVISE_MIN_RSSI).max_by_key(|p| p.rssi)?;
    Some((n.ssid.clone(), p.bssid))
}

/// The slower checks, for a person who asked: a real name lookup, and who fills the connection.
fn full_facts(s: &Shared, state: &State, area: Option<Area>) -> Facts {
    let mut f = quick_facts(s, state, (0, 0));
    if area.is_some_and(|a| a != Area::Internet) || !f.link_up {
        return f;
    }
    if f.reach == Some(Reach::None) && f.gateway_answers == Some(true) && beyond_router() {
        f.reach = Some(Reach::NoNames);
    }
    let router = net::primary().and_then(|a| a.gateway4());
    let slowest = router.map(|r| (0..4).filter_map(|_| if let Ok(Echo::Reply { micros, .. }) = net::ping(r, 64, Duration::from_secs(1)) { Some(micros) } else { None }).max().unwrap_or(1_000_000));
    f.lag_high = slowest.is_some_and(|m| m > 100_000);
    if let Some(rows) = services::rates(s, Duration::from_secs(1)) {
        let total: u64 = rows.iter().map(|r| r.1.total()).sum();
        // Below about 4 Mbps nothing fills a connection.
        if let Some((app, b)) = rows.iter().max_by_key(|r| r.1.total()).filter(|_| total > 500_000) {
            f.busy_program = Some((app.clone(), (b.total() * 100 / total) as u8));
        }
    }
    f
}

/// Windows says “no internet”. Two addresses that are easy to reach tell whether only names fail.
fn beyond_router() -> bool {
    [[1, 1, 1, 1], [9, 9, 9, 9]].iter().any(|a| matches!(net::ping((*a).into(), 64, Duration::from_secs(1)), Ok(Echo::Reply { .. })))
}

pub fn findings(s: &Shared, state: &State, area: Option<Area>) -> Vec<Finding> {
    let mut all = diagnose(&full_facts(s, state, area));
    all.retain(|f| area.is_none_or(|a| f.rule.area() == a));
    // What the state thread noticed over time, such as drops, is missing from a single look.
    for f in &state.faults {
        if area.is_none_or(|a| f.rule.area() == a) && f.rule == RuleId::RadioClash && !all.iter().any(|x| x.rule == f.rule) {
            all.push(f.clone());
        }
    }
    all
}

// ---- Steps -------------------------------------------------------------------------------------

struct Work<'a> {
    kind: StepKind,
    s: &'a Arc<Shared>,
    state: &'a State,
    device: Option<String>,
    /// The network to return to when moving to another access point did not help.
    network: Option<String>,
}

impl Step for Work<'_> {
    fn kind(&self) -> StepKind {
        self.kind
    }

    fn run(&mut self) -> std::result::Result<(), String> {
        let r = self.act();
        self.s.log(&format!("repair {:?}: {}", self.kind, r.as_ref().map_or_else(|e| e.code.as_str(), |()| "ran")));
        r.map_err(|e| e.message)
    }

    fn undo(&mut self) {
        match self.kind {
            StepKind::LowLatencyOn => drop(wifi::low_latency(self.s, false, None)),
            StepKind::MoveToFasterBand => {
                if let Some(n) = &self.network {
                    let _ = wifi::reconnect(self.s, n);
                }
            }
            _ => {}
        }
    }
}

impl Work<'_> {
    fn act(&mut self) -> Result<()> {
        let s = self.s;
        match self.kind {
            StepKind::ClearNameCache => {
                if s.settings().websites {
                    // The guard remembers answers too, and forgets them with every new set of rules.
                    services::configure(s)?;
                }
                services::broker(Action::Adapter(AdapterChange::ClearNames)).map(|_| ())
            }
            StepKind::BlockAgain => services::block_again(s),
            StepKind::RenewAddress => net::renew(net::primary().ok_or_else(offline)?.index),
            StepKind::Reconnect => {
                let name = net::wifi_name().ok_or_else(offline)?;
                wifi::reconnect(s, &name).map(|_| ())
            }
            StepKind::StartWlanService => services::broker(Action::RestartService(FixedService::Wifi)).map(|_| ()),
            StepKind::RestartAdapter => {
                let d = ld_win::usb::radio_drivers().into_iter().find(|d| d.class == "net" && ["wi-fi", "wireless", "wifi", "802.11"].iter().any(|w| d.name.to_lowercase().contains(w)));
                let instance = d.ok_or_else(|| LdError::new(Code::NotFound, "Windows does not list a Wi-Fi adapter at all"))?.instance;
                services::broker(Action::RestartDevice { instance }).map(|_| ())
            }
            StepKind::MoveToFasterBand => {
                let (name, bssid) = faster_point(s).ok_or_else(|| LdError::new(Code::NotFound, "no 5 or 6 GHz access point is close enough"))?;
                self.network = Some(name.clone());
                wifi::connect(s, &name, Some(bssid)).map(|_| ())
            }
            StepKind::LowLatencyOn => {
                wifi::low_latency(s, true, None)?;
                // The old samples describe the time before this change.
                s.lag.lock().unwrap().clear();
                Ok(())
            }
            StepKind::RetryBluetooth => bluetooth::connect(s, self.state, self.device.as_deref().unwrap_or_default()).map(|_| ()),
            StepKind::RestartBluetooth => {
                other::set_radio(s, self.state, RadioKind::Bluetooth, false)?;
                std::thread::sleep(Duration::from_secs(1));
                // Bluetooth must come back, whatever happens in between.
                ld_win::radio::set(RadioKind::Bluetooth, true).or_else(|_| {
                    std::thread::sleep(Duration::from_secs(1));
                    ld_win::radio::set(RadioKind::Bluetooth, true)
                })
            }
            k => Err(LdError::new(Code::Unsupported, format!("“{}” is for you to do", k.label()))),
        }
    }
}

fn offline() -> LdError {
    LdError::new(Code::NotFound, "this PC is not connected to a network")
}

pub fn fix(s: &Arc<Shared>, state: &State, area: Option<Area>, dry_run: bool, approved: &[StepKind]) -> Result<Reply> {
    let all = findings(s, state, area);
    if dry_run {
        return Ok(Reply::Plan(all));
    }
    let Some(finding) = all.iter().find(|f| f.steps.iter().any(|k| !k.manual())).or(all.first()).cloned() else {
        return Ok(Reply::Repair { finding: None, outcome: Outcome::NotApplicable, log: vec![] });
    };
    Ok(carry_out(s, state, finding, approved))
}

/// Repairs the one fault that the user pressed “Fix” on.
pub fn fix_fault(s: &Arc<Shared>, state: &State, rule: RuleId, device: Option<DeviceId>, approved: &[StepKind]) -> Reply {
    let now = findings(s, state, Some(rule.area()));
    match now.into_iter().find(|f| f.rule == rule && f.device == device) {
        Some(f) => carry_out(s, state, f, approved),
        None => {
            // The fault went away by itself, so the list in the window is old.
            s.post(Msg::Changed(Topic::Faults));
            Reply::Repair { finding: None, outcome: Outcome::NotApplicable, log: vec![] }
        }
    }
}

fn carry_out(s: &Arc<Shared>, state: &State, finding: Finding, approved: &[StepKind]) -> Reply {
    let mut log = Vec::new();
    let device = finding.device.as_ref().map(|d| d.0.clone());
    let mut steps: Vec<Box<dyn Step + '_>> = Vec::new();
    for &kind in finding.steps.iter().filter(|k| !k.manual()) {
        steps.push(Box::new(Work { kind, s, state, device: device.clone(), network: None }));
    }
    let mut first = true;
    let mut healthy = || {
        let fine = || !findings(s, state, Some(finding.rule.area())).iter().any(|f| f.rule == finding.rule && f.device == finding.device);
        if std::mem::take(&mut first) {
            return fine();
        }
        // A step needs a moment before its effect shows.
        let end = Instant::now() + Duration::from_secs(8);
        loop {
            std::thread::sleep(Duration::from_secs(1));
            if fine() {
                return true;
            }
            if Instant::now() >= end {
                return false;
            }
        }
    };
    let outcome = if steps.is_empty() { Outcome::StillBroken } else { repair(&mut steps, &mut healthy, &mut |k| approved.contains(&k), &mut log) };
    if outcome != Outcome::Fixed && outcome != Outcome::NotApplicable {
        for k in finding.steps.iter().filter(|k| k.manual()) {
            log.push(format!("{}: this one is for you to do", k.label()));
        }
    }
    s.post(Msg::Changed(Topic::Faults));
    s.post(Msg::Changed(Topic::Wifi));
    Reply::Repair { finding: Some(finding), outcome, log }
}
