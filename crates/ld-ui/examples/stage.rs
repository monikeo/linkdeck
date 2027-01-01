// SPDX-License-Identifier: GPL-3.0-only
//! A made-up agent, for looking at the window and for measuring it. It speaks on the agent's pipe, so
//! LinkDeck itself must not run at the same time. Whatever it is asked to do only changes its own
//! made-up state: nothing reaches Windows. It prints every command it gets.
//!
//! `cargo run -p ld-ui --example stage -- faults beat=20`
//!
//! Scenes: `normal`, `many` (50 devices), `faults`, `empty`, `loading`, `off` (radios off), `private` (no
//! location access), `broken` (every command fails). `beat=N` changes one device N times a second.

use ld_core::blocklist::{AdsLevel, ListSize, Refused, Topic, YouTube};
use ld_core::command::*;
use ld_core::hardware::Part;
use ld_core::model::*;
use ld_core::repair::Outcome;
use ld_core::rules::{Finding, RuleId, StepKind};
use ld_core::traffic::{Alert, Bytes, ProgramRate};
use ld_core::update::Newer;
use ld_core::wifi::{AccessPoint, Auth, Band, Network};
use ld_core::{Code, LdError, Result};
use ld_ipc::{ClientMsg, MAJOR, MINOR, ServerMsg, recv, send};
use ld_win::pipe::{Access, Listener, Pipe, agent_name};
use std::sync::{Arc, Mutex};
use std::time::Duration;

struct Client {
    id: u64,
    pipe: Pipe,
    listens: bool,
}

struct World {
    scene: String,
    state: State,
    clients: Vec<Client>,
    rules: Vec<Rule>,
    actions: Vec<ActionRow>,
    saved: Vec<String>,
    looks: u64,
}

type Shared = Arc<Mutex<World>>;

impl World {
    fn tell(&mut self, m: &ServerMsg) {
        self.clients.retain_mut(|c| !c.listens || send(&mut c.pipe, m).is_ok());
    }

    fn event(&mut self, e: Event) {
        if self.state.apply(&e) {
            let m = ServerMsg::Event { seq: self.state.seq, event: Box::new(e) };
            self.tell(&m);
        }
    }

    fn change(&mut self, id: &str, how: impl FnOnce(&mut Device)) {
        if let Some(mut d) = self.state.devices.get(&DeviceId(id.into())).cloned() {
            how(&mut d);
            self.event(Event::Upsert(d));
        }
    }

    fn settings(&mut self, how: impl FnOnce(&mut ld_core::settings::Settings)) {
        let mut s = self.state.settings.clone();
        how(&mut s);
        self.event(Event::Settings(Box::new(s)));
    }

    fn note(&mut self, action: &str, target: &str, can_undo: bool) {
        let id = self.actions.first().map_or(1, |a| a.id + 1);
        self.actions.insert(0, ActionRow { id, at: ld_win::system::now(), action: action.into(), target: Some(target.into()), ok: true, undone: false, can_undo });
        self.tell(&ServerMsg::Changed(Subject::Actions));
    }
}

// ---- What the PC looks like --------------------------------------------------------------------

fn device(id: &str, kind: DeviceKind, name: &str, on: bool, detail: Detail) -> Device {
    Device { link: if on { Link::Connected } else { Link::Disconnected }, evidence: Evidence::Verified, detail, ..Device::new(id, kind, name) }
}

fn bluetooth(audio: bool, input: bool, can_connect: bool) -> Detail {
    Detail::Bluetooth { le: input, audio, input, in_call_quality: false, can_connect, can_disconnect: can_connect }
}

fn usb(port: &str, speed: UsbSpeed, capable: UsbSpeed, removable: bool) -> Detail {
    Detail::Usb { port: port.into(), speed: Some(speed), capable: Some(capable), removable, driver: "10.0.26100.1, 2026-05-12".into(), problem: None }
}

fn devices(many: bool) -> Vec<Device> {
    let now = ld_win::system::now();
    let battery = |mut d: Device, percent: u8| {
        (d.battery, d.battery_at) = (Some(percent), now - 60);
        d
    };
    let mut slow = device("usb:drive", DeviceKind::Usb, "Portable SSD", true, usb("Port 2, left side", UsbSpeed::High, UsbSpeed::SuperPlus, true));
    slow.note = Some("slow port, it could run at USB 3 speed".into());
    let mut all = vec![
        device("wifi:1", DeviceKind::Wifi, "Wi-Fi 6E adapter", true, Detail::Wifi { ssid: "Lakeside".into(), band: Some(Band::G5), channel: 44, rssi: Some(-52), quality: 88, tx_mbps: 780, rx_mbps: 960, low_latency: false }),
        device("eth:1", DeviceKind::Ethernet, "Ethernet", true, Detail::Ethernet { link_mbps: 1000, max_mbps: Some(2500), address: Some("192.0.2.20".into()) }),
        battery(device("bt:buds", DeviceKind::Bluetooth, "Pixel Buds", true, bluetooth(true, false, true)), 72),
        battery(device("bt:mouse", DeviceKind::Bluetooth, "Travel Mouse", true, bluetooth(false, true, false)), 34),
        device("bt:speaker", DeviceKind::Bluetooth, "Kitchen Speaker", false, bluetooth(true, false, true)),
        device("bt:pad", DeviceKind::Bluetooth, "Game Controller", false, bluetooth(false, true, false)),
        slow,
        device("usb:cam", DeviceKind::Usb, "Studio Webcam", true, usb("Port 1, right side", UsbSpeed::Super, UsbSpeed::Super, false)),
        device("usb:finger", DeviceKind::Usb, "Fingerprint Reader", true, usb("", UsbSpeed::Full, UsbSpeed::Full, false)),
        device("display:1", DeviceKind::Other, "Built-in display", true, Detail::Part { part: Part::Display, about: "2560 x 1600, 120 Hz".into() }),
        device("display:2", DeviceKind::Other, "Meeting Room", true, Detail::Part { part: Part::WirelessDisplay, about: "1920 x 1080, 60 Hz".into() }),
        device("mobile:1", DeviceKind::Other, "5G modem", true, Detail::Part { part: Part::Mobile, about: "Example Mobile, 5G, 4 of 5 bars".into() }),
    ];
    let words = ["Headset", "Keyboard", "Speaker", "Tablet", "Watch", "Phone", "Remote", "Scale"];
    for i in 0..if many { 50 - all.len() } else { 0 } {
        let name = format!("{} {}", words[i % words.len()], i + 1);
        all.push(battery(device(&format!("bt:{i}"), DeviceKind::Bluetooth, &name, i % 3 == 0, bluetooth(i % 8 == 0 || i % 8 == 2, false, i % 4 != 3)), (i * 7 % 100) as u8));
    }
    all
}

/// Made-up details with documentation addresses, so a picture shows nobody's hardware.
fn details(name: &str) -> Vec<Facts> {
    let group = |about: &str, facts: &[(&str, &str)]| Facts { about: about.into(), facts: facts.iter().map(|(n, v)| (n.to_string(), v.to_string())).collect() };
    let driver = group("Driver", &[("Name", "Example adapter"), ("From", "Example Semiconductor"), ("Version", "3.4.1.1188"), ("Date", "2026-08-14"), ("File", "oem42.inf")]);
    let hardware = group("Hardware", &[("Maker", "Example Semiconductor"), ("Power", "On"), ("Last started", "Today 08:12"), ("Hardware ID", r"PCI\VEN_0000&DEV_7922"), ("Windows ID", r"PCI\VEN_0000&DEV_7922&SUBSYS_00000000&REV_00\4&1a2b3c4d&0&00E0")]);
    let address = group("Address", &[("Address", "192.0.2.20/24\n2001:db8::20/64"), ("Router", "192.0.2.1"), ("Name servers", "192.0.2.1\n9.9.9.9"), ("Comes from", "The router (DHCP, 192.0.2.1)"), ("Valid until", "Tomorrow 08:12")]);
    let adapter = group("Adapter", &[("Hardware address", "02:00:5E:10:00:01"), ("Largest packet", "1500 bytes"), ("Priority", "35 (the lowest number goes first)"), ("Received", "4.2 GB"), ("Sent", "610 MB")]);
    match name {
        "wifi:1" => vec![
            group("Connection", &[("Network", "Lakeside"), ("Standard", "Wi-Fi 6 (802.11ax)"), ("Security", "WPA3, AES (CCMP)"), ("Access point", "02:00:5E:10:01:00"), ("Channel", "5 GHz, channel 44, 80 MHz wide"), ("Signal", "-52 dBm, strong signal"), ("Link quality", "88%"), ("Speed", "960 Mbps down, 780 Mbps up")]),
            group("Radio", &[("Can use", "Wi-Fi 4, Wi-Fi 5, Wi-Fi 6"), ("Sent again", "1.4% of 812,345 packets")]),
            address, adapter, hardware, driver,
        ],
        "eth:1" => vec![address, adapter, hardware, driver],
        "bluetooth" => vec![group("This PC's Bluetooth", &[("Name others see", "My laptop"), ("Address", "02:00:5E:10:00:02"), ("Bluetooth version", "5.4"), ("Can use", "Bluetooth, Bluetooth LE, long-range LE")]), hardware, driver],
        n if n.starts_with("bt:") => vec![group("Bluetooth", &[("Type", "Bluetooth and Bluetooth LE"), ("Address", "02:00:5E:10:00:03"), ("Kind", "Headphones"), ("Last used", "Today 09:30"), ("Bluetooth version", "5.3"), ("Can do", "Hands-free calls\nMedia buttons (AVRCP)\nPlays music (A2DP)")]), hardware, driver],
        n if n.starts_with("usb:") => vec![group("USB", &[("USB version", "3.2"), ("Kind", "Storage"), ("Maker and model", "0000:5583"), ("Serial number", "EXAMPLE0001"), ("May draw", "896 mA"), ("Port", "2")]), group("Drive", &[("Size", "1.0 TB"), ("Drive E:", "Backup, exFAT, 412 GB free of 1.0 TB")]), hardware, driver],
        n if n.starts_with("display:") => vec![group("Display", &[("Picture", "2560 x 1600, 120 Hz"), ("Connection", "Built in"), ("Size", "14.0 inches"), ("Made in", "2025")]), driver],
        _ => vec![hardware, driver],
    }
}

fn faults() -> Vec<Finding> {
    let f = |rule, device: Option<&str>, title: &str, cause: &str, steps: &[StepKind]| Finding { rule, device: device.map(|d| DeviceId(d.into())), title: title.into(), cause: cause.into(), steps: steps.to_vec() };
    vec![
        f(RuleId::NoInternet, None, "Connected, but no internet", "The router answers, but names of websites are not found.", &[StepKind::ClearNameCache, StepKind::RenewAddress, StepKind::RestartAdapter]),
        f(RuleId::RadioClash, None, "Wi-Fi and Bluetooth disturb each other", "Both use 2.4 GHz right now, so sound can stutter.", &[StepKind::MoveToFasterBand]),
        f(RuleId::BluetoothStuck, Some("bt:speaker"), "Kitchen Speaker does not connect", "Windows still holds an old connection to it.", &[StepKind::RetryBluetooth, StepKind::RestartBluetooth, StepKind::PairAgain]),
        f(RuleId::SlowCable, Some("eth:1"), "The cable runs at a tenth of its speed", "A worn cable or plug forces 100 Mbps, and both ends can do 1000.", &[StepKind::CheckCable]),
    ]
}

fn state(scene: &str) -> State {
    let mut s = State { seq: 1, ..State::default() };
    s.settings.welcomed = scene != "empty";
    if scene == "loading" {
        return s;
    }
    let radio = if scene == "off" { RadioState::Off } else { RadioState::On };
    s.radios.extend([(RadioKind::Wifi, radio), (RadioKind::Bluetooth, radio)]);
    s.hotspot = Hotspot { supported: true, name: "My laptop".into(), ..Hotspot::default() };
    s.location_allowed = Some(scene != "private");
    s.loaded.extend([DeviceKind::Wifi, DeviceKind::Ethernet, DeviceKind::Bluetooth, DeviceKind::Usb, DeviceKind::Other]);
    if scene != "empty" {
        for mut d in devices(scene == "many") {
            if scene == "off" && matches!(d.kind, DeviceKind::Wifi | DeviceKind::Bluetooth) {
                d.link = Link::Disconnected;
            }
            s.devices.insert(d.id.clone(), d);
        }
    }
    if scene == "faults" {
        s.faults = faults();
    }
    s
}

fn networks() -> Vec<Network> {
    let net = |i: u8, ssid: &str, auth, saved, points: &[(u32, u32, i32)]| Network {
        ssid: ssid.into(),
        auth,
        saved,
        connected: ssid == "Lakeside",
        points: points.iter().enumerate().map(|(n, &(mhz, width_mhz, rssi))| AccessPoint { bssid: [2, 0, 94, 16, i, n as u8], ssid: ssid.into(), khz: mhz * 1000, width_mhz, rssi, auth }).collect(),
    };
    vec![
        net(1, "Lakeside", Auth::Wpa3, true, &[(5220, 80, -52), (5975, 160, -61), (2437, 20, -66)]),
        net(2, "Lakeside Guest", Auth::Wpa2, true, &[(5220, 80, -55)]),
        net(3, "Corner Cafe", Auth::Open, false, &[(2412, 20, -70)]),
        net(4, "Harbour Office", Auth::Enterprise, false, &[(5180, 80, -72), (5745, 80, -78)]),
        net(5, "A network with quite a long name", Auth::Wpa2, false, &[(2437, 20, -76)]),
        net(6, "Printer Setup", Auth::Wep, false, &[(2462, 20, -80)]),
    ]
}

const APPS: [(&str, &str, u64); 9] = [
    (r"C:\Program Files\Browser\browser.exe", "Example Browser Inc.", 3_100_000),
    (r"C:\Program Files\Calls\calls.exe", "Example Calls Ltd.", 410_000),
    (r"C:\Users\me\AppData\Local\Sync\sync.exe", "Example Sync GmbH", 220_000),
    (r"C:\Program Files\Music\music.exe", "Example Music AB", 40_000),
    ("System", "", 9_000),
    (r"C:\Games\launcher.exe", "", 4_000),
    (r"C:\Program Files\Mail\mail.exe", "Example Mail SA", 900),
    (r"C:\Program Files\Notes\notes.exe", "Example Notes Inc.", 100),
    (r"C:\Windows\System32\svchost.exe", "Microsoft Windows", 0),
];

fn traffic(looks: u64, detailed: bool) -> Reply {
    let wave = |b: u64, i: u64| b * (6 + (looks + i) % 5) / 8;
    let programs: Vec<ProgramRate> = APPS.iter().enumerate().map(|(i, (app, by, b))| {
        let received = if detailed { wave(*b, i as u64) } else { 0 };
        ProgramRate { app: (*app).into(), per_second: Bytes { received, sent: received / 9 }, connections: 1 + (i as u32 * 5) % 14, signed_by: (!by.is_empty()).then(|| (*by).to_string()) }
    }).collect();
    let received = wave(3_700_000, 0);
    let alerts = if detailed { vec![Alert::Unsigned { app: r"C:\Games\launcher.exe".into(), to: "203.0.113.9".into() }] } else { vec![] };
    Reply::Traffic { programs, adapters: vec![("Wi-Fi".into(), Bytes { received, sent: received / 9 })], alerts, detailed, measured: looks > 1 }
}

fn connections(count: usize) -> Vec<Connection> {
    (0..count).map(|i| {
        let site = (i % 3 != 0).then(|| ["www.example.com", "mail.example.org", "cdn.example.net"][i % 3].to_string());
        Connection { protocol: if i % 4 == 0 { "UDP" } else { "TCP" }.into(), local: format!("192.0.2.20:{}", 50_000 + i), remote: format!("203.0.113.{}:443", i % 250 + 1), state: "Open".into(), pid: 1000 + i as u32, program: APPS[i % APPS.len()].0.into(), site }
    }).collect()
}

// ---- What it answers ---------------------------------------------------------------------------

/// The name of the rule about pages without encryption.
const HTTP_PAGES: &str = "Pages without encryption (HTTP)";

fn kind_of(target: &BlockTarget) -> (&'static str, String) {
    match target {
        BlockTarget::App(t) => ("program", t.clone()),
        BlockTarget::Address(t) => ("address", t.clone()),
        BlockTarget::Site(t) => ("website", t.clone()),
    }
}

/// Commands that take a moment on a real PC take one here.
fn effort(c: &Command) -> Duration {
    Duration::from_millis(match c {
        Command::BtScan { .. } | Command::NetDevices => 2_000,
        Command::BtConnect { .. } | Command::BtPair { .. } | Command::WifiConnect { .. } | Command::WifiJoin { .. } | Command::FixFault { .. } | Command::NetPing { .. } => 900,
        Command::RadioSet { .. } | Command::WifiList { refresh: true } | Command::GuardSet { .. } | Command::HotspotSet { .. } => 500,
        _ => 0,
    })
}

fn answer(shared: &Shared, c: Command) -> Result<Reply> {
    use Command as C;
    if shared.lock().unwrap().scene == "loading" {
        std::thread::sleep(Duration::from_secs(600));
    }
    std::thread::sleep(effort(&c));
    let mut w = shared.lock().unwrap();
    let done = |t: String| Ok(Reply::Done(t));
    let reads = matches!(c, C::WifiList { .. } | C::WifiSaved | C::AudioList | C::BlockList | C::NetTop { .. } | C::NetHistory { .. } | C::NetConnections | C::NetOpenPorts | C::NetAddresses | C::JournalDrivers | C::JournalActions);
    if w.scene == "broken" {
        let text = if reads { "Windows did not answer in time." } else { "Windows refused this step (made up). Restart the PC and try again." };
        return Err(LdError::new(Code::Windows, text));
    }
    let x = &w.state.settings;
    let lists = [
        (Topic::Threats, x.threat_list != ListSize::Off, 257_402),
        (Topic::Ads, x.ads_list != AdsLevel::Off, 197_427),
        (Topic::Adult, x.adult_sites, 311_182),
        (Topic::Gambling, x.gambling_sites, 114_524),
        (Topic::Social, x.social_sites, 8_273),
        (Topic::Search, x.safe_search, 100),
        (Topic::Around, x.ways_around, 3_562),
    ];
    let lists: Vec<(Topic, u64)> = lists.into_iter().filter(|l| l.1 && x.websites).map(|l| (l.0, l.2)).collect();
    let guard = GuardStatus { installed: true, running: x.traffic || x.websites, traffic: x.traffic, websites: x.websites, names_loaded: lists.iter().map(|l| l.1).sum(), lists, ..Default::default() };
    let bare = w.scene == "empty";
    match c {
        C::Status => Ok(Reply::State(Box::new(w.state.clone()))),
        C::Details { name } => Ok(Reply::Details(details(&name))),
        C::WifiList { .. } => Ok(Reply::Networks(if bare { vec![] } else { networks() })),
        C::WifiSaved => Ok(Reply::Names(if bare { vec![] } else { w.saved.clone() })),
        C::WifiPriority { name, position } => {
            w.saved.retain(|n| *n != name);
            let at = (position as usize).min(w.saved.len());
            w.saved.insert(at, name.clone());
            w.tell(&ServerMsg::Changed(Subject::Networks));
            done(format!("{name} is number {} now.", at + 1))
        }
        C::WifiForget { name } => {
            w.saved.retain(|n| *n != name);
            w.tell(&ServerMsg::Changed(Subject::Networks));
            done(format!("{name} is forgotten."))
        }
        C::WifiDisconnect => {
            w.change("wifi:1", |d| d.link = Link::Disconnected);
            done("Disconnected from Lakeside.".into())
        }
        C::WifiConnect { name } | C::WifiJoin { name, .. } => {
            w.change("wifi:1", |d| {
                d.link = Link::Connected;
                if let Detail::Wifi { ssid, .. } = &mut d.detail {
                    ssid.clone_from(&name);
                }
            });
            done(format!("Connected to {name}."))
        }
        C::LowLatency { on, .. } => {
            w.event(Event::LowLatency(LowLatency { on, until: None, before_us: Some(14_000), after_us: Some(6_000) }));
            done(format!("Low-latency mode is {}.", if on { "on" } else { "off" }))
        }
        C::BtConnect { name } | C::BtDisconnect { name } if name == "bt:3" => Err(LdError::new(Code::Windows, format!("{name} did not answer. Switch it on, hold it close, and try again."))),
        C::BtConnect { name } => {
            w.change(&name, |d| d.link = Link::Connected);
            done("Connected.".into())
        }
        C::BtDisconnect { name } => {
            w.change(&name, |d| d.link = Link::Disconnected);
            done("Disconnected.".into())
        }
        C::BtRemove { name } => {
            w.event(Event::Removed(DeviceId(name)));
            done("Removed.".into())
        }
        C::BtPolicy { name, policy } => {
            w.change(&name, |d| d.policy = policy);
            done("Saved.".into())
        }
        C::BtScan { .. } => Ok(Reply::Nearby(vec![
            NearbyDevice { id: "near:1".into(), name: "New Headphones".into(), le: false, rssi: Some(-48) },
            NearbyDevice { id: "near:2".into(), name: "Old Keyboard".into(), le: false, rssi: Some(-71) },
        ])),
        C::BtPair { id, pin: None } if id == "near:2" => Err(LdError::new(Code::NeedsConfirmation, "Old Keyboard needs a code. It is often printed on the device, or 0000.")),
        C::BtPair { .. } => done("Paired.".into()),
        C::Quality { name, choice } => {
            w.settings(|s| {
                s.headsets.insert(name, choice);
            });
            done("Saved.".into())
        }
        C::AudioList => {
            let one = |id: &str, name: &str, output, default| AudioDevice { id: id.into(), name: name.into(), output, default };
            Ok(Reply::Audio(if bare { vec![] } else { vec![one("s1", "Laptop Speakers", true, false), one("s2", "Pixel Buds", true, true), one("s3", "Desk Monitor", true, false), one("m1", "Microphone Array", false, true), one("m2", "Pixel Buds", false, false)] }))
        }
        C::AudioDefault { .. } => done("This is the default now.".into()),
        C::UsbEject { .. } => Ok(Reply::EjectBlocked { device: DeviceId("usb:drive".into()), program: Some("editor.exe".into()), pid: Some(4242), message: "editor.exe still has a file open on Portable SSD. Save your work there, then try again.".into() }),
        C::HotspotSet { on, .. } => {
            let mut h = w.state.hotspot.clone();
            h.on = on;
            w.event(Event::Hotspot(h));
            done(format!("The hotspot is {}.", if on { "on" } else { "off" }))
        }
        C::RadioSet { kind, on } => {
            w.event(Event::Radio { kind, state: if on { RadioState::On } else { RadioState::Off } });
            done(format!("{} is {}.", kind.label(), if on { "on" } else { "off" }))
        }
        C::AdapterAddress { .. } => done("The new settings are on trial for 20 seconds.".into()),
        C::AdapterConfirm => done("The new settings stay.".into()),
        C::AdapterRestore => done("The earlier settings are back.".into()),
        C::Cabled { choice } => {
            w.settings(|s| s.when_cabled = choice);
            done("Saved.".into())
        }
        C::Fix { .. } => Ok(Reply::Plan(w.state.faults.clone())),
        C::FixFault { rule, device, approved } => {
            let found = w.state.faults.iter().find(|f| f.rule == rule && f.device == device).cloned();
            let Some(f) = found else { return Ok(Reply::Repair { finding: None, outcome: Outcome::NotApplicable, log: vec![] }) };
            if approved.is_empty() && f.steps.iter().any(|s| !s.manual() && s.asks_first()) && f.steps.len() > 2 {
                return Ok(Reply::Repair { finding: Some(f), outcome: Outcome::NeedsConsent, log: vec![] });
            }
            let left = w.state.faults.iter().filter(|x| **x != f).cloned().collect();
            w.event(Event::Faults(left));
            w.note("Repair", &f.title, false);
            Ok(Reply::Repair { finding: Some(f), outcome: Outcome::Fixed, log: vec![] })
        }
        C::Undo { id } => {
            if let Some(a) = w.actions.iter_mut().find(|a| a.id == id) {
                (a.undone, a.can_undo) = (true, false);
            }
            w.tell(&ServerMsg::Changed(Subject::Actions));
            done("Undone.".into())
        }
        C::NetTop { .. } => {
            w.looks += 1;
            Ok(if bare { Reply::Traffic { programs: vec![], adapters: vec![], alerts: vec![], detailed: false, measured: true } } else { traffic(w.looks, guard.traffic) })
        }
        C::NetHistory { .. } => Ok(Reply::History(if bare { vec![] } else { APPS.iter().map(|(a, _, b)| TrafficRow { app: (*a).into(), bytes: Bytes { sent: b * 700, received: b * 9_000 } }).collect() })),
        C::NetConnections => Ok(Reply::Connections(if bare { vec![] } else { connections(400) })),
        // The first program has its port open twice, as browsers do. Two equal rows once ended the window.
        C::NetOpenPorts => Ok(Reply::Connections(if bare { vec![] } else { connections(40).into_iter().chain(connections(1)).collect() })),
        C::NetAddresses => {
            let one = |adapter: &str, last: u8, link_mbps| AddressInfo { adapter: adapter.into(), kind: adapter.into(), up: true, mac: format!("02-00-5E-10-00-{last:02X}"), addresses: vec![format!("192.0.2.{last}/24"), format!("2001:db8::{last}/64")], gateways: vec!["192.0.2.1".into()], name_servers: vec!["192.0.2.1".into()], link_mbps };
            Ok(Reply::Addresses(if bare { vec![] } else { vec![one("Ethernet", 20, 1000), one("Wi-Fi", 21, 960)] }))
        }
        C::NetPing { .. } => Ok(Reply::Ping { address: "192.0.2.1".parse().unwrap(), micros: vec![Some(3_100), Some(2_900), None, Some(3_300)], summary: "3 of 4 answers, 3.1 ms on average.".into() }),
        C::NetRoute { .. } => Ok(Reply::Route((1..6).map(|n| Hop { number: n, address: (n != 3).then(|| format!("203.0.113.{n}").parse().unwrap()), micros: (n != 3).then_some(n * 4_000) }).collect())),
        C::NetLookup { name } => {
            let blocked_by = (name.starts_with("ads.") && guard.websites && !w.state.settings.allow_sites.contains(&name)).then(|| "the list of ads and trackers (HaGeZi, normal)".to_string());
            Ok(Reply::Lookup { name, addresses: vec!["203.0.113.7".parse().unwrap(), "2001:db8::7".parse().unwrap()], blocked_by, micros: 11_000 })
        }
        C::NetPort { host, port } => done(format!("Port {port} on {host} is open.")),
        C::NetDevices => Ok(Reply::Neighbours(vec![
            Neighbour { address: "192.0.2.1".parse().unwrap(), mac: "02-00-5E-10-00-01".into(), name: Some("Router".into()), new: false },
            Neighbour { address: "192.0.2.31".parse().unwrap(), mac: "02-00-5E-10-00-1F".into(), name: Some("Office Printer".into()), new: false },
            Neighbour { address: "192.0.2.44".parse().unwrap(), mac: "02-00-5E-10-00-2C".into(), name: None, new: true },
        ])),
        C::BlockList => {
            let names = [("metrics.shop.example", Topic::Ads, 40), ("pixel.social.example", Topic::Ads, 41), ("banner.news.example", Topic::Ads, 300), ("free-prize.example", Topic::Threats, 4_000), ("count.travel.example", Topic::Ads, 4_100), ("stats.game.example", Topic::Ads, 9_000), ("tag.radio.example", Topic::Ads, 9_100)];
            let all = names.map(|(site, topic, ago)| Refused { site: site.into(), topic, at: ld_win::system::now() - ago });
            let recent = all.into_iter().filter(|r| guard.lists.iter().any(|l| l.0 == r.topic) && !w.state.settings.allow_sites.contains(&r.site)).collect();
            Ok(Reply::Blocks { rules: w.rules.clone(), guard, recent })
        }
        C::Block { target, seconds } => {
            let (kind, target) = kind_of(&target);
            let id = w.rules.iter().map(|r| r.id).max().unwrap_or(0) + 1;
            w.rules.push(Rule { id, kind: kind.into(), target: target.clone(), expires_at: seconds.map(|s| ld_win::system::now() + s as i64) });
            w.tell(&ServerMsg::Changed(Subject::Blocking));
            w.note("Block", &target, true);
            done(format!("{target} is blocked."))
        }
        C::Unblock { target, .. } => {
            let (kind, target) = kind_of(&target);
            let ruled = w.rules.iter().any(|r| r.target == target);
            w.rules.retain(|r| r.target != target);
            let name = target.clone();
            w.settings(|s| match kind {
                "website" if !ruled => s.allow_sites.push(name),
                "program" if name == HTTP_PAGES => s.http_pages = false,
                _ => {}
            });
            w.tell(&ServerMsg::Changed(Subject::Blocking));
            done(format!("{target} is allowed again."))
        }
        C::BlockClear => {
            w.rules.clear();
            w.settings(ld_core::settings::Settings::block_nothing);
            w.tell(&ServerMsg::Changed(Subject::Blocking));
            done("Every rule is removed.".into())
        }
        C::HttpSite { site, allow } => {
            let name = site.clone();
            w.settings(|s| {
                s.http_sites.retain(|n| *n != name);
                s.http_sites.extend(allow.then_some(name));
            });
            w.tell(&ServerMsg::Changed(Subject::Blocking));
            done(if allow { format!("{site} opens without encryption now. Load the page again.") } else { format!("{site} no longer opens without encryption.") })
        }
        C::UpdateCheck => {
            let found = Newer { version: "0.9.0".into(), installs: true };
            w.event(Event::Update(Some(found)));
            done(concat!("LinkDeck 0.9.0 is available. You have ", env!("CARGO_PKG_VERSION"), ".").into())
        }
        C::GuardSet { traffic, websites } => {
            w.settings(|s| (s.traffic, s.websites) = (traffic, websites));
            w.tell(&ServerMsg::Changed(Subject::Blocking));
            done("Saved.".into())
        }
        C::JournalActions => Ok(Reply::Actions(if bare { vec![] } else { w.actions.clone() })),
        C::JournalDrivers => {
            let one = |version: &str, os: &str, hours, drops_per_hour| DriverRow { device: "Wi-Fi 6E adapter".into(), version: version.into(), os_build: os.into(), hours, drops_per_hour };
            Ok(Reply::Drivers(if bare { vec![] } else { vec![one("23.90.0.8", "26200", 212.0, 0.01), one("23.110.0.5", "26300", 64.0, 0.14)] }))
        }
        C::Report => Ok(Reply::Text("A made-up report.".into())),
        C::SettingsSet { key, value } => {
            let on = matches!(value.as_str(), "on" | "true");
            let list = || value.split(',').filter(|x| !x.is_empty()).map(str::to_string).collect::<Vec<_>>();
            w.settings(|s| match key.as_str() {
                "start_with_windows" => s.start_with_windows = on,
                "shortcut" => s.shortcut = on,
                "shortcut_key" => s.shortcut_key = value.chars().next().unwrap_or('K'),
                "notices" => s.notices = on,
                "welcomed" => s.welcomed = on,
                "bad_networks" => s.bad_networks = on,
                "http_pages" => s.http_pages = on,
                "adult_sites" => s.adult_sites = on,
                "gambling_sites" => s.gambling_sites = on,
                "social_sites" => s.social_sites = on,
                "safe_search" => s.safe_search = on,
                "update_check" => s.update_check = on,
                "ways_around" => s.ways_around = on,
                "allow_sites" => s.allow_sites = list(),
                "ads_list" => s.ads_list = match value.as_str() {
                    "light" => AdsLevel::Light,
                    "normal" => AdsLevel::Normal,
                    "strong" => AdsLevel::Strong,
                    _ => AdsLevel::Off,
                },
                "youtube" => s.youtube = match value.as_str() {
                    "moderate" => YouTube::Moderate,
                    "strict" => YouTube::Strict,
                    _ => YouTube::Open,
                },
                "hotspot_always_on" => s.hotspot_always_on = on,
                "hotspot_min_battery" => s.hotspot_min_battery = value.parse().unwrap_or(20),
                "name_server" => s.name_server.clone_from(&value),
                "favourites" => s.favourites = list(),
                "outputs" => s.outputs = list(),
                "microphones" => s.microphones = list(),
                "threat_list" => s.threat_list = match value.as_str() {
                    "mini" => ListSize::Mini,
                    "medium" => ListSize::Medium,
                    "full" => ListSize::Full,
                    _ => ListSize::Off,
                },
                _ => {}
            });
            if key == "http_pages" {
                w.rules.retain(|r| r.target != HTTP_PAGES);
                if on {
                    w.rules.push(Rule { id: 99, kind: "browsers".into(), target: HTTP_PAGES.into(), expires_at: None });
                }
            }
            w.tell(&ServerMsg::Changed(Subject::Blocking));
            done("Saved.".into())
        }
        C::AskLocation => {
            w.event(Event::Location { allowed: true });
            done("The network list is allowed.".into())
        }
        _ => done("Done (made up).".into()),
    }
}

fn serve(shared: &Shared, id: u64, mut pipe: Pipe) {
    let Ok(ClientMsg::Hello { .. }) = recv(&mut pipe) else { return };
    if send(&mut pipe, &ServerMsg::Welcome { major: MAJOR, minor: MINOR }).is_err() {
        return;
    }
    shared.lock().unwrap().clients.push(Client { id, pipe: pipe.clone(), listens: false });
    while let Ok(m) = recv::<ClientMsg>(&mut pipe) {
        let mut w = shared.lock().unwrap();
        match m {
            ClientMsg::Hello { .. } => break,
            ClientMsg::Subscribe | ClientMsg::Unsubscribe => {
                let listens = m == ClientMsg::Subscribe;
                println!("{}", if listens { "looks" } else { "looks away" });
                let snapshot = ServerMsg::Snapshot(Box::new(w.state.clone()));
                if let Some(c) = w.clients.iter_mut().find(|c| c.id == id) {
                    c.listens = listens;
                    if listens {
                        let _ = send(&mut c.pipe, &snapshot);
                    }
                }
            }
            ClientMsg::Request { id: request, command } => {
                println!("{command:?}");
                drop(w);
                let shared = shared.clone();
                std::thread::spawn(move || {
                    let result = answer(&shared, command).map(Box::new);
                    let mut w = shared.lock().unwrap();
                    if let Some(c) = w.clients.iter_mut().find(|c| c.id == id) {
                        let _ = send(&mut c.pipe, &ServerMsg::Reply { id: request, result });
                    }
                });
            }
        }
    }
    shared.lock().unwrap().clients.retain(|c| c.id != id);
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let beat = args.iter().find_map(|a| a.strip_prefix("beat=")?.parse::<u64>().ok()).filter(|b| *b > 0);
    let scene = args.iter().find(|a| !a.contains('=')).cloned().unwrap_or_else(|| "normal".into());
    let mut listener = Listener::bind(&agent_name(), Access::ThisLogon)?;
    let mut state = state(&scene);
    if args.iter().any(|a| a == "guard=on") {
        (state.settings.traffic, state.settings.websites, state.settings.threat_list) = (true, true, ListSize::Medium);
    }
    if args.iter().any(|a| a == "lists=on") {
        let s = &mut state.settings;
        (s.ads_list, s.adult_sites, s.safe_search, s.youtube, s.ways_around, s.http_pages) = (AdsLevel::Normal, true, true, YouTube::Moderate, false, true);
        s.allow_sites = vec!["shop.example".into()];
        (s.gambling_sites, s.http_sites) = (true, vec!["old-museum.example".into()]);
    }
    let http = state.settings.http_pages.then(|| Rule { id: 99, kind: "browsers".into(), target: HTTP_PAGES.into(), expires_at: None });
    let day = 86_400;
    let then = |ago: i64| ld_win::system::now() - ago;
    let row = |id, ago, action: &str, target: &str, ok, can_undo| ActionRow { id, at: then(ago), action: action.into(), target: Some(target.into()), ok, undone: false, can_undo };
    let shared: Shared = Arc::new(Mutex::new(World {
        scene,
        state,
        clients: vec![],
        rules: vec![Rule { id: 1, kind: "website".into(), target: "ads.example.net".into(), expires_at: None }, Rule { id: 2, kind: "program".into(), target: r"C:\Games\launcher.exe".into(), expires_at: Some(ld_win::system::now() + 3_600) }].into_iter().chain(http).collect(),
        actions: vec![row(3, 600, "Block", "ads.example.net", true, true), row(2, day, "Restart the adapter", "Wi-Fi 6E adapter", true, false), row(1, 2 * day, "Reconnect", "Pixel Buds", false, false)],
        saved: ["Lakeside", "Lakeside Guest", "Summer House", "Airport Lounge"].map(String::from).to_vec(),
        looks: 0,
    }));
    if let Some(beat) = beat {
        let shared = shared.clone();
        std::thread::spawn(move || {
            for level in (0..100).cycle() {
                std::thread::sleep(Duration::from_millis(1000 / beat.min(1000)));
                shared.lock().unwrap().change("bt:buds", |d| d.battery = Some(level));
            }
        });
    }
    println!("ready");
    for id in 1.. {
        if let Some(pipe) = listener.accept(None)? {
            let shared = shared.clone();
            std::thread::spawn(move || serve(&shared, id, pipe));
        }
    }
    Ok(())
}
