// SPDX-License-Identifier: GPL-3.0-only
//! What the window and the command line can ask for, and what comes back.

use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr};

use crate::blocklist::{Refused, Topic};
use crate::bluetooth::QualityChoice;
use crate::ethernet::{AddressSettings, WhenCabled};
use crate::model::{Device, DeviceId, Hotspot, Policy, RadioKind, State};
use crate::repair::Outcome;
use crate::rules::{Area, Finding, RuleId, StepKind};
use crate::traffic::{Alert, Bytes, ProgramRate};
use crate::wifi::Network;

/// A password that never appears in a log or a debug print, and is wiped when dropped.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Secret(String);

impl Secret {
    pub fn new(text: impl Into<String>) -> Self {
        Self(text.into())
    }
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Secret(…)")
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        // Safe Rust: overwrite through an owned buffer, and keep the optimiser from dropping the write.
        let mut bytes = std::mem::take(&mut self.0).into_bytes();
        bytes.fill(0);
        std::hint::black_box(&bytes);
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum BlockTarget {
    App(String),
    Address(String),
    Site(String),
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum Command {
    Status,
    /// Everything Windows knows about one device. It is read only for this question.
    Details { name: String },
    WifiList { refresh: bool },
    WifiSaved,
    WifiConnect { name: String },
    WifiJoin { name: String, password: Secret, auth: crate::wifi::Auth },
    /// Moves to one access point of a saved network, until the next reconnect.
    WifiPin { name: String, bssid: [u8; 6] },
    WifiDisconnect,
    WifiForget { name: String },
    WifiPriority { name: String, position: u32 },
    LowLatency { on: bool, seconds: Option<u64> },
    BtConnect { name: String },
    BtDisconnect { name: String },
    BtRemove { name: String },
    BtPolicy { name: String, policy: Policy },
    BtScan { seconds: u32 },
    BtPair { id: String, pin: Option<Secret> },
    Quality { name: String, choice: QualityChoice },
    AudioList,
    AudioDefault { id: String },
    UsbEject { name: String },
    CloseProgram { pid: u32 },
    HotspotSet { on: bool, always_on: bool },
    RadioSet { kind: RadioKind, on: bool },
    AdapterAddress { name: String, settings: AddressSettings },
    /// Keeps the tested address settings. Without it they return after 20 seconds.
    AdapterConfirm,
    AdapterRestore,
    /// Applies the settings saved for the network this adapter is on.
    AdapterProfile { name: String },
    Cabled { choice: WhenCabled },
    DeviceRestart { name: String },
    DriverRollBack { name: String },
    Fix { area: Option<Area>, dry_run: bool, approved: Vec<StepKind> },
    /// Repairs exactly this fault, whatever else is wrong at the same time.
    FixFault { rule: RuleId, device: Option<DeviceId>, approved: Vec<StepKind> },
    /// Takes back one entry of the action list.
    Undo { id: i64 },
    /// Without `wait` the answer comes at once, with the rates since the last question.
    NetTop { wait: bool },
    NetHistory { days: u32 },
    NetConnections,
    NetOpenPorts,
    NetAddresses,
    NetPing { host: String, count: u32 },
    NetRoute { host: String },
    NetLookup { name: String },
    NetPort { host: String, port: u16 },
    NetDevices,
    NetWake { mac: String },
    Block { target: BlockTarget, seconds: Option<u64> },
    /// For a website on a public list, this adds an exception. `seconds` limits it.
    Unblock { target: BlockTarget, seconds: Option<u64> },
    /// Takes the person's own rule back and never adds an exception. With `only_due`, only a rule whose time
    /// is up.
    BlockEnd { target: BlockTarget, only_due: bool },
    BlockList,
    /// Lets browsers open one website without encryption although such pages are blocked, or takes that back.
    HttpSite { site: String, allow: bool },
    BlockPause { seconds: u64 },
    BlockResume,
    BlockClear,
    BlockUpdateLists,
    GuardSet { traffic: bool, websites: bool },
    JournalDrivers,
    JournalActions,
    Report,
    /// Looks for a new version of LinkDeck.
    UpdateCheck,
    /// Installs the new version, or opens its page where LinkDeck cannot.
    UpdateGet,
    SettingsGet,
    SettingsSet { key: String, value: String },
    DeleteHistory,
    /// Shows the Windows prompt for location access, which gates the network list.
    AskLocation,
    OpenCast,
    ShowWindow,
    Quit,
}

impl Command {
    /// Commands for the same device run in order. Others run side by side.
    pub fn lane(&self) -> &'static str {
        match self {
            Self::WifiList { .. } | Self::WifiSaved | Self::WifiConnect { .. } | Self::WifiJoin { .. } | Self::WifiPin { .. } | Self::WifiDisconnect | Self::WifiForget { .. } | Self::WifiPriority { .. } | Self::LowLatency { .. } => "wifi",
            Self::BtConnect { .. } | Self::BtDisconnect { .. } | Self::BtRemove { .. } | Self::BtPair { .. } | Self::BtScan { .. } | Self::Quality { .. } => "bluetooth",
            Self::UsbEject { .. } => "usb",
            Self::HotspotSet { .. } => "hotspot",
            Self::AudioDefault { .. } => "audio",
            Self::RadioSet { .. } => "radio",
            Self::AdapterAddress { .. } | Self::AdapterConfirm | Self::AdapterRestore | Self::AdapterProfile { .. } => "adapter",
            Self::DeviceRestart { .. } | Self::DriverRollBack { .. } | Self::Fix { .. } | Self::FixFault { .. } => "repair",
            Self::Block { .. } | Self::Unblock { .. } | Self::BlockEnd { .. } | Self::HttpSite { .. } | Self::BlockPause { .. } | Self::BlockResume | Self::BlockClear | Self::GuardSet { .. } | Self::BlockUpdateLists => "block",
            Self::UpdateCheck | Self::UpdateGet => "update",
            // Settings of the services wait for their turn too, so one never undoes the other.
            Self::SettingsSet { key, .. } if matches!(key.as_str(), "traffic" | "websites" | "http_pages" | "http_sites" | "bad_networks" | "allow_sites") => "block",
            _ => "",
        }
    }

    pub fn deadline_seconds(&self) -> u64 {
        match self {
            Self::BtPair { .. } => 30,
            // Windows gives a headset ten seconds. The answer still has to travel back.
            Self::BtConnect { .. } | Self::WifiConnect { .. } | Self::WifiJoin { .. } | Self::WifiPin { .. } => 14,
            Self::BtScan { seconds } => u64::from(*seconds) + 5,
            Self::Fix { .. } | Self::FixFault { .. } | Self::BlockUpdateLists | Self::Report => 120,
            Self::NetRoute { .. } | Self::NetDevices | Self::UpdateCheck => 60,
            // A download on a slow line, and then Windows' own question.
            Self::UpdateGet => 900,
            // Two of these switch the guard, so the broker's own prompt may wait for a person. The third may
            // wait for a list from the internet.
            Self::SettingsSet { key, .. } if matches!(key.as_str(), "traffic" | "websites" | "bad_networks") => 150,
            // Some settings need the helper service, which has to start first, or ask for the address of a website.
            Self::SettingsSet { .. } | Self::HttpSite { .. } => 30,
            Self::NetPing { count, .. } => u64::from(*count) * 2 + 5,
            // The broker's own prompt waits for a person.
            Self::AdapterAddress { .. } | Self::AdapterProfile { .. } | Self::AskLocation | Self::DeviceRestart { .. } | Self::DriverRollBack { .. } | Self::Block { .. } | Self::Unblock { .. } | Self::BlockClear | Self::GuardSet { .. } => 150,
            _ => 10,
        }
    }
}

/// One group of details, for example “Driver”, with a name and a value on each line.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Facts {
    pub about: String,
    pub facts: Vec<(String, String)>,
}

impl Facts {
    pub fn new(about: &str) -> Self {
        Self { about: about.into(), facts: vec![] }
    }

    /// An empty value says nothing, so it is left out.
    pub fn add(&mut self, name: &str, value: impl Into<String>) {
        let value = value.into();
        if !value.trim().is_empty() {
            self.facts.push((name.into(), value));
        }
    }

    pub fn maybe(&mut self, name: &str, value: Option<String>) {
        if let Some(v) = value {
            self.add(name, v);
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AudioDevice {
    pub id: String,
    pub name: String,
    pub output: bool,
    pub default: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NearbyDevice {
    pub id: String,
    pub name: String,
    pub le: bool,
    pub rssi: Option<i32>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Connection {
    pub protocol: String,
    pub local: String,
    pub remote: String,
    pub state: String,
    pub pid: u32,
    pub program: String,
    /// The website behind the address, known only while website blocking answers the lookups.
    pub site: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddressInfo {
    pub adapter: String,
    pub kind: String,
    pub up: bool,
    pub mac: String,
    pub addresses: Vec<String>,
    pub gateways: Vec<String>,
    pub name_servers: Vec<String>,
    pub link_mbps: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hop {
    pub number: u32,
    pub address: Option<IpAddr>,
    pub micros: Option<u32>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Neighbour {
    pub address: Ipv4Addr,
    pub mac: String,
    pub name: Option<String>,
    pub new: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rule {
    pub id: i64,
    pub kind: String,
    pub target: String,
    pub expires_at: Option<i64>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DriverRow {
    pub device: String,
    pub version: String,
    pub os_build: String,
    pub hours: f64,
    pub drops_per_hour: f64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionRow {
    pub id: i64,
    pub at: i64,
    pub action: String,
    pub target: Option<String>,
    pub ok: bool,
    pub undone: bool,
    /// `Undo` can still take it back.
    pub can_undo: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficRow {
    pub app: String,
    pub bytes: Bytes,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuardStatus {
    pub installed: bool,
    pub running: bool,
    pub traffic: bool,
    pub websites: bool,
    pub names_loaded: u64,
    /// The public lists in use, and how many names each one has.
    pub lists: Vec<(Topic, u64)>,
    /// A list that is switched on could not be fetched yet. The guard tries again by itself.
    pub lists_late: bool,
    pub paused_until: Option<i64>,
    /// Why website blocking steps aside right now, such as a VPN.
    pub aside: Option<String>,
    /// Why nothing is refused although website blocking is on. That is a fault.
    pub broken: Option<String>,
    /// The guard hears about each page without encryption that Windows stops.
    pub explains: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum Reply {
    Done(String),
    State(Box<State>),
    Details(Vec<Facts>),
    Devices(Vec<Device>),
    Networks(Vec<Network>),
    Names(Vec<String>),
    Audio(Vec<AudioDevice>),
    Nearby(Vec<NearbyDevice>),
    Hotspot(Hotspot),
    /// The eject was refused. `pid` and `program` name what holds the drive.
    EjectBlocked { device: DeviceId, program: Option<String>, pid: Option<u32>, message: String },
    Plan(Vec<Finding>),
    Repair { finding: Option<Finding>, outcome: Outcome, log: Vec<String> },
    /// `detailed` means bytes per program, from the guard. Without `measured` every rate is still 0,
    /// because this was the first look.
    Traffic { programs: Vec<ProgramRate>, adapters: Vec<(String, Bytes)>, alerts: Vec<Alert>, detailed: bool, measured: bool },
    History(Vec<TrafficRow>),
    Connections(Vec<Connection>),
    Addresses(Vec<AddressInfo>),
    Ping { address: IpAddr, micros: Vec<Option<u32>>, summary: String },
    Route(Vec<Hop>),
    Lookup { name: String, addresses: Vec<IpAddr>, blocked_by: Option<String>, micros: u32 },
    Neighbours(Vec<Neighbour>),
    /// `recent` holds what the public lists refused lately, the newest first. Adult and gambling sites are never
    /// in it.
    Blocks { rules: Vec<Rule>, guard: GuardStatus, recent: Vec<Refused> },
    Drivers(Vec<DriverRow>),
    Actions(Vec<ActionRow>),
    Text(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passwords_never_print() {
        let c = Command::WifiJoin { name: "Home".into(), password: Secret::new("hunter22"), auth: crate::wifi::Auth::Wpa2 };
        assert!(!format!("{c:?}").contains("hunter22"));
    }

    #[test]
    fn same_device_commands_share_a_lane() {
        assert_eq!(Command::BtConnect { name: "a".into() }.lane(), Command::BtDisconnect { name: "a".into() }.lane());
        assert_ne!(Command::BtConnect { name: "a".into() }.lane(), Command::WifiDisconnect.lane());
        assert_eq!(Command::Status.lane(), "");
    }
}
