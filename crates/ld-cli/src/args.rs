// SPDX-License-Identifier: GPL-3.0-only
//! Turns words into a command. Every mistake gets a sentence that says what was expected.

use ld_core::blocklist::Range;
use ld_core::bluetooth::QualityChoice;
use ld_core::command::{BlockTarget, Command};
use ld_core::ethernet::{AddressSettings, FixedAddress, WhenCabled};
use ld_core::model::{Policy, RadioKind};
use ld_core::rules::Area;
use ld_core::text::parse_duration;
use ld_core::wifi::Auth;
use std::net::IpAddr;

#[derive(Debug, PartialEq)]
pub enum What {
    Help,
    Version,
    Ask(Command),
    /// Joining needs a password, which is asked for and never taken from the command line.
    Join { name: String, auth: Auth },
    Pair { id: String },
    /// What the guard does already stays on, so this needs to know it first.
    GuardOn { traffic: bool, websites: bool },
    Fix { area: Option<Area>, dry_run: bool, yes: bool },
    Report { out: Option<String> },
    /// Shows only one kind of device from the status.
    Devices(ld_core::DeviceKind),
}

#[derive(Debug, PartialEq)]
pub struct Call {
    pub what: What,
    pub json: bool,
}

pub const HELP: &str = "\
LinkDeck: Wi-Fi, Ethernet, Bluetooth and USB from one place.

ld status                                 everything at a glance
ld info NAME                              every detail of one device, also “wifi” or “bluetooth”
ld wifi list | saved                      networks nearby, networks this PC knows
ld wifi connect NAME | disconnect         use or leave a saved network
ld wifi join NAME [--wpa2|--open]         a new network; asks for the password
ld wifi pin NAME AA:BB:CC:DD:EE:FF        move to one access point
ld wifi forget NAME | priority NAME N     N is 1 for the first choice
ld wifi latency on|off [--for 2h]         stop background scans while you play or call
ld bt list | scan | pair ID | remove NAME
ld bt connect NAME | disconnect NAME      done only when the radio confirms it
ld bt policy NAME always|ask|never        who may connect without being asked
ld bt quality NAME other-mic|music|calls  what to do when a call muffles the sound
ld sound list | use NAME                  speakers and microphones
ld usb list | eject NAME-OR-LETTER | close PID
ld hotspot status | on [--always] | off
ld radio wifi|bluetooth on|off
ld address show | set ADAPTER IP/PREFIX [--gateway IP] [--dns IP,IP] | auto ADAPTER [--dns IP,IP]
ld address keep | restore | profile ADAPTER
ld cable step-back|stay-on|switch-off     what Wi-Fi does while a cable is in
ld device restart NAME | rollback NAME
ld fix [wifi|ethernet|bluetooth|internet] [--dry-run] [--yes]
ld net top | history [--days 30] | connections | ports | devices
ld net ping HOST [--count 4] | route HOST | lookup NAME | port HOST PORT | wake MAC
ld block app PATH | address IP | site NAME [--for 1h]
ld block list | pause 10m | resume | clear | update
ld allow app PATH | address IP | site NAME [--for 10m]
ld allow http SITE                        opens without encryption although such pages are blocked
ld block http SITE                        takes that back
ld guard status | on [--traffic] [--websites] | off
ld journal drivers | actions | delete
ld undo NUMBER                            takes back one entry of the action list
ld report [--out FILE]                    a bug report with names removed
ld update [install]                       look for a new version, and install it
ld settings [set KEY VALUE]
ld location                               ask Windows for the network list
ld show | cast | quit | version

Add --json to any command for output that scripts can read.
Exit codes: 0 done, 1 failed, 2 wrong usage, 3 permission needed, 4 timed out.";

/// Words and options, taken out one by one so that leftovers can be reported.
struct Words {
    words: std::collections::VecDeque<String>,
    options: Vec<(String, Option<String>)>,
}

/// Options that are followed by a value.
const WITH_VALUE: [&str; 6] = ["for", "count", "days", "out", "gateway", "dns"];

impl Words {
    fn read(args: &[String]) -> Result<Self, String> {
        let mut out = Self { words: Default::default(), options: vec![] };
        let mut i = args.iter();
        while let Some(a) = i.next() {
            let Some(o) = a.strip_prefix("--") else {
                out.words.push_back(a.clone());
                continue;
            };
            // After a lone `--`, everything is a name, even if it starts with dashes.
            if o.is_empty() {
                out.words.extend(i.cloned());
                break;
            }
            let (name, value) = o.split_once('=').map_or((o, None), |(n, v)| (n, Some(v.to_string())));
            let value = if value.is_none() && WITH_VALUE.contains(&name) { Some(i.next().cloned().ok_or(format!("--{name} needs a value."))?) } else { value };
            out.options.push((name.into(), value));
        }
        Ok(out)
    }

    fn next(&mut self, what: &str) -> Result<String, String> {
        self.words.pop_front().ok_or_else(|| format!("{what} is missing."))
    }

    fn flag(&mut self, name: &str) -> bool {
        let n = self.options.len();
        self.options.retain(|o| o.0 != name);
        n != self.options.len()
    }

    fn value(&mut self, name: &str) -> Option<String> {
        let i = self.options.iter().position(|o| o.0 == name)?;
        self.options.remove(i).1
    }

    fn time(&mut self) -> Result<Option<u64>, String> {
        self.value("for").map(|t| parse_duration(&t).ok_or(format!("“{t}” is not a time. Use 10m, 2h or 45s."))).transpose()
    }

    fn number(&mut self, name: &str, default: u32) -> Result<u32, String> {
        self.value(name).map_or(Ok(default), |v| v.parse().map_err(|_| format!("--{name} needs a number, not “{v}”.")))
    }

    fn done(&self) -> Result<(), String> {
        match (self.words.front(), self.options.first()) {
            (Some(w), _) => Err(format!("“{w}” is one word too many. Put names with spaces in quotes.")),
            (_, Some(o)) => Err(format!("--{} does not fit this command.", o.0)),
            _ => Ok(()),
        }
    }
}

fn on_off(w: &str) -> Result<bool, String> {
    match w {
        "on" => Ok(true),
        "off" => Ok(false),
        _ => Err(format!("Use on or off, not “{w}”.")),
    }
}

fn unknown(group: &str, w: &str) -> String {
    format!("“ld {group} {w}” does not exist. Run “ld help” to see every command.")
}

pub fn parse(args: &[String]) -> Result<Call, String> {
    let mut w = Words::read(args)?;
    let json = w.flag("json");
    if w.flag("help") {
        return Ok(Call { what: What::Help, json });
    }
    if w.flag("version") {
        return Ok(Call { what: What::Version, json });
    }
    let what = match w.words.pop_front().as_deref() {
        None => What::Help,
        Some(first) => read(first, &mut w)?,
    };
    if what != What::Help {
        w.done()?;
    }
    Ok(Call { what, json })
}

fn read(first: &str, w: &mut Words) -> Result<What, String> {
    use Command as C;
    Ok(match first {
        "help" => What::Help,
        "version" => What::Version,
        "status" => What::Ask(C::Status),
        "info" => What::Ask(C::Details { name: w.next("The name of a device")? }),
        "show" => What::Ask(C::ShowWindow),
        "cast" => What::Ask(C::OpenCast),
        "quit" => What::Ask(C::Quit),
        "location" => What::Ask(C::AskLocation),
        "wifi" => wifi(w)?,
        "bt" | "bluetooth" => bluetooth(w)?,
        "sound" | "audio" => match w.next("list or use")?.as_str() {
            "list" => What::Ask(C::AudioList),
            "use" => What::Ask(C::AudioDefault { id: w.next("The name of a sound device")? }),
            x => return Err(unknown("sound", x)),
        },
        "usb" => match w.next("list, eject or close")?.as_str() {
            "list" => What::Devices(ld_core::DeviceKind::Usb),
            "eject" => What::Ask(C::UsbEject { name: w.next("The name or letter of a drive")? }),
            "close" => What::Ask(C::CloseProgram { pid: w.next("The process number")?.parse().map_err(|_| "The process number is a whole number, as shown after a blocked eject.")? }),
            x => return Err(unknown("usb", x)),
        },
        "hotspot" => match w.next("on, off or status")?.as_str() {
            "on" => What::Ask(C::HotspotSet { on: true, always_on: w.flag("always") }),
            "off" => What::Ask(C::HotspotSet { on: false, always_on: false }),
            "status" => What::Ask(C::Status),
            x => return Err(unknown("hotspot", x)),
        },
        "radio" => {
            let kind = match w.next("wifi or bluetooth")?.as_str() {
                "wifi" => RadioKind::Wifi,
                "bluetooth" | "bt" => RadioKind::Bluetooth,
                "mobile" => RadioKind::Mobile,
                x => return Err(unknown("radio", x)),
            };
            What::Ask(C::RadioSet { kind, on: on_off(&w.next("on or off")?)? })
        }
        "address" => address(w)?,
        "cable" => What::Ask(C::Cabled {
            choice: match w.next("step-back, stay-on or switch-off")?.as_str() {
                "step-back" => WhenCabled::StepBack,
                "stay-on" => WhenCabled::StayOn,
                "switch-off" => WhenCabled::SwitchOff,
                x => return Err(unknown("cable", x)),
            },
        }),
        "device" => match w.next("restart or rollback")?.as_str() {
            "restart" => What::Ask(C::DeviceRestart { name: w.next("The name of a device")? }),
            "rollback" => What::Ask(C::DriverRollBack { name: w.next("The name of a device")? }),
            x => return Err(unknown("device", x)),
        },
        "fix" => {
            let area = match w.words.pop_front().as_deref() {
                None => None,
                Some("wifi") => Some(Area::Wifi),
                Some("ethernet" | "cable") => Some(Area::Ethernet),
                Some("bluetooth" | "bt") => Some(Area::Bluetooth),
                Some("internet") => Some(Area::Internet),
                Some(x) => return Err(unknown("fix", x)),
            };
            What::Fix { area, dry_run: w.flag("dry-run"), yes: w.flag("yes") }
        }
        "net" => net(w)?,
        "block" => block(w)?,
        "allow" => {
            let kind = w.next("app, address, site or http")?;
            if kind == "http" {
                What::Ask(C::HttpSite { site: w.next("A website name")?, allow: true })
            } else {
                let target = target(&kind, w)?.ok_or_else(|| unknown("allow", &kind))?;
                What::Ask(C::Unblock { target, seconds: w.time()? })
            }
        }
        "guard" => match w.next("status, on or off")?.as_str() {
            "status" => What::Ask(C::BlockList),
            "off" => What::Ask(C::GuardSet { traffic: false, websites: false }),
            "on" => {
                let (traffic, websites) = (w.flag("traffic"), w.flag("websites"));
                // Without a choice, only the part that changes nothing on the PC starts.
                What::GuardOn { traffic: traffic || !websites, websites }
            }
            x => return Err(unknown("guard", x)),
        },
        "journal" => match w.next("drivers, actions or delete")?.as_str() {
            "drivers" => What::Ask(C::JournalDrivers),
            "actions" => What::Ask(C::JournalActions),
            "delete" => What::Ask(C::DeleteHistory),
            x => return Err(unknown("journal", x)),
        },
        "undo" => What::Ask(C::Undo { id: w.next("The number of an action")?.parse().map_err(|_| "Use the number that “ld journal actions” shows.")? }),
        "report" => What::Report { out: w.value("out") },
        "update" => match w.words.pop_front().as_deref() {
            None | Some("check") => What::Ask(C::UpdateCheck),
            Some("install") => What::Ask(C::UpdateGet),
            Some(x) => return Err(unknown("update", x)),
        },
        "settings" => match w.words.pop_front().as_deref() {
            None | Some("list") => What::Ask(C::SettingsGet),
            Some("set") => What::Ask(C::SettingsSet { key: w.next("The name of a setting")?, value: w.next("The new value")? }),
            Some(x) => return Err(unknown("settings", x)),
        },
        x => return Err(format!("“{x}” is not a LinkDeck command. Run “ld help” to see them all.")),
    })
}

fn wifi(w: &mut Words) -> Result<What, String> {
    use Command as C;
    const NAME: &str = "The name of a network";
    Ok(What::Ask(match w.next("What to do with Wi-Fi")?.as_str() {
        "list" => C::WifiList { refresh: !w.flag("cached") },
        "saved" => C::WifiSaved,
        "connect" => {
            w.flag("wait");
            C::WifiConnect { name: w.next(NAME)? }
        }
        "join" => {
            let auth = match (w.flag("open"), w.flag("wpa2")) {
                (true, _) => Auth::Open,
                (_, true) => Auth::Wpa2,
                _ => Auth::Wpa3,
            };
            return Ok(What::Join { name: w.next(NAME)?, auth });
        }
        "pin" => {
            let name = w.next(NAME)?;
            let mac = w.next("The address of an access point")?;
            let n = ld_core::bluetooth::parse_address(&mac).ok_or(format!("“{mac}” is not an access point address such as AA:BB:CC:DD:EE:FF."))?;
            let b = n.to_be_bytes();
            C::WifiPin { name, bssid: [b[2], b[3], b[4], b[5], b[6], b[7]] }
        }
        "disconnect" => C::WifiDisconnect,
        "forget" => C::WifiForget { name: w.next(NAME)? },
        "priority" => {
            let (name, n) = (w.next(NAME)?, w.next("The position")?);
            let position: u32 = n.parse().ok().filter(|n| *n > 0).ok_or("The position is 1 for the first choice, 2 for the second and so on.")?;
            C::WifiPriority { name, position: position - 1 }
        }
        "latency" => C::LowLatency { on: on_off(&w.next("on or off")?)?, seconds: w.time()? },
        x => return Err(unknown("wifi", x)),
    }))
}

fn bluetooth(w: &mut Words) -> Result<What, String> {
    use Command as C;
    const NAME: &str = "The name of a device";
    Ok(What::Ask(match w.next("What to do with Bluetooth")?.as_str() {
        "list" => return Ok(What::Devices(ld_core::DeviceKind::Bluetooth)),
        "scan" => C::BtScan { seconds: w.time()?.unwrap_or(10).min(60) as u32 },
        "pair" => return Ok(What::Pair { id: w.next("The ID that “ld bt scan” shows")? }),
        "remove" => C::BtRemove { name: w.next(NAME)? },
        "connect" => {
            // Always the case: the answer comes when the radio has confirmed the link.
            w.flag("wait");
            C::BtConnect { name: w.next(NAME)? }
        }
        "disconnect" => C::BtDisconnect { name: w.next(NAME)? },
        "policy" => {
            let name = w.next(NAME)?;
            let policy = match w.next("always, ask or never")?.as_str() {
                "always" => Policy::Always,
                "ask" => Policy::Ask,
                "never" => Policy::Never,
                x => return Err(format!("Use always, ask or never, not “{x}”.")),
            };
            C::BtPolicy { name, policy }
        }
        "quality" => {
            let name = w.next(NAME)?;
            let choice = match w.next("other-mic, music or calls")?.as_str() {
                "other-mic" => QualityChoice::OtherMicrophone,
                "music" => QualityChoice::MusicOnly,
                "calls" => QualityChoice::KeepCallMode,
                x => return Err(format!("Use other-mic, music or calls, not “{x}”.")),
            };
            C::Quality { name, choice }
        }
        x => return Err(unknown("bt", x)),
    }))
}

fn address(w: &mut Words) -> Result<What, String> {
    use Command as C;
    const NAME: &str = "The name of an adapter";
    let ip = |t: &str| t.trim().parse::<IpAddr>().map_err(|_| format!("“{t}” is not an address such as 192.168.1.1."));
    let servers = |w: &mut Words| w.value("dns").map_or(Ok(vec![]), |v| v.split(',').map(ip).collect::<Result<Vec<_>, _>>());
    Ok(What::Ask(match w.next("show, set, auto, keep, restore or profile")?.as_str() {
        "show" => C::NetAddresses,
        "keep" => C::AdapterConfirm,
        "restore" => C::AdapterRestore,
        "profile" => C::AdapterProfile { name: w.next(NAME)? },
        "auto" => C::AdapterAddress { name: w.next(NAME)?, settings: AddressSettings { fixed: None, name_servers: servers(w)? } },
        "set" => {
            let name = w.next(NAME)?;
            let text = w.next("An address such as 192.168.1.20/24")?;
            let bad = || format!("“{text}” is not an address with its prefix, such as 192.168.1.20/24.");
            let (a, p) = text.split_once('/').ok_or_else(bad)?;
            let gateway = w.value("gateway").map(|g| g.parse().map_err(|_| format!("“{g}” is not a router address such as 192.168.1.1."))).transpose()?;
            let fixed = FixedAddress { address: a.parse().map_err(|_| bad())?, prefix: p.parse().map_err(|_| bad())?, gateway };
            C::AdapterAddress { name, settings: AddressSettings { fixed: Some(fixed), name_servers: servers(w)? } }
        }
        x => return Err(unknown("address", x)),
    }))
}

fn net(w: &mut Words) -> Result<What, String> {
    use Command as C;
    const HOST: &str = "A name or an address";
    Ok(What::Ask(match w.next("What to look at")?.as_str() {
        "top" => C::NetTop { wait: true },
        "history" => C::NetHistory { days: w.number("days", 30)? },
        "connections" => C::NetConnections,
        "ports" => C::NetOpenPorts,
        "addresses" => C::NetAddresses,
        "devices" => C::NetDevices,
        "ping" => C::NetPing { host: w.next(HOST)?, count: w.number("count", 4)?.clamp(1, 600) },
        "route" => C::NetRoute { host: w.next(HOST)? },
        "lookup" => C::NetLookup { name: w.next("A website name")? },
        "port" => {
            let (host, port) = (w.next(HOST)?, w.next("A port number")?);
            C::NetPort { host, port: port.parse().ok().filter(|p| *p > 0).ok_or(format!("“{port}” is not a port. Ports go from 1 to 65535."))? }
        }
        "wake" => C::NetWake { mac: w.next("The hardware address of a device")? },
        x => return Err(unknown("net", x)),
    }))
}

fn target(kind: &str, w: &mut Words) -> Result<Option<BlockTarget>, String> {
    Ok(Some(match kind {
        "app" => BlockTarget::App(w.next("The path of a program")?),
        "address" => {
            let a = w.next("An address")?;
            if a.parse::<IpAddr>().is_err() && a.parse::<Range>().is_err() && !a.contains("DROP") {
                return Err(format!("“{a}” is not an address. Use 203.0.113.7 or a range such as 203.0.113.0/24."));
            }
            BlockTarget::Address(a)
        }
        "site" => BlockTarget::Site(w.next("A website name")?),
        _ => return Ok(None),
    }))
}

fn block(w: &mut Words) -> Result<What, String> {
    use Command as C;
    let kind = w.next("What to block")?;
    if let Some(target) = target(&kind, w)? {
        return Ok(What::Ask(C::Block { target, seconds: w.time()? }));
    }
    Ok(What::Ask(match kind.as_str() {
        "list" => C::BlockList,
        "resume" => C::BlockResume,
        "clear" => C::BlockClear,
        "update" => C::BlockUpdateLists,
        "http" => C::HttpSite { site: w.next("A website name")?, allow: false },
        "pause" => {
            let t = w.words.pop_front().unwrap_or("10m".into());
            C::BlockPause { seconds: parse_duration(&t).ok_or(format!("“{t}” is not a time. Use 10m or 2h."))? }
        }
        x => return Err(unknown("block", x)),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn call(line: &[&str]) -> Result<What, String> {
        parse(&line.iter().map(ToString::to_string).collect::<Vec<_>>()).map(|c| c.what)
    }

    fn ask(line: &[&str]) -> Command {
        match call(line) {
            Ok(What::Ask(c)) => c,
            x => panic!("{line:?} gave {x:?}"),
        }
    }

    /// The examples in the design document, word for word.
    #[test]
    fn every_documented_example_works() {
        let s = String::from;
        assert_eq!(ask(&["status"]), Command::Status);
        assert_eq!(ask(&["info", "Backup SSD"]), Command::Details { name: "Backup SSD".into() });
        assert!(parse(&["wifi", "list", "--json"].map(s)).unwrap().json);
        assert_eq!(ask(&["wifi", "connect", "Home"]), Command::WifiConnect { name: "Home".into() });
        assert_eq!(ask(&["wifi", "latency", "on", "--for", "2h"]), Command::LowLatency { on: true, seconds: Some(7200) });
        assert_eq!(ask(&["bt", "connect", "Buds", "--wait"]), Command::BtConnect { name: "Buds".into() });
        assert_eq!(ask(&["usb", "eject", "Backup SSD"]), Command::UsbEject { name: "Backup SSD".into() });
        assert_eq!(call(&["fix", "wifi", "--dry-run"]), Ok(What::Fix { area: Some(Area::Wifi), dry_run: true, yes: false }));
        assert_eq!(ask(&["net", "top"]), Command::NetTop { wait: true });
        assert_eq!(ask(&["net", "port", "nas", "445"]), Command::NetPort { host: "nas".into(), port: 445 });
        assert_eq!(ask(&["block", "app", r"C:\Tools\x.exe"]), Command::Block { target: BlockTarget::App(r"C:\Tools\x.exe".into()), seconds: None });
        assert_eq!(ask(&["block", "site", "bad.example"]), Command::Block { target: BlockTarget::Site("bad.example".into()), seconds: None });
        assert_eq!(ask(&["block", "pause", "10m"]), Command::BlockPause { seconds: 600 });
        assert_eq!(ask(&["block", "clear"]), Command::BlockClear);
        assert_eq!(ask(&["allow", "http", "old.example"]), Command::HttpSite { site: "old.example".into(), allow: true });
        assert_eq!(ask(&["block", "http", "old.example"]), Command::HttpSite { site: "old.example".into(), allow: false });
        assert_eq!(ask(&["journal", "drivers"]), Command::JournalDrivers);
        assert_eq!(ask(&["undo", "12"]), Command::Undo { id: 12 });
        assert!(call(&["undo", "x"]).is_err());
        assert_eq!(call(&["report", "--out", "report.txt"]), Ok(What::Report { out: Some("report.txt".into()) }));
    }

    #[test]
    fn mistakes_get_a_sentence_and_never_a_guess() {
        for line in [
            &["wifi"][..],
            &["wifi", "conect", "Home"],
            &["wifi", "connect"],
            &["wifi", "connect", "My", "Home"],
            &["wifi", "latency", "on", "--for", "soon"],
            &["wifi", "latency", "maybe"],
            &["wifi", "priority", "Home", "0"],
            &["wifi", "pin", "Home", "nope"],
            &["status", "--fast"],
            &["net", "port", "nas", "70000"],
            &["net", "ping", "nas", "--count"],
            &["net", "ping", "nas", "--count", "many"],
            &["block", "address", "banana"],
            &["address", "set", "Ethernet", "192.168.1.20"],
            &["usb", "close", "x"],
            &["frobnicate"],
        ] {
            let e = call(line).unwrap_err();
            assert!(e.ends_with('.') && e.len() > 15, "{line:?}: {e}");
        }
    }

    #[test]
    fn options_and_names_mix() {
        let settings = AddressSettings {
            fixed: Some(FixedAddress { address: [192, 168, 1, 20].into(), prefix: 24, gateway: Some([192, 168, 1, 1].into()) }),
            name_servers: vec!["1.1.1.1".parse().unwrap(), "9.9.9.9".parse().unwrap()],
        };
        assert_eq!(ask(&["address", "set", "--dns=1.1.1.1,9.9.9.9", "Ethernet", "192.168.1.20/24", "--gateway", "192.168.1.1"]), Command::AdapterAddress { name: "Ethernet".into(), settings });
        assert_eq!(ask(&["wifi", "connect", "--", "--odd name"]), Command::WifiConnect { name: "--odd name".into() });
        assert_eq!(ask(&["wifi", "pin", "Home", "AA:BB:CC:DD:EE:01"]), Command::WifiPin { name: "Home".into(), bssid: [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 1] });
        assert_eq!(call(&["guard", "on"]), Ok(What::GuardOn { traffic: true, websites: false }));
        assert_eq!(call(&["guard", "on", "--websites"]), Ok(What::GuardOn { traffic: false, websites: true }));
        assert_eq!(ask(&["guard", "off"]), Command::GuardSet { traffic: false, websites: false });
        assert_eq!((ask(&["update"]), ask(&["update", "install"])), (Command::UpdateCheck, Command::UpdateGet));
        assert!(call(&["update", "everything"]).is_err());
        assert_eq!(call(&[]), Ok(What::Help));
    }
}
