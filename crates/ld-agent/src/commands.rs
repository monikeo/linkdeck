// SPDX-License-Identifier: GPL-3.0-only
//! Runs one command on a pool thread. It may take its time: the state thread keeps the deadline.

use crate::engine::{Msg, Topic};
use crate::shared::Shared;
use crate::{bluetooth, details, network, other, repair, services, undo, update, wifi};
use ld_core::command::{BlockTarget, Command, Reply};
use ld_core::ethernet::WhenCabled;
use ld_core::model::{Event, State, Subject};
use ld_core::repair::Outcome;
use ld_core::rules::StepKind;
use ld_core::{Code, LdError, Result};
use ld_ipc::broker::{Action, AdapterChange};
use ld_store::SettingsFile;
use ld_win::net::AdapterKind;
use ld_win::system::now;
use ld_win::{audio, bt, features, net};
use std::sync::Arc;
use std::time::Duration;

/// Changes that belong in the action list, with what they were about.
fn on_record(c: &Command, state: &State) -> Option<(&'static str, Option<String>)> {
    use Command as C;
    let on = |on: bool, yes, no| if on { yes } else { no };
    Some(match c {
        C::WifiConnect { name } | C::WifiPin { name, .. } => ("Connect to Wi-Fi", Some(name.clone())),
        C::WifiJoin { name, .. } => ("Join a Wi-Fi network", Some(name.clone())),
        C::WifiDisconnect => ("Disconnect Wi-Fi", None),
        C::WifiForget { name } => ("Forget a network", Some(name.clone())),
        C::WifiPriority { name, .. } => ("Reorder networks", Some(name.clone())),
        C::LowLatency { on: o, .. } => (on(*o, "Low-latency mode on", "Low-latency mode off"), None),
        C::BtConnect { name } => ("Connect a device", Some(name.clone())),
        C::BtDisconnect { name } => ("Disconnect a device", Some(name.clone())),
        C::BtRemove { name } => ("Remove a device", Some(name.clone())),
        C::BtPolicy { name, .. } => ("Change who may connect", Some(name.clone())),
        C::BtPair { .. } => ("Pair a device", None),
        C::Quality { name, .. } => ("Choose headset quality", Some(name.clone())),
        C::AudioDefault { .. } => ("Switch the sound device", None),
        C::UsbEject { name } => ("Eject a drive", Some(name.clone())),
        C::CloseProgram { .. } => ("Close a program", None),
        C::HotspotSet { on: o, .. } => (on(*o, "Hotspot on", "Hotspot off"), None),
        C::RadioSet { kind, on: o } => (on(*o, "Radio on", "Radio off"), Some(kind.label().into())),
        C::AdapterAddress { name, .. } | C::AdapterProfile { name } => ("Change an address", Some(name.clone())),
        C::AdapterRestore => ("Put the address back", None),
        C::DeviceRestart { name } => ("Restart a device", Some(name.clone())),
        C::DriverRollBack { name } => ("Return to the previous driver", Some(name.clone())),
        // The fault itself is known only afterwards.
        C::Fix { dry_run: false, .. } | C::FixFault { .. } => ("Repair", None),
        C::Block { target, .. } => ("Block", Some(target_text(target))),
        C::Unblock { target, .. } | C::BlockEnd { target, .. } => ("Allow", Some(target_text(target))),
        C::HttpSite { site, allow } => (on(*allow, "Allow without encryption", "No longer allow without encryption"), Some(site.clone())),
        C::BlockPause { .. } => ("Pause blocking", None),
        C::BlockResume => ("Resume blocking", None),
        C::BlockClear => ("Remove every rule", None),
        C::GuardSet { .. } => ("Switch the guard", None),
        C::DeleteHistory => ("Delete history", None),
        C::UpdateGet => ("Update LinkDeck", state.update.as_ref().map(|n| n.version.clone())),
        _ => return None,
    })
}

fn target_text(t: &BlockTarget) -> String {
    let (BlockTarget::App(x) | BlockTarget::Address(x) | BlockTarget::Site(x)) = t;
    x.clone()
}

/// The lists outside the state that this command can change.
fn touches(c: &Command) -> &'static [Subject] {
    use Command as C;
    match c {
        C::WifiJoin { .. } | C::WifiForget { .. } | C::WifiPriority { .. } | C::AskLocation => &[Subject::Networks],
        C::AudioDefault { .. } => &[Subject::Sound],
        C::DeleteHistory => &[Subject::Actions, Subject::Drivers, Subject::Traffic],
        C::SettingsSet { .. } => &[Subject::Blocking],
        c if c.lane() == "block" => &[Subject::Blocking],
        _ => &[],
    }
}

/// Runs a command and writes it down. `undoes` is the entry of the action list that it takes back.
pub fn run(s: &Arc<Shared>, state: &State, command: Command, undoes: Option<i64>) -> Result<Reply> {
    let record = on_record(&command, state);
    let touched = touches(&command);
    let back = record.as_ref().filter(|_| undoes.is_none()).and_then(|_| undo::way_back(s, state, &command));
    let result = act(s, state, command);
    for t in touched {
        s.tell(*t);
    }
    let ok = match &result {
        Ok(Reply::EjectBlocked { .. }) => false,
        Ok(Reply::Repair { outcome, .. }) => matches!(outcome, Outcome::Fixed | Outcome::NotApplicable),
        r => r.is_ok(),
    };
    let saved = match (undoes, record) {
        (Some(id), _) if ok => s.store().mark_undone(id),
        (None, Some((action, target))) => {
            // A window names a device by its ID, and a person knows it by its name.
            let target = target.map(|t| state.find(&t, None).filter(|d| d.id.0 == t).map_or(t, |d| d.name.clone()));
            let (target, back) = match &result {
                Ok(Reply::Repair { finding: Some(f), .. }) => {
                    let switched = ok && f.steps.contains(&StepKind::LowLatencyOn) && !state.low_latency.on && s.latency.lock().unwrap().is_some();
                    (Some(f.title.clone()), switched.then_some(Command::LowLatency { on: false, seconds: None }))
                }
                _ => (target, back.filter(|_| ok)),
            };
            s.store().log_action(now(), true, action, target.as_deref(), ok, back).map(|_| ())
        }
        _ => return result,
    };
    match saved {
        Ok(()) => s.tell(Subject::Actions),
        Err(e) => s.log(&format!("action not saved: {}", e.message)),
    }
    result
}

fn act(s: &Arc<Shared>, state: &State, command: Command) -> Result<Reply> {
    use Command as C;
    match command {
        C::Details { name } => details::read(s, state, &name),
        C::WifiList { refresh } => wifi::list(s, refresh),
        C::WifiSaved => wifi::saved(s),
        C::WifiConnect { name } => wifi::connect(s, &name, None),
        C::WifiPin { name, bssid } => wifi::connect(s, &name, Some(bssid)),
        C::WifiJoin { name, password, auth } => wifi::join(s, &name, &password, auth),
        C::WifiDisconnect => wifi::disconnect(s),
        C::WifiForget { name } => wifi::forget(s, &name),
        C::WifiPriority { name, position } => wifi::priority(s, &name, position),
        C::LowLatency { on, seconds } => wifi::low_latency(s, on, seconds),

        C::BtConnect { name } => bluetooth::connect(s, state, &name),
        C::BtDisconnect { name } => bluetooth::disconnect(s, state, &name),
        C::BtRemove { name } => bluetooth::remove(s, state, &name),
        C::BtPolicy { name, policy } => bluetooth::policy(s, state, &name, policy),
        C::BtScan { seconds } => Ok(Reply::Nearby(bt::scan(Duration::from_secs(seconds.clamp(1, 60).into()))?)),
        C::BtPair { id, pin } => bluetooth::pair(&id, pin),
        C::Quality { name, choice } => bluetooth::quality(s, state, &name, choice),

        C::AudioList => Ok(Reply::Audio(audio::list()?)),
        C::AudioDefault { id } => other::set_default_sound(&id),
        C::UsbEject { name } => other::eject(s, state, &name),
        C::CloseProgram { pid } => other::close_program(pid),
        C::HotspotSet { on, always_on } => other::set_hotspot(s, on, always_on),
        C::RadioSet { kind, on } => other::set_radio(s, state, kind, on),

        C::AdapterAddress { name, settings } => network::set_address(s, &name, settings),
        C::AdapterProfile { name } => network::use_profile(s, &name),
        C::AdapterConfirm => network::keep_address(s),
        C::AdapterRestore => network::restore_address(s),
        C::Cabled { choice } => cabled(s, choice),
        C::DeviceRestart { name } => other::restart(s, state, &name),
        C::DriverRollBack { name } => other::roll_back(s, state, &name),
        C::Fix { area, dry_run, approved } => repair::fix(s, state, area, dry_run, &approved),
        C::FixFault { rule, device, approved } => Ok(repair::fix_fault(s, state, rule, device, &approved)),

        C::NetTop { wait } => network::top(s, wait),
        C::NetHistory { days } => {
            services::collect(s);
            Ok(Reply::History(s.store().traffic(now(), days.clamp(1, 30))?))
        }
        C::NetConnections => {
            let mut list = net::connections(false)?;
            // Closed connections that Windows only waits to forget belong to no program any more.
            list.retain(|c| c.pid != 0);
            Ok(Reply::Connections(services::with_sites(s, list)))
        }
        C::NetOpenPorts => Ok(Reply::Connections(net::connections(true)?)),
        C::NetAddresses => network::addresses(),
        C::NetPing { host, count } => network::ping(s, &host, count),
        C::NetRoute { host } => network::route(&host),
        C::NetLookup { name } => network::lookup(s, &name),
        C::NetPort { host, port } => network::port(&host, port),
        C::NetDevices => network::devices(s),
        C::NetWake { mac } => network::wake(&mac),

        C::Block { target, seconds } => services::block(s, target, seconds),
        C::Unblock { target, seconds } => services::unblock(s, target, seconds),
        C::BlockEnd { target, only_due } => services::end_block(s, target, only_due),
        C::BlockList => services::list(s),
        C::HttpSite { site, allow } => services::http_site(s, &site, allow),
        C::UpdateCheck => update::check(s),
        C::UpdateGet => update::get(s, state),
        C::BlockPause { seconds } => services::pause(s, seconds),
        C::BlockResume => services::resume(s),
        C::BlockClear => services::clear(s),
        C::BlockUpdateLists => services::update_lists(s),
        C::GuardSet { traffic, websites } => services::set_guard(s, traffic, websites),

        C::JournalDrivers => other::journal(s),
        C::JournalActions => Ok(Reply::Actions(s.store().actions(200)?)),
        C::Report => Ok(Reply::Text(network::report(s, state, &repair::findings(s, state, None)))),
        C::SettingsGet => Ok(Reply::Text(s.settings().text())),
        C::SettingsSet { key, value } => set(s, &key, &value),
        C::DeleteHistory => {
            // What the guard still holds belongs to the past too, and would come back within the hour.
            services::collect(s);
            {
                // The record of the open connection goes too. The next reading begins a new one.
                let mut span = s.span.lock().unwrap();
                s.store().delete_history()?;
                span.take();
            }
            s.post(Msg::Changed(Topic::Wifi));
            s.post(Msg::Changed(Topic::Drivers));
            Ok(Reply::Done("The traffic history, the driver journal and the action list are empty. Your settings, block rules and choices for devices stay.".into()))
        }
        C::AskLocation => {
            let allowed = features::ask_for_location()?;
            s.event(Event::Location { allowed });
            if !allowed {
                features::open("ms-settings:privacy-location")?;
                return Err(LdError::new(Code::NeedsLocation, "Windows keeps the network list behind location access. Its settings page is open: switch on “Let desktop apps access your location”."));
            }
            s.post(Msg::Changed(Topic::Wifi));
            Ok(Reply::Done("LinkDeck can list nearby networks now. It never reads your position.".into()))
        }
        C::OpenCast => {
            features::open("ms-settings-connectabledevices:devicediscovery")?;
            Ok(Reply::Done("The Windows cast panel is open.".into()))
        }
        C::ShowWindow => other::show_window(false, false),
        // The state thread answers these itself.
        C::Status | C::Undo { .. } | C::Quit => Err(LdError::new(Code::BadRequest, "That request reached the wrong place.")),
    }
}

/// Windows prefers a cable by itself. The other choice needs a fixed order of the two.
fn cabled(s: &Arc<Shared>, choice: WhenCabled) -> Result<Reply> {
    let before = s.settings().when_cabled;
    // “Stay on” gives both the same cost, so Windows uses both. Automatic lets the cable win.
    let metric = (choice == WhenCabled::StayOn).then_some(25);
    if (before == WhenCabled::StayOn) != (choice == WhenCabled::StayOn) {
        for a in net::adapters()?.into_iter().filter(|a| matches!(a.kind, AdapterKind::Wifi | AdapterKind::Ethernet)) {
            services::broker(Action::Adapter(AdapterChange::Priority { adapter: a.guid, metric }))?;
        }
    }
    s.change_settings(|x| {
        x.when_cabled = choice;
        Ok(())
    })?;
    Ok(Reply::Done(
        match choice {
            WhenCabled::StepBack => "With a cable in, Wi-Fi stays connected in the background and takes over at once if you pull the cable.",
            WhenCabled::StayOn => "Wi-Fi and the cable are used side by side.",
            WhenCabled::SwitchOff => "Wi-Fi disconnects while a cable is in, and returns when you pull it.",
        }
        .into(),
    ))
}

/// The settings that choose what website blocking refuses or changes.
const LISTS: [&str; 8] = ["threat_list", "ads_list", "adult_sites", "gambling_sites", "social_sites", "safe_search", "youtube", "ways_around"];

/// Changes one setting, and carries out what it means.
fn set(s: &Arc<Shared>, key: &str, value: &str) -> Result<Reply> {
    let old = s.settings();
    let mut new = old.clone();
    new.set(key, value)?;
    ld_ipc::guard::Config { allow: new.allow_sites.clone(), name_server: new.name_server.clone(), ..Default::default() }.check()?;
    let mut more = "";
    match key {
        "traffic" | "websites" => return services::set_guard(s, new.traffic, new.websites),
        "when_cabled" => return cabled(s, new.when_cabled),
        "hotspot_always_on" => return other::set_hotspot(s, ld_win::hotspot::read().on || new.hotspot_always_on, new.hotspot_always_on),
        "http_pages" => return services::set_http(s, new.http_pages),
        "bad_networks" => return services::set_bad_networks(s, new.bad_networks),
        "start_with_windows" => {
            let program = std::env::current_exe().map_err(|e| LdError::new(Code::Windows, format!("LinkDeck could not find its own program file ({e}).")))?;
            ld_win::registry::start_at_sign_in(new.start_with_windows.then_some(program.as_path()))?;
        }
        k if LISTS.contains(&k) && new != old && new.uses_lists() => {
            more = if new.websites { " The guard loads what is missing in the background." } else { " This counts as soon as website blocking is on." };
        }
        "shortcut" | "shortcut_key" if old.shortcut_text() != new.shortcut_text() => {
            let letter = new.shortcut.then_some(new.shortcut_key);
            if s.tray.get().is_some_and(|t| !t.shortcut(letter)) {
                let text = new.shortcut_text().unwrap_or_default();
                return Err(LdError::new(Code::Blocked, format!("Another program uses {text}. Choose another letter.")));
            }
        }
        _ => {}
    }
    s.change_settings(|x| x.set(key, value))?;
    if LISTS.contains(&key) || matches!(key, "allow_sites" | "name_server") {
        services::configure(s)?;
    }
    if key == "http_sites" {
        services::http_sites_changed(s, old.http_sites)?;
    } else if old.hears_of_stops() != s.settings().hears_of_stops() {
        services::configure(s)?;
        services::follow_stops(s);
    }
    Ok(Reply::Done(format!("Saved.{more}")))
}
