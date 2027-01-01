// SPDX-License-Identifier: GPL-3.0-only
//! USB, radios, hotspot, sound, the driver journal, the window, and every Windows notification.

use crate::bluetooth;
use crate::engine::{Change, Msg, Topic};
use crate::shared::{Shared, device};
use ld_core::bluetooth::QualityChoice;
use ld_core::command::Reply;
use ld_core::model::{Detail, Device, DeviceId, DeviceKind, Event, Evidence, Link, RadioKind, RadioState, State, Subject};
use ld_core::{Code, LdError, Result};
use ld_ipc::broker::Action;
use ld_win::system::{self, Signal};
use ld_win::usb::{self, Driver, Eject, UsbDevice};
use ld_win::{audio, bt, eventlog, features, hotspot, net, netcfg, process, radio};
use std::collections::HashSet;
use std::os::windows::process::CommandExt;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Every subscription. Windows calls back only when something changes, so nothing here polls.
pub struct Watchers {
    _bluetooth: Option<bt::Watcher>,
    _network: Option<net::Watch>,
    _settings: Option<netcfg::Watch>,
    _usb: Option<usb::Watch>,
    _radio: Option<usb::Watch>,
    _sound: Option<usb::Watch>,
    _parts: Option<usb::Watch>,
}

pub fn watch(s: &Arc<Shared>) -> Watchers {
    let changed = |topics: &'static [Topic]| {
        let tx = s.sender();
        move || {
            for t in topics {
                let _ = tx.send(Msg::Changed(*t));
            }
        }
    };
    let note = |what: &str, e: LdError| s.log(&format!("no notices for {what}: {}", e.message));
    let (b, p, a) = (s.sender(), s.sender(), s.sender());
    if let Err(e) = system::on_power(move |awake| {
        let _ = p.send(Msg::Power(awake));
    }) {
        note("sleep", e);
    }
    Watchers {
        _bluetooth: bt::Watcher::paired(move |e| {
            let _ = b.send(Msg::Bt(e));
        })
        .map_err(|e| {
            bluetooth::set_listed();
            note("Bluetooth", e);
        })
        .ok(),
        _network: net::Watch::new(changed(&[Topic::Cable, Topic::Wifi, Topic::Hotspot])).map_err(|e| note("the network", e)).ok(),
        _settings: netcfg::Watch::new(move || {
            let _ = a.send(Msg::Adapters);
        })
        .map_err(|e| note("network settings", e))
        .ok(),
        _usb: usb::Watch::new(changed(&[Topic::Usb, Topic::Drivers])).map_err(|e| note("USB", e)).ok(),
        _radio: usb::Watch::bluetooth(changed(&[Topic::Radios, Topic::Drivers])).map_err(|e| note("Bluetooth radios", e)).ok(),
        _sound: usb::Watch::sound(changed(&[Topic::Audio])).map_err(|e| note("sound", e)).ok(),
        _parts: usb::Watch::parts(changed(&[Topic::Parts])).map_err(|e| note("displays and cameras", e)).ok(),
    }
}

// ---- USB ---------------------------------------------------------------------------------------

/// Parts inside the PC share one made-up container, so they go by their own ID.
fn usb_id(d: &UsbDevice) -> String {
    match &d.container {
        Some(c) if !c.to_lowercase().contains("0000-0000-ffff-ffffffffffff") => format!("usb:{c}"),
        _ => format!("usb:{}", d.instance),
    }
}

fn usb_devices() -> Vec<(String, UsbDevice)> {
    let mut seen = HashSet::new();
    let mut list = usb::devices();
    list.sort_by(|a, b| a.instance.cmp(&b.instance));
    list.into_iter()
        .map(|d| {
            // A dock holds several devices in one container.
            let id = usb_id(&d);
            let id = if seen.insert(id.clone()) { id } else { format!("usb:{}", d.instance) };
            (id, d)
        })
        .collect()
}

pub fn read_usb() -> Vec<Device> {
    usb_devices()
        .into_iter()
        .map(|(id, u)| {
            let mut d = Device::new(id, DeviceKind::Usb, &u.name);
            (d.link, d.evidence) = (Link::Connected, Evidence::Verified);
            d.note = u.problem.clone().or_else(|| usb::slow_port(&u));
            d.detail = Detail::Usb { port: u.port, speed: u.speed, capable: u.capable, removable: u.removable, driver: u.driver, problem: u.problem };
            d
        })
        .collect()
}

pub fn eject(s: &Shared, state: &State, name: &str) -> Result<Reply> {
    let id = match name.trim_end_matches([':', '\\']) {
        // A drive letter is what most people know.
        l if l.len() == 1 => {
            let letter = l.to_ascii_uppercase().chars().next().unwrap_or('?');
            usb_devices().into_iter().find(|(_, d)| d.storage && usb::letters(d.devinst).contains(&letter)).map(|x| x.0).ok_or_else(|| LdError::not_found(name))?
        }
        _ => device(state, name, DeviceKind::Usb)?.id.0.clone(),
    };
    let (_, d) = usb_devices().into_iter().find(|x| x.0 == id).ok_or_else(|| LdError::not_found(name))?;
    if !d.removable {
        return Err(LdError::new(Code::BadRequest, format!("{} needs no ejecting. If it is not built in, unplug it at any time.", d.name)));
    }
    let start = Instant::now();
    let result = usb::eject(d.devinst);
    s.post(Msg::Changed(Topic::Usb));
    match result {
        Eject::Done => Ok(Reply::Done(format!("{} is safe to unplug.", d.name))),
        Eject::Failed(c) => Err(LdError::windows(c, format!("Windows could not eject {}. Shut the PC down before you unplug it.", d.name))),
        Eject::Blocked { .. } => {
            // Windows writes the blocking program to its log a moment after the refusal.
            let blocker = (0..5).find_map(|i| {
                std::thread::sleep(Duration::from_millis(if i == 0 { 100 } else { 300 }));
                eventlog::eject_blocker(start.elapsed().as_secs() as u32 + 3)
            });
            let short = blocker.as_ref().map(|b| ld_core::traffic::short_name(&b.program).to_string());
            let windows = blocker.as_ref().is_some_and(|b| b.pid <= 4 || process::in_windows_folder(std::path::Path::new(&b.program)));
            let message = match &short {
                Some(_) if windows => format!("Windows itself is still using {}. Wait a minute and try again, or shut the PC down before you unplug it.", d.name),
                Some(p) => format!("{p} is still using {}. Close it and try again.", d.name),
                None => format!("Something is still using {}, and Windows did not say what. Close open files and try again.", d.name),
            };
            Ok(Reply::EjectBlocked { device: DeviceId(id), program: short, pid: blocker.map(|b| b.pid).filter(|_| !windows), message })
        }
    }
}

/// A normal close request, so unsaved work still prompts. Only for the program that blocked an eject.
pub fn close_program(pid: u32) -> Result<Reply> {
    let known = eventlog::eject_blocker(600).is_some_and(|b| b.pid == pid);
    if !known {
        return Err(LdError::new(Code::BadRequest, "LinkDeck only closes a program that is blocking an eject."));
    }
    process::close(pid)?;
    if process::wait_exit(pid, Duration::from_secs(8)) { Ok(Reply::Done("The program is closed.".into())) } else { Err(LdError::new(Code::Timeout, "The program is still open. It may be asking you to save your work.")) }
}

/// The device instance behind a row, for actions in the broker.
pub fn instance_of(s: &Shared, state: &State, name: &str) -> Result<(String, String)> {
    let d = state.find(name, None).ok_or_else(|| LdError::not_found(name))?;
    let found = match d.kind {
        DeviceKind::Usb => usb_devices().into_iter().find(|x| x.0 == d.id.0).map(|x| x.1.instance),
        _ => driver_devices(s).into_iter().find(|x| x.0 == d.id).map(|x| x.2.instance),
    };
    let instance = found.ok_or_else(|| LdError::new(Code::Unsupported, format!("{} has no driver of its own to restart.", d.name)))?;
    Ok((instance, d.name.clone()))
}

pub fn restart(s: &Shared, state: &State, name: &str) -> Result<Reply> {
    let (instance, name) = instance_of(s, state, name)?;
    crate::services::broker(Action::RestartDevice { instance })?;
    Ok(Reply::Done(format!("{name} was restarted.")))
}

pub fn roll_back(s: &Shared, state: &State, name: &str) -> Result<Reply> {
    let (instance, name) = instance_of(s, state, name)?;
    let again = matches!(crate::services::broker(Action::RollBackDriver { instance })?, ld_ipc::broker::Answer::RestartNeeded(true));
    s.post(Msg::Changed(Topic::Drivers));
    Ok(Reply::Done(format!("{name} uses its previous driver.{}", if again { " Restart the PC to finish." } else { "" })))
}

// ---- Driver journal ----------------------------------------------------------------------------

/// Radio drivers with the row they belong to.
pub fn driver_devices(s: &Shared) -> Vec<(DeviceId, DeviceKind, Driver)> {
    let wifi = s.wlan().map(|x| x.1).unwrap_or_default();
    let cables = net::adapters().unwrap_or_default();
    usb::radio_drivers()
        .into_iter()
        .map(|d| {
            if let Some(i) = wifi.iter().find(|i| i.name == d.name) {
                (DeviceId(format!("wifi:{}", i.id())), DeviceKind::Wifi, d)
            } else if let Some(a) = cables.iter().find(|a| a.description == d.name) {
                (DeviceId(format!("eth:{}", a.guid)), DeviceKind::Ethernet, d)
            } else {
                (DeviceId(format!("drv:{}", d.instance)), DeviceKind::Other, d)
            }
        })
        .collect()
}

/// Writes down a new driver version, also one that Windows Update changed silently.
pub fn note_drivers(s: &Shared) {
    let (now, build) = (system::now(), system::os_build());
    let mut seen = HashSet::new();
    for (id, kind, d) in driver_devices(s) {
        // Two equal adapters have one name and so one row. It must not change with every look.
        if !seen.insert(id.clone()) {
            continue;
        }
        let store = s.store();
        let new = store.device(&id, kind, &d.name, now).and_then(|row| store.driver_seen(row, &d.version, &d.inf, &build, now));
        match new {
            Ok(true) => {
                s.log(&format!("driver {} {} is new", d.name, d.version));
                s.tell(Subject::Drivers);
            }
            Ok(false) => {}
            Err(e) => s.log(&format!("driver not saved: {}", e.message)),
        }
    }
}

pub fn journal(s: &Shared) -> Result<Reply> {
    let ids = driver_devices(s);
    let store = s.store();
    let mut out = Vec::new();
    for (id, kind, d) in ids {
        out.extend(store.journal(store.device(&id, kind, &d.name, system::now())?)?);
    }
    Ok(Reply::Drivers(out))
}

// ---- Radios and hotspot ------------------------------------------------------------------------

static RADIOS: Mutex<Option<radio::Watch>> = Mutex::new(None);

pub fn read_radios(s: &Shared, state: &State) -> Vec<Change> {
    // Windows tells only about the radios that were there when somebody asked, so a new radio needs a new
    // watch. It comes before the list, so nothing is missed between the two.
    let tx = s.sender();
    let watch = radio::Watch::new(move |kind, state| {
        let _ = tx.send(Msg::Event(Event::Radio { kind, state }));
    });
    let old = std::mem::replace(&mut *RADIOS.lock().unwrap(), watch.map_err(|e| s.log(&format!("no notices for radios: {}", e.message))).ok());
    drop(old);
    let Ok(now) = radio::list() else { return vec![] };
    let gone = state.radios.keys().filter(|k| !now.iter().any(|n| n.0 == **k)).map(|k| Event::RadioGone(*k)).collect::<Vec<_>>();
    gone.into_iter().chain(now.into_iter().map(|(kind, state)| Event::Radio { kind, state })).map(Change::Event).collect()
}

pub fn set_radio(s: &Shared, state: &State, kind: RadioKind, on: bool) -> Result<Reply> {
    static ASKED: Mutex<Option<Instant>> = Mutex::new(None);
    match state.radios.get(&kind) {
        None => return Err(LdError::new(Code::NotFound, "This PC has no such radio, or its driver is missing.")),
        Some(RadioState::Blocked) => return Err(LdError::new(Code::Blocked, "A hardware switch or your company's policy keeps this radio off.")),
        _ => {}
    }
    if kind == RadioKind::Bluetooth && !on {
        let asked = ASKED.lock().unwrap().take().is_some_and(|t| t.elapsed() < Duration::from_secs(60));
        if !asked && usb::bluetooth_input_only() {
            *ASKED.lock().unwrap() = Some(Instant::now());
            return Err(LdError::new(Code::NeedsConfirmation, "Your only mouse or keyboard uses Bluetooth, so you would lose it. Ask again within a minute to turn Bluetooth off anyway."));
        }
    }
    radio::set(kind, on)?;
    s.post(Msg::Changed(Topic::Radios));
    Ok(Reply::Done(format!("{} is {}.", kind.label(), if on { "on" } else { "off" })))
}

pub fn set_hotspot(s: &Shared, on: bool, always_on: bool) -> Result<Reply> {
    let mut note = "";
    if features::hotspot_timeout() {
        idle(s, on && always_on)?;
    } else if always_on {
        note = " This Windows version has no setting to keep it on, so Windows may still turn it off when nobody is connected.";
    }
    hotspot::set(on)?;
    let now = hotspot::read();
    s.event(Event::Hotspot(now));
    Ok(Reply::Done(if on { format!("The hotspot is on.{note}") } else { "The hotspot is off.".into() }))
}

/// The idle setting belongs to the whole PC, so its old value is kept and put back.
fn idle(s: &Shared, keep_on: bool) -> Result<()> {
    let before = !hotspot::read().always_on;
    s.change_settings(|x| {
        if keep_on {
            x.hotspot_idle_before.get_or_insert(before);
            hotspot::set_idle_shutoff(false)?;
        } else if let Some(old) = x.hotspot_idle_before.take() {
            hotspot::set_idle_shutoff(old)?;
        }
        x.hotspot_always_on = keep_on;
        Ok(())
    })
}

/// “Always on” rests on a low battery, and returns with the charger.
pub fn rest_hotspot_on_low_battery(s: &Shared) {
    static RESTING: Mutex<bool> = Mutex::new(false);
    let x = s.settings();
    if !x.hotspot_always_on {
        return;
    }
    let low = system::on_battery().is_some_and(|p| p < x.hotspot_min_battery);
    let mut resting = RESTING.lock().unwrap();
    if low == *resting || hotspot::set_idle_shutoff(low).is_err() {
        return;
    }
    *resting = low;
    if low {
        s.post(Msg::Notice {
            about: "hotspot battery".into(),
            title: "The hotspot may turn itself off".into(),
            text: format!("The battery is below {}%, so “always on” rests until you plug in the charger.", x.hotspot_min_battery),
            offer: None,
        });
    }
    s.post(Msg::Changed(Topic::Hotspot));
}

// ---- Sound -------------------------------------------------------------------------------------

static MICROPHONES: Mutex<Option<audio::MicrophoneUse>> = Mutex::new(None);
static SOUND_DEVICES: Mutex<Vec<String>> = Mutex::new(vec![]);
static DEFAULTS: Mutex<Option<audio::Watch>> = Mutex::new(None);

/// A default device that somebody changes elsewhere matters only to an open window. The notices for it
/// wake a program for every write to the sound settings, so they end with the window.
pub fn watch_defaults(s: &Arc<Shared>) {
    let mut held = DEFAULTS.lock().unwrap();
    let wanted = s.watched.load(Ordering::SeqCst);
    if wanted && held.is_none() {
        let tx = s.sender();
        *held = audio::Watch::new(move || {
            let _ = tx.send(Msg::Changed(Topic::Audio));
        })
        .map_err(|e| s.log(&format!("no notices for sound defaults: {}", e.message)))
        .ok();
    } else if !wanted {
        *held = None;
    }
}

/// Runs after any change of sound devices, defaults or microphone use.
pub fn sound_changed(s: &Arc<Shared>) -> Vec<Change> {
    s.tell(Subject::Sound);
    let all = audio::endpoints(false).unwrap_or_default();
    let mut ids: Vec<String> = all.iter().map(|e| e.id.clone()).collect();
    ids.sort();
    let devices_changed = std::mem::replace(&mut *SOUND_DEVICES.lock().unwrap(), ids.clone()) != ids;
    if devices_changed {
        prefer(s, &all);
    }
    // Listens for microphone use only while a headset with a call mode is there. A program that began to
    // record since the last time is heard only by a new watch.
    let tx = s.sender();
    let watch = audio::MicrophoneUse::watch(move || {
        let _ = tx.send(Msg::Changed(Topic::Audio));
    });
    let old = std::mem::replace(&mut *MICROPHONES.lock().unwrap(), watch.ok());
    drop(old);
    // Which headsets have fallen into call quality, and because of which program.
    let users = audio::call_quality_users().unwrap_or_default();
    let map = s.bluetooth.lock().unwrap().clone();
    let muffled: HashSet<DeviceId> = users
        .iter()
        .filter_map(|(c, _)| map.values().find(|d| d.container.as_deref().is_some_and(|x| x.eq_ignore_ascii_case(c))))
        .map(|d| DeviceId(format!("bt:{:012X}", d.address)))
        .collect();
    if bluetooth::set_call_quality(muffled.clone()) {
        s.post(Msg::Changed(Topic::Bluetooth));
        let choices = s.settings().headsets;
        if muffled.iter().any(|id| choices.get(&id.0) == Some(&QualityChoice::OtherMicrophone))
            && let Err(e) = bluetooth::use_other_microphone() {
                s.log(&format!("microphone not switched: {}", e.message));
            }
        s.post(Msg::Changed(Topic::Faults));
    }
    vec![]
}

/// The program that uses the microphone of a headset right now.
pub fn microphone_user(s: &Shared, id: &DeviceId) -> Option<String> {
    let containers: Vec<String> = s.bluetooth.lock().unwrap().values().filter(|d| format!("bt:{:012X}", d.address) == id.0).filter_map(|d| d.container.clone()).collect();
    let (_, pid) = audio::call_quality_users().ok()?.into_iter().find(|(c, _)| containers.iter().any(|x| x.eq_ignore_ascii_case(c)))?;
    let path = process::path_of(pid)?.to_string_lossy().into_owned();
    Some(ld_core::traffic::short_name(&path).to_string())
}

/// Makes the user's best device that is present the default. Runs only when devices came or went,
/// so a choice made by hand in between stays.
fn prefer(s: &Shared, all: &[audio::Endpoint]) {
    if !s.caps().default_device_switch {
        return;
    }
    let x = s.settings();
    for (order, output) in [(&x.outputs, true), (&x.microphones, false)] {
        let best = order.iter().find_map(|want| all.iter().find(|e| e.output == output && (e.id == *want || e.name.eq_ignore_ascii_case(want))));
        let Some(best) = best else { continue };
        let is_default = audio::list().unwrap_or_default().iter().any(|d| d.id == best.id && d.default);
        if !is_default
            && let Err(e) = audio::set_default(&best.id) {
                s.log(&format!("sound device not switched: {}", e.message));
            }
    }
}

pub fn set_default_sound(id: &str) -> Result<Reply> {
    let all = audio::list()?;
    let want = id.to_lowercase();
    let d = all.iter().find(|d| d.id == id).or_else(|| all.iter().find(|d| d.name.to_lowercase().contains(&want))).ok_or_else(|| LdError::not_found(id))?;
    if !audio::can_set_default() {
        features::open("ms-settings:sound")?;
        return Err(LdError::new(Code::Unsupported, format!("This Windows version does not let programs choose the sound device. The sound settings are open: pick {} there.", d.name)));
    }
    audio::set_default(&d.id)?;
    Ok(Reply::Done(format!("{} is now the default {}.", d.name, if d.output { "speaker" } else { "microphone" })))
}

// ---- The window --------------------------------------------------------------------------------

/// The two signals belong to the agent, so a click is never lost: a window that is still starting finds
/// the signal raised when it begins to listen.
struct Front {
    show: Signal,
    settings: Signal,
    /// The window that was started last. It needs a moment before it says that it runs.
    child: Mutex<Option<std::process::Child>>,
}

fn front() -> Result<&'static Front> {
    static FRONT: std::sync::OnceLock<Front> = std::sync::OnceLock::new();
    if FRONT.get().is_none() {
        let _ = FRONT.set(Front { show: Signal::create("LinkDeck.show")?, settings: Signal::create("LinkDeck.settings")?, child: Mutex::new(None) });
    }
    FRONT.get().ok_or_else(|| LdError::new(Code::Windows, "LinkDeck could not reach its window."))
}

/// Shows the window, and starts it first if it does not run. `hidden` only prepares it, when the
/// pointer nears the icon.
pub fn show_window(settings: bool, hidden: bool) -> Result<Reply> {
    let f = front()?;
    // One call at a time, so a hover and a click close together start one window.
    let mut child = f.child.lock().unwrap();
    system::allow_window_in_front();
    if !hidden {
        if settings { &f.settings } else { &f.show }.raise();
    }
    let starting = child.as_mut().is_some_and(|c| c.try_wait().is_ok_and(|done| done.is_none()));
    if !starting && !Signal::exists("LinkDeck.window") {
        let program = std::env::current_exe().ok().and_then(|p| Some(p.parent()?.join("ld-ui.exe"))).filter(|p| p.exists());
        let program = program.ok_or_else(|| LdError::new(Code::NotFound, "LinkDeck's window (ld-ui.exe) is missing. Install LinkDeck again."))?;
        const NO_CONSOLE: u32 = 0x0800_0000;
        // Without this the window would inherit the low priority that the agent has while nobody looks.
        const NORMAL_PRIORITY: u32 = 0x20;
        let started = std::process::Command::new(program).arg("--hidden").creation_flags(NO_CONSOLE | NORMAL_PRIORITY).spawn();
        *child = Some(started.map_err(|e| LdError::new(Code::Windows, format!("LinkDeck's window could not start ({e}).")))?);
    }
    Ok(Reply::Done("LinkDeck is open.".into()))
}
