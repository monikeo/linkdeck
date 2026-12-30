// SPDX-License-Identifier: GPL-3.0-only
//! Bluetooth: one row per physical device, and the right way to connect each type.

use crate::engine::{Msg, Topic, requested};
use crate::shared::{Shared, device};
use ld_core::bluetooth::QualityChoice;
use ld_core::command::{Reply, Secret};
use ld_core::model::{Detail, Device, DeviceId, DeviceKind, Event, Evidence, Link, Policy, RadioKind, RadioState, State};
use ld_core::{Code, LdError, Result};
use ld_win::bt::{self, Battery, BtDevice, BtEvent, Hold};
use ld_win::system::now;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

/// Bluetooth facts that several threads need, apart from the state itself.
#[derive(Default)]
struct Notes {
    connecting: HashSet<DeviceId>,
    asked: HashMap<DeviceId, Instant>,
    call_quality: HashSet<DeviceId>,
    batteries: HashMap<u64, Option<Battery>>,
    stuck: Option<(DeviceId, String)>,
    /// Windows has listed every paired device once, or never will.
    listed: bool,
}

static NOTES: LazyLock<Mutex<Notes>> = LazyLock::new(Mutex::default);

fn notes() -> std::sync::MutexGuard<'static, Notes> {
    NOTES.lock().unwrap()
}

fn id_of(address: u64) -> DeviceId {
    DeviceId(format!("bt:{address:012X}"))
}

/// True when the user, not the device, started a link change in the last 20 seconds.
pub fn asked_for(_: &Shared, id: &DeviceId) -> bool {
    notes().asked.get(id).is_some_and(|t| t.elapsed() < Duration::from_secs(20))
}

/// The device that did not connect when asked, for the repair rules.
pub fn stuck() -> Option<(DeviceId, String)> {
    notes().stuck.clone()
}

/// Before this, an empty list only means that Windows is still collecting it.
pub fn listed() -> bool {
    notes().listed
}

pub fn set_listed() {
    notes().listed = true;
}

/// Remembers which headsets are in call quality. Returns true when that changed.
pub fn set_call_quality(ids: HashSet<DeviceId>) -> bool {
    let mut n = notes();
    let changed = n.call_quality != ids;
    n.call_quality = ids;
    changed
}

/// Writes down what Windows reported, and gives the quick event for the window.
pub fn note(s: &Shared, e: BtEvent) -> Option<Event> {
    let mut map = s.bluetooth.lock().unwrap();
    match e {
        BtEvent::Seen(d) => {
            map.insert(d.windows_id.clone(), d);
            None
        }
        BtEvent::Gone { windows_id } => {
            map.remove(&windows_id);
            None
        }
        BtEvent::Link { windows_id, connected } => {
            let d = map.get_mut(&windows_id)?;
            d.connected = connected;
            let link = if connected { Link::Connected } else { Link::Disconnected };
            Some(Event::LinkChanged { id: id_of(d.address), link, evidence: Evidence::Reported })
        }
        BtEvent::Ready => {
            set_listed();
            None
        }
    }
}

/// Every paired device as one row. The radio itself is asked about each link.
pub fn read(s: &Shared, state: &State) -> Vec<Device> {
    let mut groups: BTreeMap<u64, Vec<BtDevice>> = BTreeMap::new();
    for d in s.bluetooth.lock().unwrap().values() {
        groups.entry(d.address).or_default().push(d.clone());
    }
    // With the radio off nothing can be connected, whatever the device list still says.
    let radio_off = matches!(state.radios.get(&RadioKind::Bluetooth), Some(RadioState::Off | RadioState::Blocked));
    let mut out = Vec::new();
    for (address, parts) in groups {
        let id = id_of(address);
        let answers: Vec<Option<bool>> = if radio_off { vec![Some(false)] } else { parts.iter().map(|p| bt::verify(address, p.le)).collect() };
        let reported = !radio_off && parts.iter().any(|p| p.connected);
        let (mut link, mut evidence) = match (answers.contains(&Some(true)), answers.iter().all(Option::is_some)) {
            (true, _) => (Link::Connected, Evidence::Verified),
            (false, true) => (Link::Disconnected, Evidence::Verified),
            _ if reported => (Link::Connected, Evidence::Reported),
            _ => (Link::Disconnected, Evidence::Reported),
        };
        let name = parts.iter().map(|p| p.name.as_str()).find(|n| !n.is_empty()).unwrap_or_default();
        let mut d = Device::new(id.0.clone(), DeviceKind::Bluetooth, name);
        let audio = parts.iter().any(|p| p.audio);
        {
            let mut n = notes();
            if link == Link::Connected {
                n.stuck.take_if(|x| x.0 == id);
            } else {
                if n.connecting.contains(&id) {
                    (link, evidence) = (Link::Connecting, Evidence::Requested);
                }
                // A battery subscription does not survive its link.
                n.batteries.remove(&address);
            }
            let le = parts.iter().any(|p| p.le);
            d.detail = Detail::Bluetooth {
                le,
                audio,
                input: parts.iter().any(|p| p.input),
                in_call_quality: n.call_quality.contains(&id),
                // The same conditions as in `start` and `disconnect` below.
                can_connect: le || parts.iter().any(|p| p.audio && p.container.is_some()),
                can_disconnect: parts.iter().any(|p| !p.le || (p.audio && p.container.is_some())) || s.holds.lock().unwrap().contains_key(&address),
            };
        }
        (d.link, d.evidence) = (link, evidence);
        d.policy = s.policy(&id);
        if link == Link::Connected {
            battery(s, &mut d, address, &parts);
        }
        out.push(d);
    }
    out
}

fn battery(s: &Shared, d: &mut Device, address: u64, parts: &[BtDevice]) {
    // Classic headsets: one read of the value Windows keeps.
    if let Some(p) = parts.iter().filter(|p| !p.le).find_map(|p| ld_win::usb::classic_battery(p.container.as_deref()?)) {
        (d.battery, d.battery_at) = (Some(p), now());
    }
    if !parts.iter().any(|p| p.le) || notes().batteries.contains_key(&address) {
        return;
    }
    // LE devices push their level. The empty entry keeps a second read from subscribing twice.
    notes().batteries.insert(address, None);
    let (id, sink) = (d.id.clone(), s.sender());
    ld_win::system::spawn(move || {
        let watch = Battery::watch(address, move |percent| {
            let _ = sink.send(Msg::Event(Event::Battery { id: id.clone(), percent, at: now() }));
        });
        if let Some(slot) = notes().batteries.get_mut(&address) {
            *slot = watch;
        }
    });
}

fn parts(s: &Shared, id: &DeviceId) -> Result<(u64, Vec<BtDevice>)> {
    let list: Vec<BtDevice> = s.bluetooth.lock().unwrap().values().filter(|d| id_of(d.address) == *id).cloned().collect();
    let address = list.first().ok_or_else(|| LdError::not_found("that Bluetooth device"))?.address;
    Ok((address, list))
}

fn linked(address: u64, parts: &[BtDevice]) -> bool {
    parts.iter().any(|p| bt::verify(address, p.le) == Some(true))
}

/// Waits until the radio confirms the link state, for a user who is watching.
fn settle(address: u64, parts: &[BtDevice], want: bool, time: Duration) -> bool {
    let end = Instant::now() + time;
    loop {
        if linked(address, parts) == want {
            return true;
        }
        if Instant::now() >= end {
            return false;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
}

fn radio_on(state: &State) -> Result<()> {
    match state.radios.get(&RadioKind::Bluetooth) {
        Some(RadioState::Off) => Err(LdError::new(Code::NotFound, "Bluetooth is off. Turn it on, then try again.")),
        Some(RadioState::Blocked) => Err(LdError::new(Code::Blocked, "A hardware switch or your company's policy keeps Bluetooth off.")),
        _ => Ok(()),
    }
}

struct Connecting(DeviceId);
impl Drop for Connecting {
    fn drop(&mut self) {
        notes().connecting.remove(&self.0);
    }
}

pub fn connect(s: &Shared, state: &State, name: &str) -> Result<Reply> {
    let d = device(state, name, DeviceKind::Bluetooth)?;
    radio_on(state)?;
    let (address, parts) = parts(s, &d.id)?;
    if linked(address, &parts) {
        return Ok(Reply::Done(format!("{} is connected already.", d.name)));
    }
    {
        let mut n = notes();
        n.asked.insert(d.id.clone(), Instant::now());
        n.connecting.insert(d.id.clone());
    }
    let marker = Connecting(d.id.clone());
    s.event(requested(&d.id));
    let started = start(s, d, address, &parts);
    // The request returns long before the device answers, so the radio has the last word.
    let done = started.is_ok() && settle(address, &parts, true, Duration::from_secs(10));
    drop(marker);
    if started.is_ok() {
        notes().stuck = (!done).then(|| (d.id.clone(), d.name.clone()));
    }
    s.post(Msg::Changed(Topic::Bluetooth));
    started?;
    if done {
        return Ok(Reply::Done(format!("{} is connected.", d.name)));
    }
    s.post(Msg::Changed(Topic::Faults));
    Err(LdError::new(Code::Timeout, format!("{} did not answer within 10 seconds. Turn it on, bring it closer and try again.", d.name)))
}

fn start(s: &Shared, d: &Device, address: u64, parts: &[BtDevice]) -> Result<()> {
    if let Some(c) = parts.iter().filter(|p| p.audio).find_map(|p| p.container.as_deref()) {
        return ld_win::audio::bluetooth_audio(c, true);
    }
    if parts.iter().any(|p| p.le) {
        let hold = Hold::new(address)?;
        s.holds.lock().unwrap().insert(address, hold);
        return Ok(());
    }
    Err(LdError::new(Code::Unsupported, format!("Windows cannot start this connection itself. Press a button on {} and it connects.", d.name)))
}

pub fn disconnect(s: &Shared, state: &State, name: &str) -> Result<Reply> {
    let d = device(state, name, DeviceKind::Bluetooth)?;
    let (address, parts) = parts(s, &d.id)?;
    if !linked(address, &parts) {
        return Ok(Reply::Done(format!("{} is not connected.", d.name)));
    }
    notes().asked.insert(d.id.clone(), Instant::now());
    let held = s.holds.lock().unwrap().remove(&address).is_some();
    let classic = parts.iter().any(|p| !p.le);
    match parts.iter().filter(|p| p.audio).find_map(|p| p.container.as_deref()) {
        Some(c) => ld_win::audio::bluetooth_audio(c, false)?,
        None if classic => bt::disconnect(address)?,
        None if held => {}
        None => {
            return Err(LdError::new(Code::Unsupported, format!("Windows keeps {} connected while it is on. Turn the device off, or set it to never connect.", d.name)));
        }
    }
    let done = settle(address, &parts, false, Duration::from_secs(6));
    s.post(Msg::Changed(Topic::Bluetooth));
    if done { Ok(Reply::Done(format!("{} is disconnected.", d.name))) } else { Err(LdError::new(Code::Timeout, format!("{} is still connected. Turn it off to end the connection.", d.name))) }
}

pub fn remove(s: &Shared, state: &State, name: &str) -> Result<Reply> {
    let d = device(state, name, DeviceKind::Bluetooth)?;
    for p in parts(s, &d.id)?.1 {
        bt::remove(&p)?;
    }
    s.post(Msg::Changed(Topic::Bluetooth));
    Ok(Reply::Done(format!("{} is removed. LinkDeck keeps its settings in case you pair it again.", d.name)))
}

pub fn policy(s: &Shared, state: &State, name: &str, policy: Policy) -> Result<Reply> {
    let d = device(state, name, DeviceKind::Bluetooth)?;
    {
        let store = s.store();
        let row = store.device(&d.id, d.kind, &d.name, now())?;
        store.set_policy(row, policy)?;
    }
    s.post(Msg::Changed(Topic::Bluetooth));
    Ok(Reply::Done(match policy {
        Policy::Always => format!("{} may connect by itself.", d.name),
        Policy::Ask => format!("LinkDeck tells you when {} connects by itself.", d.name),
        Policy::Never => format!("{} is disconnected whenever it connects by itself. You can still connect it.", d.name),
    }))
}

pub fn pair(id: &str, pin: Option<Secret>) -> Result<Reply> {
    let (tx, rx) = std::sync::mpsc::channel();
    let result = bt::pair(id, pin, tx);
    let hint = rx.try_iter().last();
    match (result, hint) {
        (Ok(()), hint) => Ok(Reply::Done(hint.map_or("The device is paired.".into(), |h| format!("The device is paired. {h}")))),
        (Err(e), Some(h)) => Err(LdError { message: h, ..e }),
        (Err(e), None) => Err(e),
    }
}

/// The three answers to a headset that turned muffled.
pub fn quality(s: &Shared, state: &State, name: &str, choice: QualityChoice) -> Result<Reply> {
    let d = device(state, name, DeviceKind::Bluetooth)?;
    let (address, _) = parts(s, &d.id)?;
    let before = s.settings().headsets.get(&d.id.0).copied();
    let text = match choice {
        QualityChoice::MusicOnly => {
            bt::set_hands_free(address, false)?;
            format!("{} only plays music now. Its microphone is gone until you choose another setting.", d.name)
        }
        _ => {
            if before == Some(QualityChoice::MusicOnly) {
                bt::set_hands_free(address, true)?;
            }
            if choice == QualityChoice::OtherMicrophone {
                use_other_microphone()?;
                format!("Apps now listen through another microphone, so {} stays in stereo.", d.name)
            } else {
                format!("{} may switch to call quality when an app uses its microphone.", d.name)
            }
        }
    };
    s.change_settings(|x| {
        x.headsets.insert(d.id.0.clone(), choice);
        Ok(())
    })?;
    Ok(Reply::Done(text))
}

/// Makes a microphone that is not on Bluetooth the default one.
pub fn use_other_microphone() -> Result<()> {
    let all = ld_win::audio::endpoints(false)?;
    let default = ld_win::audio::list()?.into_iter().find(|d| !d.output && d.default).map(|d| d.id);
    let inputs: Vec<_> = all.iter().filter(|e| !e.output).collect();
    let other = |e: &&&ld_win::audio::Endpoint| !e.bluetooth();
    if inputs.iter().filter(other).any(|e| Some(&e.id) == default.as_ref()) {
        return Ok(());
    }
    let m = inputs.iter().find(other).ok_or_else(|| LdError::new(Code::NotFound, "This PC has no other microphone. Choose “Music only” or “Keep call mode”."))?;
    ld_win::audio::set_default(&m.id)
}
