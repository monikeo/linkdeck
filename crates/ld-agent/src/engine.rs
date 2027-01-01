// SPDX-License-Identifier: GPL-3.0-only
//! The state thread. It never calls anything that can block: reads and commands run on the Windows
//! thread pool and come back as messages.

use crate::server::Out;
use crate::shared::Shared;
use crate::{bluetooth, commands, details, network, other, repair, services, update, wifi};
use ld_core::bluetooth::{PolicyAction, PolicyGuard};
use ld_core::command::{BlockTarget, Command, Reply};
use ld_core::ethernet::{DropCounter, WhenCabled};
use ld_core::model::{Detail, Device, DeviceId, DeviceKind, Event, Evidence, Link, LowLatency, RadioKind, RadioState, State, Subject};
use ld_core::rules::Finding;
use ld_core::{Code, LdError, Result};
use ld_ipc::ServerMsg;
use ld_win::bt::BtEvent;
use ld_win::{system, toast};
use ld_win::tray::{Look, Remote};
use ld_win::wlan::WlanEvent;
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::sync::mpsc::{Receiver, RecvTimeoutError, TrySendError};
use std::time::{Duration, Instant};

/// Something that is read again after Windows says it changed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Topic {
    Wifi,
    Cable,
    Bluetooth,
    Usb,
    Parts,
    Radios,
    Hotspot,
    Audio,
    Location,
    Drivers,
    Faults,
}

/// What a read found.
pub enum Change {
    Event(Event),
    /// Every device of one kind. Devices that are missing from the list are gone.
    List(DeviceKind, Vec<Device>),
}

pub enum Msg {
    Event(Event),
    /// A list outside the state changed.
    Tell(Subject),
    Changed(Topic),
    Read(Topic, Vec<Change>),
    Wlan(WlanEvent),
    Bt(BtEvent),
    /// Somebody changed a setting of a network adapter.
    Adapters,
    Power(bool),
    Joined(u64, Out),
    Gone(u64),
    Subscribe(u64),
    Unsubscribe(u64),
    Request { client: u64, request: u32, command: Command },
    /// An entry of the action list was looked up, and this command takes it back.
    Undo { client: Option<(u64, u32)>, id: i64, command: Result<Command> },
    /// Block rules whose time is up, and when the next one ends.
    Expired { due: Vec<BlockTarget>, next: Option<i64> },
    /// A command from LinkDeck itself: the tray menu, a timer or a rule.
    Own(Command),
    Finished { job: u64, result: Result<Reply> },
    /// `shortcut_missing` names a shortcut that another program holds.
    Tray { remote: Remote, shortcut_missing: Option<String> },
    Window { settings: bool, hidden: bool },
    /// A quiet notice, at most one per `about` and hour. With an offer it has a button.
    Notice { about: String, title: String, text: String, offer: Option<Offer> },
    /// Windows could not show a notice with a button, so it is shown without one.
    Plain { title: String, text: String },
    /// Somebody pressed the button on a notice.
    Accepted(Command),
    /// The question about a new version got no answer. It is asked again after this time.
    LookAgain(Duration),
    /// Blocking was switched, paused or resumed.
    Blocking { on: bool, paused_until: Option<i64> },
    Quit,
}

/// What the button on a notice does.
pub struct Offer {
    pub label: &'static str,
    pub command: Command,
}

#[derive(Clone, Debug, PartialEq)]
enum Timer {
    Deadline(u64),
    Faults,
    Tell,
    Trim,
    Behind,
    Again(Topic),
    Reconnect { second: bool },
    RadioCheck,
    LateRadios,
    LowLatencyEnds,
    Expiry,
    Resume,
    HttpRule,
    Update,
}

struct Client {
    out: Out,
    subscribed: bool,
    /// Too many events are waiting, so this client gets a snapshot once there is room.
    behind: bool,
    /// Answers that found the queue full. They are never dropped.
    late: VecDeque<ServerMsg>,
}

struct Job {
    lane: &'static str,
    client: Option<(u64, u32)>,
    name: String,
    aloud: bool,
}

/// A command on its way, and who asked for it. LinkDeck itself asks without a client.
struct Ask {
    client: Option<(u64, u32)>,
    command: Command,
    /// The entry of the action list that this command takes back.
    undoes: Option<i64>,
    /// It began with a notice, so its result is one too.
    aloud: bool,
}

#[derive(Default)]
struct Lane {
    running: Option<u64>,
    waiting: VecDeque<Ask>,
}

struct Engine {
    s: Arc<Shared>,
    state: State,
    clients: HashMap<u64, Client>,
    jobs: HashMap<u64, Job>,
    lanes: HashMap<&'static str, Lane>,
    next_job: u64,
    timers: Vec<(Instant, Timer)>,
    /// Topics being read now. True means that something changed again meanwhile.
    reading: HashMap<Topic, bool>,
    tray: Option<Remote>,
    /// Somebody has a window open.
    watched: bool,
    /// Lists that changed in the last moment. A burst becomes one message.
    told: HashSet<Subject>,
    /// Only while “always on” may have to rest on a low battery.
    battery: Option<system::BatteryWatch>,
    trimmed: Option<Instant>,
    noticed: HashMap<String, Instant>,
    policies: PolicyGuard,
    cable_drops: HashMap<DeviceId, DropCounter>,
    wifi_drops: DropWindow,
    bluetooth_drops: DropWindow,
    /// The user or LinkDeck cut Wi-Fi on purpose, so it does not count as a drop.
    expected_cut: Option<Instant>,
    wifi_was_up: bool,
    /// The network to return to when the cable is pulled.
    parked: Option<String>,
    when_cabled: WhenCabled,
    update_check: bool,
    asleep: bool,
    /// The hotspot was on when the PC went to sleep.
    hotspot_slept: bool,
}

/// Drops in the last ten minutes, for the radio clash rule.
#[derive(Default)]
pub struct DropWindow(VecDeque<Instant>);

impl DropWindow {
    fn add(&mut self) {
        self.0.push_back(Instant::now());
    }
    fn count(&mut self) -> u32 {
        while self.0.front().is_some_and(|t| t.elapsed() > Duration::from_secs(600)) {
            self.0.pop_front();
        }
        self.0.len() as u32
    }
}

pub fn run(s: &Arc<Shared>, rx: Receiver<Msg>) {
    let mut e = Engine {
        s: s.clone(),
        state: State { settings: s.settings(), ..State::default() },
        clients: HashMap::new(),
        jobs: HashMap::new(),
        lanes: HashMap::new(),
        next_job: 0,
        timers: vec![],
        reading: HashMap::new(),
        tray: None,
        watched: false,
        told: HashSet::new(),
        battery: None,
        trimmed: None,
        noticed: HashMap::new(),
        policies: PolicyGuard::default(),
        cable_drops: HashMap::new(),
        wifi_drops: DropWindow::default(),
        bluetooth_drops: DropWindow::default(),
        expected_cut: None,
        wifi_was_up: false,
        parked: None,
        when_cabled: s.settings().when_cabled,
        update_check: s.settings().update_check,
        asleep: false,
        hotspot_slept: false,
    };
    // The watchers live as long as this function.
    let _watchers = other::watch(s);
    system::efficiency_mode(true);
    for t in [Topic::Location, Topic::Radios, Topic::Wifi, Topic::Cable, Topic::Bluetooth, Topic::Usb, Topic::Parts, Topic::Hotspot, Topic::Audio, Topic::Drivers] {
        e.read(t);
    }
    e.after(Duration::from_secs(5), Timer::Faults);
    e.after(Duration::from_secs(1), Timer::Expiry);
    e.after(Duration::from_secs(60), Timer::Trim);
    services::forget_lost_rules(s);
    services::follow_guard(s);
    services::follow_stops(s);
    let own = s.clone();
    system::spawn(move || {
        services::complete_old_rules(&own);
        services::remind_guard(&own);
    });
    if s.settings().http_pages {
        // A browser can have come or gone since the last start.
        e.after(Duration::from_secs(3), Timer::HttpRule);
    }
    if e.update_check && !s.careful {
        // The start of the PC is over by then, and it is online.
        e.after(Duration::from_secs(120), Timer::Update);
    }

    loop {
        let next = e.timers.iter().map(|t| t.0).min();
        let msg = match next {
            Some(at) => match rx.recv_timeout(at.saturating_duration_since(Instant::now())) {
                Ok(m) => Some(m),
                Err(RecvTimeoutError::Timeout) => None,
                Err(RecvTimeoutError::Disconnected) => return,
            },
            None => match rx.recv() {
                Ok(m) => Some(m),
                Err(_) => return,
            },
        };
        match msg {
            Some(Msg::Quit) => break,
            Some(m) => e.take(m),
            None => e.fire(),
        }
    }
    // Low-latency mode, held devices and pauses end with their guards.
    s.latency.lock().unwrap().take();
    s.holds.lock().unwrap().clear();
    wifi::close_journal(s);
    s.log("stopped");
    if let Some(t) = e.tray {
        t.quit();
    }
}

impl Engine {
    fn after(&mut self, time: Duration, timer: Timer) {
        self.timers.retain(|t| t.1 != timer);
        self.timers.push((Instant::now() + time, timer));
    }

    fn cancel(&mut self, timer: &Timer) {
        self.timers.retain(|t| t.1 != *timer);
    }

    fn fire(&mut self) {
        let now = Instant::now();
        let (due, rest) = std::mem::take(&mut self.timers).into_iter().partition(|t| t.0 <= now);
        self.timers = rest;
        for (_, t) in Vec::from_iter::<Vec<(Instant, Timer)>>(due) {
            self.timer(t);
        }
    }

    fn timer(&mut self, t: Timer) {
        match t {
            Timer::Deadline(job) => self.late(job),
            Timer::Faults => self.read(Topic::Faults),
            Timer::Tell => self.tell_now(),
            Timer::Trim => self.trim(),
            Timer::Behind => self.catch_up(),
            Timer::Again(topic) => self.read(topic),
            Timer::Reconnect { second } => self.reconnect(second),
            Timer::RadioCheck => {
                self.read(Topic::Radios);
                self.read(Topic::Wifi);
                self.after(Duration::from_secs(2), Timer::Faults);
                // Windows connects Wi-Fi again after sleep, also with a cable in.
                self.cable();
            }
            Timer::LateRadios => self.read(Topic::Radios),
            Timer::LowLatencyEnds => self.start(None, Command::LowLatency { on: false, seconds: None }),
            Timer::Expiry => self.expiry(),
            Timer::HttpRule => {
                let s = self.s.clone();
                system::spawn(move || services::follow_http(&s));
            }
            Timer::Update => {
                self.after(update::OFTEN, Timer::Update);
                let s = self.s.clone();
                system::spawn(move || update::daily(&s));
            }
            Timer::Resume => {
                // Blocking resumed by itself, in the broker and in the guard.
                self.blocking(true, None);
            }
        }
    }

    fn take(&mut self, m: Msg) {
        match m {
            Msg::Event(e) => self.apply(e),
            Msg::Tell(what) => self.tell(what),
            Msg::Changed(t) => {
                // The sign-in page of a hotel or a train often has no encryption, and it must open at once.
                if t == Topic::Cable && self.state.settings.http_pages {
                    self.after(Duration::from_millis(300), Timer::HttpRule);
                }
                if matches!(t, Topic::Cable | Topic::Wifi) {
                    network::adapters_changed();
                }
                if t == Topic::Radios {
                    // Windows lists a radio that was just plugged in a moment after it tells about it.
                    self.after(Duration::from_secs(3), Timer::LateRadios);
                }
                self.read(t);
            }
            Msg::Read(t, changes) => self.finished_reading(t, changes),
            Msg::Wlan(e) => self.wlan(e),
            Msg::Bt(e) => self.bluetooth(e),
            // The guard repairs what it can within a second or two. Whatever is left then is a fault.
            Msg::Adapters if self.state.settings.websites => self.after(Duration::from_secs(5), Timer::Faults),
            Msg::Adapters => {}
            Msg::Power(awake) => self.power(awake),
            Msg::Joined(id, out) => {
                self.clients.insert(id, Client { out, subscribed: false, behind: false, late: VecDeque::new() });
            }
            Msg::Gone(id) => {
                self.clients.remove(&id);
                self.watch();
            }
            Msg::Subscribe(id) => {
                if let Some(c) = self.clients.get_mut(&id) {
                    c.subscribed = true;
                    c.behind = true;
                }
                self.watch();
                self.catch_up();
            }
            Msg::Unsubscribe(id) => {
                if let Some(c) = self.clients.get_mut(&id) {
                    c.subscribed = false;
                    c.behind = false;
                }
                self.watch();
            }
            Msg::Request { client, request, command } => self.start(Some((client, request)), command),
            Msg::Own(c) => self.start(None, c),
            Msg::Undo { client, id, command } => match command {
                // Without a rule of the person's own, “Allow” adds an exception. Undoing a block must not.
                Ok(Command::Unblock { target, seconds: None }) => self.queue(Ask { client, command: Command::BlockEnd { target, only_due: false }, undoes: Some(id), aloud: false }),
                Ok(command) => self.queue(Ask { client, command, undoes: Some(id), aloud: false }),
                Err(e) => self.answer(client, Err(e)),
            },
            Msg::Expired { due, next } => {
                for target in due {
                    self.start(None, Command::BlockEnd { target, only_due: true });
                }
                if let Some(at) = next {
                    self.after(Duration::from_secs((at - system::now()).max(1) as u64), Timer::Expiry);
                }
            }
            Msg::Finished { job, result } => self.finished(job, result),
            Msg::Tray { remote, shortcut_missing } => {
                self.tray = Some(remote);
                if let Some(keys) = shortcut_missing {
                    self.notice("shortcut", &format!("{keys} is taken"), "Another program uses it. Choose another letter in LinkDeck's settings.");
                }
                if self.s.careful {
                    self.notice("careful", "LinkDeck crashed several times", "It runs again, but does nothing by itself until the next start, such as reconnecting your devices. The report under Health shows where it failed.");
                }
                self.look(None);
            }
            Msg::Window { settings, hidden } => {
                // Starting a program can take a while on a busy disk.
                let s = self.s.clone();
                system::spawn(move || {
                    if let Err(e) = other::show_window(settings, hidden) {
                        s.log(&format!("window not shown: {}", e.message));
                    }
                });
            }
            Msg::Notice { about, title, text, offer } => self.notice_with(&about, &title, &text, offer),
            Msg::Plain { title, text } => self.look(Some((title, text))),
            Msg::Accepted(command) => self.queue(Ask { client: None, command, undoes: None, aloud: true }),
            Msg::Blocking { on, paused_until } => self.blocking(on, paused_until),
            Msg::LookAgain(time) => {
                if self.update_check {
                    self.after(time, Timer::Update);
                }
            }
            Msg::Quit => {}
        }
    }

    // ---- Events and clients --------------------------------------------------------------------

    fn apply(&mut self, e: Event) {
        if self.watched && matches!(e, Event::Location { allowed: true }) && self.state.location_allowed != Some(true) {
            self.watch_signal();
        }
        let before = match &e {
            Event::Upsert(d) => self.state.devices.get(&d.id).cloned(),
            Event::LinkChanged { id, .. } | Event::Removed(id) => self.state.devices.get(id).cloned(),
            _ => None,
        };
        let old_faults = if matches!(e, Event::Faults(_)) { self.state.faults.clone() } else { vec![] };
        if !self.state.apply(&e) {
            return;
        }
        let seq = self.state.seq;
        for c in self.clients.values_mut().filter(|c| c.subscribed && !c.behind) {
            if let Err(TrySendError::Full(_)) = c.out.try_send(ServerMsg::Event { seq, event: Box::new(e.clone()) }) {
                c.behind = true;
            }
        }
        if self.clients.values().any(|c| c.behind) {
            self.after(Duration::from_millis(250), Timer::Behind);
        }
        self.react(&e, before.as_ref(), &old_faults);
    }

    fn tell(&mut self, what: Subject) {
        // Whoever opens a window later gets a snapshot and asks for everything anyway.
        if self.watched && self.told.insert(what) && self.told.len() == 1 {
            self.after(Duration::from_millis(50), Timer::Tell);
        }
    }

    fn tell_now(&mut self) {
        for what in std::mem::take(&mut self.told) {
            for c in self.clients.values_mut().filter(|c| c.subscribed && !c.behind) {
                // A snapshot also means “ask again”, so nothing has to be remembered here.
                c.behind = matches!(c.out.try_send(ServerMsg::Changed(what)), Err(TrySendError::Full(_)));
            }
        }
        if self.clients.values().any(|c| c.behind) {
            self.after(Duration::from_millis(250), Timer::Behind);
        }
    }

    /// Sends waiting answers, and a snapshot to every client that fell behind.
    fn catch_up(&mut self) {
        let mut waiting = false;
        for c in self.clients.values_mut() {
            while let Some(m) = c.late.pop_front() {
                if let Err(TrySendError::Full(m)) = c.out.try_send(m) {
                    c.late.push_front(m);
                    break;
                }
            }
            if c.behind && c.late.is_empty() {
                c.behind = matches!(c.out.try_send(ServerMsg::Snapshot(Box::new(self.state.clone()))), Err(TrySendError::Full(_)));
            }
            waiting |= c.behind || !c.late.is_empty();
        }
        if waiting {
            self.after(Duration::from_millis(250), Timer::Behind);
        }
    }

    fn answer(&mut self, client: Option<(u64, u32)>, result: Result<Reply>) {
        let Some((client, id)) = client else { return };
        let Some(c) = self.clients.get_mut(&client) else { return };
        c.late.push_back(ServerMsg::Reply { id, result: result.map(Box::new) });
        self.catch_up();
    }

    /// Full speed and a live signal while somebody looks, low power as soon as nobody does.
    fn watch(&mut self) {
        let now = self.clients.values().any(|c| c.subscribed);
        if now == self.watched {
            return;
        }
        self.watched = now;
        self.s.watched.store(now, Ordering::SeqCst);
        let s = self.s.clone();
        system::spawn(move || other::watch_defaults(&s));
        system::efficiency_mode(!now);
        self.watch_signal();
        if now {
            // The last signal may be hours old, and nobody announces a new resolution.
            self.read(Topic::Wifi);
            self.read(Topic::Parts);
        } else {
            network::forget_rates();
        }
    }

    fn watch_signal(&self) {
        let s = self.s.clone();
        system::spawn(move || s.follow_signal());
    }

    // ---- Commands ------------------------------------------------------------------------------

    fn start(&mut self, client: Option<(u64, u32)>, command: Command) {
        match &command {
            Command::Status => return self.answer(client, Ok(Reply::State(Box::new(self.state.clone())))),
            Command::Undo { id } => {
                let (s, id) = (self.s.clone(), *id);
                return system::spawn(move || {
                    let command = s.store().way_back(id);
                    s.post(Msg::Undo { client, id, command });
                });
            }
            Command::Quit => {
                self.answer(client, Ok(Reply::Done("LinkDeck is closing.".into())));
                // Leaves the answer a moment to travel.
                let s = self.s.clone();
                system::spawn(move || {
                    std::thread::sleep(Duration::from_millis(200));
                    s.post(Msg::Quit);
                });
                return;
            }
            _ => {}
        }
        self.queue(Ask { client, command, undoes: None, aloud: false });
    }

    fn queue(&mut self, ask: Ask) {
        if matches!(
            ask.command,
            Command::WifiConnect { .. } | Command::WifiJoin { .. } | Command::WifiPin { .. } | Command::WifiDisconnect | Command::RadioSet { .. } | Command::Fix { dry_run: false, .. } | Command::FixFault { .. }
        ) {
            self.expected_cut = Some(Instant::now());
        }
        let lane = ask.command.lane();
        if lane.is_empty() {
            return self.launch(lane, ask);
        }
        self.lanes.entry(lane).or_default().waiting.push_back(ask);
        self.next_in(lane);
    }

    fn next_in(&mut self, lane: &'static str) {
        let l = self.lanes.entry(lane).or_default();
        if l.running.is_some() {
            return;
        }
        if let Some(ask) = l.waiting.pop_front() {
            l.running = Some(self.next_job);
            self.launch(lane, ask);
        }
    }

    fn launch(&mut self, lane: &'static str, ask: Ask) {
        let Ask { client, command, undoes, aloud } = ask;
        let job = self.next_job;
        self.next_job += 1;
        let debug = format!("{command:?}");
        let name = debug.split([' ', '(', '{']).next().unwrap_or_default().to_string();
        self.after(Duration::from_secs(command.deadline_seconds()), Timer::Deadline(job));
        self.jobs.insert(job, Job { lane, client, name, aloud });
        let (s, state) = (self.s.clone(), self.state.clone());
        system::spawn(move || {
            let result = commands::run(&s, &state, command, undoes);
            s.post(Msg::Finished { job, result });
        });
    }

    fn finished(&mut self, job: u64, result: Result<Reply>) {
        // A job that ran out of time was answered already.
        let Some(j) = self.jobs.remove(&job) else { return };
        self.cancel(&Timer::Deadline(job));
        match &result {
            Ok(Reply::Done(text)) if j.aloud => self.look(Some(("LinkDeck".into(), text.clone()))),
            // The person waits for an answer, so neither the hour nor the setting for notices counts.
            Err(e) if j.aloud => self.look(Some(("LinkDeck could not do that".into(), e.message.clone()))),
            _ => {}
        }
        if let Err(e) = &result {
            self.s.log(&format!("{} failed: {} {:?}", j.name, e.code.as_str(), e.windows));
            if j.client.is_none() && !j.aloud && e.code != Code::Cancelled {
                self.notice(&j.name, "LinkDeck could not do that", &e.message);
            }
        }
        self.answer(j.client, result);
        self.free(j.lane, job);
    }

    fn free(&mut self, lane: &'static str, job: u64) {
        if let Some(l) = self.lanes.get_mut(lane).filter(|l| l.running == Some(job)) {
            l.running = None;
            self.next_in(lane);
        }
    }

    fn late(&mut self, job: u64) {
        let Some(j) = self.jobs.remove(&job) else { return };
        self.s.log(&format!("{} ran out of time", j.name));
        self.answer(j.client, Err(LdError::new(Code::Timeout, "Windows did not finish in time. LinkDeck is checking what really happened.")));
        // A timeout proves nothing, so the real state is read again.
        for t in [Topic::Wifi, Topic::Bluetooth, Topic::Radios, Topic::Hotspot, Topic::Usb, Topic::Cable] {
            self.read(t);
        }
        self.free(j.lane, job);
    }

    // ---- Reading -------------------------------------------------------------------------------

    /// Reads a topic on the thread pool. Changes during a read lead to exactly one more read.
    fn read(&mut self, topic: Topic) {
        if let Some(again) = self.reading.get_mut(&topic) {
            *again = true;
            return;
        }
        self.reading.insert(topic, false);
        let (s, state) = (self.s.clone(), self.state.clone());
        let drops = (self.wifi_drops.count(), self.bluetooth_drops.count());
        system::spawn(move || {
            let changes = match topic {
                Topic::Wifi => {
                    let list = wifi::read(&s);
                    wifi::journal(&s, &list);
                    vec![Change::List(DeviceKind::Wifi, list)]
                }
                Topic::Cable => vec![Change::List(DeviceKind::Ethernet, network::read_cables())],
                Topic::Bluetooth => vec![Change::List(DeviceKind::Bluetooth, bluetooth::read(&s, &state))],
                Topic::Usb => vec![Change::List(DeviceKind::Usb, other::read_usb())],
                Topic::Parts => vec![Change::List(DeviceKind::Other, details::read_parts())],
                Topic::Radios => other::read_radios(&s, &state),
                Topic::Hotspot => vec![Change::Event(Event::Hotspot(ld_win::hotspot::read()))],
                Topic::Audio => other::sound_changed(&s),
                Topic::Location => ld_win::features::location_allowed().map(|allowed| Change::Event(Event::Location { allowed })).into_iter().collect(),
                Topic::Drivers => {
                    other::note_drivers(&s);
                    vec![]
                }
                Topic::Faults => vec![Change::Event(Event::Faults(ld_core::rules::diagnose(&repair::quick_facts(&s, &state, drops))))],
            };
            s.post(Msg::Read(topic, changes));
        });
    }

    fn finished_reading(&mut self, topic: Topic, changes: Vec<Change>) {
        for c in changes {
            match c {
                Change::Event(e) => self.apply(e),
                Change::List(kind, list) => self.list(kind, list),
            }
        }
        if self.reading.remove(&topic) == Some(true) {
            // Windows often reports one change many times. A short pause turns the burst into one read.
            self.after(Duration::from_millis(300), Timer::Again(topic));
        }
    }

    fn list(&mut self, kind: DeviceKind, list: Vec<Device>) {
        let gone: Vec<DeviceId> = self.state.devices.values().filter(|d| d.kind == kind && !list.iter().any(|n| n.id == d.id)).map(|d| d.id.clone()).collect();
        for id in gone {
            self.apply(Event::Removed(id));
        }
        for mut d in list {
            if let Some(old) = self.state.devices.get(&d.id)
                && d.battery.is_none() {
                    (d.battery, d.battery_at) = (old.battery, old.battery_at);
                }
            if kind == DeviceKind::Ethernet && self.cable_drops.get_mut(&d.id).is_some_and(|c| c.unstable(system::now())) {
                d.note = Some("This cable or dock keeps losing contact. Try another cable first.".into());
            }
            self.apply(Event::Upsert(d));
        }
        if kind != DeviceKind::Bluetooth || bluetooth::listed() {
            self.apply(Event::Loaded(kind));
        }
    }

    /// Side effects of a change that was just applied.
    fn react(&mut self, e: &Event, before: Option<&Device>, old_faults: &[Finding]) {
        match e {
            Event::Upsert(_) | Event::LinkChanged { .. } => {
                let id = match e {
                    Event::Upsert(d) => &d.id,
                    Event::LinkChanged { id, .. } => id,
                    _ => return,
                };
                let Some(d) = self.state.devices.get(id).cloned() else { return };
                let (was, is) = (before.is_some_and(|b| b.link == Link::Connected), d.link == Link::Connected);
                if was != is {
                    self.link_changed(&d, is);
                    self.after(Duration::from_secs(5), Timer::Faults);
                } else if before.is_none_or(|b| b.note != d.note) {
                    self.after(Duration::from_secs(5), Timer::Faults);
                }
            }
            Event::Radio { kind, state } => {
                if *kind == RadioKind::Bluetooth {
                    self.read(Topic::Bluetooth);
                }
                if *kind == RadioKind::Wifi && *state != RadioState::On {
                    self.expected_cut = Some(Instant::now());
                }
                self.after(Duration::from_secs(5), Timer::Faults);
            }
            Event::RadioGone(kind) => {
                if *kind == RadioKind::Bluetooth {
                    self.read(Topic::Bluetooth);
                }
                self.after(Duration::from_secs(5), Timer::Faults);
            }
            // A dock takes its network adapter with it, and that is a pulled cable too.
            Event::Removed(_) if before.is_some_and(|b| b.kind == DeviceKind::Ethernet && b.link == Link::Connected) => {
                self.cable();
                self.after(Duration::from_secs(5), Timer::Faults);
            }
            // At the start the two lists come one after the other, and only together they say something.
            Event::Loaded(DeviceKind::Wifi | DeviceKind::Ethernet) => self.cable(),
            Event::Settings(x) => {
                if x.when_cabled != self.when_cabled {
                    self.when_cabled = x.when_cabled;
                    self.cable();
                }
                if x.update_check != self.update_check {
                    self.update_check = x.update_check;
                    if x.update_check { self.after(Duration::from_secs(1), Timer::Update) } else { self.cancel(&Timer::Update) }
                }
            }
            Event::LowLatency(l) => {
                self.s.menu.lock().unwrap().low_latency = l.on;
                self.cancel(&Timer::LowLatencyEnds);
                if let (true, Some(until)) = (l.on, l.until) {
                    self.after(Duration::from_secs((until - system::now()).max(0) as u64), Timer::LowLatencyEnds);
                }
            }
            Event::Hotspot(_) => {
                let needed = self.state.hotspot.on && self.state.settings.hotspot_always_on;
                if needed && self.battery.is_none() {
                    let s = self.s.clone();
                    self.battery = system::BatteryWatch::new(move || {
                        let s = s.clone();
                        system::spawn(move || other::rest_hotspot_on_low_battery(&s));
                    })
                    .ok();
                } else if !needed {
                    self.battery = None;
                }
            }
            Event::Faults(new) => {
                let fresh: Vec<Finding> = new.iter().filter(|f| !old_faults.iter().any(|o| o.rule == f.rule && o.device == f.device)).cloned().collect();
                for f in fresh {
                    self.s.log(&format!("fault {:?}", f.rule));
                    if !f.steps.is_empty() {
                        let about = f.device.as_ref().map_or_else(|| format!("{:?}", f.rule), |d| d.0.clone());
                        self.notice(&about, &f.title, &f.cause);
                    }
                }
                self.look(None);
            }
            _ => {}
        }
    }

    fn link_changed(&mut self, d: &Device, up: bool) {
        let now = system::now();
        match d.kind {
            DeviceKind::Ethernet => {
                if !up && self.state.loaded.contains(&d.kind) {
                    self.cable_drops.entry(d.id.clone()).or_default().dropped(now);
                }
                self.cable();
            }
            DeviceKind::Wifi if up => self.wifi_was_up = true,
            DeviceKind::Bluetooth => {
                let audio = matches!(d.detail, Detail::Bluetooth { audio: true, .. });
                let by_user = bluetooth::asked_for(&self.s, &d.id);
                if !up {
                    if audio && !by_user && !self.asleep {
                        self.bluetooth_drops.add();
                    }
                    return;
                }
                // Devices that were connected before LinkDeck started are left alone.
                if self.s.careful || !self.state.loaded.contains(&d.kind) {
                    return;
                }
                match self.policies.on_connect(&d.id, d.policy, by_user, now) {
                    PolicyAction::Leave => {}
                    PolicyAction::Disconnect => {
                        self.start(None, Command::BtDisconnect { name: d.id.0.clone() });
                        self.notice(&d.id.0, &format!("{} was disconnected", d.name), "It is set to never connect by itself. Change that under Bluetooth.");
                    }
                    PolicyAction::AskUser => self.notice(&d.id.0, &format!("{} connected", d.name), "Open LinkDeck to disconnect it, or to let it connect every time."),
                    PolicyAction::StopAndAsk => {
                        self.notice(&d.id.0, &format!("{} keeps connecting", d.name), "LinkDeck disconnected it three times and stopped. Turn the device off, or allow it under Bluetooth.");
                    }
                }
            }
            _ => {}
        }
    }

    /// What Wi-Fi does while a cable is in, and after the last one is pulled.
    fn cable(&mut self) {
        if self.s.careful {
            return;
        }
        if let Some(c) = wifi_beside_cable(&self.state, self.when_cabled, &mut self.parked) {
            self.start(None, c);
        }
    }

    fn wlan(&mut self, e: WlanEvent) {
        match e {
            WlanEvent::Connected => {
                // Windows cleared low-latency mode with the old connection.
                if self.state.low_latency.on {
                    let s = self.s.clone();
                    system::spawn(move || {
                        let _ = wifi::engage_low_latency(&s);
                    });
                }
                self.tell(Subject::Networks);
                self.read(Topic::Wifi);
            }
            WlanEvent::Disconnected { reason } => {
                let expected = self.expected_cut.is_some_and(|t| t.elapsed() < Duration::from_secs(20)) || self.asleep;
                if self.wifi_was_up && !expected {
                    self.wifi_drops.add();
                    self.s.wifi_dropped.store(true, Ordering::SeqCst);
                    self.s.log(&format!("wifi dropped, reason {reason:#x}"));
                }
                self.wifi_was_up = false;
                self.tell(Subject::Networks);
                self.read(Topic::Wifi);
            }
            WlanEvent::ConnectFailed { reason } => {
                self.s.log(&format!("wifi connect failed, reason {reason:#x}"));
                self.read(Topic::Wifi);
                self.after(Duration::from_secs(2), Timer::Faults);
            }
            WlanEvent::AdapterChanged => {
                let s = self.s.clone();
                system::spawn(move || s.learn_caps());
                self.read(Topic::Wifi);
                self.read(Topic::Radios);
                self.after(Duration::from_secs(3), Timer::LateRadios);
            }
            WlanEvent::ScanDone => self.tell(Subject::Networks),
            WlanEvent::ScanFailed => {}
            WlanEvent::Signal => {
                // The signal can change many times a second while somebody walks. Every other second is enough.
                if self.watched && !self.timers.iter().any(|t| t.1 == Timer::Again(Topic::Wifi)) {
                    self.after(Duration::from_secs(2), Timer::Again(Topic::Wifi));
                }
            }
        }
    }

    fn bluetooth(&mut self, e: BtEvent) {
        // What Windows reports shows at once, and the radio itself is asked right after (P5).
        if let Some(e) = bluetooth::note(&self.s, e) {
            self.apply(e);
        }
        self.read(Topic::Bluetooth);
    }

    // ---- Time and power ------------------------------------------------------------------------

    /// Removes old history once a day. It needs no clock of its own: every wake-up asks for it.
    fn trim(&mut self) {
        if self.trimmed.is_some_and(|t| t.elapsed() < Duration::from_secs(86_400)) {
            return;
        }
        self.trimmed = Some(Instant::now());
        // A PC that never sleeps is trimmed here again.
        self.after(Duration::from_secs(86_400), Timer::Trim);
        let s = self.s.clone();
        system::spawn(move || {
            if let Err(e) = s.store().trim(system::now()) {
                s.log(&format!("trim failed: {}", e.message));
            }
        });
    }

    fn power(&mut self, awake: bool) {
        self.asleep = !awake;
        self.expected_cut = Some(Instant::now());
        if !awake {
            // Windows switches the hotspot off for the sleep, so the state says little afterwards, and also
            // little when the PC goes back to sleep at once.
            self.hotspot_slept |= self.state.hotspot.on;
            // Hours of sleep are not hours of Wi-Fi.
            let s = self.s.clone();
            return system::spawn(move || wifi::close_journal(&s));
        }
        self.s.log("resumed from sleep");
        self.trim();
        // Nothing is certain after sleep, but nothing disappears from the window either.
        for e in self.state.resume_events() {
            self.apply(e);
        }
        for t in [Topic::Cable, Topic::Wifi, Topic::Radios, Topic::Bluetooth, Topic::Usb, Topic::Hotspot] {
            self.read(t);
        }
        self.after(Duration::from_secs(2), Timer::Reconnect { second: false });
        self.after(Duration::from_secs(7), Timer::Reconnect { second: true });
        self.after(Duration::from_secs(15), Timer::RadioCheck);
    }

    /// One attempt for each favourite, in the user's order.
    fn reconnect(&mut self, second: bool) {
        if self.s.careful {
            return;
        }
        if self.state.radios.get(&RadioKind::Bluetooth) == Some(&RadioState::On) {
            for id in self.s.settings().favourites {
                let away = self.state.devices.get(&DeviceId(id.clone())).is_some_and(|d| d.link != Link::Connected);
                if away {
                    let s = self.s.clone();
                    let state = self.state.clone();
                    system::spawn(move || {
                        let _ = bluetooth::connect(&s, &state, &id);
                    });
                }
            }
        }
        // Right after waking up the connection to share can still be missing, so there is a second try.
        let slept = self.hotspot_slept;
        self.hotspot_slept &= !second;
        if slept && self.s.settings().hotspot_always_on {
            let s = self.s.clone();
            system::spawn(move || {
                if !ld_win::hotspot::read().on {
                    let _ = ld_win::hotspot::set(true);
                }
                s.post(Msg::Changed(Topic::Hotspot));
            });
        }
    }

    /// Removes block rules whose time is up, and sets the timer for the next one.
    fn expiry(&mut self) {
        let s = self.s.clone();
        // The database can be busy with a longer question, and this thread never waits.
        system::spawn(move || {
            let now = system::now();
            let Ok(rules) = s.store().rules() else {
                return s.post(Msg::Expired { due: vec![], next: Some(now + AGAIN) });
            };
            let exceptions: Vec<i64> = s.exceptions.lock().unwrap().iter().map(|e| e.1).collect();
            let next = next_end(rules.iter().filter_map(|r| r.expires_at).chain(exceptions.iter().copied()), now);
            let due = rules.into_iter().filter(|r| r.expires_at.is_some_and(|t| t <= now)).map(|r| r.target).collect();
            s.post(Msg::Expired { due, next });
            // An exception for a while ends when the guard gets the list without it.
            if exceptions.iter().any(|t| *t <= now)
                && let Err(e) = services::configure(&s) {
                    s.log(&format!("guard not told: {}", e.message));
                }
        });
    }

    // ---- Tray ----------------------------------------------------------------------------------

    fn blocking(&mut self, on: bool, paused_until: Option<i64>) {
        {
            let mut m = self.s.menu.lock().unwrap();
            m.blocking = on;
            m.paused = paused_until.is_some();
        }
        self.cancel(&Timer::Resume);
        if let Some(until) = paused_until {
            self.after(Duration::from_secs((until - system::now()).max(1) as u64), Timer::Resume);
        }
        // A new rule may have an end time.
        self.after(Duration::from_secs(1), Timer::Expiry);
    }

    fn look(&self, notice: Option<(String, String)>) {
        let Some(tray) = self.tray else { return };
        let tip = match self.state.faults.first() {
            Some(f) => format!("LinkDeck: {}", f.title),
            None => "LinkDeck".into(),
        };
        tray.update(Look { tip, warn: !self.state.faults.is_empty(), notice });
    }

    fn notice(&mut self, about: &str, title: &str, text: &str) {
        self.notice_with(about, title, text, None);
    }

    fn notice_with(&mut self, about: &str, title: &str, text: &str, offer: Option<Offer>) {
        let hour = Duration::from_secs(3600);
        self.noticed.retain(|_, t| t.elapsed() < hour);
        if self.tray.is_none() || self.noticed.contains_key(about) || !self.s.settings().notices || too_many_pages(about, self.noticed.keys()) {
            return;
        }
        self.noticed.insert(about.into(), Instant::now());
        let Some(offer) = offer else { return self.look(Some((title.into(), text.into()))) };
        let (s, tx) = (self.s.clone(), self.s.sender());
        let (about, title, text) = (about.to_string(), title.to_string(), text.to_string());
        // Windows can take a while for the first one.
        system::spawn(move || {
            let chosen = move |button: bool| {
                let _ = tx.send(if button { Msg::Accepted(offer.command.clone()) } else { Msg::Window { settings: false, hidden: false } });
            };
            if let Err(e) = toast::show(&about, &title, &text, offer.label, chosen) {
                s.log(&format!("notice without its button: {}", e.message));
                s.post(Msg::Plain { title, text });
            }
        });
    }
}

/// A browser with many old pages open must not fill the screen with notices.
fn too_many_pages<'a>(about: &str, lately: impl Iterator<Item = &'a String>) -> bool {
    about.starts_with(services::PAGE) && lately.filter(|a| a.starts_with(services::PAGE)).count() >= 5
}

/// How long to wait before something that should have ended is ended again, in seconds.
const AGAIN: i64 = 300;

/// When to look for ended rules again. One that is over now may fail to end, for example while the helper
/// service cannot start, so it also asks for another look.
fn next_end(ends: impl Iterator<Item = i64>, now: i64) -> Option<i64> {
    ends.map(|t| if t > now { t } else { now + AGAIN }).min()
}

/// What Wi-Fi has to do for the choice “off while a cable is in”. `parked` is the network to return to.
fn wifi_beside_cable(state: &State, choice: WhenCabled, parked: &mut Option<String>) -> Option<Command> {
    let on = |k: DeviceKind| state.devices.values().find(|d| d.kind == k && d.link == Link::Connected);
    let wifi = on(DeviceKind::Wifi).and_then(|d| if let Detail::Wifi { ssid, .. } = &d.detail { Some(ssid.clone()) } else { None });
    if choice == WhenCabled::SwitchOff && on(DeviceKind::Ethernet).is_some() {
        *parked = Some(wifi?);
        return Some(Command::WifiDisconnect);
    }
    // Somebody may have chosen another network in the meantime, and that one stays. The same one can also mean
    // that the cable came out before Wi-Fi was off, and then Wi-Fi goes off in a moment.
    parked.take().filter(|n| wifi.is_none_or(|w| w == *n)).map(|name| Command::WifiConnect { name })
}

/// The low-latency part of the state after a change.
pub fn low_latency_event(on: bool, until: Option<i64>, before_us: Option<u32>, after_us: Option<u32>) -> Event {
    Event::LowLatency(LowLatency { on, until, before_us, after_us })
}

/// A link that was only asked for. It can never hide a confirmed one.
pub fn requested(id: &DeviceId) -> Event {
    Event::LinkChanged { id: id.clone(), link: Link::Connecting, evidence: Evidence::Requested }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stopped_pages_do_not_fill_the_screen() {
        let lately: Vec<String> = (0..5).map(|n| format!("page:site{n}.example")).collect();
        assert!(!too_many_pages("page:x.example", lately[..4].iter()) && too_many_pages("page:x.example", lately.iter()));
        assert!(!too_many_pages("bt:1", lately.iter()), "other notices do not wait for them");
    }

    #[test]
    fn an_end_is_never_forgotten() {
        assert_eq!(next_end([].into_iter(), 1000), None);
        assert_eq!(next_end([1500, 1200].into_iter(), 1000), Some(1200));
        assert_eq!(next_end([900, 1200].into_iter(), 1000), Some(1200), "one that is over does not hide the next one");
        assert_eq!(next_end([900, 9000].into_iter(), 1000), Some(1000 + AGAIN));
    }

    #[test]
    fn wifi_makes_room_for_a_cable_and_comes_back() {
        let device = |id: &str, kind, on| {
            let mut d = Device::new(id, kind, id);
            d.link = if on { Link::Connected } else { Link::Disconnected };
            if kind == DeviceKind::Wifi {
                d.detail = Detail::Wifi { ssid: "Home ".into(), band: None, channel: 0, rssi: None, quality: 0, tx_mbps: 0, rx_mbps: 0, low_latency: false };
            }
            Event::Upsert(d)
        };
        let (mut s, mut parked) = (State::default(), None);
        let off = WhenCabled::SwitchOff;
        s.apply(&device("eth:1", DeviceKind::Ethernet, true));
        assert_eq!(wifi_beside_cable(&s, off, &mut parked), None, "nothing is known about Wi-Fi yet");
        s.apply(&device("wifi:1", DeviceKind::Wifi, true));
        assert_eq!(wifi_beside_cable(&s, WhenCabled::StepBack, &mut parked), None);
        assert_eq!(wifi_beside_cable(&s, off, &mut parked), Some(Command::WifiDisconnect));
        s.apply(&device("wifi:1", DeviceKind::Wifi, false));
        assert_eq!(wifi_beside_cable(&s, off, &mut parked), None);
        s.apply(&device("eth:2", DeviceKind::Ethernet, true));
        s.apply(&Event::Removed(DeviceId("eth:1".into())));
        assert_eq!(wifi_beside_cable(&s, off, &mut parked), None, "another cable is still in");
        s.apply(&Event::Removed(DeviceId("eth:2".into())));
        assert_eq!(wifi_beside_cable(&s, off, &mut parked), Some(Command::WifiConnect { name: "Home ".into() }));
        assert_eq!(wifi_beside_cable(&s, off, &mut parked), None, "once");
        // A cable that comes out again before Wi-Fi is off.
        s.apply(&device("wifi:1", DeviceKind::Wifi, true));
        s.apply(&device("eth:1", DeviceKind::Ethernet, true));
        assert_eq!(wifi_beside_cable(&s, off, &mut parked), Some(Command::WifiDisconnect));
        s.apply(&device("eth:1", DeviceKind::Ethernet, false));
        assert_eq!(wifi_beside_cable(&s, off, &mut parked), Some(Command::WifiConnect { name: "Home ".into() }));
        parked = Some("Work".into());
        assert_eq!(wifi_beside_cable(&s, off, &mut parked), None, "somebody chose another network");
    }
}
