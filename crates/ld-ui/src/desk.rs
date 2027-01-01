// SPDX-License-Identifier: GPL-3.0-only
//! What a window knows and does. The flyout and the main window are the same component, so a button
//! works the same in both. How it looks is in `parts` and in one file per screen.

use crate::link::{Link, Up};
use crate::{screens, search};
use ld_core::command::{Command, Reply, Secret};
use ld_core::model::{DeviceKind, State, Subject};
use ld_core::repair::Outcome;
use ld_core::rules::{Area, Finding, StepKind};
use ld_core::{Code, Result};
use ld_win::window::{self, Flyout, Look, Told};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use windows_reactor::*;

pub type To = LocalSender<Msg>;

/// Out of sight for this long, the window ends and gives all its memory back.
const REST: Duration = Duration::from_secs(300);
/// A quicker answer never shows a “loading” ring.
const PATIENCE: Duration = Duration::from_millis(300);
/// A signal can change every second. The open details follow at most this often.
const FACTS_AGAIN: Duration = Duration::from_secs(2);
/// Good news leaves by itself after this long.
const GOOD_NEWS: Duration = Duration::from_secs(6);
/// The broker puts a tested address back after this long.
const TRIAL: Duration = Duration::from_secs(20);

pub static FLYOUT: OnceLock<Flyout> = OnceLock::new();
pub static THEME: OnceLock<WindowTheme> = OnceLock::new();
/// The main window is on the screen.
pub static MAIN_SEEN: AtomicBool = AtomicBool::new(false);
/// This window replaces one that crashed, and says so once.
pub static CAME_BACK: AtomicBool = AtomicBool::new(false);
/// This window replaces one of the version before.
pub static UPDATED: AtomicBool = AtomicBool::new(false);
/// Reaches the flyout's component from another thread.
static DOOR: Mutex<Option<ComponentCompletion<Msg>>> = Mutex::new(None);
static LINK: OnceLock<&'static Link> = OnceLock::new();

pub fn link() -> &'static Link {
    LINK.get_or_init(Link::start)
}

/// Opens the main window on a page, from any thread.
pub fn open_page(page: Page) {
    if let Some(d) = DOOR.lock().unwrap().clone() {
        let _ = d.complete(Msg::Open(page));
    }
}

/// The pages people go to most, for the menu of the taskbar button.
fn taskbar_menu() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    let pages = [Page::Devices, Page::Wifi, Page::Bluetooth, Page::Sound, Page::Settings];
    ONCE.call_once(|| ld_win::taskbar::tasks(pages.iter().map(|p| (p.name().to_string(), format!("--page={}", p.name()))).collect()));
}

/// The flyout opened or closed. Runs on the UI thread.
pub fn flyout_seen(seen: bool) {
    HOME.with_borrow(|h| h.as_ref().map(|h| h.send(Msg::Seen(seen))));
}

thread_local! {
    static HOME: RefCell<Option<To>> = const { RefCell::new(None) };
    static MAIN: RefCell<Option<To>> = const { RefCell::new(None) };
}

/// The main window's first width.
const WIDTH: f64 = 1100.0;
/// The smallest size of the window, with its thin border.
const LEAST: (i32, i32) = (376, 488);

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Page {
    Devices,
    Wifi,
    Bluetooth,
    Sound,
    Ethernet,
    Traffic,
    Health,
    Tools,
    Settings,
}

impl Page {
    pub const ALL: [Self; 9] = [Self::Devices, Self::Wifi, Self::Bluetooth, Self::Sound, Self::Ethernet, Self::Traffic, Self::Health, Self::Tools, Self::Settings];

    pub fn name(self) -> &'static str {
        match self {
            Self::Devices => "Devices",
            Self::Wifi => "Wi-Fi",
            Self::Bluetooth => "Bluetooth",
            Self::Sound => "Sound",
            Self::Ethernet => "Ethernet",
            Self::Traffic => "Traffic",
            Self::Health => "Health",
            Self::Tools => "Tools",
            Self::Settings => "Settings",
        }
    }

    pub fn glyph(self) -> &'static str {
        match self {
            Self::Devices => "\u{E772}",
            Self::Wifi => "\u{E701}",
            Self::Bluetooth => "\u{E702}",
            Self::Sound => "\u{E767}",
            Self::Ethernet => "\u{E839}",
            Self::Traffic => "\u{E9D9}",
            Self::Health => "\u{E95E}",
            Self::Tools => "\u{E90F}",
            Self::Settings => "\u{E713}",
        }
    }

    /// The page of Windows Settings about the same things.
    pub fn in_windows(self) -> Option<&'static str> {
        Some(match self {
            Self::Devices => "ms-settings:connecteddevices",
            Self::Wifi => "ms-settings:network-wifi",
            Self::Bluetooth => "ms-settings:bluetooth",
            Self::Sound => "ms-settings:sound",
            Self::Ethernet => "ms-settings:network-ethernet",
            Self::Traffic => "ms-settings:datausage",
            Self::Health => "ms-settings:troubleshoot",
            Self::Tools | Self::Settings => return None,
        })
    }

    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|p| p.name().eq_ignore_ascii_case(name) || p.name().replace('-', "").eq_ignore_ascii_case(name))
    }

    /// The faults that stand at the top of this screen.
    pub fn area(self) -> Option<Area> {
        match self {
            Self::Wifi => Some(Area::Wifi),
            Self::Bluetooth => Some(Area::Bluetooth),
            Self::Ethernet => Some(Area::Ethernet),
            _ => None,
        }
    }
}

/// Lists that are read only while a screen shows them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum What {
    Networks,
    Saved,
    Sound,
    Blocks,
    Traffic,
    History,
    Connections,
    Drivers,
    Actions,
    Addresses,
    Ports,
}

impl What {
    fn command(self) -> Command {
        match self {
            Self::Networks => Command::WifiList { refresh: false },
            Self::Saved => Command::WifiSaved,
            Self::Sound => Command::AudioList,
            Self::Blocks => Command::BlockList,
            Self::Traffic => Command::NetTop { wait: false },
            Self::History => Command::NetHistory { days: 30 },
            Self::Connections => Command::NetConnections,
            Self::Drivers => Command::JournalDrivers,
            Self::Actions => Command::JournalActions,
            Self::Addresses => Command::NetAddresses,
            Self::Ports => Command::NetOpenPorts,
        }
    }

    /// The change that makes the list old. Without one it is read again only when asked.
    fn subject(self) -> Option<Subject> {
        Some(match self {
            Self::Networks | Self::Saved => Subject::Networks,
            Self::Sound => Subject::Sound,
            Self::Blocks => Subject::Blocking,
            Self::History => Subject::Traffic,
            Self::Drivers => Subject::Drivers,
            Self::Actions => Subject::Actions,
            Self::Traffic | Self::Connections | Self::Addresses | Self::Ports => return None,
        })
    }
}

#[derive(Default)]
pub struct List {
    pub reply: Option<Result<Reply>>,
    asking: bool,
    old: bool,
}

#[derive(Clone, Copy, PartialEq)]
pub enum Mood {
    Good,
    /// LinkDeck needs something from the user. That is no fault, so it is not red.
    Question,
    Bad,
}

/// The last result, shown at the bottom edge.
#[derive(Clone)]
pub struct Said {
    pub number: u32,
    pub mood: Mood,
    pub text: String,
    /// What the user can do about it.
    pub next: Option<(String, Msg)>,
}

/// A question before something that cannot be undone.
#[derive(Clone)]
pub struct Confirm {
    pub title: String,
    pub text: String,
    pub yes: String,
    pub then: Box<Msg>,
}

#[derive(Clone)]
pub enum Msg {
    /// The agent has something new.
    News,
    Asked(What, Box<Result<Reply>>),
    Again(What),
    /// Runs a command. The key names the row that shows the ring.
    Do(String, Command),
    Done(String, Box<Result<Reply>>),
    /// Several commands, one after another. The first one that fails, or that the person refuses, ends it.
    Then(Vec<(String, Command)>),
    Fix(Finding),
    FixApproved(Finding),
    FixNot,
    Go(Page),
    Tab(usize),
    Pane(bool),
    /// Opens the main window on a page.
    Open(Page),
    /// Shows or hides the details of one row.
    Details(String),
    Type(&'static str, String),
    Password(Secret),
    Enter,
    Escape,
    Ask(Confirm),
    Answer(bool),
    Dismiss,
    Copy(String, &'static str),
    Web(&'static str),
    Launch,
    Quiet(u32),
    Patience,
    /// The device with open details changed a moment ago.
    FactsAgain,
    Tick,
    TrialOver,
    Rest,
    MainGone,
    Seen(bool),
    Size(WindowSize),
    LookChanged,
    /// Brings the main window in front of the others.
    Front,
    Drawn,
    Nothing,
}

#[derive(Clone, PartialEq)]
pub struct Start {
    pub flyout: bool,
    pub page: Option<Page>,
}

/// How much room there is, after the user's text size is taken out.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Width {
    Narrow,
    Medium,
    Wide,
}

pub fn width_of(width: f64, text: f64) -> Width {
    match width / text.max(1.0) {
        w if w < 640.0 => Width::Narrow,
        w if w < 1008.0 => Width::Medium,
        _ => Width::Wide,
    }
}

pub struct Desk {
    pub flyout: bool,
    pub page: Page,
    pub tab: usize,
    pub pane: bool,
    pub state: Arc<State>,
    pub up: Up,
    /// The first picture of the agent's state has arrived.
    pub ready: bool,
    pub now: i64,
    pub width: Width,
    pub size: f64,
    pub look: Look,
    /// Results of a check, by the key of the button that ran it.
    pub shown: BTreeMap<String, Reply>,
    pub said: Option<Said>,
    pub confirm: Option<Confirm>,
    /// The fault whose next step needs a yes.
    pub consent: Option<Finding>,
    /// A new address is on trial, until it is kept or goes back.
    pub trial: bool,
    pub open: Option<String>,
    pub password: Secret,
    /// Waited long enough to show a ring.
    pub waited: bool,
    /// Always there, so it can take the focus.
    pub search_box: ElementRef<TextBox>,
    lists: BTreeMap<What, List>,
    /// What follows when the command with this key went well.
    later: BTreeMap<String, Vec<(String, Command)>>,
    busy: BTreeSet<String>,
    fields: BTreeMap<&'static str, String>,
    id: u32,
    seen: bool,
    count: u32,
    quiet: Option<ComponentTimer>,
    tick: Option<ComponentTimer>,
    patience: Option<ComponentTimer>,
    facts_again: Option<ComponentTimer>,
    rest: Option<ComponentTimer>,
    trial_timer: Option<ComponentTimer>,
}

impl Desk {
    pub fn list(&self, what: What) -> Option<&Result<Reply>> {
        self.lists.get(&what)?.reply.as_ref()
    }

    pub fn busy(&self, key: &str) -> bool {
        self.busy.contains(key)
    }

    pub fn field(&self, name: &str) -> &str {
        self.fields.get(name).map_or("", String::as_str)
    }

    pub fn online(&self) -> bool {
        self.up == Up::Ready
    }

    /// The first list of devices is still on its way. Every PC has something on USB, so that list is the sign.
    pub fn reading(&self) -> bool {
        !self.ready || self.state.devices.is_empty() && !self.state.loaded.contains(&DeviceKind::Usb)
    }

    pub fn wide(&self) -> bool {
        self.width == Width::Wide
    }

    pub fn narrow(&self) -> bool {
        self.width == Width::Narrow
    }

    /// Less room than a small window has at the normal text size.
    pub fn tight(&self) -> bool {
        self.size / self.look.text < 280.0
    }

    pub fn is_open(&self, key: &str) -> bool {
        self.open.as_deref() == Some(key)
    }

    fn needs(&self) -> &'static [What] {
        match (self.flyout, self.page, self.tab) {
            // Typing a network's name connects to it.
            (true, ..) if self.field(search::FIELD).is_empty() => &[],
            (true, ..) => &[What::Networks],
            (_, Page::Wifi, _) => &[What::Networks, What::Saved],
            (_, Page::Sound, _) => &[What::Sound],
            (_, Page::Ethernet, _) => &[What::Addresses],
            (_, Page::Traffic, 0) => &[What::Traffic, What::Blocks],
            (_, Page::Traffic, 1) => &[What::History, What::Blocks],
            (_, Page::Traffic, 2) => &[What::Connections],
            (_, Page::Traffic, _) => &[What::Blocks],
            (_, Page::Health, _) => &[What::Actions, What::Drivers],
            (_, Page::Tools, 2) => &[What::Ports],
            _ => &[],
        }
    }

    /// Asks for whatever the screen shows and does not have, or has only in an old version.
    fn refresh(&mut self, cx: &ComponentContext<Self>) {
        if !self.seen {
            return;
        }
        for &what in self.needs() {
            if self.lists.get(&what).is_none_or(|l| l.reply.is_none() || l.old) {
                self.read(what, cx);
            }
        }
    }

    fn read(&mut self, what: What, cx: &ComponentContext<Self>) {
        if what == What::Networks && self.state.location_allowed == Some(false) {
            return;
        }
        let l = self.lists.entry(what).or_default();
        if l.asking {
            return;
        }
        (l.asking, l.old) = (true, false);
        let back = cx.completion();
        link().ask(what.command(), move |r| {
            let _ = back.complete(Msg::Asked(what, Box::new(r)));
        });
    }

    fn run(&mut self, key: String, command: Command, cx: &ComponentContext<Self>) {
        if !self.busy.insert(key.clone()) {
            return;
        }
        if command == Command::UpdateGet {
            // Windows asks for an administrator, and its question has to come to the front.
            ld_win::system::allow_window_in_front();
        }
        let back = cx.completion();
        link().ask(command, move |r| {
            let _ = back.complete(Msg::Done(key, Box::new(r)));
        });
    }

    fn run_all(&mut self, mut all: Vec<(String, Command)>, cx: &ComponentContext<Self>) {
        if all.is_empty() || self.busy(&all[0].0) {
            return;
        }
        let (key, command) = all.remove(0);
        self.later.insert(key.clone(), all);
        self.run(key, command, cx);
    }

    /// Asks for everything Windows knows about the open device. The old answer stays until the new one is there.
    fn read_facts(&mut self, cx: &ComponentContext<Self>) {
        if let Some(id) = self.open.as_deref().and_then(|k| k.strip_prefix(screens::DEVICE)).map(str::to_string) {
            self.run(screens::facts_key(&id), Command::Details { name: id }, cx);
        }
    }

    fn say(&mut self, good: bool, text: String, next: Option<(String, Msg)>, cx: &ComponentContext<Self>) {
        self.count += 1;
        self.quiet = good.then(|| cx.set_timeout(GOOD_NEWS, Msg::Quiet(self.count)));
        self.said = Some(Said { number: self.count, mood: if good { Mood::Good } else { Mood::Bad }, text, next });
    }

    fn done(&mut self, key: String, result: Result<Reply>, cx: &ComponentContext<Self>) {
        self.busy.remove(&key);
        if let Some(rest) = self.later.remove(&key).filter(|_| result.is_ok()) {
            self.run_all(rest, cx);
        }
        match result {
            // The card is gone, and that is answer enough.
            Ok(Reply::Done(_)) if key == "welcomed" => {}
            Ok(Reply::Done(text)) => {
                match key.as_str() {
                    "address" => {
                        self.trial = true;
                        self.trial_timer = Some(cx.set_timeout(TRIAL, Msg::TrialOver));
                    }
                    "keep" | "restore" => self.trial = false,
                    // The answer was about the time before.
                    k if k.starts_with("allow:") => drop(self.shown.remove(screens::SITE_CHECK)),
                    k if k.starts_with("join:") => (self.password, self.open) = (Secret::default(), None),
                    k if k.starts_with("pair:") => {
                        self.shown.remove("nearby");
                        self.password = Secret::default();
                    }
                    "block" => {
                        self.fields.remove("block");
                    }
                    _ => {}
                }
                self.say(true, text, None, cx);
            }
            Ok(Reply::Text(text)) if key == "report" => self.copy(&text, "The report is on the clipboard. Read it before you share it.", cx),
            Ok(r @ Reply::Networks(_)) => {
                self.lists.insert(What::Networks, List { reply: Some(Ok(r)), ..List::default() });
            }
            Ok(Reply::EjectBlocked { message, pid, program, .. }) => {
                let close = pid.map(|pid| {
                    let label = program.map_or("Close it".into(), |p| format!("Close {p}"));
                    (label, Msg::Do("close".into(), Command::CloseProgram { pid }))
                });
                self.say(false, message, close, cx);
            }
            Ok(Reply::Repair { finding, outcome, .. }) => {
                if matches!(outcome, Outcome::Fixed | Outcome::NotApplicable) {
                    self.forget_faults(|f| screens::fault_key(f) == key);
                }
                self.repaired(finding, outcome, cx);
            }
            Ok(Reply::Plan(found)) => {
                let text = match found.len() {
                    0 => "No faults found.".to_string(),
                    1 => "One fault found.".to_string(),
                    n => format!("{n} faults found."),
                };
                self.shown.insert(key, Reply::Plan(found));
                self.say(true, text, None, cx);
            }
            Ok(r) => {
                self.shown.insert(key, r);
            }
            // The reason stands where the details would be.
            Err(e) if key.starts_with(screens::FACTS) => {
                self.shown.insert(key, Reply::Text(e.message));
            }
            // Without a list the reason stands in its place, and saying it twice helps nobody.
            Err(e) if key == "scan" && !matches!(self.list(What::Networks), Some(Ok(_))) => {
                self.lists.entry(What::Networks).or_default().reply = Some(Err(e));
            }
            // An older device shows or needs a code. The row asks for it.
            Err(e) if e.code == Code::NeedsConfirmation && key.starts_with("pair:") => {
                self.open = Some(key);
                self.say(false, e.message, None, cx);
                self.said.iter_mut().for_each(|s| s.mood = Mood::Question);
            }
            Err(e) => {
                let next = match e.code {
                    Code::NeedsLocation => Some(("Allow".into(), Msg::Do("location".into(), Command::AskLocation))),
                    Code::NeedsGuard if self.page != Page::Traffic => Some(("Open Traffic".into(), Msg::Open(Page::Traffic))),
                    _ => None,
                };
                self.say(false, e.message, next, cx);
            }
        }
    }

    /// Takes faults out of the result of the last check, which nobody else keeps up to date.
    fn forget_faults(&mut self, over: impl Fn(&Finding) -> bool) {
        if let Some(Reply::Plan(found)) = self.shown.get_mut("check") {
            found.retain(|f| !over(f));
        }
    }

    fn repaired(&mut self, finding: Option<Finding>, outcome: Outcome, cx: &ComponentContext<Self>) {
        let title = finding.as_ref().map_or("The fault".to_string(), |f| format!("“{}”", f.title));
        match outcome {
            Outcome::Fixed => self.say(true, format!("{title} is fixed."), None, cx),
            Outcome::NotApplicable => self.say(true, "That fault is gone already.".into(), None, cx),
            Outcome::StillBroken => self.say(false, format!("{title} is still there after every step LinkDeck can take. The other steps are for you."), None, cx),
            Outcome::NeedsConsent => self.consent = finding,
        }
    }

    fn copy(&mut self, text: &str, good: &str, cx: &ComponentContext<Self>) {
        match window::copy_text(text) {
            Ok(()) => self.say(true, good.into(), None, cx),
            Err(e) => self.say(false, e.message, None, cx),
        }
    }

    fn go(&mut self, page: Page, cx: &ComponentContext<Self>) {
        if self.page == page {
            return;
        }
        (self.page, self.tab, self.pane, self.open, self.consent) = (page, 0, false, None, None);
        self.password = Secret::default();
        self.entered(cx);
    }

    /// A page or a tab came on screen.
    fn entered(&mut self, cx: &ComponentContext<Self>) {
        self.waited = false;
        self.patience = Some(cx.set_timeout(PATIENCE, Msg::Patience));
        self.tick = None;
        for &what in self.needs() {
            // Lists that nobody announces are read again on every visit. The Blocked tab has parts of that
            // kind: the names refused lately, and the lists on their way.
            if (what.subject().is_none() || what == What::Blocks && self.tab == 3)
                && let Some(l) = self.lists.get_mut(&what) {
                    l.old = true;
                }
        }
        self.refresh(cx);
        // Windows scans only for a list that somebody looks at.
        if !self.flyout && self.page == Page::Wifi && self.seen && self.state.location_allowed != Some(false) {
            self.run("scan".into(), Command::WifiList { refresh: true }, cx);
        }
    }

    fn saw(&mut self, seen: bool, cx: &ComponentContext<Self>) {
        self.seen = seen;
        if !self.flyout {
            MAIN_SEEN.store(seen, Ordering::Relaxed);
        }
        link().seen(self.id, seen);
        self.now = ld_win::system::now();
        if seen {
            self.rest = None;
            self.entered(cx);
            if self.flyout {
                let _ = self.search_box.request_focus();
            }
            return;
        }
        (self.tick, self.patience) = (None, None);
        if self.flyout {
            // The next visit starts clean.
            self.fields.remove(search::FIELD);
            (self.said, self.consent) = (None, None);
            self.rest = Some(cx.set_timeout(REST, Msg::Rest));
        }
    }

    fn news(&mut self, cx: &ComponentContext<Self>) {
        let n = link().look(self.id);
        self.now = ld_win::system::now();
        self.ready |= n.up == Up::Ready;
        let cables = |s: &State| s.devices.values().filter(|d| matches!(d.kind, DeviceKind::Ethernet | DeviceKind::Wifi)).map(|d| (d.id.clone(), d.link)).collect::<Vec<_>>();
        if cables(&n.state) != cables(&self.state) {
            self.lists.entry(What::Addresses).or_default().old = true;
        }
        let back = n.up == Up::Ready && self.up != Up::Ready;
        for (what, l) in &mut self.lists {
            l.old |= back || what.subject().is_some_and(|s| n.stale.contains(&s));
        }
        if n.stale.contains(&Subject::Blocking) {
            // The answer was about the rules of before.
            self.shown.remove(screens::SITE_CHECK);
        }
        let has = |all: &[Finding], f: &Finding| all.iter().any(|x| x.rule == f.rule && x.device == f.device);
        let was = self.state.clone();
        self.forget_faults(|f| has(&was.faults, f) && !has(&n.state.faults, f));
        // The question was about this very fault. If it is gone, so is the question.
        let checked = matches!(self.shown.get("check"), Some(Reply::Plan(p)) if self.consent.as_ref().is_some_and(|c| has(p, c)));
        if !checked && self.consent.as_ref().is_some_and(|c| !has(&n.state.faults, c)) {
            self.consent = None;
        }
        let open = |s: &State| s.devices.values().find(|x| self.is_open(&screens::device_key(x))).cloned();
        let changed = self.open.is_some() && open(&n.state) != open(&self.state);
        (self.state, self.up) = (n.state, n.up);
        if self.up == Up::Replaced {
            // Both windows hear it, and the main one comes back.
            if self.flyout && MAIN.with_borrow(Option::is_some) {
                return;
            }
            crate::start_new((!self.flyout).then_some(self.page));
        }
        if changed && self.seen && self.facts_again.is_none() {
            self.facts_again = Some(cx.set_timeout(FACTS_AGAIN, Msg::FactsAgain));
        }
        let out_of_sight = self.flyout && !self.seen && MAIN.with_borrow(Option::is_none);
        if out_of_sight && matches!(self.up, Up::Lost(_)) && self.ready {
            // The user closed LinkDeck. A window nobody sees goes with it.
            return self.quit();
        }
        self.refresh(cx);
    }

    fn quit(&self) {
        if let Some(f) = FLYOUT.get() {
            f.quit();
        }
    }
}

impl Component for Desk {
    type Input = Start;
    type Message = Msg;

    fn create(start: &Start, cx: &ComponentContext<Self>) -> Self {
        let back = cx.completion();
        let id = link().join(move || {
            let _ = back.clone().complete(Msg::News);
        });
        let to = cx.sender();
        if start.flyout {
            HOME.set(Some(to.clone()));
            *DOOR.lock().unwrap() = Some(cx.completion());
            // Runs once the native window exists and has been filled.
            let _ = cx.run_window(|_| Msg::Drawn);
            if let Some(page) = start.page {
                let _ = to.send(Msg::Open(page));
            }
        } else {
            MAIN.set(Some(to.clone()));
            let _ = cx.run_window(move |w| {
                taskbar_menu();
                window::follow(w.as_raw(), LEAST, move |told| {
                    let _ = to.send(match told {
                        Told::Seen(seen) => Msg::Seen(seen),
                        Told::Look => Msg::LookChanged,
                    });
                });
                Msg::Seen(true)
            });
        }
        let news = link().look(id);
        let sorry = || Said { number: 0, mood: Mood::Bad, text: "The window crashed and was opened again. The report under Health shows where it failed.".into(), next: None };
        let updated = || Said { number: 0, mood: Mood::Good, text: format!("This is LinkDeck {} now.", env!("CARGO_PKG_VERSION")), next: None };
        let once = |flag: &AtomicBool| !start.flyout && flag.swap(false, Ordering::Relaxed);
        Self {
            flyout: start.flyout,
            page: start.page.unwrap_or(Page::Devices),
            tab: 0,
            pane: false,
            ready: news.up == Up::Ready,
            state: news.state,
            up: news.up,
            now: ld_win::system::now(),
            width: if start.flyout { Width::Narrow } else { Width::Wide },
            size: if start.flyout { 360.0 } else { WIDTH },
            look: Look::now(),
            shown: BTreeMap::new(),
            said: once(&CAME_BACK).then(sorry).or_else(|| once(&UPDATED).then(updated)),
            confirm: None,
            consent: None,
            trial: false,
            open: None,
            password: Secret::default(),
            waited: false,
            search_box: ElementRef::new(),
            lists: BTreeMap::new(),
            busy: BTreeSet::new(),
            later: BTreeMap::new(),
            fields: BTreeMap::new(),
            id,
            seen: false,
            count: 0,
            quiet: None,
            tick: None,
            patience: None,
            facts_again: None,
            rest: start.flyout.then(|| cx.set_timeout(REST, Msg::Rest)),
            trial_timer: None,
        }
    }

    fn update(&mut self, message: Msg, cx: &ComponentContext<Self>) {
        match message {
            Msg::News => self.news(cx),
            Msg::Asked(what, r) => {
                let l = self.lists.entry(what).or_default();
                l.asking = false;
                // An error does not wipe a list that is still useful.
                if r.is_ok() || !matches!(l.reply, Some(Ok(_))) {
                    l.reply = Some(*r);
                }
                self.now = ld_win::system::now();
                if what == What::Traffic && self.seen && self.page == Page::Traffic && self.tab == 0 {
                    self.tick = Some(cx.set_timeout(Duration::from_secs(1), Msg::Tick));
                }
                // Nobody announces that a list has arrived.
                if what == What::Blocks && self.seen && screens::is_fetching(self) {
                    self.tick = Some(cx.set_timeout(Duration::from_secs(if screens::is_late(self) { 60 } else { 3 }), Msg::Tick));
                }
                self.refresh(cx);
            }
            Msg::Tick => {
                if self.seen && self.page == Page::Traffic && self.tab == 0 {
                    self.read(What::Traffic, cx);
                }
                if self.seen && screens::is_fetching(self) {
                    self.read(What::Blocks, cx);
                }
            }
            Msg::Again(what) => self.read(what, cx),
            Msg::Do(key, command) => self.run(key, command, cx),
            Msg::Done(key, r) => self.done(key, *r, cx),
            Msg::Then(all) => self.run_all(all, cx),
            Msg::Fix(f) => {
                // Asking at once is better than failing first and asking then.
                match f.steps.iter().find(|s| !s.manual()) {
                    Some(s) if s.asks_first() => {
                        if self.flyout {
                            // The question stands on the fault's card, which the results of a search would hide.
                            self.fields.remove(search::FIELD);
                        }
                        self.consent = Some(f);
                    }
                    _ => self.run(screens::fault_key(&f), Command::FixFault { rule: f.rule, device: f.device, approved: vec![] }, cx),
                }
            }
            Msg::FixApproved(f) => {
                self.consent = None;
                let approved: Vec<StepKind> = f.steps.iter().copied().filter(|s| !s.manual() && s.asks_first()).collect();
                self.run(screens::fault_key(&f), Command::FixFault { rule: f.rule, device: f.device, approved }, cx);
            }
            Msg::FixNot => self.consent = None,
            Msg::Go(page) => self.go(page, cx),
            Msg::Tab(n) if n != self.tab => {
                (self.tab, self.open) = (n, None);
                self.entered(cx);
            }
            Msg::Tab(_) | Msg::Nothing => {}
            Msg::Pane(open) => self.pane = open,
            Msg::Open(page) if !self.flyout => self.go(page, cx),
            Msg::Open(page) => {
                if let Some(main) = MAIN.with_borrow(Clone::clone) {
                    let _ = main.send(Msg::Go(page));
                    let _ = main.send(Msg::Front);
                } else {
                    let policy = WindowPolicy::new().title("LinkDeck").theme(theme());
                    let _ = cx.open_window_with_policy::<Self>(Start { flyout: false, page: Some(page) }, policy);
                }
                if let Some(f) = FLYOUT.get() {
                    f.hide();
                }
            }
            Msg::Details(key) => {
                self.open = if self.is_open(&key) { None } else { Some(key) };
                self.password = Secret::default();
                self.read_facts(cx);
            }
            Msg::Type(name, text) => {
                self.fields.insert(name, text);
                self.refresh(cx);
            }
            Msg::Password(p) => self.password = p,
            Msg::Enter => {
                if let Some(m) = search::find(self).into_iter().find_map(|h| h.act) {
                    self.update(m, cx);
                }
            }
            Msg::Escape => {
                if self.field(search::FIELD).is_empty()
                    && let Some(f) = FLYOUT.get() {
                        f.hide();
                    }
                self.fields.remove(search::FIELD);
            }
            Msg::Ask(c) => self.confirm = Some(c),
            Msg::Answer(yes) => {
                if let Some(c) = self.confirm.take().filter(|_| yes) {
                    self.update(*c.then, cx);
                }
            }
            Msg::Dismiss => self.said = None,
            Msg::Quiet(n) => {
                if self.said.as_ref().is_some_and(|s| s.number == n) {
                    self.said = None;
                }
            }
            Msg::Copy(text, good) => self.copy(&text, good, cx),
            Msg::Web(address) => {
                if let Err(e) = ld_win::features::open(address) {
                    self.say(false, e.message, None, cx);
                }
            }
            Msg::Launch => link().launch(),
            Msg::Patience => self.waited = true,
            Msg::FactsAgain => {
                self.facts_again = None;
                if self.seen {
                    self.read_facts(cx);
                }
            }
            Msg::TrialOver => {
                if std::mem::take(&mut self.trial) {
                    self.say(true, "The earlier address settings are back, because the new ones were not kept.".into(), None, cx);
                }
            }
            Msg::Rest => {
                if !self.seen && MAIN.with_borrow(Option::is_none) {
                    self.quit();
                }
            }
            Msg::MainGone => {
                if !self.seen {
                    self.rest = Some(cx.set_timeout(REST, Msg::Rest));
                }
            }
            Msg::Seen(seen) => self.saw(seen, cx),
            Msg::Size(s) => {
                self.size = s.width;
                self.width = width_of(self.size, self.look.text);
            }
            Msg::LookChanged => {
                self.look = Look::now();
                self.width = width_of(self.size, self.look.text);
            }
            Msg::Front => {
                let _ = cx.activate_window();
            }
            Msg::Drawn => {
                if let Some(f) = FLYOUT.get() {
                    f.drawn();
                }
            }
        }
    }

    fn view(&self, _: &Start, cx: &mut ViewContext<Self>) -> View {
        cx.window_title("LinkDeck");
        let visuals = WindowVisuals::new().backdrop(SystemBackdrop::Mica).theme(theme());
        let to = cx.sender();
        if self.flyout {
            cx.window_visuals(visuals);
            return screens::flyout::view(self, &to);
        }
        cx.on_window_size(cx.callback(Msg::Size));
        cx.window_visuals(visuals.client_size(WIDTH, 760.0));
        screens::main(self, &to)
    }
}

impl Drop for Desk {
    fn drop(&mut self) {
        link().leave(self.id);
        if !self.flyout {
            MAIN.set(None);
            HOME.with_borrow(|h| h.as_ref().map(|h| h.send(Msg::MainGone)));
        }
    }
}

fn theme() -> WindowTheme {
    THEME.get().copied().unwrap_or(WindowTheme::System)
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn large_text_gets_the_narrow_layout_early() {
        assert_eq!(width_of(639.0, 1.0), Width::Narrow);
        assert_eq!(width_of(640.0, 1.0), Width::Medium);
        assert_eq!(width_of(1100.0, 1.0), Width::Wide);
        assert_eq!(width_of(1100.0, 1.5), Width::Medium);
        assert_eq!(width_of(1100.0, 2.0), Width::Narrow);
    }

    #[test]
    fn every_page_has_its_own_name() {
        let names: BTreeSet<_> = Page::ALL.iter().map(|p| p.name()).collect();
        assert_eq!(names.len(), Page::ALL.len());
        assert!(Page::ALL.iter().all(|p| Page::from_name(p.name()) == Some(*p)));
        assert_eq!(Page::from_name("wifi"), Some(Page::Wifi));
    }
}
