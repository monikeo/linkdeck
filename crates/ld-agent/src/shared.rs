// SPDX-License-Identifier: GPL-3.0-only
//! What the worker threads share. The state itself is not here: it belongs to the state thread.

use crate::engine::Msg;
use crate::log;
use ld_core::caps::Caps;
use ld_core::model::{DeviceId, Event, Policy, State, Subject};
use ld_core::text::Redactor;
use ld_core::traffic::Alert;
use ld_core::{Code, LdError, Result};
use ld_store::{Settings, SettingsFile, Store};
use ld_win::bt::{BtDevice, Hold};
use ld_win::tray::Remote;
use ld_win::wlan::{Interface, LatencyGuard, Wlan, WlanEvent};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};

/// What the tray menu needs to know.
#[derive(Clone, Default)]
pub struct MenuState {
    pub low_latency: bool,
    pub blocking: bool,
    pub paused: bool,
}

pub struct Shared {
    pub folder: PathBuf,
    /// The agent crashed several times in a row. Until the next start it does nothing by itself.
    pub careful: bool,
    caps: Mutex<Caps>,
    wlan: Mutex<Option<Arc<Wlan>>>,
    /// The line to the Wi-Fi service is new, and nobody was told yet.
    renewed: AtomicBool,
    pub menu: Mutex<MenuState>,
    /// LE devices kept connected by LinkDeck.
    pub holds: Mutex<HashMap<u64, Hold>>,
    pub latency: Mutex<Option<LatencyGuard>>,
    /// Paired devices as Windows lists them. A headset can appear twice, as classic and as LE.
    pub bluetooth: Mutex<HashMap<String, BtDevice>>,
    /// Router delay from the user's own checks: (second, microseconds).
    pub lag: Mutex<Vec<(u32, u32)>>,
    /// A lookup that LinkDeck's own rule stopped, and when.
    pub own_block: Mutex<Option<(String, String, i64)>>,
    /// Websites allowed for a while, and until when.
    pub exceptions: Mutex<Vec<(String, i64)>>,
    pub alerts: Mutex<Vec<Alert>>,
    /// The Wi-Fi connection that the journal is recording.
    pub span: Mutex<Option<crate::wifi::Span>>,
    /// Wi-Fi was lost, and nobody had asked for that.
    pub wifi_dropped: AtomicBool,
    /// Somebody has a window open.
    pub watched: AtomicBool,
    pub tray: OnceLock<Remote>,
    store: Mutex<Store>,
    settings: Mutex<Settings>,
    listeners: Listeners,
    codes: Redactor,
    tx: Sender<Msg>,
}

type Listeners = Arc<Mutex<Vec<Sender<WlanEvent>>>>;

/// `None` on a PC without Wi-Fi, which has no such service. Everything else still works there.
fn line_to_wifi(listeners: &Listeners, tx: &Sender<Msg>) -> Option<Arc<Wlan>> {
    let (l, t) = (listeners.clone(), tx.clone());
    let open = Wlan::open(move |e| {
        l.lock().unwrap().retain(|s| s.send(e.clone()).is_ok());
        let _ = t.send(Msg::Wlan(e));
    });
    open.ok().map(Arc::new)
}

impl Shared {
    pub fn open(tx: Sender<Msg>) -> Result<Arc<Self>> {
        let folder = ld_core::crash::folder();
        let store = Store::open(&folder)?;
        let listeners: Listeners = Arc::default();
        let wlan = line_to_wifi(&listeners, &tx);
        Ok(Arc::new(Self {
            careful: ld_win::crash::start_carefully("agent", &folder),
            caps: Mutex::new(ld_win::features::detect(wlan.as_deref())),
            settings: Mutex::new(Settings::load(&folder)),
            store: Mutex::new(store),
            wlan: Mutex::new(wlan),
            renewed: AtomicBool::new(false),
            menu: Mutex::default(),
            holds: Mutex::default(),
            latency: Mutex::default(),
            bluetooth: Mutex::default(),
            lag: Mutex::default(),
            own_block: Mutex::default(),
            exceptions: Mutex::default(),
            alerts: Mutex::default(),
            span: Mutex::default(),
            wifi_dropped: AtomicBool::new(false),
            watched: AtomicBool::new(false),
            tray: OnceLock::new(),
            listeners,
            codes: Redactor::default(),
            folder,
            tx,
        }))
    }

    pub fn store(&self) -> MutexGuard<'_, Store> {
        self.store.lock().unwrap()
    }

    pub fn settings(&self) -> Settings {
        self.settings.lock().unwrap().clone()
    }

    /// Changes the settings and saves them. Nothing changes when saving fails.
    pub fn change_settings<T>(&self, change: impl FnOnce(&mut Settings) -> Result<T>) -> Result<T> {
        let mut s = self.settings.lock().unwrap();
        let mut new = s.clone();
        let out = change(&mut new)?;
        if new != *s {
            new.save(&self.folder)?;
            self.event(Event::Settings(Box::new(new.clone())));
            *s = new;
        }
        Ok(out)
    }

    pub fn post(&self, m: Msg) {
        let _ = self.tx.send(m);
    }

    /// For callbacks that outlive the call that made them.
    pub fn sender(&self) -> Sender<Msg> {
        self.tx.clone()
    }

    pub fn event(&self, e: Event) {
        self.post(Msg::Event(e));
    }

    /// Tells every open window that a list outside the state changed.
    pub fn tell(&self, what: Subject) {
        self.post(Msg::Tell(what));
    }

    /// Every Wi-Fi event from now on. Ask for it before starting the action that causes one.
    pub fn listen(&self) -> Receiver<WlanEvent> {
        let (tx, rx) = channel();
        self.listeners.lock().unwrap().push(tx);
        rx
    }

    /// The line to Windows' Wi-Fi service. The service forgets every line when it restarts, so a dead one is
    /// replaced. Never call this from a Wi-Fi callback: the old line waits for those to end.
    fn line(&self) -> Option<Arc<Wlan>> {
        let mut held = self.wlan.lock().unwrap();
        if held.as_ref().is_some_and(|w| !w.lost()) {
            return held.clone();
        }
        let new = line_to_wifi(&self.listeners, &self.tx);
        let old = std::mem::replace(&mut *held, new.clone());
        drop(held);
        drop(old);
        if let Some(w) = &new {
            *self.caps.lock().unwrap() = ld_win::features::detect(Some(w));
            if self.watched.load(Ordering::SeqCst) {
                let _ = w.watch_signal(true);
            }
            self.log("the line to the Wi-Fi service is new");
            self.renewed.store(true, Ordering::SeqCst);
        }
        new
    }

    /// The Wi-Fi service and its adapters.
    pub fn wlan(&self) -> Option<(Arc<Wlan>, Vec<Interface>)> {
        for _ in 0..2 {
            let w = self.line()?;
            match w.interfaces() {
                Ok(list) => {
                    if self.renewed.swap(false, Ordering::SeqCst) {
                        // Wi-Fi may have connected while nobody listened, and then low-latency mode is off.
                        self.post(Msg::Wlan(WlanEvent::Connected));
                    }
                    return Some((w, list));
                }
                Err(_) if w.lost() => {}
                Err(_) => return None,
            }
        }
        None
    }

    pub fn wifi(&self) -> Result<(Arc<Wlan>, Interface)> {
        let missing = || LdError::new(Code::NotFound, "Windows sees no Wi-Fi adapter. Let LinkDeck check Wi-Fi for the cause.");
        let (w, all) = self.wlan().ok_or_else(missing)?;
        Ok((w, all.into_iter().next().ok_or_else(missing)?))
    }

    pub fn caps(&self) -> Caps {
        *self.caps.lock().unwrap()
    }

    /// A Wi-Fi adapter came or left, and another one can do other things.
    pub fn learn_caps(&self) {
        let w = self.line();
        *self.caps.lock().unwrap() = ld_win::features::detect(w.as_deref());
    }

    /// Asks Windows for changes of the signal while somebody looks, and only then. Without location access
    /// Windows keeps this back. The signal is then read when a window opens.
    pub fn follow_signal(&self) {
        static ONE: Mutex<()> = Mutex::new(());
        let Some(w) = self.line() else { return };
        let _one = ONE.lock().unwrap();
        match w.watch_signal(self.watched.load(Ordering::SeqCst)) {
            Err(e) if e.code != Code::NeedsLocation => self.log(&format!("signal not watched: {}", e.message)),
            _ => {}
        }
    }

    pub fn log(&self, line: &str) {
        log::write(&self.folder, line);
    }

    /// A short code that stands for a name in the log and in reports.
    pub fn code(&self, kind: &str, name: &str) -> String {
        self.codes.code(kind, name)
    }

    pub fn policy(&self, id: &DeviceId) -> Policy {
        self.store().policy(id)
    }
}

/// A device named by the user, or a clear error.
pub fn device<'a>(state: &'a State, name: &str, kind: ld_core::model::DeviceKind) -> Result<&'a ld_core::model::Device> {
    state.find(name, Some(kind)).ok_or_else(|| LdError::not_found(name))
}
