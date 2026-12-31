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
use std::sync::atomic::AtomicBool;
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
    pub caps: Caps,
    pub wlan: Option<Arc<Wlan>>,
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
    listeners: Arc<Mutex<Vec<Sender<WlanEvent>>>>,
    codes: Redactor,
    tx: Sender<Msg>,
}

impl Shared {
    pub fn open(tx: Sender<Msg>) -> Result<Arc<Self>> {
        let folder = ld_core::crash::folder();
        let store = Store::open(&folder)?;
        let listeners: Arc<Mutex<Vec<Sender<WlanEvent>>>> = Arc::default();
        let (l, t) = (listeners.clone(), tx.clone());
        // A PC without Wi-Fi has no such service. Everything else still works.
        let wlan = Wlan::open(move |e| {
            l.lock().unwrap().retain(|s| s.send(e.clone()).is_ok());
            let _ = t.send(Msg::Wlan(e));
        })
        .ok()
        .map(Arc::new);
        Ok(Arc::new(Self {
            careful: ld_win::crash::start_carefully("agent", &folder),
            caps: ld_win::features::detect(wlan.as_deref()),
            settings: Mutex::new(Settings::load(&folder)),
            store: Mutex::new(store),
            wlan,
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

    pub fn wifi(&self) -> Result<(&Arc<Wlan>, Interface)> {
        let missing = || LdError::new(Code::NotFound, "Windows sees no Wi-Fi adapter. Let LinkDeck check Wi-Fi for the cause.");
        let w = self.wlan.as_ref().ok_or_else(missing)?;
        let i = w.interfaces()?.into_iter().next().ok_or_else(missing)?;
        Ok((w, i))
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
