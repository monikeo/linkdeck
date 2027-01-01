// SPDX-License-Identifier: GPL-3.0-only
//! The agent. One thread owns the state, this one runs the tray icon, and the rest only pass messages.
#![windows_subsystem = "windows"]

mod bluetooth;
mod commands;
mod details;
mod engine;
mod log;
mod network;
mod other;
mod repair;
mod services;
mod server;
mod shared;
mod undo;
mod update;
mod wifi;

use engine::Msg;
use ld_core::command::Command;
use ld_core::{Code, Result, crash};
use ld_win::pipe::{Access, Listener, agent_name};
use ld_win::tray::{self, Menu, TrayEvent};
use shared::Shared;
use std::sync::mpsc::channel;
use std::time::{Duration, Instant};

const PAUSE_SECONDS: u64 = 600;
const AFTER_CRASH: &str = "--after-crash";

/// Claiming the pipe first also makes sure that only one agent runs per session. After a crash, the old one
/// can hold it for some seconds more, while Windows writes its own report.
fn claim(patience: Duration) -> Result<Listener> {
    let end = Instant::now() + patience;
    loop {
        match Listener::bind(&agent_name(), Access::ThisLogon) {
            Err(e) if e.code == Code::Busy && Instant::now() < end => std::thread::sleep(Duration::from_millis(100)),
            r => return r,
        }
    }
}

/// Runs in the agent that has just crashed.
fn come_back(crashes: usize) {
    if crashes <= crash::RESTARTS
        && let Ok(me) = std::env::current_exe()
    {
        let _ = std::process::Command::new(me).args(["--background", AFTER_CRASH]).spawn();
    }
}

fn start() -> Result<()> {
    let has = |flag: &str| std::env::args().any(|a| a == flag);
    let (after_crash, after_update) = (has(AFTER_CRASH), has(update::AFTER));
    let listener = claim(Duration::from_secs(if after_crash || after_update { 30 } else { 0 }))?;
    let (tx, rx) = channel();
    let shared = Shared::open(tx.clone())?;
    shared.log(match (after_crash, shared.careful) {
        _ if after_update => "started after an update",
        (true, _) => "started again after a crash",
        (_, true) => "started carefully after several crashes",
        _ => "started",
    });
    server::start(listener, tx.clone());

    let (s, look) = (shared.clone(), shared.clone());
    let engine = std::thread::Builder::new().name("state".into()).spawn(move || engine::run(&s, rx));
    let engine = engine.map_err(|e| ld_core::LdError::new(ld_core::Code::Windows, format!("LinkDeck could not start ({e}).")))?;

    let menu = move || {
        let m = look.menu.lock().unwrap();
        let mut items = vec![(1, "Open LinkDeck".to_string()), (0, String::new())];
        items.push((2, if m.low_latency { "Turn off low-latency mode" } else { "Turn on low-latency mode" }.into()));
        items.push((3, "Cast to a screen".into()));
        if m.blocking {
            items.push((4, if m.paused { "Resume blocking" } else { "Pause all blocking for 10 minutes" }.into()));
        }
        items.extend([(0, String::new()), (5, "Settings".into()), (6, "Quit LinkDeck".into())]);
        Menu(items)
    };
    let (s, t) = (shared.clone(), tx.clone());
    let sink = move |e: TrayEvent| {
        let m = s.menu.lock().unwrap().clone();
        let _ = t.send(match e {
            TrayEvent::Open | TrayEvent::Shortcut | TrayEvent::Menu(1) => Msg::Window { settings: false, hidden: false },
            TrayEvent::Hover => Msg::Window { settings: false, hidden: true },
            TrayEvent::Menu(2) => Msg::Own(Command::LowLatency { on: !m.low_latency, seconds: None }),
            TrayEvent::Menu(3) => Msg::Own(Command::OpenCast),
            TrayEvent::Menu(4) if m.paused => Msg::Own(Command::BlockResume),
            TrayEvent::Menu(4) => Msg::Own(Command::BlockPause { seconds: PAUSE_SECONDS }),
            TrayEvent::Menu(5) => Msg::Window { settings: true, hidden: false },
            TrayEvent::Menu(6) => Msg::Own(Command::Quit),
            TrayEvent::Menu(_) => return,
            TrayEvent::Ending => return wifi::close_journal(&s),
        });
    };
    let x = shared.settings();
    let result = tray::run("LinkDeck", x.shortcut.then_some(x.shortcut_key), menu, sink, |remote, held| {
        let _ = shared.tray.set(remote);
        let _ = tx.send(Msg::Tray { remote, shortcut_missing: x.shortcut_text().filter(|_| !held) });
    });
    let _ = engine.join();
    result
}

fn main() {
    ld_win::crash::watch("agent", Some(crash::folder()), come_back);
    ld_win::taskbar::one_app();
    if let Err(e) = start() {
        // There is no console and maybe no tray yet, so the reason goes to the log and the exit code.
        log::write(&crash::folder(), &format!("not started: {}", e.message));
        std::process::exit(e.code.exit_code());
    }
}
