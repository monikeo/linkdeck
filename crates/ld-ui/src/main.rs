// SPDX-License-Identifier: GPL-3.0-only
//! The LinkDeck window. It shows what the agent knows and sends commands, and decides nothing itself.
#![windows_subsystem = "windows"]

mod desk;
mod link;
mod parts;
mod screens;
mod search;

use desk::{Desk, FLYOUT, Page, Start, THEME};
use ld_win::system::Signal;
use ld_win::window::{self, Flyout, Plan};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use windows_reactor::{App, WindowTheme};

/// The window is closing. A click that still arrives here is for the next one.
static ENDED: AtomicBool = AtomicBool::new(false);

/// Runs `work` for each signal, and passes a signal that came too late on to a new window.
fn on_signal(signal: Arc<Signal>, work: impl Fn() + Send + 'static) {
    std::thread::spawn(move || {
        while signal.wait(None) {
            if ENDED.load(Ordering::SeqCst) {
                return pass_on(&signal);
            }
            work();
        }
    });
}

fn pass_on(signal: &Signal) {
    signal.raise();
    if let Ok(me) = std::env::current_exe() {
        let _ = std::process::Command::new(me).arg("--hidden").spawn();
    }
}

/// Whether the window that runs now ends within these tenths of a second.
fn gone_soon(tenths: u32) -> bool {
    (0..tenths).any(|_| {
        std::thread::sleep(Duration::from_millis(100));
        !Signal::exists("LinkDeck.window")
    })
}

/// Runs in the window that has just crashed. Whoever looked at it gets a new one, on the first page, because
/// the page that was open may be the reason. A second crash soon after is left alone.
fn come_back(crashes: usize) {
    if crashes <= 1
        && desk::MAIN_SEEN.load(Ordering::Relaxed)
        && let Ok(me) = std::env::current_exe()
    {
        let _ = std::process::Command::new(me).arg(AFTER_CRASH).spawn();
    }
}

const AFTER_CRASH: &str = "--after-crash";
const AFTER_UPDATE: &str = "--after-update";

/// Ends this window after an update. Whoever had it open gets the new one, on the same page.
pub fn start_new(page: Option<Page>) -> ! {
    if let Some(p) = page
        && let Ok(me) = std::env::current_exe()
    {
        let _ = std::process::Command::new(me).args([AFTER_UPDATE, &format!("--page={}", p.name())]).spawn();
    }
    std::process::exit(0)
}

fn main() {
    ld_win::crash::watch("window", Some(ld_core::crash::folder()), come_back);
    let args: Vec<String> = std::env::args().skip(1).collect();
    let value = |name: &str| args.iter().find_map(|a| a.strip_prefix(name));
    ld_win::taskbar::one_app();
    // For the install script: write the Start menu entry and end.
    if let Some(folder) = value("--start-entry=") {
        std::process::exit(ld_win::taskbar::start_entry(std::path::Path::new(folder)).map_or_else(|e| e.code.exit_code(), |()| 0));
    }
    let after_crash = args.iter().any(|a| a == AFTER_CRASH);
    let after_update = args.iter().any(|a| a == AFTER_UPDATE);
    if after_crash || after_update {
        // The old one is still there while Windows writes its own report.
        gone_soon(300);
        if after_update { &desk::UPDATED } else { &desk::CAME_BACK }.store(true, Ordering::Relaxed);
    }
    let page = value("--page=").and_then(Page::from_name).or(after_crash.then_some(Page::Devices));
    let Ok(show) = Signal::create("LinkDeck.show") else { return };
    // One window for each session. A second start only shows the first.
    let running = loop {
        match (Signal::claim("LinkDeck.window"), page) {
            (Ok(Some(mine)), _) => break mine,
            (Ok(None), Some(p)) => window::ask_for_page(p as usize),
            // This signal waits for whoever listens next, so it cannot get lost. Windows lets only the program
            // that was just started come to the front, so this one passes that right on.
            (Ok(None), None) => {
                ld_win::system::allow_window_in_front();
                return show.raise();
            }
            (Err(_), _) => return,
        }
        // A window that is just closing no longer hears the question. Then this start opens a new one.
        if !gone_soon(10) {
            return;
        }
    };
    let show = Arc::new(show);
    match value("--theme=") {
        Some("light") => drop(THEME.set(WindowTheme::Light)),
        Some("dark") => drop(THEME.set(WindowTheme::Dark)),
        _ => {}
    }
    // For the tools that take pictures and measure.
    window::NO_FOCUS.store(args.iter().any(|a| a == "--no-focus"), Ordering::Relaxed);
    // The line to the agent comes up while the toolkit loads.
    desk::link();

    let asked = show.clone();
    let made = move |f: Flyout| {
        let _ = FLYOUT.set(f);
        on_signal(asked, move || f.toggle());
        if let Ok(settings) = Signal::create("LinkDeck.settings") {
            on_signal(Arc::new(settings), || desk::open_page(Page::Settings));
        }
    };
    let asked_for = |n: usize| Page::ALL.get(n).copied().into_iter().for_each(desk::open_page);
    let hidden = page.is_some() || args.iter().any(|a| a == "--hidden");
    if window::next_is_flyout(Plan { width: 360, height: 640, hidden }, made, desk::flyout_seen, asked_for).is_ok() {
        let _ = App::run_component::<Desk>(Start { flyout: true, page });
    }

    // From here on the agent starts a new window. A click that came just before is passed on, by this
    // thread or by the one that waits for it.
    ENDED.store(true, Ordering::SeqCst);
    drop(running);
    if show.wait(Some(Duration::from_millis(200))) {
        pass_on(&show);
    }
}
