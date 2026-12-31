// SPDX-License-Identifier: GPL-3.0-only
//! The guard as a Windows service, under the limited LocalService account.

use ld_guard::Guard;
use ld_win::pipe::{self, Access, Listener};
use ld_win::service;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::Receiver;

const MAX_CALLERS: usize = 16;

fn main() {
    // Windows starts this service again by itself.
    ld_win::crash::watch("guard", None, |_| {});
    if let Err(e) = service::run(service::GUARD, serve) {
        eprintln!("{}", e.message);
        std::process::exit(e.code.exit_code());
    }
}

/// A result other than 0 counts as a failure. After three in a minute, Windows has the broker give
/// name lookups back to the servers from before.
fn serve(stop: Receiver<()>) -> u32 {
    let Some(base) = std::env::var_os("LOCALAPPDATA") else { return 2 };
    let Ok(mut listener) = Listener::bind(pipe::GUARD, Access::LocalUsers) else { return 3 };
    let Ok(guard) = Guard::start(&PathBuf::from(base).join("LinkDeck"), ld_guard::PORT) else { return 4 };
    let shared = guard.clone();
    let callers = Arc::new(AtomicUsize::new(0));
    std::thread::spawn(move || {
        loop {
            let Ok(Some(p)) = listener.accept(None) else { std::process::exit(5) };
            // Only the agent from the same folder, with the same signature, may talk to the guard.
            let ours = p.peer().is_ok_and(|x| x.is_ours(&["ld-agent.exe"]) && x.same_publisher());
            if !ours || callers.load(Ordering::SeqCst) >= MAX_CALLERS {
                continue;
            }
            callers.fetch_add(1, Ordering::SeqCst);
            let (guard, callers) = (shared.clone(), callers.clone());
            std::thread::spawn(move || {
                guard.talk(p);
                callers.fetch_sub(1, Ordering::SeqCst);
            });
        }
    });
    let _ = stop.recv();
    guard.stop();
    0
}
