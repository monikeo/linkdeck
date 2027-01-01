// SPDX-License-Identifier: GPL-3.0-only
//! The broker. Windows starts it when the agent needs an administrator action. It checks who is calling,
//! checks every value again, asks the person when the action is risky, does it, and exits when idle.

mod update;
mod work;

use ld_core::{Code, LdError, Result};
use ld_ipc::broker::{ANSWER_TIME, Action, AdapterChange, Answer, RemoveRules, Request, Response};
use ld_ipc::{recv, send};
use ld_win::pipe::{self, Access, Listener, Pipe};
use ld_win::{netcfg, registry, service, system, wfp};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::Receiver;
use std::time::{Duration, Instant};
use work::Held;

const IDLE: Duration = Duration::from_secs(60);
const MAX_CALLERS: usize = 4;

fn main() {
    ld_win::crash::watch("helper service", None, |_| {});
    let result = match std::env::args().nth(1).as_deref() {
        None => service::run(service::BROKER, serve),
        Some("install") => install(),
        Some("uninstall") => work::uninstall(),
        Some("ask-restore") => ask_restore(),
        // Only the agent does this, and only after Windows asked for an administrator.
        Some("update") => update::run(&std::env::args().nth(2).unwrap_or_default(), &std::env::args().nth(3).unwrap_or_default()),
        Some(_) => Err(LdError::new(Code::BadRequest, "Use install or uninstall. LinkDeck starts this program itself when it needs it.")),
    };
    if let Err(e) = result {
        eprintln!("{}", e.message);
        std::process::exit(e.code.exit_code());
    }
}

fn install() -> Result<()> {
    if !system::is_admin() {
        return Err(LdError::new(Code::NeedsAdmin, "Installing the services needs an administrator."));
    }
    let own = std::env::current_exe().map_err(|e| LdError::new(Code::Windows, format!("This program could not find its own folder ({e}).")))?;
    let folder = own.parent().ok_or_else(|| LdError::new(Code::Windows, "This program has no folder."))?;
    service::install(folder)?;
    registry::number_install()?;
    registry::note_version(env!("CARGO_PKG_VERSION"))?;
    // Blocking works without this. Only the notices about it would be missing.
    if let Err(e) = wfp::guard_may_watch(true) {
        println!("LinkDeck cannot tell when a page was stopped. {}", e.message);
    }
    println!("LinkDeck's services are installed. The guard stays off until you turn it on.");
    Ok(())
}

/// Windows runs this after the guard failed three times. It has only the guard's limited rights,
/// so it asks the broker, which may change name servers, to put the old ones back.
fn ask_restore() -> Result<()> {
    service::start(service::BROKER)?;
    let lost = |_| LdError::new(Code::Windows, "The helper service did not answer.");
    let mut p = pipe::connect(pipe::BROKER, Duration::from_secs(10)).map_err(lost)?;
    if !p.owned_by_service() {
        return Err(LdError::new(Code::Blocked, "Another program pretends to be the helper service."));
    }
    p.timeout = Some(Duration::from_secs(30));
    send(&mut p, &Request::new(Action::Adapter(AdapterChange::RestoreNames))).map_err(lost)?;
    recv::<Response>(&mut p).map_err(lost)?.map(|_| ())
}

fn serve(stop: Receiver<()>) -> u32 {
    let Ok(mut listener) = Listener::bind(pipe::BROKER, Access::LocalUsers) else { return 1 };
    let held = Arc::new(Held::default());
    // An address test that a power cut interrupted ends now.
    held.end_test();
    if update::sweep_own() {
        return 0;
    }
    let callers = Arc::new(AtomicUsize::new(0));
    let (mut last, mut exit) = (Instant::now(), 0);
    loop {
        if stop.try_recv().is_ok() {
            break;
        }
        match listener.accept(Some(Duration::from_millis(500))) {
            Ok(Some(p)) if callers.load(Ordering::SeqCst) < MAX_CALLERS => {
                callers.fetch_add(1, Ordering::SeqCst);
                let (held, callers) = (held.clone(), callers.clone());
                std::thread::spawn(move || {
                    call(p, &held);
                    callers.fetch_sub(1, Ordering::SeqCst);
                });
            }
            Ok(_) => {}
            Err(_) => {
                exit = 1;
                break;
            }
        }
        held.tick();
        if callers.load(Ordering::SeqCst) > 0 || held.waiting() {
            last = Instant::now();
        } else if last.elapsed() > IDLE {
            break;
        }
    }
    held.end_test();
    exit
}

fn call(mut p: Pipe, held: &Held) {
    p.timeout = Some(Duration::from_secs(10));
    let Ok(request) = recv::<Request>(&mut p) else { return };
    let response = allowed(&p, &request).and_then(|()| work::act(request.action, held));
    if send(&mut p, &response).is_err() {
        // Nobody knows the numbers of the new filters, so nobody could ever remove them.
        if let Ok(Answer::Rules(ids)) = response {
            let _ = work::act(Action::RemoveRules(RemoveRules::These(ids)), held);
        }
        return;
    }
    // Lets the answer arrive before the pipe closes.
    let _ = std::io::Read::read(&mut p, &mut [0; 1]);
}

/// Who is calling, whether the values make sense, and whether the person agrees.
fn allowed(p: &Pipe, request: &Request) -> Result<()> {
    let peer = p.peer()?;
    let again = agreed_before(&request.action);
    let safe = again || matches!(request.action, Action::Adapter(AdapterChange::RestoreNames));
    let names: &[&str] = if safe { &["ld-agent.exe", "ld-broker.exe", "ld-guard.exe"] } else { &["ld-agent.exe"] };
    if !peer.is_ours(names) || !peer.same_publisher() {
        return Err(LdError::new(Code::Blocked, "Only LinkDeck itself may use its helper service."));
    }
    request.check()?;
    match request.question() {
        Some(q) if !again => system::ask_user(peer.session, "LinkDeck", &q, ANSWER_TIME),
        _ => Ok(()),
    }
}

/// The person let this adapter's lookups go to the guard, and has not taken that back: the old servers are
/// still written down where only an administrator can write. Doing it once more after another program undid
/// it is a repair, so it needs no second yes, and the guard may ask for it too.
fn agreed_before(action: &Action) -> bool {
    matches!(action, Action::Adapter(AdapterChange::GuardNames { adapter }) if netcfg::saved_name_servers(adapter).is_some())
}
