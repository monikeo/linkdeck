// SPDX-License-Identifier: GPL-3.0-only
//! `ld`: the same commands as the window, for people who type and for scripts.

mod args;
mod print;

use args::{Call, What};
use ld_core::command::{BlockTarget, Command, Reply, Secret};
use ld_core::repair::Outcome;
use ld_core::rules::StepKind;
use ld_core::{Code, LdError, Result};
use ld_ipc::Client;
use ld_win::pipe::{self, Pipe};
use std::io::{IsTerminal, Write};
use std::time::Duration;

/// Connects to the agent. With `start`, an agent that does not run is started first.
fn agent(start: bool) -> Result<Client<Pipe>> {
    let name = pipe::agent_name();
    let p = match pipe::connect(&name, Duration::from_millis(300)) {
        Ok(p) => p,
        Err(_) if !start => return Err(LdError::new(Code::NotFound, "LinkDeck is not running.")),
        Err(_) => {
            let missing = |e: std::io::Error| LdError::new(Code::NotFound, format!("LinkDeck's background program did not start ({e}). Install LinkDeck again."));
            let program = std::env::current_exe().map_err(missing)?.with_file_name("ld-agent.exe");
            std::process::Command::new(program).arg("--background").spawn().map_err(missing)?;
            pipe::connect(&name, Duration::from_secs(10)).map_err(missing)?
        }
    };
    Client::greet(p)
}

fn ask(command: Command) -> Result<Reply> {
    // Nobody wants LinkDeck to start only to end again.
    agent(command != Command::Quit)?.ask(command)
}

/// Actions for which the helper service may ask first. Its question appears on the screen, not in this window.
fn may_ask(c: &Command) -> bool {
    match c {
        Command::GuardSet { traffic, websites } => *traffic || *websites,
        Command::SettingsSet { key, value } => matches!(key.as_str(), "traffic" | "websites") && value != "off",
        Command::Block { target, .. } => matches!(target, BlockTarget::App(_)),
        _ => matches!(c, Command::AdapterAddress { .. } | Command::AdapterProfile { .. } | Command::DriverRollBack { .. }),
    }
}

/// Without this line, `ld` would seem to hang until the question closes.
fn point_at_question() {
    std::thread::spawn(|| {
        std::thread::sleep(Duration::from_millis(1500));
        eprintln!("LinkDeck asks for your permission in a window on the screen. It closes after 2 minutes.");
    });
}

fn yes(question: &str) -> bool {
    eprint!("{question} [y/N] ");
    let _ = std::io::stderr().flush();
    let mut line = String::new();
    std::io::stdin().read_line(&mut line).is_ok() && matches!(line.trim().to_lowercase().as_str(), "y" | "yes")
}

fn run(what: What, json: bool) -> Result<Reply> {
    match what {
        What::Help => Ok(Reply::Text(args::HELP.into())),
        What::Version => Ok(Reply::Text(format!("LinkDeck {}", env!("CARGO_PKG_VERSION")))),
        What::Ask(c) => {
            if !json && may_ask(&c) && std::io::stderr().is_terminal() {
                point_at_question();
            }
            ask(c)
        }
        What::GuardOn { traffic, websites } => match ask(Command::Status)? {
            Reply::State(s) => run(What::Ask(Command::GuardSet { traffic: traffic || s.settings.traffic, websites: websites || s.settings.websites }), json),
            r => Ok(r),
        },
        What::Devices(kind) => match ask(Command::Status)? {
            Reply::State(s) if json => Ok(Reply::Devices(s.devices.into_values().filter(|d| d.kind == kind).collect())),
            Reply::State(s) => Ok(Reply::Text(print::devices(&s, Some(kind), ld_win::system::now()))),
            r => Ok(r),
        },
        What::Join { name, auth } => {
            let password = if auth == ld_core::wifi::Auth::Open { Secret::default() } else { ld_win::system::read_secret(&format!("Password for {name}: "))? };
            ask(Command::WifiJoin { name, password, auth })
        }
        What::Pair { id } => match ask(Command::BtPair { id: id.clone(), pin: None }) {
            // An older device shows or needs a code. It is asked for only then.
            Err(e) if e.code == Code::NeedsConfirmation && std::io::stdin().is_terminal() => {
                eprintln!("{}", e.message);
                let pin = ld_win::system::read_secret("Code: ")?;
                ask(Command::BtPair { id, pin: Some(pin) })
            }
            r => r,
        },
        What::Report { out } => {
            let r = ask(Command::Report)?;
            let (Reply::Text(t), Some(path)) = (&r, out) else { return Ok(r) };
            std::fs::write(&path, t).map_err(|e| LdError::new(Code::Storage, format!("The report could not be written to {path} ({e}).")))?;
            Ok(Reply::Done(format!("The report is in {path}. Names and addresses in it are replaced by codes. Read it before you share it.")))
        }
        What::Fix { area, dry_run, yes: all } => {
            let plan = ask(Command::Fix { area, dry_run: true, approved: vec![] })?;
            let Reply::Plan(found) = &plan else { return Ok(plan) };
            if dry_run || found.is_empty() {
                return Ok(plan);
            }
            let steps = found.iter().flat_map(|f| f.steps.iter().copied()).filter(|k| k.asks_first() && !k.manual());
            let mut approved: Vec<StepKind> = vec![];
            let ask_here = !all && !json && std::io::stdin().is_terminal();
            if ask_here {
                eprintln!("{}\n", print::plan(found));
            }
            for k in steps {
                if !approved.contains(&k) && (all || ask_here && yes(&format!("If needed: {}?", k.label()))) {
                    approved.push(k);
                }
            }
            ask(Command::Fix { area, dry_run: false, approved })
        }
    }
}

fn exit_code(r: &Result<Reply>) -> i32 {
    match r {
        Ok(Reply::EjectBlocked { .. }) => 1,
        Ok(Reply::Lookup { blocked_by: Some(_), .. }) => 1,
        Ok(Reply::Ping { micros, .. }) if micros.iter().all(Option::is_none) => 1,
        Ok(Reply::Repair { outcome: Outcome::StillBroken, .. }) => 1,
        Ok(Reply::Repair { outcome: Outcome::NeedsConsent, .. }) => 3,
        Ok(_) => 0,
        Err(e) => e.code.exit_code(),
    }
}

/// A reader such as `more` may stop early. That is no reason for an error.
fn say(text: &str) {
    let _ = writeln!(std::io::stdout(), "{text}");
}

fn main() {
    let words: Vec<String> = std::env::args_os().skip(1).map(|a| a.to_string_lossy().into_owned()).collect();
    let (result, json) = match args::parse(&words) {
        Ok(Call { what, json }) => (run(what, json), json),
        Err(m) => (Err(LdError::new(Code::BadRequest, m)), words.iter().any(|w| w == "--json")),
    };
    match &result {
        _ if json => say(&print::json(&result)),
        Ok(r) => say(&print::text(r, ld_win::system::now())),
        Err(e) => {
            eprintln!("{}", e.message);
            if let Some(c) = e.windows {
                eprintln!("Details: Windows code {c:#x}");
            }
        }
    }
    std::process::exit(exit_code(&result));
}
