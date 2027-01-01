// SPDX-License-Identifier: GPL-3.0-only
//! Looks for a new version of LinkDeck, and installs it after a click.

use crate::engine::{Msg, Offer};
use crate::shared::Shared;
use ld_core::command::{Command, Reply};
use ld_core::model::{Event, State};
use ld_core::update::{KEY, Newer, PROJECT, SIGNATURE, SUMS, Version, zip_name};
use ld_core::{Code, LdError, Result};
use ld_win::http::{self, Download};
use ld_win::{features, registry, service, system, update};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

/// One day, and a shorter wait after a failure, such as a PC that is not online yet.
pub const OFTEN: Duration = Duration::from_secs(86_400);
const SOON: Duration = Duration::from_secs(3_600);
pub const AFTER: &str = "--after-update";

fn fetch(url: &str, limit: usize) -> Result<Vec<u8>> {
    match http::get(url, None, limit) {
        Ok(Download::New { body, .. }) => Ok(body),
        Ok(Download::Unchanged) => Err(LdError::new(Code::Protocol, "GitHub gave an unexpected answer.")),
        // GitHub counts the questions of each internet address, and a VPN or a provider shares one among many people.
        Err(e) if matches!(e.windows, Some(403 | 429)) => Err(LdError::new(Code::Busy, "GitHub gets too many questions from your internet address right now. Try again in an hour.")),
        Err(e) => Err(e),
    }
}

/// The newest version with programs for this kind of PC, and whether its list of checksums is signed.
fn newest(answer: &[u8]) -> Result<Option<(Version, bool)>> {
    let all: serde_json::Value = serde_json::from_slice(answer).map_err(|_| LdError::new(Code::Protocol, "GitHub gave an answer that LinkDeck cannot read."))?;
    let of = |r: &serde_json::Value| {
        let v = Version::parse(r["tag_name"].as_str()?.strip_prefix('v')?)?;
        let files: Vec<&str> = r["assets"].as_array()?.iter().filter_map(|a| a["name"].as_str()).collect();
        let whole = r["draft"] != true && files.contains(&zip_name(v).as_str());
        whole.then(|| (v, files.contains(&SUMS) && files.contains(&SIGNATURE)))
    };
    Ok(all.as_array().into_iter().flatten().filter_map(of).max())
}

fn own_folder() -> Option<PathBuf> {
    Some(std::env::current_exe().ok()?.parent()?.to_path_buf())
}

/// A portable copy has no services, and its folder is the person's own business.
fn is_installed() -> bool {
    registry::install_number() != 0 && own_folder().is_some_and(|f| service::protected_folder(&f).is_ok() && f.join("ld-broker.exe").exists())
}

fn look() -> Result<Option<Newer>> {
    let answer = fetch(&format!("https://api.github.com/repos/{PROJECT}/releases?per_page=10"), 2 * 1024 * 1024)?;
    let found = newest(&answer)?.filter(|(v, _)| *v > Version::own());
    Ok(found.map(|(v, signed)| Newer { version: v.to_string(), installs: signed && !KEY.is_empty() && is_installed() }))
}

pub fn check(s: &Shared) -> Result<Reply> {
    let found = look()?;
    s.event(Event::Update(found.clone()));
    Ok(Reply::Done(match found {
        Some(n) => format!("LinkDeck {} is available. You have {}.", n.version, Version::own()),
        None => format!("LinkDeck {} is the newest version.", Version::own()),
    }))
}

/// Once a day while the setting is on. Each new version is told once.
pub fn daily(s: &Shared) {
    let found = match look() {
        Ok(f) => f,
        Err(e) => {
            s.log(&format!("no answer about new versions: {}", e.code.as_str()));
            return s.post(Msg::LookAgain(SOON));
        }
    };
    s.event(Event::Update(found.clone()));
    let Some(n) = found.filter(|n| s.settings().update_told != n.version) else { return };
    s.post(Msg::Notice {
        about: "update".into(),
        title: format!("LinkDeck {} is available", n.version),
        text: format!("You have {}. Your settings stay as they are.", Version::own()),
        offer: Some(Offer { label: if n.installs { "Install" } else { "Open its page" }, command: Command::UpdateGet }),
    });
    let told = s.change_settings(|x| {
        x.update_told = n.version;
        Ok(())
    });
    if let Err(e) = told {
        s.log(&format!("not saved that a version was told: {}", e.code.as_str()));
    }
}

/// Installs the new version, or opens its page where LinkDeck cannot install it.
pub fn get(s: &Arc<Shared>, state: &State) -> Result<Reply> {
    let known = match &state.update {
        Some(n) => Some(n.clone()),
        None => look()?,
    };
    let Some(n) = known else { return Ok(Reply::Done(format!("LinkDeck {} is the newest version.", Version::own()))) };
    if !n.installs {
        features::open(&format!("https://github.com/{PROJECT}/releases/tag/v{}", n.version))?;
        return Ok(Reply::Done(format!("The page of LinkDeck {} is open in your browser.", n.version)));
    }
    let own = own_folder().ok_or_else(|| LdError::new(Code::Windows, "LinkDeck could not find its own folder."))?;
    let folder = s.folder.join("update");
    let result = download(&n.version, &folder).and_then(|()| install(&own, &folder, &n.version));
    let _ = std::fs::remove_dir_all(&folder);
    result?;
    s.log(&format!("updated to {}", n.version));
    // The new one waits until this one is gone.
    std::process::Command::new(own.join("ld-agent.exe")).args(["--background", AFTER]).spawn().map_err(|e| LdError::new(Code::Windows, format!("LinkDeck {} is installed, but it could not start ({e}). Open it from the Start menu.", n.version)))?;
    let s = s.clone();
    system::spawn(move || {
        // Long enough for the answer and the entry in the action list.
        std::thread::sleep(Duration::from_secs(1));
        s.post(Msg::Own(Command::Quit));
    });
    Ok(Reply::Done(format!("LinkDeck {} is installed and starts now.", n.version)))
}

fn download(version: &str, folder: &Path) -> Result<()> {
    let v = Version::parse(version).ok_or_else(|| LdError::new(Code::BadRequest, "That is not a version of LinkDeck."))?;
    let from = |name: &str, limit| fetch(&format!("https://github.com/{PROJECT}/releases/download/v{v}/{name}"), limit);
    let (sums, signature) = (from(SUMS, 64 * 1024)?, from(SIGNATURE, 1024)?);
    let zip = from(&zip_name(v), 64 * 1024 * 1024)?;
    // Windows asks for an administrator only for something that will work.
    if update::check(&sums, &signature, &zip)? != v {
        return Err(LdError::new(Code::Blocked, "The download is another version than its page says. Nothing was installed."));
    }
    let save = || {
        std::fs::create_dir_all(folder)?;
        std::fs::write(folder.join(SUMS), &sums)?;
        std::fs::write(folder.join(SIGNATURE), &signature)?;
        std::fs::write(folder.join(update::ZIP), &zip)
    };
    save().map_err(|e| LdError::new(Code::Storage, format!("The update could not be saved ({e}).")))
}

fn install(own: &Path, folder: &Path, version: &str) -> Result<()> {
    let code = system::run_as_admin(&own.join("ld-broker.exe"), &format!("update \"{}\" {version}", folder.display()))?;
    if code == 0 {
        return Ok(());
    }
    Err(LdError::new(Code::Windows, registry::read(update::REASON).unwrap_or_else(|| "The update was not installed.".into())))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn release(tag: &str, draft: bool, files: &[&str]) -> String {
        let files: Vec<String> = files.iter().map(|f| format!(r#"{{"name":"{f}","size":1}}"#)).collect();
        format!(r#"{{"tag_name":"{tag}","draft":{draft},"prerelease":true,"assets":[{}]}}"#, files.join(","))
    }

    #[test]
    fn the_newest_whole_release_counts() {
        let v = |t: &str| Version::parse(t).unwrap();
        let (a, b) = (zip_name(v("0.2.0")), zip_name(v("0.10.0")));
        let all = [
            release("v0.2.0", false, &[&a, SUMS, SIGNATURE]),
            release("v0.10.0", false, &[&b, SUMS]),
            release("v0.11.0", false, &[SUMS, SIGNATURE]),
            release("v0.12.0", true, &[&zip_name(v("0.12.0"))]),
            release("nightly", false, &[&a]),
        ];
        assert_eq!(newest(format!("[{}]", all.join(",")).as_bytes()).unwrap(), Some((v("0.10.0"), false)), "it has no signature, so only its page opens");
        assert_eq!(newest(format!("[{}]", all[0]).as_bytes()).unwrap(), Some((v("0.2.0"), true)));
        assert_eq!(newest(b"[]").unwrap(), None);
        assert_eq!(newest(br#"{"message":"Not Found"}"#).unwrap(), None);
        assert!(newest(b"<html>").is_err());
    }
}