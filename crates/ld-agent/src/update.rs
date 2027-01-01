// SPDX-License-Identifier: GPL-3.0-only
//! Looks for a new version of LinkDeck, and installs it after a click.

use crate::engine::{Msg, Offer};
use crate::shared::Shared;
use ld_core::command::{Command, Reply};
use ld_core::model::{Event, State};
use ld_core::update::{Newer, PROJECT, SIGNATURE, SUMS, Version, offered, zip_name};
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
        Err(e) if matches!(e.windows, Some(403 | 429)) => Err(LdError::new(Code::Busy, "GitHub gets too many questions from your internet address right now. Try again in an hour.")),
        Err(e) => Err(e),
    }
}

fn file(v: Version, name: &str, limit: usize) -> Result<Vec<u8>> {
    fetch(&format!("https://github.com/{PROJECT}/releases/download/v{v}/{name}"), limit)
}

/// The versions in GitHub's feed, the newest first. A draft can be among them, but its files are not public. The
/// notes of each are in there too, but with every `<` written as `&lt;`, so they cannot add a version.
fn versions(feed: &[u8]) -> Result<Vec<Version>> {
    let text = String::from_utf8_lossy(feed);
    if !text.contains("<feed") {
        return Err(LdError::new(Code::Protocol, "GitHub gave an answer that LinkDeck cannot read."));
    }
    let mut all: Vec<Version> = text.split("<id>").skip(1).filter_map(|p| Version::parse(p.split_once("</id>")?.0.rsplit_once("/v")?.1)).collect();
    all.sort_unstable_by(|a, b| b.cmp(a));
    Ok(all)
}

/// The newest version after `own` with programs for this kind of PC, and whether the project signed it. `file`
/// fetches one of its files, or nothing where the release has no such file.
fn newest(feed: &[u8], own: Version, file: impl Fn(Version, &str) -> Result<Option<Vec<u8>>>) -> Result<Option<(Version, bool)>> {
    for v in versions(feed)?.into_iter().take_while(|v| *v > own).take(3) {
        let Some(sums) = file(v, SUMS)? else { continue };
        if offered(&String::from_utf8_lossy(&sums)).is_some_and(|(listed, _)| listed == v) {
            let signed = file(v, SIGNATURE)?.is_some_and(|s| update::is_ours(&sums, &s));
            return Ok(Some((v, signed)));
        }
    }
    Ok(None)
}
fn own_folder() -> Option<PathBuf> {
    Some(std::env::current_exe().ok()?.parent()?.to_path_buf())
}

/// A portable copy has no services, and its folder is the person's own business.
fn is_installed() -> bool {
    registry::install_number() != 0 && own_folder().is_some_and(|f| service::protected_folder(&f).is_ok() && f.join("ld-broker.exe").exists())
}

/// The feed is a page for everybody. GitHub's interface for programs answers only 60 questions an hour for each
/// internet address, and a VPN or a provider shares one among many people.
fn look() -> Result<Option<Newer>> {
    let feed = fetch(&format!("https://github.com/{PROJECT}/releases.atom"), 2 * 1024 * 1024)?;
    let found = newest(&feed, Version::own(), |v, name| match file(v, name, 64 * 1024) {
        Ok(body) => Ok(Some(body)),
        Err(e) if e.windows == Some(404) => Ok(None),
        Err(e) => Err(e),
    })?;
    Ok(found.map(|(v, signed)| Newer { version: v.to_string(), installs: signed && is_installed() }))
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
    let (sums, signature) = (file(v, SUMS, 64 * 1024)?, file(v, SIGNATURE, 1024)?);
    let zip = file(v, &zip_name(v), 64 * 1024 * 1024)?;    // Windows asks for an administrator only for something that will work.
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

    /// As GitHub writes it, with notes that try to name one more version.
    fn feed(tags: &[&str]) -> Vec<u8> {
        let entries: String = tags.iter().map(|t| format!("<entry>\n<id>tag:github.com,2008:Repository/1518090684/{t}</id>\n<content type=\"html\">&lt;id&gt;x/v9.9.9&lt;/id&gt; \"/releases/tag/v8.8.8\"</content>\n</entry>\n")).collect();
        format!("<?xml version=\"1.0\"?>\n<feed xmlns=\"http://www.w3.org/2005/Atom\">\n<id>tag:github.com,2008:https://github.com/{PROJECT}/releases</id>\n{entries}</feed>").into_bytes()
    }

    fn v(text: &str) -> Version {
        Version::parse(text).unwrap()
    }

    fn list(version: &str) -> Vec<u8> {
        format!("{}  ./{}\n", "ab".repeat(32), zip_name(v(version))).into_bytes()
    }

    #[test]
    fn versions_come_from_the_feed_and_not_from_the_notes() {
        assert_eq!(versions(&feed(&["v0.2.0", "v0.10.0", "nightly", "v0.3.0-beta", "v0.1.0"])).unwrap(), [v("0.10.0"), v("0.2.0"), v("0.1.0")]);
        assert!(versions(&feed(&[])).unwrap().is_empty());
        for odd in [&b""[..], b"<html><id>x/v9.9.9</id></html>", b"{\"message\":\"Not Found\"}"] {
            assert!(versions(odd).is_err(), "a page that is no feed is a fault, and not the news that there is nothing new");
        }
    }

    #[test]
    fn the_newest_whole_release_counts() {
        let all = feed(&["v0.1.0", "v0.3.0", "v0.4.0", "v0.5.0"]);
        // 0.5.0 has no files yet, and the list of 0.4.0 is that of another version.
        let file = |x: Version, name: &str| {
            Ok(match (x.to_string().as_str(), name) {
                ("0.4.0" | "0.3.0", SUMS) => Some(list("0.3.0")),
                (_, SIGNATURE) => Some(vec![1; 64]),
                _ => None,
            })
        };
        assert_eq!(newest(&all, v("0.2.0"), file).unwrap(), Some((v("0.3.0"), false)), "somebody else signed it, so only its page opens");
        assert_eq!(newest(&all, v("0.3.0"), file).unwrap(), None);
        // Nothing newer needs no further question, and a failure is not "nothing new".
        let fails = |_: Version, _: &str| Err(LdError::new(Code::Busy, "no answer"));
        assert_eq!(newest(&all, v("0.5.0"), fails).unwrap(), None);
        assert!(newest(&all, v("0.4.0"), fails).is_err());
    }

    /// The real list and signature of version 0.2.0. Another key needs the files of a release that it signed.
    #[test]
    fn a_real_release_counts_as_signed() {
        if option_env!("LINKDECK_UPDATE_KEY").is_some() {
            return;
        }
        let sums = "60547d74ac3f4925f77ce798fd7d7f2bed669fbd246da7aa1050cc2437f252d7  ./LinkDeck-v0.2.0-arm64.zip\nf492ff80620c840d05317b178567638962bd4c1aa940053c8d4064780af06fcd  ./LinkDeck-v0.2.0-source.zip\ncdbea520f251b434360a978584b3f15eabe7b0260e42dbc81d555deac1ed7727  ./LinkDeck-v0.2.0-x64.zip\n";
        let signature = ld_core::update::hex("5f7a4849a4720ab706ab6e6c707f7699a0727146879da3a8fd97afd3fc6c1b834ef029e9794f0b091da95e0aa01c1e79f704c4b7e111934c4a92df870d26bd60").unwrap();
        let file = |_: Version, name: &str| Ok(Some(if name == SUMS { sums.as_bytes().to_vec() } else { signature.clone() }));
        assert_eq!(newest(&feed(&["v0.2.0"]), v("0.1.0"), file).unwrap(), Some((v("0.2.0"), true)));
    }
}