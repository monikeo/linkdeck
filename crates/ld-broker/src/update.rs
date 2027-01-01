// SPDX-License-Identifier: GPL-3.0-only
//! Puts a new version of LinkDeck in the place of this one. The agent starts this program a second time, with
//! administrator rights, and Windows asks the person first. The helper service itself cannot do any of it.

use ld_core::update::{FILES, SIGNATURE, SUMS, Version};
use ld_core::{Code, LdError, Result};
use ld_ipc::guard;
use ld_win::service::{self, Status};
use ld_win::{netcfg, registry, system, update};
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::process::CommandExt;
use std::path::{Component, Path, PathBuf, Prefix};
use std::time::{Duration, Instant};

const NO_WINDOW: u32 = 0x0800_0000;
const DELETE_ON_CLOSE: u32 = 0x0400_0000;
const SMALL: u64 = 64 * 1024;
const LARGE: u64 = 64 * 1024 * 1024;
/// Says under which number the old files are kept. While it exists, the update has not ended.
const JOURNAL: &str = "update.undo";

/// `wanted` is the version that the person agreed to.
pub fn run(from: &str, wanted: &str) -> Result<()> {
    let result = replace(from, wanted);
    // This program has no window that anybody sees, so the agent shows the reason.
    let _ = match &result {
        Ok(()) => registry::delete(update::REASON),
        Err(e) => registry::write(update::REASON, &e.message),
    };
    result
}

fn replace(from: &str, wanted: &str) -> Result<()> {
    if !system::is_admin() {
        return Err(LdError::new(Code::NeedsAdmin, "Installing an update needs an administrator."));
    }
    let from = Path::new(from);
    if !on_this_pc(from, 8, &|p| std::fs::read_link(p).ok()) {
        return Err(LdError::new(Code::BadRequest, "The update must be in a folder on this PC."));
    }
    let own = own_folder()?;
    service::protected_folder(&own)?;
    let _lock = lock(&own).map_err(|_| LdError::new(Code::Busy, "LinkDeck is busy with its own files. Try again in a minute."))?;
    // Everything is read into memory once and checked there. Nobody can change it between the check and its use.
    let (sums, signature) = (read(&from.join(SUMS), SMALL)?, read(&from.join(SIGNATURE), SMALL)?);
    let zip = read(&from.join(update::ZIP), LARGE)?;
    let version = update::check(&sums, &signature, &zip)?;
    if version <= Version::own() {
        return Err(LdError::new(Code::BadRequest, format!("LinkDeck {} is not older than that.", Version::own())));
    }
    // Another program could have put a genuine version between this one and the offered one in its place.
    if Version::parse(wanted) != Some(version) {
        return Err(LdError::new(Code::Blocked, "The download is another version than the one you chose. Nothing was installed."));
    }
    put_back(&own, &FILES).map_err(|e| LdError::new(Code::Storage, format!("An earlier update is not undone yet ({e}). Restart the PC and try again.")))?;
    sweep(&own, &FILES);
    let place = own.join("update");
    let _ = std::fs::remove_dir_all(&place);
    let result = prepare(&place, &zip).and_then(|()| exchange(&own, &place));
    let _ = std::fs::remove_dir_all(&place);
    result
}

fn own_folder() -> Result<PathBuf> {
    let missing = || LdError::new(Code::Windows, "This program could not find its own folder.");
    std::env::current_exe().ok().and_then(|p| Some(p.parent()?.to_path_buf())).ok_or_else(missing)
}

/// Whether the folder is on a drive of this PC, also behind links. Opening a path to another computer would send
/// the administrator's sign-in there, so every link is read before anything goes through it.
fn on_this_pc(path: &Path, links: u8, link: &dyn Fn(&Path) -> Option<PathBuf>) -> bool {
    let drive = match path.components().next() {
        Some(Component::Prefix(p)) => match p.kind() {
            Prefix::Disk(_) | Prefix::VerbatimDisk(_) => true,
            Prefix::Verbatim(name) => name.to_string_lossy().starts_with("Volume{"),
            _ => false,
        },
        _ => false,
    };
    if !drive || !path.has_root() {
        return false;
    }
    let mut steps: Vec<&Path> = path.ancestors().collect();
    steps.reverse();
    for step in steps {
        if let Some(to) = link(step) {
            let to = step.parent().unwrap_or(step).join(to);
            return links > 0 && path.strip_prefix(step).is_ok_and(|rest| on_this_pc(&to.join(rest), links - 1, link));
        }
    }
    true
}

fn read(path: &Path, limit: u64) -> Result<Vec<u8>> {
    let mut all = vec![];
    let n = File::open(path).and_then(|f| f.take(limit + 1).read_to_end(&mut all));
    match n {
        Ok(n) if n as u64 <= limit => Ok(all),
        _ => Err(LdError::new(Code::NotFound, "The download is not complete. Try again.")),
    }
}

fn prepare(place: &Path, zip: &[u8]) -> Result<()> {
    let file = place.join(update::ZIP);
    std::fs::create_dir(place).and_then(|()| std::fs::write(&file, zip)).map_err(|e| LdError::new(Code::Storage, format!("The update could not be saved ({e}).")))?;
    update::unpack(&file, place, &FILES)
}

fn exchange(own: &Path, place: &Path) -> Result<()> {
    let guarding = matches!(service::status(service::GUARD), Status::Running | Status::Changing);
    let failed = |what: &str, e: io::Error| LdError::new(Code::Storage, format!("{what} ({e})."));
    let done = swap(own, place, &FILES).map_err(|e| failed("The new files could not be put in place", e)).and_then(|()| {
        let _ = service::stop(service::BROKER);
        start(own, guarding)?;
        patient(|| std::fs::remove_file(own.join(JOURNAL))).map_err(|e| failed("The update could not be completed", e))
    });
    let Err(e) = done else { return Ok(()) };
    // Windows does not start the services again by itself while the files change places.
    let _ = service::stop(service::BROKER);
    if guarding {
        let _ = service::stop(service::GUARD);
    }
    let end = match put_back(own, &FILES).map(|()| start(own, guarding)) {
        Ok(Ok(())) => "The old version is back.",
        Ok(Err(_)) => "The old version is back, but not all of it runs. Restart the PC.",
        Err(_) => "The old version could not be put back completely. Restart the PC, or install LinkDeck again.",
    };
    Err(LdError { message: format!("{} {end}", e.message), ..e })
}

/// Sets the services up for the files that are there now, and starts the guard with them. The helper service
/// starts by itself when somebody needs it.
fn start(own: &Path, guarding: bool) -> Result<()> {
    let failed = |what: &str| LdError::new(Code::Windows, format!("{what} of the new version did not start."));
    // Each version knows best how its services are set up.
    let done = std::process::Command::new(own.join("ld-broker.exe")).arg("install").creation_flags(NO_WINDOW).status();
    if !done.is_ok_and(|s| s.success()) {
        return Err(failed("The helper service"));
    }
    if !guarding {
        return Ok(());
    }
    let _ = service::stop(service::GUARD);
    service::start(service::GUARD)?;
    let sent_here = || registry::read(netcfg::SENT_HERE).is_some_and(|a| !a.is_empty());
    let (needed, end) = (sent_here(), Instant::now() + Duration::from_secs(20));
    while needed && !guard::answers(false) {
        // After three failures the earlier name servers come back, and then there is nothing to wait for.
        if !sent_here() || Instant::now() > end {
            return Err(failed("Website blocking"));
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    Ok(())
}

/// Only one program at a time may change LinkDeck's files: an update, or the helper service when it clears up.
/// Windows deletes the file when this program ends, however it ends.
fn lock(folder: &Path) -> io::Result<File> {
    patient(|| File::options().write(true).create(true).truncate(false).share_mode(0).custom_flags(DELETE_ON_CLOSE).open(folder.join("update.lock")))
}

fn old_name(folder: &Path, name: &str, n: u8) -> PathBuf {
    folder.join(format!("{name}.old{n}"))
}

fn is_free(path: &Path) -> bool {
    !path.exists() || std::fs::remove_file(path).is_ok()
}

/// Windows does not let anybody replace a program while it runs, but it can get another name. So nothing has to
/// be closed for an update, and the old files are still there if something goes wrong. All of them get the same
/// number, which is on the disk before the first one moves.
fn swap(folder: &Path, new: &Path, names: &[&str]) -> io::Result<()> {
    // An old file from the update before can still run.
    let n = (0..10).find(|n| names.iter().all(|name| is_free(&old_name(folder, name, *n))));
    let n = n.ok_or_else(|| io::Error::other("old files are still in use"))?;
    let mut journal = File::create(folder.join(JOURNAL))?;
    write!(journal, "{n}")?;
    journal.sync_all()?;
    drop(journal);
    for name in names {
        let target = folder.join(name);
        if target.exists() {
            patient(|| std::fs::rename(&target, old_name(folder, name, n)))?;
        }
        patient(|| std::fs::rename(new.join(name), &target))?;
    }
    Ok(())
}

/// Brings back the files of an update that did not end well, also after a power cut. Whatever fails here is tried
/// again at the next start of the helper service, because the journal goes last.
fn put_back(folder: &Path, names: &[&str]) -> io::Result<()> {
    let journal = folder.join(JOURNAL);
    if !journal.exists() {
        return Ok(());
    }
    // It is complete before anything moves. So without a number there is nothing to bring back.
    if let Ok(n) = std::fs::read_to_string(&journal)?.trim().parse::<u8>() {
        for name in names {
            let (target, old) = (folder.join(name), old_name(folder, name, n));
            if !old.exists() {
                continue;
            }
            // A program that runs cannot be deleted, but it can make room.
            if !is_free(&target) {
                let other = (0..10).filter(|k| *k != n).map(|k| old_name(folder, name, k)).find(|p| is_free(p));
                let other = other.ok_or_else(|| io::Error::other("old files are still in use"))?;
                patient(|| std::fs::rename(&target, &other))?;
            }
            patient(|| std::fs::rename(&old, &target))?;
        }
    }
    patient(|| std::fs::remove_file(&journal))
}

/// Virus scanners open a new file for a moment.
fn patient<T>(mut act: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    for _ in 0..20 {
        if let Ok(x) = act() {
            return Ok(x);
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    act()
}

/// Deletes what an earlier update left, except for programs that still run.
fn sweep(folder: &Path, names: &[&str]) {
    for name in names {
        for n in 0..10 {
            let _ = std::fs::remove_file(old_name(folder, name, n));
        }
    }
}

/// The helper service does it at each start, since an update itself runs from an old file until its end. After a
/// power cut in the middle of an update, it brings the old version back. Returns whether this program is one of
/// the files that changed, so it has to end.
pub fn sweep_own() -> bool {
    let Ok(own) = own_folder() else { return false };
    // An update that runs now still needs the old files.
    let Ok(_lock) = lock(&own) else { return false };
    let undone = own.join(JOURNAL).exists();
    if undone {
        let guarding = matches!(service::status(service::GUARD), Status::Running | Status::Changing);
        if put_back(&own, &FILES).is_err() {
            return false;
        }
        let _ = start(&own, guarding);
    }
    let _ = std::fs::remove_dir_all(own.join("update"));
    sweep(&own, &FILES);
    undone
}

#[cfg(test)]
mod tests {
    use super::*;

    fn folders(name: &str) -> (PathBuf, PathBuf) {
        let dir = std::env::temp_dir().join(format!("linkdeck-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let new = dir.join("update");
        std::fs::create_dir_all(&new).unwrap();
        (dir, new)
    }

    fn names(dir: &Path) -> Vec<String> {
        let mut all: Vec<String> = std::fs::read_dir(dir).unwrap().filter_map(|e| e.ok()?.file_name().into_string().ok()).filter(|n| n != "update").collect();
        all.sort();
        all
    }

    fn text(p: PathBuf) -> String {
        std::fs::read_to_string(p).unwrap()
    }

    #[test]
    fn a_running_program_is_replaced() {
        let (dir, new) = folders("running");
        let ping = PathBuf::from(std::env::var_os("SystemRoot").unwrap()).join(r"System32\ping.exe");
        std::fs::copy(ping, dir.join("a.exe")).unwrap();
        std::fs::write(new.join("a.exe"), "new").unwrap();
        std::fs::write(new.join("b.exe"), "first").unwrap();
        let mut runs = std::process::Command::new(dir.join("a.exe")).args(["-n", "30", "127.0.0.1"]).creation_flags(NO_WINDOW).spawn().unwrap();
        std::thread::sleep(Duration::from_millis(200));
        let swapped = swap(&dir, &new, &["a.exe", "b.exe"]);
        let (still, now) = (runs.try_wait().unwrap().is_none(), text(dir.join("a.exe")));
        std::fs::remove_file(dir.join(JOURNAL)).unwrap();
        sweep(&dir, &["a.exe", "b.exe"]);
        let kept = names(&dir);
        runs.kill().unwrap();
        runs.wait().unwrap();
        swapped.unwrap();
        assert!(still, "nobody closed it");
        assert_eq!((now.as_str(), kept), ("new", vec!["a.exe".to_string(), "a.exe.old0".into(), "b.exe".into()]), "a program that runs cannot be deleted");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn the_old_version_comes_back_while_the_new_one_runs() {
        let (dir, new) = folders("back");
        let ping = PathBuf::from(std::env::var_os("SystemRoot").unwrap()).join(r"System32\ping.exe");
        for n in ["a.exe", "b.exe"] {
            std::fs::write(dir.join(n), "old").unwrap();
        }
        std::fs::copy(ping, new.join("a.exe")).unwrap();
        std::fs::write(new.join("b.exe"), "new").unwrap();
        swap(&dir, &new, &["a.exe", "b.exe"]).unwrap();
        let mut runs = std::process::Command::new(dir.join("a.exe")).args(["-n", "30", "127.0.0.1"]).creation_flags(NO_WINDOW).spawn().unwrap();
        std::thread::sleep(Duration::from_millis(200));
        // As after a power cut between the two steps for one file.
        std::fs::remove_file(dir.join("b.exe")).unwrap();
        let back = put_back(&dir, &["a.exe", "b.exe"]);
        let (a, b, kept) = (text(dir.join("a.exe")), text(dir.join("b.exe")), names(&dir));
        runs.kill().unwrap();
        runs.wait().unwrap();
        back.unwrap();
        assert_eq!((a.as_str(), b.as_str()), ("old", "old"));
        assert_eq!(kept, ["a.exe", "a.exe.old1", "b.exe"], "the new program made room, and the journal is gone");
        put_back(&dir, &["a.exe", "b.exe"]).unwrap();
        assert_eq!(text(dir.join("a.exe")), "old", "once is enough");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn nobody_clears_up_while_an_update_runs() {
        let (dir, _) = folders("lock");
        let first = lock(&dir).unwrap();
        assert!(lock(&dir).is_err());
        drop(first);
        assert!(!dir.join("update.lock").exists());
        drop(lock(&dir).unwrap());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_link_to_another_computer_is_seen_before_it_is_opened() {
        let link = |p: &Path| match p.to_str()? {
            r"C:\far" => Some(PathBuf::from(r"\\server\share")),
            r"C:\near" => Some(PathBuf::from(r"D:\data")),
            r"C:\below" => Some(PathBuf::from("near")),
            r"D:\data\out" => Some(PathBuf::from(r"C:\far")),
            r"C:\round" => Some(PathBuf::from(r"C:\round")),
            _ => None,
        };
        let here = |p: &str| on_this_pc(Path::new(p), 8, &link);
        for good in [r"C:\plain\update", r"C:\near\update", r"C:\below\x", r"\\?\C:\plain"] {
            assert!(here(good), "{good}");
        }
        for bad in [r"C:\far", r"C:\far\update", r"C:\near\out\x", r"C:\round\x", r"\\server\share", r"\\?\UNC\server\share", r"C:update", "update", ""] {
            assert!(!here(bad), "{bad}");
        }
    }

    #[test]
    fn everything_returns_when_one_file_is_missing() {
        let (dir, new) = folders("undo");
        for n in ["a.exe", "b.exe"] {
            std::fs::write(dir.join(n), "old").unwrap();
        }
        std::fs::write(new.join("a.exe"), "new").unwrap();
        assert!(swap(&dir, &new, &["a.exe", "b.exe"]).is_err());
        put_back(&dir, &["a.exe", "b.exe"]).unwrap();
        assert_eq!((text(dir.join("a.exe")), text(dir.join("b.exe"))), ("old".into(), "old".into()));
        assert_eq!(names(&dir), ["a.exe", "b.exe"]);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_second_update_finds_a_free_name() {
        let (dir, new) = folders("twice");
        std::fs::write(dir.join("a.exe"), "1").unwrap();
        for n in ["2", "3"] {
            std::fs::write(new.join("a.exe"), n).unwrap();
            swap(&dir, &new, &["a.exe"]).unwrap();
            std::fs::remove_file(dir.join(JOURNAL)).unwrap();
        }
        assert_eq!((text(dir.join("a.exe")), text(dir.join("a.exe.old0"))), ("3".into(), "2".into()));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_folder_on_another_computer_is_refused() {
        // Without administrator rights it ends even earlier.
        for from in [r"\\server\share", "update", ""] {
            assert!(replace(from, "99.0.0").is_err(), "{from}");
        }
    }
}