// SPDX-License-Identifier: GPL-3.0-only
//! The public lists: kept as files, fetched once a day, and only replaced by a version that makes sense.

use ld_core::blocklist::{ListSize, NameList, Range, accept_update, parse_ranges};
use ld_core::{Code, LdError, Result};
use ld_win::http::Download;
use std::fs;
use std::io::BufReader;
use std::path::PathBuf;
use std::time::{Duration, SystemTime};

pub const DAY: Duration = Duration::from_secs(86_400);
/// The longest list has about 20 MB of text.
const MAX_BYTES: usize = 64 << 20;
/// A first download has nothing to compare with, so it must at least look like a real list.
const FEWEST_NAMES: usize = 10_000;
const NETWORKS: &str = "networks";
/// The Spamhaus Project offers DROP free of charge and asks to be named, which the app and the README do.
const NETWORKS_URL: &str = "https://www.spamhaus.org/drop/drop_v4.json";

type Fetch = Box<dyn Fn(&str, Option<&str>, usize) -> Result<Download> + Send + Sync>;

pub struct Lists {
    pub folder: PathBuf,
    pub fetch: Fetch,
}

/// File name and address of a list by HaGeZi (GPL-3.0).
fn source(size: ListSize) -> Option<(&'static str, String)> {
    let (file, part) = match size {
        ListSize::Off => return None,
        ListSize::Mini => ("names-mini", "tif.mini"),
        ListSize::Medium => ("names-medium", "tif.medium"),
        ListSize::Full => ("names-full", "tif"),
    };
    Some((file, format!("https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/{part}-onlydomains.txt")))
}

fn storage(e: std::io::Error) -> LdError {
    LdError::new(Code::Storage, format!("The list could not be saved ({e})."))
}

fn refused(m: impl Into<String>) -> LdError {
    LdError::new(Code::Blocked, m)
}

impl Lists {
    fn path(&self, file: &str, kind: &str) -> PathBuf {
        self.folder.join(format!("{file}.{kind}"))
    }

    /// The size and version mark of the stored list. The file's own date says when it was last checked.
    fn note(&self, file: &str) -> Option<(usize, String)> {
        let text = fs::read_to_string(self.path(file, "etag")).ok()?;
        let (n, tag) = text.split_once('\n')?;
        Some((n.parse().ok()?, tag.into()))
    }

    fn checked(&self, file: &str, count: usize, tag: &str) {
        let _ = fs::write(self.path(file, "etag"), format!("{count}\n{tag}"));
    }

    fn age(&self, file: &str) -> Option<Duration> {
        let at = fs::metadata(self.path(file, "etag")).ok()?.modified().ok()?;
        // A clock that was set back counts as “long ago”.
        Some(SystemTime::now().duration_since(at).unwrap_or(DAY))
    }

    /// Writes next to the old file and then swaps, so a crash leaves one whole list.
    fn replace(&self, file: &str, body: &[u8]) -> Result<()> {
        fs::create_dir_all(&self.folder).map_err(storage)?;
        let new = self.path(file, "new");
        fs::write(&new, body).and_then(|()| fs::rename(&new, self.path(file, "txt"))).map_err(storage)
    }

    /// The stored list, without the network.
    pub fn load(&self, size: ListSize) -> Option<NameList> {
        let f = fs::File::open(self.path(source(size)?.0, "txt")).ok()?;
        let (list, _) = NameList::read(BufReader::with_capacity(64 * 1024, f)).ok()?;
        (!list.is_empty()).then_some(list)
    }

    /// How long until this list should be checked again.
    pub fn due(&self, size: ListSize) -> Option<Duration> {
        let (file, _) = source(size)?;
        Some(self.age(file).map_or(Duration::ZERO, |a| DAY.saturating_sub(a)))
    }

    /// Fetches the list if it changed. `None` means the stored one is still the newest.
    pub fn update(&self, size: ListSize) -> Result<Option<NameList>> {
        let Some((file, url)) = source(size) else { return Ok(None) };
        let old = self.note(file).filter(|_| self.path(file, "txt").exists());
        let tag = old.as_ref().map(|o| o.1.as_str()).filter(|t| !t.is_empty());
        let (body, etag) = match (self.fetch)(&url, tag, MAX_BYTES)? {
            Download::Unchanged => {
                let (n, tag) = old.unwrap_or_default();
                self.checked(file, n, &tag);
                return Ok(None);
            }
            Download::New { body, etag } => (body, etag),
        };
        let (list, bad) = NameList::read(&body[..]).map_err(storage)?;
        let before = old.as_ref().map_or(0, |o| o.0);
        accept_update(before, list.len()).map_err(refused)?;
        if bad * 10 > list.len() {
            return Err(refused("The new list has too many broken lines, so it was not used."));
        }
        if before == 0 && list.len() < FEWEST_NAMES {
            return Err(refused("The download does not look like the real list, so it was not used."));
        }
        self.replace(file, &body)?;
        self.checked(file, list.len(), etag.as_deref().unwrap_or(""));
        // The other sizes are not needed any more.
        for other in [ListSize::Mini, ListSize::Medium, ListSize::Full].into_iter().filter(|s| *s != size) {
            if let Some((f, _)) = source(other) {
                let _ = fs::remove_file(self.path(f, "txt"));
                let _ = fs::remove_file(self.path(f, "etag"));
            }
        }
        Ok(Some(list))
    }

    fn stored_networks(&self) -> Vec<Range> {
        fs::read_to_string(self.path(NETWORKS, "txt")).map(|t| parse_ranges(&t)).unwrap_or_default()
    }

    /// The published list of bad networks. Yesterday's list is better than none, so trouble only
    /// counts when nothing is stored.
    pub fn networks(&self) -> Result<Vec<Range>> {
        let old = self.stored_networks();
        if !old.is_empty() && self.age(NETWORKS).is_some_and(|a| a < DAY) {
            return Ok(old);
        }
        match self.update_networks(&old) {
            Err(_) if !old.is_empty() => Ok(old),
            r => r,
        }
    }

    fn update_networks(&self, old: &[Range]) -> Result<Vec<Range>> {
        let note = self.note(NETWORKS).filter(|_| !old.is_empty());
        let tag = note.as_ref().map(|n| n.1.as_str()).filter(|t| !t.is_empty());
        match (self.fetch)(NETWORKS_URL, tag, 4 << 20)? {
            Download::Unchanged => {
                self.checked(NETWORKS, old.len(), tag.unwrap_or(""));
                Ok(old.to_vec())
            }
            Download::New { body, etag } => {
                let new = parse_ranges(&String::from_utf8_lossy(&body));
                accept_update(old.len(), new.len()).map_err(refused)?;
                self.replace(NETWORKS, &body)?;
                self.checked(NETWORKS, new.len(), etag.as_deref().unwrap_or(""));
                Ok(new)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    use std::sync::{Arc, Mutex};

    type Script = Arc<Mutex<VecDeque<Result<Download>>>>;

    fn lists(name: &str) -> (Lists, Script, Arc<Mutex<Vec<Option<String>>>>) {
        let folder = std::env::temp_dir().join(format!("linkdeck-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&folder);
        let (script, tags) = (Script::default(), Arc::new(Mutex::new(vec![])));
        let (s, t) = (script.clone(), tags.clone());
        let fetch: Fetch = Box::new(move |_, tag, _| {
            t.lock().unwrap().push(tag.map(String::from));
            s.lock().unwrap().pop_front().expect("no more downloads expected")
        });
        (Lists { folder, fetch }, script, tags)
    }

    fn names(n: usize) -> Vec<u8> {
        (0..n).map(|i| format!("site{i}.example\n")).collect::<String>().into_bytes()
    }

    fn new(body: Vec<u8>, tag: &str) -> Result<Download> {
        Ok(Download::New { body, etag: Some(tag.into()) })
    }

    #[test]
    fn a_list_is_fetched_kept_and_only_replaced_by_a_sound_one() {
        let (l, script, tags) = lists("names");
        let next = |d| script.lock().unwrap().push_back(d);
        assert_eq!(l.due(ListSize::Mini), Some(Duration::ZERO));
        assert!(l.load(ListSize::Mini).is_none());

        next(new(b"<html>Please sign in</html>".to_vec(), "x"));
        assert!(l.update(ListSize::Mini).is_err(), "a sign-in page is no list");
        next(new(names(12_000), "\"v1\""));
        assert_eq!(l.update(ListSize::Mini).unwrap().unwrap().len(), 12_000);
        assert!(l.due(ListSize::Mini).unwrap() > DAY / 2);
        assert!(l.load(ListSize::Mini).unwrap().is_blocked("www.site7.example"));

        next(Ok(Download::Unchanged));
        assert!(l.update(ListSize::Mini).unwrap().is_none());
        assert_eq!(tags.lock().unwrap().last().unwrap().as_deref(), Some("\"v1\""), "only a changed list is sent again");

        for broken in [vec![], names(5_000), names(25_000)] {
            next(new(broken, "\"v2\""));
            assert_eq!(l.update(ListSize::Mini).err().unwrap().code, Code::Blocked);
        }
        assert_eq!(l.load(ListSize::Mini).unwrap().len(), 12_000, "the old list stays");

        next(new(names(20_000), "\"m\""));
        assert!(l.update(ListSize::Medium).unwrap().is_some());
        assert!(l.load(ListSize::Mini).is_none(), "one size at a time");
        fs::remove_dir_all(&l.folder).unwrap();
    }

    #[test]
    fn yesterdays_networks_beat_none() {
        let (l, script, _) = lists("networks");
        let next = |d| script.lock().unwrap().push_back(d);
        let offline = || Err(LdError::new(Code::Windows, "offline"));
        next(offline());
        assert!(l.networks().is_err());
        next(new(b"{\"cidr\":\"203.0.113.0/24\",\"sblid\":\"SBL1\"}\n{\"type\":\"metadata\"}".to_vec(), "a"));
        assert_eq!(l.networks().unwrap().len(), 1);
        assert_eq!(l.networks().unwrap().len(), 1, "no second download on the same day");
        // Two days later, without a connection.
        let f = fs::File::options().write(true).open(l.path(NETWORKS, "etag")).unwrap();
        f.set_modified(SystemTime::now() - 2 * DAY).unwrap();
        next(offline());
        assert_eq!(l.networks().unwrap().len(), 1);
        fs::remove_dir_all(&l.folder).unwrap();
    }
}
