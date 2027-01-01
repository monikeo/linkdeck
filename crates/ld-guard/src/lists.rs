// SPDX-License-Identifier: GPL-3.0-only
//! The public lists: kept as files, fetched once a day, and only replaced by a version that makes sense.

use ld_core::blocklist::{AdsLevel, ListSize, NameList, Range, Topic, accept_update, parse_ranges};
use ld_core::{Code, LdError, Result};
use ld_ipc::guard::Config;
use ld_win::http::Download;
use std::fs;
use std::io::BufReader;
use std::path::PathBuf;
use std::time::{Duration, SystemTime};

pub const DAY: Duration = Duration::from_secs(86_400);
/// The longest list has about 20 MB of text.
const MAX_BYTES: usize = 64 << 20;
const NETWORKS: &str = "networks";
/// The Spamhaus Project offers DROP free of charge and asks to be named, which the app and the README do.
const NETWORKS_URL: &str = "https://www.spamhaus.org/drop/drop_v4.json";

type Fetch = Box<dyn Fn(&str, Option<&str>, usize) -> Result<Download> + Send + Sync>;

pub struct Lists {
    pub folder: PathBuf,
    pub fetch: Fetch,
}

/// One public list by HaGeZi (GPL-3.0).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Source {
    pub topic: Topic,
    /// Its size or strength, for lists that come in several.
    level: &'static str,
    /// The name of its file on this PC.
    file: &'static str,
    /// Its name where it comes from.
    part: &'static str,
    /// A first download has nothing to compare with, so it must at least have this many names.
    fewest: usize,
}

const fn list(topic: Topic, level: &'static str, file: &'static str, part: &'static str, fewest: usize) -> Source {
    Source { topic, level, file, part, fewest }
}

pub const ALL: [Source; 11] = [
    list(Topic::Threats, "small", "names-mini", "tif.mini", 10_000),
    list(Topic::Threats, "medium", "names-medium", "tif.medium", 10_000),
    list(Topic::Threats, "full", "names-full", "tif", 10_000),
    list(Topic::Ads, "light", "ads-light", "light", 10_000),
    list(Topic::Ads, "normal", "ads-normal", "multi", 10_000),
    list(Topic::Ads, "strong", "ads-strong", "pro", 10_000),
    list(Topic::Adult, "", "adult", "nsfw", 10_000),
    list(Topic::Search, "", "search", "nosafesearch", 30),
    list(Topic::Around, "", "around", "doh", 1_000),
    // The full list has six times as many names and is mostly made of copies that nobody visits.
    list(Topic::Gambling, "", "gambling", "gambling.medium", 10_000),
    list(Topic::Social, "", "social", "social", 1_000),
];

impl Source {
    fn url(&self) -> String {
        format!("https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/{}-onlydomains.txt", self.part)
    }

    /// The list inside a sentence for the person.
    pub fn label(&self) -> String {
        let comma = if self.level.is_empty() { "" } else { ", " };
        format!("the list of {} (HaGeZi{comma}{})", self.topic.name(), self.level)
    }
}

/// The lists that these settings need.
pub fn wanted(c: &Config) -> Vec<Source> {
    if !c.websites {
        return vec![];
    }
    let threats = match c.threats {
        ListSize::Off => None,
        ListSize::Mini => Some("small"),
        ListSize::Medium => Some("medium"),
        ListSize::Full => Some("full"),
    };
    let ads = match c.ads {
        AdsLevel::Off => None,
        AdsLevel::Light => Some("light"),
        AdsLevel::Normal => Some("normal"),
        AdsLevel::Strong => Some("strong"),
    };
    let on = |yes: bool| yes.then_some("");
    let levels = [
        (Topic::Threats, threats),
        (Topic::Ads, ads),
        (Topic::Adult, on(c.adult)),
        (Topic::Gambling, on(c.gambling)),
        (Topic::Social, on(c.social)),
        (Topic::Search, on(c.safe_search)),
        (Topic::Around, on(c.around)),
    ];
    ALL.into_iter().filter(|s| levels.contains(&(s.topic, Some(s.level)))).collect()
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
    pub fn load(&self, source: &Source) -> Option<NameList> {
        let f = fs::File::open(self.path(source.file, "txt")).ok()?;
        let (list, _) = NameList::read(BufReader::with_capacity(64 * 1024, f)).ok()?;
        (!list.is_empty()).then_some(list)
    }

    /// How long until this list should be checked again.
    pub fn due(&self, source: &Source) -> Duration {
        self.age(source.file).map_or(Duration::ZERO, |a| DAY.saturating_sub(a))
    }

    /// Whether a list of about this size was refused a day ago already. Then it really changed that much, and
    /// waiting longer would leave the old one in use for ever.
    fn refused_before(&self, file: &str, count: usize) -> bool {
        let p = self.path(file, "odd");
        let seen = fs::read_to_string(&p).ok().and_then(|t| t.parse::<usize>().ok()).is_some_and(|n| accept_update(n, count).is_ok());
        if !seen {
            let _ = fs::write(p, count.to_string());
            return false;
        }
        let age = fs::metadata(&p).and_then(|m| m.modified()).ok().and_then(|at| SystemTime::now().duration_since(at).ok());
        age.is_some_and(|a| a > DAY - DAY / 6)
    }

    /// Fetches the list if it changed. `None` means the stored one is still the newest. A stored list that could
    /// not be read is not `in_use`, and then the whole list is sent again.
    pub fn update(&self, source: &Source, in_use: bool) -> Result<Option<NameList>> {
        let file = source.file;
        let old = self.note(file).filter(|_| in_use);
        let tag = old.as_ref().map(|o| o.1.as_str()).filter(|t| !t.is_empty());
        let (body, etag) = match (self.fetch)(&source.url(), tag, MAX_BYTES)? {
            Download::Unchanged => {
                let (n, tag) = old.unwrap_or_default();
                self.checked(file, n, &tag);
                return Ok(None);
            }
            Download::New { body, etag } => (body, etag),
        };
        let (list, bad) = NameList::read(&body[..]).map_err(storage)?;
        let before = old.as_ref().map_or(0, |o| o.0);
        if bad * 10 > list.len() {
            return Err(refused("The new list has too many broken lines, so it was not used."));
        }
        if before == 0 && list.len() < source.fewest {
            return Err(refused("The download does not look like the real list, so it was not used."));
        }
        if let Err(why) = accept_update(before, list.len())
            && (list.len() < source.fewest || !self.refused_before(file, list.len()))
        {
            // Asked again tomorrow, or it would be downloaded every hour until then.
            self.checked(file, before, tag.unwrap_or(""));
            return Err(refused(why));
        }
        self.replace(file, &body)?;
        self.checked(file, list.len(), etag.as_deref().unwrap_or(""));
        let _ = fs::remove_file(self.path(file, "odd"));
        // The other sizes of this list are not needed any more.
        for other in ALL.iter().filter(|s| s.topic == source.topic && *s != source) {
            for kind in ["txt", "etag", "odd"] {
                let _ = fs::remove_file(self.path(other.file, kind));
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
                if let Err(why) = accept_update(old.len(), new.len())
                    && (new.is_empty() || !self.refused_before(NETWORKS, new.len()))
                {
                    if !old.is_empty() {
                        self.checked(NETWORKS, old.len(), tag.unwrap_or(""));
                    }
                    return Err(refused(why));
                }
                self.replace(NETWORKS, &body)?;
                self.checked(NETWORKS, new.len(), etag.as_deref().unwrap_or(""));
                let _ = fs::remove_file(self.path(NETWORKS, "odd"));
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
        let (small, medium, adult) = (&ALL[0], &ALL[1], &ALL[6]);
        let next = |d| script.lock().unwrap().push_back(d);
        assert_eq!(l.due(small), Duration::ZERO);
        assert!(l.load(small).is_none());

        next(new(b"<html>Please sign in</html>".to_vec(), "x"));
        assert!(l.update(small, true).is_err(), "a sign-in page is no list");
        next(new(names(12_000), "\"v1\""));
        assert_eq!(l.update(small, true).unwrap().unwrap().len(), 12_000);
        assert!(l.due(small) > DAY / 2);
        assert!(l.load(small).unwrap().is_blocked("www.site7.example"));

        next(Ok(Download::Unchanged));
        assert!(l.update(small, true).unwrap().is_none());
        assert_eq!(tags.lock().unwrap().last().unwrap().as_deref(), Some("\"v1\""), "only a changed list is sent again");

        for broken in [vec![], names(5_000), names(25_000)] {
            next(new(broken, "\"v2\""));
            assert_eq!(l.update(small, true).err().unwrap().code, Code::Blocked);
        }
        assert_eq!(l.load(small).unwrap().len(), 12_000, "the old list stays");
        assert!(l.due(small) > DAY / 2, "and the next try is tomorrow");
        let yesterday = |kind| fs::File::options().write(true).open(l.path(small.file, kind)).unwrap().set_modified(SystemTime::now() - DAY).unwrap();
        yesterday("odd");
        next(new(names(26_000), "\"v2\""));
        assert_eq!(l.update(small, true).unwrap().unwrap().len(), 26_000, "a list that is still that long a day later has really grown");
        assert!(!l.path(small.file, "odd").exists());

        // A stored list that cannot be read any more is sent again as a whole.
        fs::write(l.path(small.file, "txt"), b"\0\0\0").unwrap();
        assert!(l.load(small).is_none());
        next(new(names(12_000), "\"v3\""));
        assert!(l.update(small, false).unwrap().is_some());
        assert_eq!(tags.lock().unwrap().last().unwrap(), &None);

        next(new(names(15_000), "\"a\""));
        assert!(l.update(adult, true).unwrap().is_some());
        next(new(names(20_000), "\"m\""));
        assert!(l.update(medium, true).unwrap().is_some());
        assert!(l.load(small).is_none(), "one size at a time");
        assert_eq!(l.load(adult).unwrap().len(), 15_000, "a list about something else stays");
        fs::remove_dir_all(&l.folder).unwrap();
    }

    #[test]
    fn short_lists_are_real_lists_too() {
        let (l, script, _) = lists("short");
        for (source, names_) in [(&ALL[7], 100), (&ALL[8], 3_562)] {
            script.lock().unwrap().push_back(new(names(names_), "s"));
            assert_eq!(l.update(source, true).unwrap().unwrap().len(), names_);
        }
        fs::remove_dir_all(&l.folder).unwrap();
    }

    #[test]
    fn settings_choose_the_lists() {
        let chosen = |c: Config| wanted(&c).iter().map(|s| s.part).collect::<Vec<_>>();
        let all = Config { websites: true, threats: ListSize::Medium, ads: AdsLevel::Strong, adult: true, gambling: true, social: true, safe_search: true, around: true, ..Default::default() };
        assert_eq!(chosen(all.clone()), ["tif.medium", "pro", "nsfw", "nosafesearch", "doh", "gambling.medium", "social"]);
        assert_eq!(chosen(Config { websites: true, social: true, ..Default::default() }), ["social"]);
        assert!(chosen(Config { websites: false, ..all }).is_empty());
        assert!(chosen(Config { websites: true, ..Default::default() }).is_empty());
        assert_eq!(ALL[4].label(), "the list of ads and trackers (HaGeZi, normal)");
        assert_eq!(ALL[6].label(), "the list of adult sites (HaGeZi)");
        let files: std::collections::HashSet<_> = ALL.iter().map(|s| s.file).collect();
        assert_eq!(files.len(), ALL.len(), "no two lists share a file");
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
