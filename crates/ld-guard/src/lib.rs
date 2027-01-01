// SPDX-License-Identifier: GPL-3.0-only
//! The guard. It counts traffic per program and refuses names on the block lists.
//! Each half costs nothing while it is off.

mod lists;
pub mod message;
mod resolver;
mod server;
mod stops;
mod traffic;

use ld_core::blocklist::asked_by_itself;
use ld_core::command::GuardStatus;
use ld_core::rules::Reach;
use ld_core::traffic::Seen;
use ld_core::{Code, LdError, Result};
use ld_ipc::broker::{self, Action, AdapterChange};
use ld_ipc::guard::{Answer, Call, Config, Request, Response, Stopped};
use ld_ipc::{MAJOR, recv, send};
use ld_win::etw::Trace;
use ld_win::net::{self, Adapter, AdapterKind};
use ld_win::pipe::{self, Pipe};
use ld_win::process::NameCache;
use ld_win::system::now;
use ld_win::{http, netcfg, service, wfp};
use lists::{Lists, wanted};
use resolver::{Place, Resolver};
use server::Server;
use std::io::Write;
use std::net::{IpAddr, SocketAddr, SocketAddrV6};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use stops::Stops;
use traffic::Traffic;

const FILE: &str = "guard.toml";
/// Where Windows asks for names. Only the guard on this port is in use, so only that one repairs anything.
pub const PORT: u16 = 53;
/// A program that undoes the repair this often in an hour means it. Then the person decides.
const REPAIRS: usize = 3;
const HOUR: Duration = Duration::from_secs(3600);

pub struct Guard {
    folder: PathBuf,
    port: u16,
    config: Mutex<Config>,
    names: Arc<Resolver>,
    server: Mutex<Option<Running>>,
    trace: Mutex<Option<Trace>>,
    traffic: Arc<Traffic>,
    /// Hears from Windows when it stops a page without encryption, with the filters it stands for.
    watch: Mutex<Option<(wfp::Watch, Vec<u64>)>>,
    stops: Arc<Stops>,
    lists: Mutex<Lists>,
    /// When lookups were sent here again lately.
    repairs: Mutex<Vec<Instant>>,
    look: Sender<()>,
    wake_lists: Sender<()>,
    /// The last try to fetch a list failed, so another network is a reason to try again.
    list_missing: AtomicBool,
}

struct Running {
    _server: Server,
    _network: Option<net::Watch>,
    _settings: Option<netcfg::Watch>,
}

impl Guard {
    /// Starts with the settings from last time, so blocking works before anyone signs in.
    pub fn start(folder: &Path, port: u16) -> Result<Arc<Self>> {
        let config = saved(folder, port == PORT && netcfg::sent_here())?;
        let ((look, looks), (wake_lists, wakes)) = (channel(), channel());
        let this = Arc::new(Self {
            folder: folder.into(),
            port,
            config: Mutex::default(),
            names: Arc::new(Resolver::new(look.clone())),
            server: Mutex::default(),
            trace: Mutex::default(),
            traffic: Arc::default(),
            watch: Mutex::default(),
            stops: Arc::default(),
            lists: Mutex::new(Lists { folder: folder.into(), fetch: Box::new(http::get) }),
            repairs: Mutex::default(),
            look,
            wake_lists,
            list_missing: AtomicBool::new(false),
        });
        for (name, job) in [("network", Self::follow_network as fn(&Self, Receiver<()>)), ("lists", Self::follow_lists)].into_iter().zip([looks, wakes]).map(|((n, j), r)| (n, (j, r))) {
            let guard = this.clone();
            std::thread::Builder::new()
                .name(name.into())
                .spawn(move || job.0(&guard, job.1))
                .map_err(|e| LdError::new(Code::Windows, format!("The guard could not start ({e}).")))?;
        }
        this.apply(config, false)?;
        Ok(this)
    }

    /// Makes the guard do what `new` says, and with `keep` also saves it, once it works.
    fn apply(&self, new: Config, keep: bool) -> Result<()> {
        new.check()?;
        let mut current = self.config.lock().unwrap();
        self.names.set_own(&new.block, &new.allow);
        self.names.set_extras(&new);
        self.names.set_name_server(&new.name_server)?;
        self.names.expect(&wanted(&new));
        self.names.forget_answers();

        let mut server = self.server.lock().unwrap();
        match (new.websites, server.is_some()) {
            (true, false) => {
                self.names.set_place(look_around());
                let running = Server::start(self.port, self.names.clone()).map_err(port_taken)?;
                let changed = || {
                    let look = self.look.clone();
                    move || {
                        let _ = look.send(());
                    }
                };
                *server = Some(Running { _server: running, _network: net::Watch::new(changed()).ok(), _settings: netcfg::Watch::new(changed()).ok() });
                // Something may have changed while the guard was not running.
                changed()();
            }
            (false, true) => {
                *server = None;
                self.names.forget_sites();
                self.names.forget_refused();
                self.names.pause(None);
            }
            _ => {}
        }
        drop(server);

        let mut trace = self.trace.lock().unwrap();
        match (new.traffic, trace.is_some()) {
            (true, false) => {
                let (traffic, mut paths, mut cleared) = (self.traffic.clone(), NameCache::default(), Instant::now());
                self.traffic.set_on(true);
                *trace = Some(Trace::start(move |p| {
                    traffic.add(p, |pid| {
                        // An ID that is asked for again after a pause may be another program by now.
                        if cleared.elapsed() > Duration::from_secs(20) {
                            paths.clear();
                            cleared = Instant::now();
                        }
                        paths.path(pid)
                    });
                })?);
            }
            (false, true) => {
                *trace = None;
                self.traffic.set_on(false);
            }
            _ => {}
        }
        drop(trace);
        self.watch_stops(if new.websites { &new.http_filters } else { &[] });

        if *current != new {
            if keep {
                self.save(&new).map_err(|e| LdError::new(Code::Storage, format!("The guard could not save its settings ({e}).")))?;
            }
            *current = new;
            let _ = self.wake_lists.send(());
        }
        Ok(())
    }

    /// Listens for what these filters stop. Without the right to do so, for example right after the PC started,
    /// blocking goes on and only the notices are missing. The next change of the settings tries again.
    fn watch_stops(&self, filters: &[u64]) {
        let mut watch = self.watch.lock().unwrap();
        if watch.as_ref().is_none_or(|w| w.1 != filters) {
            *watch = None;
            if !filters.is_empty() {
                let (stops, names) = (self.stops.clone(), self.names.clone());
                let tell = move |ip: IpAddr| {
                    // Without a name there is nothing to say and nothing to allow.
                    if let Some((ip, site)) = names.sites(&[ip]).pop()
                        && !asked_by_itself(&site)
                    {
                        stops.add(Stopped { site, ip });
                    }
                };
                *watch = wfp::Watch::new(filters, tell).ok().map(|w| (w, filters.to_vec()));
            }
        }
        self.stops.set_on(watch.is_some());
    }

    /// Writes next to the old file and then swaps, so a power cut leaves one whole file.
    fn save(&self, c: &Config) -> std::io::Result<()> {
        let (new, text) = (self.folder.join("guard.new"), toml::to_string(c).map_err(std::io::Error::other)?);
        std::fs::create_dir_all(&self.folder)?;
        let mut f = std::fs::File::create(&new)?;
        f.write_all(text.as_bytes())?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(new, self.folder.join(FILE))
    }

    /// Looks at the network again after a change, once the change has settled.
    fn follow_network(&self, changes: Receiver<()>) {
        while changes.recv().is_ok() {
            std::thread::sleep(Duration::from_millis(400));
            while changes.try_recv().is_ok() {}
            if self.server.lock().unwrap().is_some() {
                let moved = self.names.set_place(look_around());
                self.repair();
                if moved && self.list_missing.swap(false, Ordering::SeqCst) {
                    let _ = self.wake_lists.send(());
                }
            }
            // Without any name server, every lookup asks for this. Once every two seconds is enough.
            std::thread::sleep(Duration::from_millis(1600));
        }
    }

    /// Adapters whose lookups go around the guard although it has nothing against them.
    fn around(&self) -> Vec<Adapter> {
        if self.port != PORT || self.names.aside().is_some() {
            return vec![];
        }
        let ours = |a: &Adapter| a.up && matches!(a.kind, AdapterKind::Wifi | AdapterKind::Ethernet);
        net::adapters().unwrap_or_default().into_iter().filter(|a| ours(a) && !netcfg::asks_the_guard(&a.name_servers)).collect()
    }

    /// Some programs put the network back to automatic, and blocking would then end without a word. The guard
    /// sends lookups here again where the person had agreed to that. A server that somebody chose stays.
    fn repair(&self) {
        let lost: Vec<Adapter> = self.around().into_iter().filter(|a| netcfg::saved_name_servers(&a.guid).is_some() && !netcfg::other_server_chosen(&a.guid)).collect();
        if lost.is_empty() || !may_repair(&mut self.repairs.lock().unwrap(), Instant::now()) {
            return;
        }
        for a in lost {
            // Trouble shows in the status, where the agent finds it.
            let _ = ask_broker(Action::Adapter(AdapterChange::GuardNames { adapter: a.guid }));
        }
    }

    /// Why nothing is refused here, in one sentence for the person.
    fn broken(&self) -> Option<String> {
        if self.port == PORT && !self.names.has_server() && net::primary().is_some() {
            return Some("This network did not tell LinkDeck which name server it has, so websites do not open. Website blocking cannot work here.".into());
        }
        let a = self.around().into_iter().next()?;
        Some(
            if netcfg::saved_name_servers(&a.guid).is_none() {
                "This connection is new, so its website lookups do not pass LinkDeck yet."
            } else if netcfg::other_server_chosen(&a.guid) {
                "Another name server was set for this connection, so website lookups go around LinkDeck."
            } else {
                "Another program keeps sending website lookups around LinkDeck."
            }
            .into(),
        )
    }

    /// Keeps the public lists loaded and at most a day old.
    fn follow_lists(&self, wake: Receiver<()>) {
        let (mut wait, mut failed) = (None, 0);
        loop {
            let woken = match wait {
                None => wake.recv().map_err(|_| RecvTimeoutError::Disconnected),
                Some(t) => wake.recv_timeout(t),
            };
            if woken == Err(RecvTimeoutError::Disconnected) {
                return;
            }
            wait = match self.tend_lists() {
                Ok(next) => {
                    failed = 0;
                    self.list_missing.store(false, Ordering::SeqCst);
                    next
                }
                Err(_) => {
                    failed += 1;
                    self.list_missing.store(true, Ordering::SeqCst);
                    Some(retry(failed))
                }
            };
        }
    }

    /// Loads or updates what is due. Returns when to look again, or `None` when no list is in use.
    fn tend_lists(&self) -> Result<Option<Duration>> {
        let lists = self.lists.lock().unwrap();
        let c = self.config.lock().unwrap().clone();
        let wanted = wanted(&c);
        // The memory is free again as soon as a list is not used.
        self.names.keep_lists(&wanted);
        // Everything that is on this PC already comes first, because a download can take a while.
        for source in wanted.iter().filter(|s| !self.names.has_list(s)) {
            // Without it, a list of another size stays in use until the new one is here.
            if let Some(list) = lists.load(source) {
                self.names.set_list(*source, list);
            }
        }
        self.expect_lists();
        let mut trouble = None;
        for source in &wanted {
            let in_use = self.names.has_list(source);
            if in_use && !lists.due(source).is_zero() {
                continue;
            }
            match lists.update(source, in_use) {
                Ok(Some(list)) => self.names.set_list(*source, list),
                Ok(None) => {}
                // One list that fails does not keep the others from coming.
                Err(e) => trouble = Some(e),
            }
            self.expect_lists();
        }
        match trouble {
            Some(e) => Err(e),
            None => Ok(wanted.iter().map(|s| lists.due(s) + Duration::from_secs(60)).min()),
        }
    }

    /// The settings can have changed during a download, so they are read again.
    fn expect_lists(&self) {
        let c = self.config.lock().unwrap();
        self.names.expect(&wanted(&c));
    }

    fn update_lists(&self) -> Result<Answer> {
        let lists = self.lists.lock().unwrap();
        let c = self.config.lock().unwrap().clone();
        let mut note = None;
        for source in wanted(&c) {
            match lists.update(&source, self.names.has_list(&source)) {
                Ok(Some(list)) => self.names.set_list(source, list),
                Ok(None) => {}
                // With an old list in use, trouble with the new one is a remark. Without one it is a failure.
                Err(e) if self.names.has_list(&source) => note = Some(e.message),
                Err(e) => return Err(e),
            }
            self.expect_lists();
        }
        let networks = if c.bad_networks { lists.networks()?.len() } else { 0 };
        Ok(Answer::Updated { names: self.names.names_loaded() as u64, networks: networks as u64, note })
    }

    fn status(&self) -> GuardStatus {
        let websites = self.server.lock().unwrap().is_some();
        let broken = if websites { self.broken() } else { None };
        GuardStatus {
            broken,
            installed: true,
            running: true,
            traffic: self.trace.lock().unwrap().is_some(),
            websites,
            names_loaded: self.names.names_loaded() as u64,
            lists: self.names.lists(),
            lists_late: websites && self.names.list_missing() && self.list_missing.load(Ordering::SeqCst),
            paused_until: self.names.paused_until(),
            aside: self.names.aside().filter(|_| websites),
            explains: self.watch.lock().unwrap().is_some(),
        }
    }

    /// Talks to one caller until it leaves.
    pub fn talk(&self, mut p: Pipe) {
        let (mut seen, mut last) = (Seen::new(), Instant::now());
        let session = p.peer().map_or(0, |x| x.session);
        p.timeout = Some(Duration::from_secs(120));
        while let Ok((major, request)) = recv::<Call>(&mut p) {
            let mut batch = None;
            let response: Response = match request {
                _ if major != MAJOR => Err(LdError::new(Code::Protocol, "LinkDeck was updated. Restart it, so all its parts have the same version.")),
                Request::Rates => {
                    let now = Instant::now();
                    let millis = (now - last).as_millis() as u64;
                    last = now;
                    self.catch_up();
                    Ok(Answer::Rates { millis, programs: self.traffic.since(&mut seen), fresh: vec![] })
                }
                Request::Next { seconds } => {
                    batch = if seconds == 0 {
                        self.catch_up();
                        Some(self.traffic.take())
                    } else {
                        self.traffic.wait(Duration::from_secs(seconds.min(3600).into()))
                    };
                    // An agent rests after an error. An empty answer would bring it back at once.
                    let b = batch.as_ref().ok_or_else(|| LdError::new(Code::Busy, "Another signed-in person's LinkDeck counts the traffic."));
                    b.map(|b| Answer::Rates { millis: 0, programs: b.programs.clone(), fresh: b.fresh.clone() })
                }
                Request::Stopped { seconds } => {
                    let pages = self.stops.wait(session, Duration::from_secs(seconds.min(86_400).into()));
                    pages.map(Answer::Stopped).ok_or_else(|| LdError::new(Code::Busy, "Another LinkDeck of the same person waits for stopped pages."))
                }
                other => self.answer(other),
            };
            if send(&mut p, &response).is_err() {
                // Nobody received it, so it waits for the next agent.
                if let Some(b) = batch {
                    self.traffic.give_back(b);
                }
                return;
            }
        }
    }

    /// Counts everything up to now, so a rate belongs to exactly the time between two questions.
    fn catch_up(&self) {
        let marks = self.trace.lock().unwrap().as_ref().map(Trace::marks);
        if let Some(m) = marks {
            m.catch_up();
        }
    }

    fn answer(&self, r: Request) -> Response {
        match r {
            Request::Status => Ok(Answer::Status(self.status())),
            Request::Configure(c) => self.apply(c, true).map(|()| Answer::Done),
            Request::Pause { seconds } => {
                let seconds = seconds.min(86_400);
                self.names.pause(Some((Instant::now() + Duration::from_secs(seconds), now() + seconds as i64)));
                Ok(Answer::Done)
            }
            Request::Resume => {
                self.names.pause(None);
                Ok(Answer::Done)
            }
            Request::UpdateLists => self.update_lists(),
            Request::BadNetworks => self.lists.lock().unwrap().networks().map(Answer::BadNetworks),
            Request::Check(name) => Ok(Answer::Blocked(self.names.blocked_by(&name))),
            Request::Recent => Ok(Answer::Recent(self.names.refused())),
            Request::Sites(ips) => Ok(Answer::Sites(self.names.sites(&ips))),
            Request::Rates | Request::Next { .. } | Request::Stopped { .. } => Err(LdError::new(Code::Protocol, "That request belongs to an open connection.")),
        }
    }

    /// Ends both halves. The settings stay for the next start.
    pub fn stop(&self) {
        *self.server.lock().unwrap() = None;
        *self.trace.lock().unwrap() = None;
        self.watch_stops(&[]);
        self.names.keep_lists(&[]);
    }
}

/// The settings from last time. `needed` means that Windows still sends its lookups here. Starting without the
/// settings would then leave the PC without names, so it counts as a failure, and the old servers come back.
fn saved(folder: &Path, needed: bool) -> Result<Config> {
    match std::fs::read_to_string(folder.join(FILE)).map(|t| toml::from_str(&t)) {
        Ok(Ok(c)) => Ok(c),
        _ if needed => Err(LdError::new(Code::Storage, "The guard's settings are lost. Website lookups go back to the name servers from before.")),
        _ => Ok(Config::default()),
    }
}

/// How long to wait before a list is fetched again after so many failures: 1, 5 and 25 minutes, then an hour.
fn retry(failed: u32) -> Duration {
    Duration::from_secs(60 * 5u64.pow(failed.clamp(1, 4) - 1)).min(HOUR)
}

/// Counts one more repair, unless there were too many in the last hour.
fn may_repair(done: &mut Vec<Instant>, now: Instant) -> bool {
    done.retain(|t| now.saturating_duration_since(*t) < HOUR);
    let free = done.len() < REPAIRS;
    if free {
        done.push(now);
    }
    free
}

/// The guard has limited rights, so the broker changes name servers for it.
fn ask_broker(action: Action) -> Result<broker::Answer> {
    let lost = |_| LdError::new(Code::Windows, "The helper service did not answer.");
    service::start(service::BROKER)?;
    let mut p = pipe::connect(pipe::BROKER, Duration::from_secs(10)).map_err(lost)?;
    if !p.owned_by_service() {
        return Err(LdError::new(Code::Blocked, "Another program pretends to be the helper service."));
    }
    p.timeout = Some(Duration::from_secs(20));
    send(&mut p, &broker::Request::new(action)).map_err(lost)?;
    recv::<broker::Response>(&mut p).map_err(lost)?
}

fn port_taken(e: std::io::Error) -> LdError {
    match e.kind() {
        std::io::ErrorKind::AddrInUse | std::io::ErrorKind::PermissionDenied => LdError::new(
            Code::Busy,
            "Another program already answers name lookups on this PC, so website blocking cannot start. Windows' own hotspot does this too: switch the hotspot off, or leave website blocking off.",
        ),
        _ => LdError::new(Code::Windows, format!("Website blocking could not start ({e}).")),
    }
}

fn is_vpn(a: &Adapter) -> bool {
    // The switch of Windows' own virtual machines passes the real network on. It is no tunnel.
    matches!(a.kind, AdapterKind::Virtual | AdapterKind::Other) && !a.description.contains("Hyper-V")
}

fn servers(a: &Adapter) -> Vec<SocketAddr> {
    netcfg::upstream(a)
        .into_iter()
        .map(|ip| match ip {
            // A link-local address only means something together with its adapter.
            IpAddr::V6(v6) if v6.is_unicast_link_local() => SocketAddrV6::new(v6, 53, 0, a.index).into(),
            ip => SocketAddr::new(ip, 53),
        })
        .collect()
}

/// Finds the name servers of the network in use, and whether blocking has to step aside here.
fn look_around() -> Place {
    let vpn = net::primary().filter(is_vpn);
    let primary = net::primary().filter(|a| !is_vpn(a));
    let mut found = vpn.iter().chain(&primary).map(servers).find(|s| !s.is_empty()).unwrap_or_default();
    if found.is_empty() {
        // No route yet, or a tunnel without a name server of its own.
        found = net::adapters().unwrap_or_default().iter().filter(|a| a.up && !is_vpn(a)).flat_map(servers).collect();
    }
    let aside = if vpn.is_some() {
        Some("Website blocking is paused by your VPN. It resumes when the VPN is off.".into())
    } else if net::reach() == Reach::SignInPage {
        Some("Website blocking is paused until you have signed in to this network.".into())
    } else {
        None
    };
    Place { servers: found, aside }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ld_core::blocklist::{AdsLevel, ListSize, Topic};

    fn folder(name: &str) -> PathBuf {
        let f = std::env::temp_dir().join(format!("linkdeck-guard-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&f);
        f
    }

    #[test]
    fn settings_survive_a_restart_and_both_halves_start_off() {
        let f = folder("restart");
        let g = Guard::start(&f, 0).unwrap();
        assert_eq!(g.status(), GuardStatus { installed: true, running: true, ..Default::default() });
        g.answer(Request::Configure(Config { websites: true, block: vec!["bad.example".into()], ..Default::default() })).unwrap();
        let s = g.status();
        assert!(s.websites && !s.traffic && s.names_loaded == 1);
        g.answer(Request::Pause { seconds: 60 }).unwrap();
        assert!(g.status().paused_until.is_some_and(|t| t > now()));
        g.answer(Request::Resume).unwrap();
        g.stop();

        let g = Guard::start(&f, 0).unwrap();
        assert!(g.status().websites, "blocking is back without the agent");
        assert_eq!(g.answer(Request::Check("www.bad.example".into())).unwrap(), Answer::Blocked(Some("your own list".into())));
        g.answer(Request::Configure(Config::default())).unwrap();
        assert!(!g.status().websites);
        g.stop();
        assert!(!f.join("guard.new").exists());
        std::fs::remove_dir_all(&f).unwrap();
    }

    #[test]
    fn lost_settings_are_a_failure_while_windows_asks_here() {
        let f = folder("lost");
        assert_eq!(saved(&f, false).unwrap(), Config::default(), "the first start");
        assert!(saved(&f, true).is_err());
        std::fs::create_dir_all(&f).unwrap();
        std::fs::write(f.join(FILE), "websites = tr").unwrap();
        assert!(saved(&f, true).is_err(), "half a file");
        std::fs::write(f.join(FILE), toml::to_string(&Config { websites: true, ..Default::default() }).unwrap()).unwrap();
        assert!(saved(&f, true).unwrap().websites);
        std::fs::remove_dir_all(&f).unwrap();
    }

    #[test]
    fn blocking_works_without_the_right_to_explain_it() {
        let f = folder("explain");
        let g = Guard::start(&f, 0).unwrap();
        // Windows gives this right to administrators and to the installed guard. This test may run as either.
        g.answer(Request::Configure(Config { websites: true, http_filters: vec![1, 2], ..Default::default() })).unwrap();
        assert!(g.status().websites);
        g.answer(Request::Configure(Config { websites: false, http_filters: vec![1, 2], ..Default::default() })).unwrap();
        assert!(!g.status().explains, "without lookups there are no names to tell");
        g.stop();
        std::fs::remove_dir_all(&f).unwrap();
    }

    #[test]
    fn a_taken_port_is_explained_and_changes_nothing() {
        let taken = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let f = folder("port");
        let g = Guard::start(&f, taken.local_addr().unwrap().port()).unwrap();
        let e = g.answer(Request::Configure(Config { websites: true, ..Default::default() })).unwrap_err();
        assert_eq!(e.code, Code::Busy);
        assert!(e.message.contains("hotspot"));
        assert!(!g.status().websites);
        assert!(!f.join(FILE).exists(), "a setting that does not work is not kept");
        g.stop();
    }

    #[test]
    fn a_list_that_fails_is_tried_again_soon_and_then_less_often() {
        assert_eq!([1, 2, 3, 4, 50].map(|n| retry(n).as_secs() / 60), [1, 5, 25, 60, 60]);
    }

    #[test]
    fn the_old_list_stays_until_the_new_one_is_here() {
        let f = folder("sizes");
        let g = Guard::start(&f, 0).unwrap();
        let answer = Arc::new(Mutex::new(None));
        let next = answer.clone();
        g.lists.lock().unwrap().fetch = Box::new(move |_, _, _| next.lock().unwrap().take().ok_or_else(|| LdError::new(Code::Windows, "offline")));
        let put = |site: &str| {
            let body = (0..12_000).map(|i| format!("{site}{i}.example\n")).collect::<String>().into_bytes();
            *answer.lock().unwrap() = Some(http::Download::New { body, etag: None });
        };
        let want = |threats| *g.config.lock().unwrap() = Config { websites: true, threats, ..Default::default() };
        put("small");
        want(ListSize::Mini);
        assert!(g.tend_lists().unwrap().is_some());
        want(ListSize::Full);
        assert!(g.tend_lists().is_err(), "offline");
        assert!(g.names.blocked_by("small7.example").is_some(), "the smaller list still protects");
        put("full");
        g.tend_lists().unwrap();
        assert!(g.names.blocked_by("full7.example").is_some() && g.names.blocked_by("small7.example").is_none());
        want(ListSize::Off);
        assert_eq!(g.tend_lists().unwrap(), None);
        assert_eq!(g.names.names_loaded(), 0);
        g.stop();
        std::fs::remove_dir_all(&f).unwrap();
    }

    #[test]
    fn one_list_that_fails_does_not_stop_the_others() {
        let f = folder("several");
        let g = Guard::start(&f, 0).unwrap();
        // The list of adult sites cannot be reached. The other two can.
        g.lists.lock().unwrap().fetch = Box::new(|url, _, _| {
            if url.contains("nsfw") {
                return Err(LdError::new(Code::Windows, "offline"));
            }
            let site = if url.contains("multi") { "ads" } else { "scam" };
            let body = (0..12_000).map(|i| format!("{site}{i}.example\n")).collect::<String>().into_bytes();
            Ok(http::Download::New { body, etag: None })
        });
        *g.config.lock().unwrap() = Config { websites: true, threats: ListSize::Medium, ads: AdsLevel::Normal, adult: true, ..Default::default() };
        assert!(g.tend_lists().is_err(), "so it is tried again soon");
        assert!(g.names.list_missing());
        assert!(g.names.blocked_by("scam7.example").is_some() && g.names.blocked_by("ads7.example").is_some());
        assert_eq!(g.status().lists, [(Topic::Threats, 12_000), (Topic::Ads, 12_000)]);
        g.config.lock().unwrap().adult = false;
        assert!(g.tend_lists().unwrap().is_some());
        assert!(!g.names.list_missing());

        // After a restart both come from this PC, without the network.
        let g = Guard::start(&f, 0).unwrap();
        g.lists.lock().unwrap().fetch = Box::new(|_, _, _| panic!("nothing is due"));
        *g.config.lock().unwrap() = Config { websites: true, threats: ListSize::Medium, ads: AdsLevel::Normal, ..Default::default() };
        assert!(g.tend_lists().unwrap().is_some());
        assert_eq!(g.names.names_loaded(), 24_000);
        g.stop();
        std::fs::remove_dir_all(&f).unwrap();
    }

    #[test]
    fn a_repair_gives_up_after_three_times_in_an_hour() {
        let (mut done, start) = (vec![], Instant::now());
        let at = |minutes: u64| start + Duration::from_secs(60 * minutes);
        assert!((0..3).all(|m| may_repair(&mut done, at(m))));
        assert!(!may_repair(&mut done, at(3)) && !may_repair(&mut done, at(59)));
        assert!(may_repair(&mut done, at(60)), "an hour after the first one");
        assert!(!may_repair(&mut done, at(60)));
    }

    #[test]
    fn only_the_guard_in_use_repairs_anything() {
        let f = folder("repair");
        let g = Guard::start(&f, 0).unwrap();
        assert!(g.around().is_empty() && g.broken().is_none());
        g.stop();
    }

    #[test]
    fn bad_settings_are_refused() {
        let f = folder("bad");
        let g = Guard::start(&f, 0).unwrap();
        assert!(g.answer(Request::Configure(Config { name_server: "http://x.example/".into(), websites: true, ..Default::default() })).is_err());
        assert!(!g.status().websites);
    }

    #[test]
    fn this_network_has_a_name_server() {
        // Holds on any PC with a connection, and proves nothing on one without.
        if net::reach() == Reach::Online {
            assert!(look_around().servers.iter().all(|s| s.port() == 53 && !s.ip().is_loopback()));
        }
    }
}
