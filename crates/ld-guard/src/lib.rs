// SPDX-License-Identifier: GPL-3.0-only
//! The guard. It counts traffic per program and refuses names on the block lists.
//! Each half costs nothing while it is off.

mod lists;
pub mod message;
mod resolver;
mod server;
mod traffic;

use ld_core::blocklist::{ListSize, NameList};
use ld_core::command::GuardStatus;
use ld_core::rules::Reach;
use ld_core::traffic::Seen;
use ld_core::{Code, LdError, Result};
use ld_ipc::guard::{Answer, Call, Config, Request, Response};
use ld_ipc::{MAJOR, recv, send};
use ld_win::etw::Trace;
use ld_win::net::{self, Adapter, AdapterKind};
use ld_win::pipe::Pipe;
use ld_win::process::NameCache;
use ld_win::system::now;
use ld_win::{http, netcfg};
use lists::Lists;
use resolver::{Place, Resolver};
use server::Server;
use std::net::{IpAddr, SocketAddr, SocketAddrV6};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use traffic::{Batch, Traffic};

const FILE: &str = "guard.toml";

pub struct Guard {
    folder: PathBuf,
    port: u16,
    config: Mutex<Config>,
    names: Arc<Resolver>,
    server: Mutex<Option<Running>>,
    trace: Mutex<Option<Trace>>,
    traffic: Arc<Traffic>,
    lists: Mutex<Lists>,
    look: Sender<()>,
    wake_lists: Sender<()>,
}

struct Running {
    _server: Server,
    _watch: Option<net::Watch>,
}

impl Guard {
    /// Starts with the settings from last time, so blocking works before anyone signs in.
    pub fn start(folder: &Path, port: u16) -> Result<Arc<Self>> {
        let config: Config = std::fs::read_to_string(folder.join(FILE)).ok().and_then(|t| toml::from_str(&t).ok()).unwrap_or_default();
        let ((look, looks), (wake_lists, wakes)) = (channel(), channel());
        let this = Arc::new(Self {
            folder: folder.into(),
            port,
            config: Mutex::default(),
            names: Arc::new(Resolver::new(look.clone())),
            server: Mutex::default(),
            trace: Mutex::default(),
            traffic: Arc::default(),
            lists: Mutex::new(Lists { folder: folder.into(), fetch: Box::new(http::get) }),
            look,
            wake_lists,
        });
        for (name, job) in [("network", Self::follow_network as fn(&Self, Receiver<()>)), ("lists", Self::follow_lists)].into_iter().zip([looks, wakes]).map(|((n, j), r)| (n, (j, r))) {
            let guard = this.clone();
            std::thread::Builder::new()
                .name(name.into())
                .spawn(move || job.0(&guard, job.1))
                .map_err(|e| LdError::new(Code::Windows, format!("The guard could not start ({e}).")))?;
        }
        this.apply(config)?;
        Ok(this)
    }

    /// Makes the guard do what `new` says. Also saves it, once it works.
    fn apply(&self, new: Config) -> Result<()> {
        new.check()?;
        let mut current = self.config.lock().unwrap();
        self.names.set_own(&new.block, &new.allow);
        self.names.set_name_server(&new.name_server)?;

        let mut server = self.server.lock().unwrap();
        match (new.websites, server.is_some()) {
            (true, false) => {
                self.names.set_place(look_around());
                let running = Server::start(self.port, self.names.clone()).map_err(port_taken)?;
                let look = self.look.clone();
                let watch = net::Watch::new(move || {
                    let _ = look.send(());
                })
                .ok();
                *server = Some(Running { _server: running, _watch: watch });
            }
            (false, true) => {
                *server = None;
                self.names.forget_sites();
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

        if *current != new {
            let text = toml::to_string(&new).unwrap_or_default();
            let saved = std::fs::create_dir_all(&self.folder).and_then(|()| std::fs::write(self.folder.join(FILE), text));
            saved.map_err(|e| LdError::new(Code::Storage, format!("The guard could not save its settings ({e}).")))?;
            *current = new;
            let _ = self.wake_lists.send(());
        }
        Ok(())
    }

    /// Looks at the network again after a change, once the change has settled.
    fn follow_network(&self, changes: Receiver<()>) {
        while changes.recv().is_ok() {
            std::thread::sleep(Duration::from_millis(400));
            while changes.try_recv().is_ok() {}
            if self.server.lock().unwrap().is_some() {
                self.names.set_place(look_around());
            }
            // Without any name server, every lookup asks for this. Once every two seconds is enough.
            std::thread::sleep(Duration::from_millis(1600));
        }
    }

    /// Keeps the public list loaded and at most a day old.
    fn follow_lists(&self, wake: Receiver<()>) {
        let mut wait = None;
        loop {
            let woken = match wait {
                None => wake.recv().map_err(|_| RecvTimeoutError::Disconnected),
                Some(t) => wake.recv_timeout(t),
            };
            if woken == Err(RecvTimeoutError::Disconnected) {
                return;
            }
            wait = self.tend_list();
        }
    }

    /// Loads or updates what is due. Returns when to look again, or `None` when no list is in use.
    fn tend_list(&self) -> Option<Duration> {
        let lists = self.lists.lock().unwrap();
        let (size, allow) = {
            let c = self.config.lock().unwrap();
            (if c.websites { c.threats } else { ListSize::Off }, c.allow.clone())
        };
        if self.names.public_size() != size {
            // The memory is free again as soon as the list is not used.
            self.names.set_public(lists.load(size).unwrap_or_default(), size, &allow);
        }
        if lists.due(size)?.is_zero() {
            match lists.update(size) {
                Ok(Some(list)) => self.names.set_public(list, size, &allow),
                Ok(None) => {}
                Err(_) => return Some(Duration::from_secs(3600)),
            }
        }
        lists.due(size).map(|d| d + Duration::from_secs(60))
    }

    fn update_lists(&self) -> Result<Answer> {
        let lists = self.lists.lock().unwrap();
        let c = self.config.lock().unwrap().clone();
        let mut note = None;
        if c.websites && c.threats != ListSize::Off {
            match lists.update(c.threats) {
                Ok(Some(list)) => self.names.set_public(list, c.threats, &c.allow),
                Ok(None) => {}
                // With an old list in use, trouble with the new one is a remark. Without one it is a failure.
                Err(e) if self.names.names_loaded() > c.block.len() => note = Some(e.message),
                Err(e) => return Err(e),
            }
        }
        let networks = if c.bad_networks { lists.networks()?.len() } else { 0 };
        Ok(Answer::Updated { names: self.names.names_loaded() as u64, networks: networks as u64, note })
    }

    fn status(&self) -> GuardStatus {
        let websites = self.server.lock().unwrap().is_some();
        GuardStatus {
            installed: true,
            running: true,
            traffic: self.trace.lock().unwrap().is_some(),
            websites,
            names_loaded: self.names.names_loaded() as u64,
            paused_until: self.names.paused_until(),
            aside: self.names.aside().filter(|_| websites),
        }
    }

    /// Talks to one caller until it leaves.
    pub fn talk(&self, mut p: Pipe) {
        let (mut seen, mut last) = (Seen::new(), Instant::now());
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
                    let b: Batch = if seconds == 0 {
                        self.catch_up();
                        self.traffic.take()
                    } else {
                        self.traffic.wait(Duration::from_secs(seconds.min(3600).into()))
                    };
                    let answer = Answer::Rates { millis: 0, programs: b.programs.clone(), fresh: b.fresh.clone() };
                    batch = Some(b);
                    Ok(answer)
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
            Request::Configure(c) => self.apply(c).map(|()| Answer::Done),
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
            Request::Sites(ips) => Ok(Answer::Sites(self.names.sites(&ips))),
            Request::Rates | Request::Next { .. } => Err(LdError::new(Code::Protocol, "That request belongs to an open connection.")),
        }
    }

    /// Ends both halves. The settings stay for the next start.
    pub fn stop(&self) {
        *self.server.lock().unwrap() = None;
        *self.trace.lock().unwrap() = None;
        self.names.set_public(NameList::default(), ListSize::Off, &[]);
    }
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
