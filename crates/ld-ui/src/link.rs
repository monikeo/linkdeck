// SPDX-License-Identifier: GPL-3.0-only
//! The line to the agent: one thread reads, one writes, and both windows share one copy of the state.
//! Nothing here runs on the UI thread, and nothing here waits for it.

use ld_core::command::{Command, Reply};
use ld_core::model::{State, Subject};
use ld_core::{Code, LdError, Result};
use ld_ipc::{Client, ClientMsg, Mirror, Seen, ServerMsg};
use ld_win::pipe::{self, Pipe};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, mpsc};
use std::time::{Duration, SystemTime};

/// How the line is doing.
#[derive(Clone, Debug, Default, PartialEq)]
pub enum Up {
    #[default]
    Starting,
    Ready,
    /// Not connected, and why.
    Lost(String),
    /// An update put a new program in the place of this one, so this window has to start again.
    Replaced,
}

/// What a window gets when it looks.
pub struct News {
    pub state: Arc<State>,
    pub up: Up,
    /// Lists outside the state that changed since the last look.
    pub stale: BTreeSet<Subject>,
}

type Answer = Box<dyn FnOnce(Result<Reply>) + Send>;

struct Window {
    /// Says “look again”. It is called once and then not again until the window looked, so a burst
    /// of events costs one redraw.
    tell: Box<dyn Fn() + Send>,
    told: bool,
    seen: bool,
    stale: BTreeSet<Subject>,
}

#[derive(Default)]
struct Inner {
    mirror: Mirror,
    /// The copy that the windows hold, made when one of them looks.
    shared: Option<Arc<State>>,
    up: Up,
    windows: BTreeMap<u32, Window>,
    waiting: BTreeMap<u32, Answer>,
    /// Asked before the line was up.
    early: Vec<ClientMsg>,
    out: Option<mpsc::Sender<ClientMsg>>,
    subscribed: bool,
    launch: bool,
    next: u32,
}

impl Inner {
    fn number(&mut self) -> u32 {
        self.next = self.next.wrapping_add(1);
        self.next
    }

    fn send(&mut self, m: ClientMsg) {
        match &self.out {
            Some(out) => {
                let _ = out.send(m);
            }
            None => self.early.push(m),
        }
    }

    fn tell(&mut self) {
        for w in self.windows.values_mut().filter(|w| !w.told) {
            w.told = true;
            (w.tell)();
        }
    }

    /// Live updates run only while a window can be seen.
    fn follow(&mut self) {
        let want = self.windows.values().any(|w| w.seen);
        if self.out.is_some() && want != self.subscribed {
            self.subscribed = want;
            self.send(if want { ClientMsg::Subscribe } else { ClientMsg::Unsubscribe });
        }
    }
}

const SUBJECTS: [Subject; 6] = [Subject::Networks, Subject::Sound, Subject::Blocking, Subject::Traffic, Subject::Drivers, Subject::Actions];

/// Tells the program on the disk from the one that runs, which keeps its path when it is replaced.
fn own_file() -> Option<(SystemTime, u64)> {
    let m = std::env::current_exe().and_then(std::fs::metadata).ok()?;
    Some((m.modified().ok()?, m.len()))
}

#[derive(Default)]
pub struct Link {
    inner: Mutex<Inner>,
    changed: Condvar,
}

impl Link {
    pub fn start() -> &'static Self {
        let link: &'static Self = Box::leak(Box::default());
        std::thread::spawn(|| link.run());
        link
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap()
    }

    /// Adds a window. `tell` may be called from any thread.
    pub fn join(&self, tell: impl Fn() + Send + 'static) -> u32 {
        let mut i = self.lock();
        let id = i.number();
        i.windows.insert(id, Window { tell: Box::new(tell), told: false, seen: false, stale: BTreeSet::new() });
        id
    }

    pub fn leave(&self, id: u32) {
        let mut i = self.lock();
        i.windows.remove(&id);
        i.follow();
    }

    pub fn seen(&self, id: u32, seen: bool) {
        let mut i = self.lock();
        if let Some(w) = i.windows.get_mut(&id) {
            w.seen = seen;
        }
        i.follow();
        self.changed.notify_all();
    }

    pub fn look(&self, id: u32) -> News {
        let mut i = self.lock();
        let i = &mut *i;
        let state = i.shared.get_or_insert_with(|| Arc::new(i.mirror.state.clone())).clone();
        let w = i.windows.get_mut(&id);
        let stale = w.map(|w| {
            w.told = false;
            std::mem::take(&mut w.stale)
        });
        News { state, up: i.up.clone(), stale: stale.unwrap_or_default() }
    }

    /// Sends a command. The answer comes on another thread, and it always comes.
    pub fn ask(&self, command: Command, answer: impl FnOnce(Result<Reply>) + Send + 'static) {
        let mut i = self.lock();
        if matches!(i.up, Up::Lost(_)) {
            drop(i);
            return answer(Err(LdError::new(Code::Protocol, "LinkDeck's background program is not running. Start it, then try again.")));
        }
        let id = i.number();
        i.waiting.insert(id, Box::new(answer));
        i.send(ClientMsg::Request { id, command });
    }

    /// Starts the background program again after it was closed.
    pub fn launch(&self) {
        let mut i = self.lock();
        (i.launch, i.up) = (true, Up::Starting);
        i.tell();
        self.changed.notify_all();
    }

    fn run(&'static self) {
        let mut launch = true;
        let mine = own_file();
        loop {
            // An update ends the agent, so the line has always been lost by then.
            if own_file() != mine {
                let mut i = self.lock();
                i.up = Up::Replaced;
                return i.tell();
            }
            // After a crash the agent is back within half a second.
            let (why, wait) = match self.connect(launch) {
                Ok(c) => {
                    self.talk(c.into_stream());
                    ("LinkDeck's background program was closed.".to_string(), Duration::from_millis(500))
                }
                Err(e) => (e.message, Duration::from_secs(3)),
            };
            launch = self.lost(why, wait);
        }
    }

    /// Only a person opening the window, or pressing “Start”, starts the agent. A window that lost it
    /// must not bring back a program that the user has just closed.
    fn connect(&self, launch: bool) -> Result<Client<Pipe>> {
        let name = pipe::agent_name();
        let p = match pipe::connect(&name, Duration::from_millis(300)) {
            Ok(p) => p,
            Err(_) if launch => {
                let missing = |e: std::io::Error| LdError::new(Code::NotFound, format!("LinkDeck's background program did not start ({e}). Install LinkDeck again."));
                let program = std::env::current_exe().map_err(missing)?.with_file_name("ld-agent.exe");
                std::process::Command::new(program).arg("--background").spawn().map_err(missing)?;
                pipe::connect(&name, Duration::from_secs(10)).map_err(missing)?
            }
            Err(_) => return Err(LdError::new(Code::NotFound, "LinkDeck's background program is not running.")),
        };
        Client::greet(p)
    }

    /// Runs until the line breaks.
    fn talk(&self, mut reader: Pipe) {
        let mut writer = reader.clone();
        let (out, queue) = mpsc::channel::<ClientMsg>();
        {
            let mut i = self.lock();
            // The first picture is read once even while the window is still out of sight.
            let _ = out.send(ClientMsg::Subscribe);
            for m in std::mem::take(&mut i.early) {
                let _ = out.send(m);
            }
            (i.out, i.subscribed) = (Some(out), true);
        }
        std::thread::spawn(move || {
            for m in queue {
                if ld_ipc::send(&mut writer, &m).is_err() {
                    break;
                }
            }
            writer.close();
        });
        while let Ok(m) = ld_ipc::recv::<ServerMsg>(&mut reader) {
            self.take(m);
        }
        reader.close();
    }

    fn take(&self, m: ServerMsg) {
        let mut i = self.lock();
        let first = matches!(m, ServerMsg::Snapshot(_));
        match i.mirror.take(m) {
            Seen::Changed => {
                (i.shared, i.up) = (None, Up::Ready);
                if first {
                    // Nobody said what changed while no updates came.
                    i.windows.values_mut().for_each(|w| w.stale.extend(SUBJECTS));
                    i.follow();
                }
                i.tell();
            }
            Seen::Gap => i.send(ClientMsg::Subscribe),
            Seen::Stale(s) => {
                i.windows.values_mut().for_each(|w| {
                    w.stale.insert(s);
                });
                i.tell();
            }
            Seen::Reply { id, result } => {
                let answer = i.waiting.remove(&id);
                drop(i);
                if let Some(answer) = answer {
                    answer(result.map(|r| *r));
                }
            }
            Seen::Nothing => {}
        }
    }

    /// Tells everyone, and waits until trying again makes sense. Returns whether to start the agent.
    fn lost(&self, why: String, wait: Duration) -> bool {
        let mut i = self.lock();
        (i.up, i.out, i.subscribed) = (Up::Lost(why), None, false);
        i.early.clear();
        let waiting = std::mem::take(&mut i.waiting);
        i.tell();
        drop(i);
        for (_, answer) in waiting {
            answer(Err(LdError::new(Code::Protocol, "The connection to LinkDeck was lost before the answer came. Try again.")));
        }
        let mut i = self.lock();
        loop {
            if std::mem::take(&mut i.launch) {
                return true;
            }
            if i.windows.values().any(|w| w.seen) {
                // Somebody looks at the message, so notice soon when the agent is back.
                let (now, time) = self.changed.wait_timeout_while(i, wait, |i| !i.launch).unwrap();
                i = now;
                if time.timed_out() {
                    return false;
                }
            } else {
                i = self.changed.wait(i).unwrap();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ld_core::model::{Device, DeviceKind, Event};
    use std::sync::atomic::{AtomicU32, Ordering};

    fn event(seq: u64, name: &str) -> ServerMsg {
        ServerMsg::Event { seq, event: Box::new(Event::Upsert(Device::new(format!("bt:{name}"), DeviceKind::Bluetooth, name))) }
    }

    #[test]
    fn a_burst_of_events_tells_a_window_once() {
        let link = Link::default();
        let told = Arc::new(AtomicU32::new(0));
        let count = told.clone();
        let id = link.join(move || {
            count.fetch_add(1, Ordering::Relaxed);
        });
        link.take(ServerMsg::Snapshot(Box::default()));
        for (n, name) in ["a", "b", "c"].iter().enumerate() {
            link.take(event(n as u64 + 1, name));
        }
        assert_eq!(told.load(Ordering::Relaxed), 1);
        let news = link.look(id);
        assert_eq!((news.state.devices.len(), news.up, news.stale.len()), (3, Up::Ready, SUBJECTS.len()));
        link.take(event(4, "d"));
        assert_eq!(told.load(Ordering::Relaxed), 2, "it looked, so it hears of the next one");
        assert!(link.look(id).stale.is_empty());
    }

    #[test]
    fn updates_stop_while_no_window_is_seen() {
        let link = Link::default();
        let (out, queue) = mpsc::channel();
        link.lock().out = Some(out);
        let (a, b) = (link.join(|| {}), link.join(|| {}));
        link.seen(a, true);
        link.seen(b, true);
        link.seen(a, false);
        assert_eq!(queue.try_iter().collect::<Vec<_>>(), [ClientMsg::Subscribe], "one window is enough");
        link.leave(b);
        assert_eq!(queue.try_iter().collect::<Vec<_>>(), [ClientMsg::Unsubscribe]);
    }

    #[test]
    fn a_question_without_a_line_is_answered() {
        let link = Link::default();
        link.lock().up = Up::Lost(String::new());
        let (tx, rx) = mpsc::channel();
        link.ask(Command::Status, move |r| tx.send(r).unwrap());
        assert_eq!(rx.recv().unwrap().unwrap_err().code, Code::Protocol);
    }
}
