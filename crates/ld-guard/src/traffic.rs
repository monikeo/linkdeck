// SPDX-License-Identifier: GPL-3.0-only
//! Adds up bytes by program. The kernel trace calls `add` for every packet, so that path stays short.

use ld_core::traffic::{Bytes, Meter, Seen};
use ld_win::etw::Packet;
use std::collections::{BTreeSet, HashMap};
use std::net::IpAddr;
use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant};

/// After this long without a packet, a process ID may belong to another program.
const STALE: Duration = Duration::from_secs(30);

struct Slot {
    app: String,
    bytes: Bytes,
    last: Instant,
}

#[derive(Default)]
struct Inner {
    slots: HashMap<u32, Slot>,
    meter: Meter,
    known: BTreeSet<String>,
    /// What the agent has not collected yet. It belongs to no connection, so a restart loses nothing.
    collected: Seen,
    fresh: Vec<(String, IpAddr)>,
    /// Counts the callers of `wait`. Only the newest one may collect.
    turn: u64,
    on: bool,
}

impl Inner {
    /// Moves the counted bytes from process IDs to programs.
    fn settle(&mut self) {
        let (meter, now) = (&mut self.meter, Instant::now());
        self.slots.retain(|_, s| {
            if s.bytes.total() > 0 {
                meter.add(&s.app, std::mem::take(&mut s.bytes));
            }
            now - s.last < STALE
        });
    }

    fn collect(&mut self) -> Batch {
        self.settle();
        Batch { programs: self.meter.since(&mut self.collected), fresh: std::mem::take(&mut self.fresh) }
    }
}

/// One collection, which can be given back when nobody received it.
#[derive(Default)]
pub struct Batch {
    pub programs: Vec<(String, Bytes)>,
    pub fresh: Vec<(String, IpAddr)>,
}

#[derive(Default)]
pub struct Traffic {
    inner: Mutex<Inner>,
    news: Condvar,
}

impl Traffic {
    pub fn add(&self, p: Packet, name: impl FnOnce(u32) -> String) {
        let mut guard = self.inner.lock().unwrap();
        let i = &mut *guard;
        let now = Instant::now();
        let bytes = if p.sent { Bytes { sent: p.bytes.into(), received: 0 } } else { Bytes { sent: 0, received: p.bytes.into() } };
        if let Some(s) = i.slots.get_mut(&p.pid)
            && now - s.last < STALE
        {
            s.bytes += bytes;
            s.last = now;
            return;
        }
        i.settle();
        let app = name(p.pid);
        if i.known.insert(app.clone()) {
            i.fresh.push((app.clone(), p.remote));
            self.news.notify_all();
        }
        i.slots.insert(p.pid, Slot { app, bytes, last: now });
    }

    /// For the open window: what changed since this reader looked last.
    pub fn since(&self, seen: &mut Seen) -> Vec<(String, Bytes)> {
        let mut i = self.inner.lock().unwrap();
        i.settle();
        i.meter.since(seen)
    }

    /// Waits for a new program, for counting to begin or end, or for the end of the time, then collects
    /// everything. It also waits while nothing is counted, because the agent asks again at once. `None` means that
    /// another agent began to wait, which then gets everything.
    pub fn wait(&self, time: Duration) -> Option<Batch> {
        let mut i = self.inner.lock().unwrap();
        i.turn += 1;
        let turn = i.turn;
        // Wakes an older caller, whose agent is most likely gone.
        self.news.notify_all();
        let on = i.on;
        let (mut i, _) = self.news.wait_timeout_while(i, time, |i| i.turn == turn && i.on == on && i.fresh.is_empty()).unwrap();
        (i.turn == turn).then(|| i.collect())
    }

    /// Collects at once. Whoever waits goes on waiting, and gets what comes after this.
    pub fn take(&self) -> Batch {
        self.inner.lock().unwrap().collect()
    }

    pub fn give_back(&self, b: Batch) {
        if b.programs.is_empty() && b.fresh.is_empty() {
            return;
        }
        let mut i = self.inner.lock().unwrap();
        // Taken off again, not set back: another collection may have come in between.
        for (app, b) in b.programs {
            if let Some(c) = i.collected.get_mut(&app) {
                *c = Bytes { sent: c.sent.saturating_sub(b.sent), received: c.received.saturating_sub(b.received) };
            }
        }
        i.fresh.splice(..0, b.fresh);
    }

    /// Switching off wakes whoever waits, so the last bytes are collected.
    pub fn set_on(&self, on: bool) {
        self.inner.lock().unwrap().on = on;
        self.news.notify_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn packet(pid: u32, bytes: u32, sent: bool) -> Packet {
        Packet { pid, bytes, sent, remote: "192.0.2.1".parse().unwrap() }
    }

    /// Returns when so many callers have begun to wait. A fixed pause would be too short on a busy PC.
    fn waiting(t: &Traffic, callers: u64) {
        while t.inner.lock().unwrap().turn < callers {
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    #[test]
    fn a_new_program_wakes_the_waiting_agent_once() {
        let t = Arc::new(Traffic::default());
        t.set_on(true);
        let waiting = {
            let t = t.clone();
            std::thread::spawn(move || (t.wait(Duration::from_secs(60)), Instant::now()))
        };
        self::waiting(&t, 1);
        let start = Instant::now();
        t.add(packet(1, 100, true), |_| "a.exe".into());
        let (b, at) = waiting.join().map(|(b, at)| (b.unwrap(), at)).unwrap();
        assert!(at - start < Duration::from_secs(20), "it was woken, and did not wait for the end of the time");
        assert_eq!(b.fresh.len(), 1);
        assert_eq!(b.programs, [("a.exe".into(), Bytes { sent: 100, received: 0 })]);
        // The same program again, under another ID, is no news.
        t.add(packet(2, 50, false), |_| "a.exe".into());
        t.add(packet(2, 50, false), |_| unreachable!("the name is looked up once"));
        let b = t.wait(Duration::from_millis(50)).unwrap();
        assert!(b.fresh.is_empty());
        assert_eq!(b.programs, [("a.exe".into(), Bytes { sent: 0, received: 100 })]);
    }

    #[test]
    fn the_agent_rests_while_nothing_is_counted() {
        let t = Arc::new(Traffic::default());
        let from = Instant::now();
        assert!(t.wait(Duration::from_millis(80)).unwrap().programs.is_empty());
        assert!(from.elapsed() >= Duration::from_millis(70), "an answer at once would be asked for again at once");
        let waiting = {
            let t = t.clone();
            std::thread::spawn(move || t.wait(Duration::from_secs(60)))
        };
        self::waiting(&t, 2);
        let from = Instant::now();
        t.set_on(true);
        waiting.join().unwrap();
        assert!(from.elapsed() < Duration::from_secs(20), "it hears that counting begins");
    }

    #[test]
    fn nothing_is_lost_when_the_agent_leaves() {
        let t = Traffic::default();
        t.set_on(true);
        t.add(packet(1, 100, true), |_| "a.exe".into());
        let b = t.wait(Duration::ZERO).unwrap();
        t.give_back(b);
        t.add(packet(1, 11, true), |_| "a.exe".into());
        let b = t.wait(Duration::ZERO).unwrap();
        assert_eq!(b.programs[0].1.sent, 111);
        assert_eq!(b.fresh.len(), 1);
        let mut window = Seen::new();
        assert_eq!(t.since(&mut window)[0].1.sent, 111, "the window has its own view");
        assert!(t.wait(Duration::ZERO).unwrap().programs.is_empty());
    }

    #[test]
    fn a_look_in_between_sends_nobody_away_and_loses_nothing() {
        let t = Arc::new(Traffic::default());
        t.set_on(true);
        t.add(packet(1, 5, true), |_| "a.exe".into());
        assert_eq!(t.take().programs[0].1.sent, 5);
        let patient = {
            let t = t.clone();
            std::thread::spawn(move || t.wait(Duration::from_secs(20)))
        };
        waiting(&t, 1);
        t.add(packet(1, 7, true), |_| unreachable!("the name is known"));
        let (first, second) = (t.take(), {
            t.add(packet(1, 11, true), |_| unreachable!("the name is known"));
            t.take()
        });
        assert_eq!((first.programs[0].1.sent, second.programs[0].1.sent), (7, 11));
        assert!(!patient.is_finished(), "it still waits for a new program");
        // Both answers got lost, the older one first.
        t.give_back(first);
        t.give_back(second);
        t.add(packet(2, 1, true), |_| "b.exe".into());
        let b = patient.join().unwrap().unwrap();
        assert_eq!(b.programs.iter().map(|p| p.1.sent).collect::<Vec<_>>(), [18, 1]);
    }

    #[test]
    fn an_older_waiter_leaves_empty_handed() {
        let t = Arc::new(Traffic::default());
        t.set_on(true);
        let old = {
            let t = t.clone();
            std::thread::spawn(move || t.wait(Duration::from_secs(20)))
        };
        waiting(&t, 1);
        t.add(packet(1, 5, true), |_| "a.exe".into());
        let first = old.join().unwrap();
        let old = {
            let t = t.clone();
            std::thread::spawn(move || t.wait(Duration::from_secs(20)))
        };
        waiting(&t, 2);
        t.add(packet(1, 7, true), |_| "a.exe".into());
        let new = t.wait(Duration::from_millis(50));
        assert_eq!((first.unwrap().programs.len(), new.unwrap().programs[0].1.sent), (1, 7));
        assert!(old.join().unwrap().is_none(), "it has to hear why, or two signed-in people wake each other without end");
    }
}
