// SPDX-License-Identifier: GPL-3.0-only
//! Pages without encryption that Windows has just stopped in a browser, on their way to the agent.

use ld_ipc::guard::Stopped;
use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant};

/// A browser tries the same address many times in a row. One of them is news.
const QUIET: Duration = Duration::from_secs(60);
/// A notice has to come while the person still looks at the failed page.
const FRESH: Duration = Duration::from_secs(20);
const MOST: usize = 32;

/// The agent of one signed-in person.
#[derive(Clone, Copy, Default)]
struct Agent {
    /// Counts its calls of `wait`. Only the newest one gets the news, because an older one is most likely gone.
    turn: u64,
    /// The last news it was told.
    told: u64,
}

#[derive(Default)]
struct Inner {
    news: VecDeque<(u64, Stopped, Instant)>,
    lately: VecDeque<(IpAddr, Instant)>,
    agents: HashMap<u32, Agent>,
    last: u64,
    on: bool,
}

#[derive(Default)]
pub struct Stops {
    inner: Mutex<Inner>,
    woken: Condvar,
}

fn limit<T>(all: &mut VecDeque<T>) {
    while all.len() > MOST {
        all.pop_front();
    }
}

impl Stops {
    pub fn add(&self, s: Stopped) {
        let (mut i, now) = (self.inner.lock().unwrap(), Instant::now());
        i.lately.retain(|(_, at)| now - *at < QUIET);
        if i.lately.iter().any(|(ip, _)| *ip == s.ip) {
            return;
        }
        i.lately.push_back((s.ip, now));
        limit(&mut i.lately);
        i.news.retain(|(_, _, at)| now - *at < FRESH);
        i.last += 1;
        let n = i.last;
        i.news.push_back((n, s, now));
        limit(&mut i.news);
        self.woken.notify_all();
    }

    /// Waits for a stopped page, for listening to begin or end, or for the end of the time. `session` says whose
    /// agent asks. It also waits while nobody listens, because the agent asks again at once. `None` means that
    /// another agent of this session began to wait, which then gets everything.
    pub fn wait(&self, session: u32, time: Duration) -> Option<Vec<Stopped>> {
        let mut i = self.inner.lock().unwrap();
        let agent = i.agents.entry(session).or_default();
        agent.turn += 1;
        let (turn, told) = (agent.turn, agent.told);
        let on = i.on;
        self.woken.notify_all();
        let wait = |i: &mut Inner| i.agents[&session].turn == turn && i.on == on && i.news.iter().all(|n| n.0 <= told || n.2.elapsed() >= FRESH);
        let (mut i, _) = self.woken.wait_timeout_while(i, time, wait).unwrap();
        if i.agents[&session].turn != turn {
            return None;
        }
        let last = i.last;
        i.agents.insert(session, Agent { turn, told: last });
        Some(i.news.iter().filter(|n| n.0 > told && n.2.elapsed() < FRESH).map(|n| n.1.clone()).collect())
    }

    pub fn set_on(&self, on: bool) {
        let mut i = self.inner.lock().unwrap();
        if i.on != on {
            i.on = on;
            i.news.clear();
            i.lately.clear();
            self.woken.notify_all();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    const LONG: Duration = Duration::from_secs(60);

    fn page(n: u8) -> Stopped {
        Stopped { site: format!("site{n}.example"), ip: IpAddr::from([198, 51, 100, n]) }
    }

    fn listening() -> Arc<Stops> {
        let s = Arc::new(Stops::default());
        s.set_on(true);
        s
    }

    /// Returns when the agent of this session has asked so many times.
    fn asked(s: &Stops, session: u32, times: u64) {
        while s.inner.lock().unwrap().agents.get(&session).is_none_or(|a| a.turn < times) {
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    fn patient(s: &Arc<Stops>, session: u32) -> std::thread::JoinHandle<Option<Vec<Stopped>>> {
        let s = s.clone();
        std::thread::spawn(move || s.wait(session, LONG))
    }

    #[test]
    fn one_stopped_page_wakes_the_agent_once() {
        let s = listening();
        let agent = patient(&s, 1);
        asked(&s, 1, 1);
        s.add(page(1));
        assert_eq!(agent.join().unwrap().unwrap(), [page(1)]);
        s.add(page(1));
        assert!(s.wait(1, Duration::from_millis(30)).unwrap().is_empty(), "the browser only tries again");
        s.add(page(2));
        s.add(page(3));
        assert_eq!(s.wait(1, Duration::ZERO).unwrap(), [page(2), page(3)]);
        assert!(s.wait(1, Duration::ZERO).unwrap().is_empty());
    }

    #[test]
    fn the_end_of_listening_and_a_newer_agent_wake_whoever_waits() {
        let s = listening();
        let old = patient(&s, 1);
        asked(&s, 1, 1);
        let new = patient(&s, 1);
        assert!(old.join().unwrap().is_none(), "it has to hear why, or both would ask again without end");
        s.set_on(false);
        assert!(new.join().unwrap().unwrap().is_empty());
        s.set_on(true);
        s.add(page(1));
        assert_eq!(s.wait(1, Duration::ZERO).unwrap(), [page(1)]);
    }

    #[test]
    fn two_signed_in_people_do_not_wake_each_other() {
        let s = listening();
        let (a, b) = (patient(&s, 1), patient(&s, 2));
        asked(&s, 1, 1);
        asked(&s, 2, 1);
        std::thread::sleep(Duration::from_millis(30));
        assert!(!a.is_finished() && !b.is_finished());
        s.add(page(1));
        assert_eq!((a.join().unwrap(), b.join().unwrap()), (Some(vec![page(1)]), Some(vec![page(1)])));
    }

    #[test]
    fn a_page_full_of_addresses_stays_small() {
        let s = listening();
        (0..200).for_each(|n| s.add(page(n)));
        assert_eq!(s.wait(1, Duration::ZERO).unwrap().len(), MOST);
        assert!(s.inner.lock().unwrap().lately.len() <= MOST);
    }
}
