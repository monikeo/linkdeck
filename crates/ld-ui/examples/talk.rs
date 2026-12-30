// SPDX-License-Identifier: GPL-3.0-only
//! Talks to a running agent the way the window does, and prints what comes back and how long it took.
//! Run the agent on test data first (`LINKDECK_DATA`): this switches the “notices” setting off and on again.

use ld_core::command::{Command, Reply};
use ld_ipc::{Client, ClientMsg, Mirror, Seen, ServerMsg, recv, send};
use ld_win::pipe;
use std::sync::mpsc::{Receiver, channel};
use std::time::{Duration, Instant};

struct Talk {
    out: pipe::Pipe,
    got: Receiver<(Instant, ServerMsg)>,
    mirror: Mirror,
    next: u32,
}

impl Talk {
    /// Everything that arrives within `time`, in words.
    fn hear(&mut self, time: Duration) -> Vec<String> {
        let end = Instant::now() + time;
        let mut all = vec![];
        while let Ok((_, m)) = self.got.recv_timeout(end.saturating_duration_since(Instant::now())) {
            let text = match &m {
                ServerMsg::Event { event, .. } => format!("event {}", format!("{event:?}").split(['(', ' ']).next().unwrap_or_default()),
                ServerMsg::Changed(s) => format!("changed {s:?}"),
                ServerMsg::Snapshot(_) => "snapshot".into(),
                _ => "other".into(),
            };
            assert!(!matches!(self.mirror.take(m), Seen::Gap), "an event was lost");
            all.push(text);
        }
        all
    }

    fn ask(&mut self, command: Command) -> Result<Reply, String> {
        self.next += 1;
        let (id, label, start) = (self.next, format!("{command:?}"), Instant::now());
        send(&mut self.out, &ClientMsg::Request { id, command }).map_err(|e| e.to_string())?;
        loop {
            let (at, m) = self.got.recv_timeout(Duration::from_secs(20)).map_err(|_| "no answer")?;
            if let Seen::Reply { id: i, result } = self.mirror.take(m)
                && i == id {
                    println!("{:>9.2} ms  {label}", (at - start).as_secs_f64() * 1e3);
                    return result.map(|r| *r).map_err(|e| e.message);
                }
        }
    }
}

fn main() -> Result<(), String> {
    let p = pipe::connect(&pipe::agent_name(), Duration::from_secs(5)).map_err(|e| format!("Start ld-agent first: {e}"))?;
    let out = Client::greet(p).map_err(|e| e.message)?.into_stream();
    let mut input = out.clone();
    let (tx, got) = channel();
    std::thread::spawn(move || while let Ok(m) = recv(&mut input) { if tx.send((Instant::now(), m)).is_err() { break } });
    let mut t = Talk { out, got, mirror: Mirror::default(), next: 0 };

    let start = Instant::now();
    send(&mut t.out, &ClientMsg::Subscribe).map_err(|e| e.to_string())?;
    let (at, first) = t.got.recv_timeout(Duration::from_secs(5)).map_err(|_| "no snapshot")?;
    t.mirror.take(first);
    let s = &t.mirror.state;
    println!("{:>9.2} ms  snapshot: {} devices, loaded {:?}, {} faults, shortcut {:?}", (at - start).as_secs_f64() * 1e3, s.devices.len(), s.loaded, s.faults.len(), s.settings.shortcut_text());
    println!("in the next 3 s: {:?}", t.hear(Duration::from_secs(3)));

    for _ in 0..3 {
        if let Reply::Traffic { programs, adapters, measured, .. } = t.ask(Command::NetTop { wait: false })? {
            println!("              measured {measured}, {} programs, {:?}", programs.len(), adapters.first());
        }
        t.hear(Duration::from_secs(1));
    }
    if let Reply::Connections(c) = t.ask(Command::NetConnections)? {
        println!("              {} connections, {} without a program", c.len(), c.iter().filter(|c| c.pid == 0).count());
    }
    t.ask(Command::JournalDrivers)?;
    t.ask(Command::AudioList)?;
    println!("undo of an unknown entry: {:?}", t.ask(Command::Undo { id: 999_999 }).err());

    let set = |v: &str| Command::SettingsSet { key: "notices".into(), value: v.into() };
    t.ask(set("false"))?;
    println!("while subscribed: {:?}, notices {}", t.hear(Duration::from_millis(500)), t.mirror.state.settings.notices);
    send(&mut t.out, &ClientMsg::Unsubscribe).map_err(|e| e.to_string())?;
    t.hear(Duration::from_millis(100));
    t.ask(set("true"))?;
    println!("after unsubscribe: {:?}, the copy still says notices {}", t.hear(Duration::from_secs(1)), t.mirror.state.settings.notices);
    send(&mut t.out, &ClientMsg::Subscribe).map_err(|e| e.to_string())?;
    println!("after subscribing again: {:?}, notices {}", t.hear(Duration::from_secs(1)).first(), t.mirror.state.settings.notices);
    Ok(())
}
