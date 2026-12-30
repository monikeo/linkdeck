// SPDX-License-Identifier: GPL-3.0-only
//! The client side: the greeting, single requests, and a copy of the agent's state.

use crate::{ClientMsg, MAJOR, MINOR, ServerMsg, recv, send};
use ld_core::command::{Command, Reply};
use ld_core::model::{Event, State, Subject};
use ld_core::{Code, LdError, Result};
use std::io::{ErrorKind, Read, Write};

pub struct Client<S> {
    stream: S,
    next: u32,
}

fn lost(e: std::io::Error) -> LdError {
    match e.kind() {
        ErrorKind::TimedOut => LdError::new(Code::Timeout, "LinkDeck did not answer in time. Try again."),
        ErrorKind::InvalidData => LdError::new(Code::Protocol, "LinkDeck's programs do not match. Install the latest version again."),
        _ => LdError::new(Code::Protocol, "The connection to LinkDeck was lost. Try again."),
    }
}

impl<S: Read + Write> Client<S> {
    pub fn greet(mut stream: S) -> Result<Self> {
        send(&mut stream, &ClientMsg::Hello { major: MAJOR, minor: MINOR }).map_err(lost)?;
        match recv(&mut stream).map_err(lost)? {
            ServerMsg::Welcome { major: MAJOR, .. } => Ok(Self { stream, next: 0 }),
            ServerMsg::UpdateNeeded(e) => Err(e),
            _ => Err(LdError::new(Code::Protocol, "LinkDeck was updated while it ran. Restart LinkDeck.")),
        }
    }

    /// Sends one command and waits for its answer. For clients that do not subscribe.
    pub fn ask(&mut self, command: Command) -> Result<Reply> {
        let id = self.next;
        self.next = self.next.wrapping_add(1);
        send(&mut self.stream, &ClientMsg::Request { id, command }).map_err(lost)?;
        loop {
            match recv(&mut self.stream).map_err(lost)? {
                ServerMsg::Reply { id: i, result } if i == id => return result.map(|r| *r),
                _ => {}
            }
        }
    }

    pub fn into_stream(self) -> S {
        self.stream
    }
}

/// What a message did to the copy.
#[derive(Clone, Debug, PartialEq)]
pub enum Seen {
    Changed,
    /// An event is missing, so the copy may be wrong. Send `Subscribe` again.
    Gap,
    Reply { id: u32, result: Result<Box<Reply>> },
    /// A list outside the state changed. Whoever shows it asks again.
    Stale(Subject),
    Nothing,
}

/// A copy of the agent's state, kept exact by the sequence number.
#[derive(Default)]
pub struct Mirror {
    pub state: State,
    ready: bool,
}

impl Mirror {
    pub fn take(&mut self, message: ServerMsg) -> Seen {
        match message {
            ServerMsg::Snapshot(s) => {
                self.state = *s;
                self.ready = true;
                Seen::Changed
            }
            ServerMsg::Event { seq, event } => self.event(seq, &event),
            ServerMsg::Reply { id, result } => Seen::Reply { id, result },
            ServerMsg::Changed(s) => Seen::Stale(s),
            ServerMsg::Welcome { .. } | ServerMsg::UpdateNeeded(_) => Seen::Nothing,
        }
    }

    fn event(&mut self, seq: u64, event: &Event) -> Seen {
        // Events queued before the snapshot was taken are part of it already.
        if !self.ready || seq <= self.state.seq {
            return Seen::Nothing;
        }
        if seq != self.state.seq + 1 {
            self.ready = false;
            return Seen::Gap;
        }
        self.state.apply(event);
        self.state.seq = seq;
        Seen::Changed
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ld_core::model::{Device, DeviceKind};

    fn event(seq: u64, name: &str) -> ServerMsg {
        ServerMsg::Event { seq, event: Box::new(Event::Upsert(Device::new(format!("bt:{name}"), DeviceKind::Bluetooth, name))) }
    }

    #[test]
    fn a_missing_event_is_noticed_and_a_snapshot_repairs_it() {
        let mut agent = State::default();
        let mut m = Mirror::default();
        assert_eq!(m.take(event(1, "early")), Seen::Nothing, "no snapshot yet");
        assert_eq!(m.take(ServerMsg::Snapshot(Box::new(agent.clone()))), Seen::Changed);
        assert_eq!(m.take(event(1, "a")), Seen::Changed);
        assert_eq!(m.take(event(1, "a")), Seen::Nothing, "a repeat");
        assert_eq!(m.take(event(3, "c")), Seen::Gap);
        assert_eq!(m.take(event(4, "d")), Seen::Nothing, "waits for the snapshot");
        for n in ["a", "b", "c", "d"] {
            agent.apply(&Event::Upsert(Device::new(format!("bt:{n}"), DeviceKind::Bluetooth, n)));
        }
        m.take(ServerMsg::Snapshot(Box::new(agent.clone())));
        assert_eq!(m.state, agent);
        assert_eq!(m.take(ServerMsg::Changed(Subject::Sound)), Seen::Stale(Subject::Sound));
    }

    /// A stream whose input is written beforehand.
    struct Script(std::io::Cursor<Vec<u8>>);
    impl Read for Script {
        fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
            self.0.read(b)
        }
    }
    impl Write for Script {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    fn script(messages: &[ServerMsg]) -> Script {
        let mut b = Vec::new();
        messages.iter().for_each(|m| send(&mut b, m).unwrap());
        Script(std::io::Cursor::new(b))
    }

    #[test]
    fn a_reply_finds_its_request_among_other_messages() {
        let ok = |id, t: &str| ServerMsg::Reply { id, result: Ok(Box::new(Reply::Done(t.into()))) };
        let mut c = Client::greet(script(&[ServerMsg::Welcome { major: MAJOR, minor: 9 }, event(1, "x"), ok(5, "old"), ok(0, "mine")])).unwrap();
        assert_eq!(c.ask(Command::Status).unwrap(), Reply::Done("mine".into()));
        assert_eq!(c.ask(Command::Status).unwrap_err().code, Code::Protocol, "the stream ended");
    }

    #[test]
    fn another_major_version_is_refused_in_words() {
        assert!(Client::greet(script(&[ServerMsg::Welcome { major: MAJOR + 1, minor: 0 }])).is_err());
        let e = LdError::new(Code::Protocol, "Restart LinkDeck to finish the update.");
        assert_eq!(Client::greet(script(&[ServerMsg::UpdateNeeded(e.clone())])).err(), Some(e));
    }
}
