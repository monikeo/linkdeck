// SPDX-License-Identifier: GPL-3.0-only
//! Messages between the agent and its clients.

use ld_core::command::{Command, Reply};
use ld_core::model::{Event, State, Subject};
use ld_core::{LdError, Result};
use serde::{Deserialize, Serialize};

/// A different major number cannot talk. A newer minor number only adds messages.
pub const MAJOR: u16 = 3;
pub const MINOR: u16 = 0;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum ClientMsg {
    Hello { major: u16, minor: u16 },
    /// Asks for a full snapshot, then every later event.
    Subscribe,
    Request { id: u32, command: Command },
    /// Nobody is looking, so no more events. `Subscribe` starts them again with a fresh snapshot.
    Unsubscribe,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum ServerMsg {
    Welcome { major: u16, minor: u16 },
    /// The two sides come from different releases. The sentence says what to do.
    UpdateNeeded(LdError),
    Snapshot(Box<State>),
    Event { seq: u64, event: Box<Event> },
    Reply { id: u32, result: Result<Box<Reply>> },
    /// A list outside the state changed. After a snapshot, any of them may have.
    Changed(Subject),
}
