// SPDX-License-Identifier: GPL-3.0-only
//! LinkDeck's logic, free of any Windows dependency so it can be tested on any machine.

pub mod beacon;
pub mod blocklist;
pub mod bluetooth;
pub mod caps;
pub mod command;
pub mod crash;
pub mod error;
pub mod ethernet;
pub mod hardware;
pub mod model;
pub mod repair;
pub mod rules;
pub mod settings;
pub mod text;
pub mod traffic;
pub mod update;
pub mod wifi;

pub use command::{Command, Reply};
pub use error::{Code, LdError, Result};
pub use model::*;
