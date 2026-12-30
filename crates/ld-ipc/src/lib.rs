// SPDX-License-Identifier: GPL-3.0-only
//! What LinkDeck's programs say to each other. Works over any reader and writer, so it is tested without pipes.

pub mod broker;
mod client;
mod frame;
pub mod guard;
mod message;

pub use client::{Client, Mirror, Seen};
pub use frame::{MAX_FRAME, recv, send};
pub use message::{ClientMsg, MAJOR, MINOR, ServerMsg};
