// SPDX-License-Identifier: GPL-3.0-only
//! Every Windows call LinkDeck makes. The functions here are safe to call and return plain sentences on failure.
#![cfg(windows)]

pub mod audio;
pub mod bt;
pub mod crash;
pub mod details;
pub mod etw;
pub mod eventlog;
pub mod features;
pub mod hotspot;
pub mod http;
pub mod net;
pub mod netcfg;
pub mod pipe;
pub mod process;
pub mod radio;
pub mod registry;
pub mod service;
pub mod system;
pub mod taskbar;
pub mod toast;
pub mod tray;
pub mod update;
pub mod usb;
mod util;
pub mod wfp;
pub mod window;
pub mod wlan;
