// SPDX-License-Identifier: GPL-3.0-only
//! Holds one kind of Windows notification and does nothing else, so its cost while idle can be measured
//! from outside. `tools/measure-idle.ps1` starts one copy for each kind.

use ld_win::{audio, bt, features, hotspot, net, radio, usb, wlan::Wlan};
use std::time::Duration;

fn main() {
    let mut held: Vec<Box<dyn std::any::Any>> = Vec::new();
    // `audio+network` holds both.
    for what in std::env::args().nth(1).unwrap_or_default().split('+') {
        start(what, &mut held);
    }
    std::thread::sleep(Duration::from_secs(600));
}

fn start(what: &str, held: &mut Vec<Box<dyn std::any::Any>>) {
    let mut hold = |r: Result<Box<dyn std::any::Any>, ld_core::LdError>| match r {
        Ok(w) => held.push(w),
        Err(e) => eprintln!("{what}: {}", e.message),
    };
    match what {
        "bluetooth" => hold(bt::Watcher::paired(|_| {}).map(|w| Box::new(w) as _)),
        "network" => hold(net::Watch::new(|| {}).map(|w| Box::new(w) as _)),
        "usb" => hold(usb::Watch::new(|| {}).map(|w| Box::new(w) as _)),
        "radio" => hold(radio::Watch::new(|_, _| {}).map(|w| Box::new(w) as _)),
        "radio-list" => drop(radio::list()),
        "audio" => hold(audio::Watch::new(|| {}).map(|w| Box::new(w) as _)),
        "audio-list" => drop(audio::list()),
        "policy" => drop(audio::can_set_default()),
        "sound" => hold(usb::Watch::sound(|| {}).map(|w| Box::new(w) as _)),
        "microphone" => hold(audio::MicrophoneUse::watch(|| {}).map(|w| Box::new(w) as _)),
        "wifi" => hold(Wlan::open(|_| {}).map(|w| Box::new(w) as _)),
        "hotspot" => drop(hotspot::read()),
        "location" => drop(features::location_allowed()),
        "nothing" => {}
        _ => eprintln!("bluetooth, network, usb, radio, radio-list, audio, audio-list, policy, sound, microphone, wifi, hotspot, location or nothing"),
    }
}
