// SPDX-License-Identifier: GPL-3.0-only
//! Reads everything LinkDeck reads on this PC and changes nothing. For the compatibility lab.
//! Names and addresses are swapped for codes, so the output can be shared.

use ld_core::text::{Redactor, human_bytes};
use ld_win::*;
use std::time::{Duration, Instant};

fn main() {
    let r = Redactor::default();
    let part = |title: &str, body: &mut dyn FnMut()| {
        let t = Instant::now();
        println!("\n== {title}");
        body();
        println!("   ({} ms)", t.elapsed().as_millis());
    };

    println!("Windows build {}, administrator: {}", system::os_build(), system::is_admin());
    let (tx, rx) = std::sync::mpsc::channel();
    let wlan = wlan::Wlan::open(move |e| {
        let _ = tx.send(e);
    });

    part("Features", &mut || println!("   {:?}, location allowed: {:?}", features::detect(wlan.as_ref().ok()), features::location_allowed()));
    part("Wi-Fi", &mut || {
        let w = match &wlan {
            Ok(w) => w,
            Err(e) => return println!("   {e}"),
        };
        for i in w.interfaces().unwrap_or_default() {
            println!("   {} connected={} background scan={:?} streaming={:?}", i.name, i.connected, w.get_flag(&i.guid, wlan::Flag::BackgroundScan), w.get_flag(&i.guid, wlan::Flag::Streaming));
            println!("   real time: {:?}", w.realtime(&i.guid));
            println!("   current: {:?}", w.current(&i.guid).map(|c| c.map(|c| (r.code("net", &c.ssid), c.quality))));
            println!("   saved: {:?}", w.saved(&i.guid).map(|s| s.len()));
            println!("   scan: {:?}, answer: {:?}", w.scan(&i.guid), rx.recv_timeout(Duration::from_secs(4)));
            match w.access_points(&i.guid) {
                Ok(points) => {
                    for p in points {
                        println!("   {} ch {} {} MHz {} dBm {:?}", r.code("net", &p.ssid), ld_core::wifi::channel(p.khz), p.width_mhz, p.rssi, p.auth);
                    }
                }
                Err(e) => println!("   access points: {e}"),
            }
        }
    });
    part("Network", &mut || {
        for a in net::adapters().unwrap_or_default() {
            println!("   #{} {:?} up={} {} Mbps dhcp={} addresses={} in={} out={} | {}", a.index, a.kind, a.up, a.link_mbps, a.dhcp, a.addresses.len(), human_bytes(a.received), human_bytes(a.sent), a.description);
        }
        println!("   reach: {:?}, named: {}, private: {}", net::reach(), net::network_name().is_some(), net::on_private_network());
        if let Some(g) = net::primary().and_then(|a| a.gateway4()) {
            println!("   router: {:?}", net::ping(g, 64, Duration::from_secs(1)));
            println!("   router hardware address found: {}", net::arp(g).is_some());
        }
        println!("   connections: {}, open ports: {}", net::connections(false).map_or(0, |c| c.len()), net::connections(true).map_or(0, |c| c.len()));
    });
    part("Bluetooth", &mut || {
        let (tx, rx) = std::sync::mpsc::channel();
        let watch = bt::Watcher::paired(move |e| {
            let _ = tx.send(e);
        });
        if let Err(e) = &watch {
            println!("   {e}");
        }
        while let Ok(e) = rx.recv_timeout(Duration::from_secs(5)) {
            match e {
                bt::BtEvent::Seen(d) => println!("   {} le={} connected={} audio={} input={} verified={:?}", r.code("bt", &d.name), d.le, d.connected, d.audio, d.input, bt::verify(d.address, d.le)),
                bt::BtEvent::Ready => break,
                other => println!("   {other:?}"),
            }
        }
    });
    part("Radios", &mut || println!("   {:?}", radio::list()));
    part("Hotspot", &mut || {
        let h = hotspot::read();
        println!("   supported={} on={} always on={} clients={}", h.supported, h.on, h.always_on, h.clients.len());
    });
    part("Sound", &mut || {
        for d in audio::list().unwrap_or_default() {
            println!("   {} default={} {}", if d.output { "out" } else { "in " }, d.default, d.name);
        }
        println!("   in call quality: {:?}", audio::call_quality_users().map(|v| v.len()));
    });
    part("USB", &mut || {
        for d in usb::devices() {
            println!("   {} | {:?} of {:?} | removable={} storage={} | {} | {}", d.name, d.speed, d.capable, d.removable, d.storage, d.port, d.driver);
            if let Some(p) = d.problem.as_ref().or(usb::slow_port(&d).as_ref()) {
                println!("      {p}");
            }
        }
    });
    part("Drivers", &mut || {
        for d in usb::radio_drivers() {
            println!("   {} {} ({}, {})", d.name, d.version, d.inf, d.class);
        }
    });
    part("Services", &mut || {
        for s in ["WlanSvc", "bthserv", "Audiosrv", service::BROKER, service::GUARD] {
            println!("   {s}: {:?}", service::status(s));
        }
    });
    part("Publisher check", &mut || {
        for p in [r"C:\Windows\explorer.exe", r"C:\Windows\System32\notepad.exe"] {
            println!("   {p}: {:?}", process::publisher(std::path::Path::new(p)));
        }
    });
    part("Event log", &mut || println!("   eject refused by: {:?}, failed sign-ins: {}", eventlog::eject_blocker(60), eventlog::wifi_sign_in_failures()));
    part("Block rules", &mut || match wfp::Engine::open().and_then(|e| e.own_rules()) {
        Ok(v) => println!("   {} of LinkDeck", v.len()),
        Err(e) => println!("   {e}"),
    });
}
