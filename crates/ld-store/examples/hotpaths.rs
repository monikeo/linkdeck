// SPDX-License-Identifier: GPL-3.0-only
//! Times the paths that run often, on a made-up busy month. Run it with `--release`.

use ld_core::blocklist::NameList;
use ld_core::command::BlockTarget;
use ld_core::model::{Device, DeviceId, DeviceKind, Event, Link, State};
use ld_core::traffic::{Bytes, Meter, Seen};
use ld_store::Store;
use std::hint::black_box;
use std::time::Instant;

/// Prints the median and the slowest of `n` runs.
fn time<T>(what: &str, n: usize, mut run: impl FnMut() -> T) {
    let mut t: Vec<f64> = (0..n)
        .map(|_| {
            let start = Instant::now();
            black_box(run());
            start.elapsed().as_secs_f64() * 1e3
        })
        .collect();
    t.sort_by(f64::total_cmp);
    println!("{:>11.4} ms  {:>11.4} ms  {what}", t[n / 2], t[n - 1]);
}

fn main() -> ld_core::Result<()> {
    println!("{:>14}  {:>14}", "median", "slowest");
    let folder = std::env::temp_dir().join(format!("linkdeck-hotpaths-{}", std::process::id()));
    let mut s = Store::open(&folder)?;
    let now = 1_790_000_000;
    let start = now - 30 * 86_400;

    let id = DeviceId("wifi:test".into());
    let d = s.device(&id, DeviceKind::Wifi, "Wi-Fi", now)?;
    for (i, v) in ["1.0", "1.1", "1.2", "2.0"].iter().enumerate() {
        s.driver_seen(d, v, "test.inf", "26300", start + i as i64 * 7 * 86_400)?;
    }
    // 200 connections a day is far more than a normal PC makes.
    for i in 0..6_000 {
        let at = start + i * 432;
        let row = s.link_up(d, at, (i % 7) as u64, 2)?;
        s.link_down(row, at + 400, i % 5 == 0)?;
    }
    for h in 0..720 {
        let rows: Vec<(String, Bytes)> = (0..60).map(|a| (format!(r"C:\Program Files\App {a}\app{a}.exe"), Bytes { sent: 1_000 * a, received: 9_000 * a })).collect();
        s.add_traffic((start / 3600 + h) * 3600, &rows)?;
    }
    for i in 0..2_000 {
        s.log_action(start + i * 1_000, true, "Connect", Some("Headset"), true, None)?;
    }
    for i in 0..200 {
        s.add_rule(0, &BlockTarget::Site(format!("site{i}.example")), &[], now, None)?;
    }
    time("driver journal, 6,000 connections", 40, || s.journal(d).unwrap().len());
    time("the same networks before and after a driver", 40, || s.latest_change(d).unwrap().is_some());
    time("30-day traffic, 60 programs, 43,200 rows", 40, || s.traffic(now, 30).unwrap().len());
    time("unusual uploads", 40, || s.uploads(now).unwrap().len());
    time("last 200 actions", 100, || s.actions(200).unwrap().len());
    time("200 block rules", 100, || s.rules().unwrap().len());
    let hour: Vec<(String, Bytes)> = (0..60).map(|a| (format!("app{a}"), Bytes { sent: 1, received: 1 })).collect();
    time("write one hour of traffic", 40, || s.add_traffic(now / 3600 * 3600, &hour));
    time("write one connection", 40, || s.link_up(d, now, 1, 2).unwrap());
    drop(s);
    let _ = std::fs::remove_dir_all(&folder);

    let text: String = (0..877_000).map(|i| format!("a{i:x}.bad{}.example\n", i % 90_000)).collect();
    time("load a list of 877,000 names", 3, || NameList::read(text.as_bytes()).unwrap().0.len());
    let (list, _) = NameList::read(text.as_bytes()).unwrap();
    time("1,000 lookups of good names", 200, || (0..1_000).filter(|i| list.is_blocked(&format!("www.cdn{i}.good.example"))).count());
    time("1,000 lookups of blocked names", 200, || (0..1_000).filter(|i| list.is_blocked(&format!("x.a{i:x}.bad{i}.example"))).count());

    let mut state = State::default();
    let devices: Vec<Device> = (0..50).map(|i| Device { link: Link::Connected, ..Device::new(format!("bt:{i:012X}"), DeviceKind::Bluetooth, &format!("Device {i}")) }).collect();
    for d in &devices {
        state.apply(&Event::Upsert(d.clone()));
    }
    time("compare 50 devices, nothing changed", 1_000, || devices.iter().filter(|d| state.apply(&Event::Upsert((*d).clone()))).count());
    time("copy the state with 50 devices", 1_000, || state.clone());
    time("find a device by part of its name", 1_000, || state.find("device 4", None).is_some());

    let (mut meter, mut seen) = (Meter::default(), Seen::default());
    let apps: Vec<String> = (0..300).map(|i| format!(r"C:\Program Files\App {i}\app{i}.exe")).collect();
    time("totals of 300 programs for one second", 1_000, || {
        for a in &apps {
            meter.add(a, Bytes { sent: 10, received: 20 });
        }
        meter.since(&mut seen).len()
    });
    Ok(())
}
