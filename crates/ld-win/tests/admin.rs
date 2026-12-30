// SPDX-License-Identifier: GPL-3.0-only
//! Needs an administrator, and ends the recording of a guard that runs on this PC. So it only runs on request:
//! `cargo test -p ld-win --test admin -- --ignored --nocapture`

use ld_win::etw::Trace;
use std::net::UdpSocket;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

#[test]
#[ignore = "needs an administrator"]
fn every_byte_is_counted_when_somebody_looks() {
    let (count, me) = (Arc::new(AtomicU64::new(0)), std::process::id());
    let c = count.clone();
    let trace = Trace::start(move |p| {
        if p.pid == me && p.sent {
            c.fetch_add(p.bytes.into(), Ordering::SeqCst);
        }
    })
    .unwrap();
    let marks = trace.marks();
    std::thread::sleep(Duration::from_millis(500));
    // An address that is reserved for examples, so nobody receives this.
    let s = UdpSocket::bind("0.0.0.0:0").unwrap();
    s.connect("192.0.2.1:9").unwrap();
    let (mut sent, mut times, mut wrong) = (0, vec![], vec![]);
    for round in 0..40 {
        for _ in 0..50 {
            sent += s.send(&[0; 1000]).unwrap() as u64;
            std::thread::sleep(Duration::from_millis(1));
        }
        let start = Instant::now();
        let heard = marks.catch_up();
        let counted = count.load(Ordering::SeqCst);
        times.push(start.elapsed().as_millis());
        if !heard || counted != sent {
            wrong.push((round, heard, sent, counted));
        }
    }
    println!("waited {times:?} ms; incomplete (round, mark heard, sent, counted): {wrong:?}");
    assert!(wrong.is_empty());
}
