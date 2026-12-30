// SPDX-License-Identifier: GPL-3.0-only
//! Windows may unload one of its parts when the last thread that asked for it ends. A program that keeps a
//! pointer into it crashes at the next call. This test has a process of its own, because the threads of other
//! tests would keep the part loaded and hide the fault.

#[test]
fn parts_of_windows_outlive_the_threads_that_use_them() {
    for _ in 0..150 {
        let ask = || {
            let _ = ld_win::net::reach();
            let _ = ld_win::net::on_private_network();
        };
        std::thread::spawn(ask).join().expect("a thread failed");
    }
}
