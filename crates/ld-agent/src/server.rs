// SPDX-License-Identifier: GPL-3.0-only
//! The pipe server: one reader and one writer thread per client. They only pass messages on.

use crate::engine::Msg;
use ld_core::{Code, LdError};
use ld_ipc::{ClientMsg, MAJOR, MINOR, ServerMsg, recv, send};
use ld_win::pipe::{Listener, Pipe};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, Sender, SyncSender, sync_channel};
use std::time::Duration;

/// Messages that may wait for one client. A client further behind gets a fresh snapshot instead.
pub const BACKLOG: usize = 256;
const MAX_CLIENTS: usize = 16;

pub fn start(mut listener: Listener, tx: Sender<Msg>) {
    let clients = Arc::new(AtomicUsize::new(0));
    let accept = move || {
        let mut id = 0;
        loop {
            match listener.accept(None) {
                Ok(Some(pipe)) if clients.load(Ordering::Relaxed) < MAX_CLIENTS => {
                    id += 1;
                    clients.fetch_add(1, Ordering::Relaxed);
                    let (tx, clients) = (tx.clone(), clients.clone());
                    let _ = small("client").spawn(move || {
                        serve(id, pipe, &tx);
                        let _ = tx.send(Msg::Gone(id));
                        clients.fetch_sub(1, Ordering::Relaxed);
                    });
                }
                Ok(_) => {}
                Err(_) => std::thread::sleep(Duration::from_secs(1)),
            }
        }
    };
    let _ = small("pipe").spawn(accept);
}

fn small(name: &str) -> std::thread::Builder {
    std::thread::Builder::new().name(name.into()).stack_size(256 * 1024)
}

fn serve(id: u64, mut pipe: Pipe, tx: &Sender<Msg>) {
    // A program that opens the pipe and says nothing is dropped.
    pipe.timeout = Some(Duration::from_secs(10));
    match recv(&mut pipe) {
        Ok(ClientMsg::Hello { major: MAJOR, .. }) => {
            if send(&mut pipe, &ServerMsg::Welcome { major: MAJOR, minor: MINOR }).is_err() {
                return;
            }
        }
        Ok(ClientMsg::Hello { major, .. }) => {
            let hint = if major > MAJOR { "LinkDeck was updated. Quit it from the tray icon and start it again." } else { "This program is older than LinkDeck itself. Install the latest version." };
            let _ = send(&mut pipe, &ServerMsg::UpdateNeeded(LdError::new(Code::Protocol, hint)));
            return;
        }
        _ => return,
    }
    let (out, queue) = sync_channel(BACKLOG);
    let writer = pipe.clone();
    let Ok(_) = small("client-out").spawn(move || write_all(writer, &queue)) else { return };
    let _ = tx.send(Msg::Joined(id, out));
    pipe.timeout = None;
    while let Ok(m) = recv::<ClientMsg>(&mut pipe) {
        let m = match m {
            ClientMsg::Hello { .. } => break,
            ClientMsg::Subscribe => Msg::Subscribe(id),
            ClientMsg::Unsubscribe => Msg::Unsubscribe(id),
            ClientMsg::Request { id: request, command } => Msg::Request { client: id, request, command },
        };
        if tx.send(m).is_err() {
            break;
        }
    }
    pipe.close();
}

fn write_all(mut pipe: Pipe, queue: &Receiver<ServerMsg>) {
    // The queue ends when the state thread forgets this client.
    while let Ok(m) = queue.recv() {
        if send(&mut pipe, &m).is_err() {
            break;
        }
    }
    pipe.close();
}

pub type Out = SyncSender<ServerMsg>;
