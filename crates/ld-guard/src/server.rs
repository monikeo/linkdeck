// SPDX-License-Identifier: GPL-3.0-only
//! The name server on this PC. It listens on the PC's own addresses only, so no other device can reach it.

use crate::message::{self, MAX_QUERY};
use crate::resolver::{Resolver, Step};
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread::{Builder, JoinHandle};
use std::time::{Duration, Instant};

/// How long a stop may take. A listener that cannot be woken is left behind, because a service that hangs
/// while it stops would keep the PC without names of websites.
const STOP: Duration = Duration::from_secs(5);
/// Lookups that wait for the network at one time. Windows asks again when one is dropped.
const MAX_WAITING: usize = 128;
const STACK: usize = 128 * 1024;

struct Work {
    names: Arc<Resolver>,
    waiting: AtomicUsize,
    stop: AtomicBool,
}

impl Work {
    /// Runs `job` on its own small thread, unless too many run already.
    fn spawn(self: &Arc<Self>, job: impl FnOnce(&Self) + Send + 'static) {
        if self.waiting.fetch_add(1, Ordering::SeqCst) >= MAX_WAITING {
            self.waiting.fetch_sub(1, Ordering::SeqCst);
            return;
        }
        let w = self.clone();
        let run = move || {
            job(&w);
            w.waiting.fetch_sub(1, Ordering::SeqCst);
        };
        if Builder::new().stack_size(STACK).spawn(run).is_err() {
            self.waiting.fetch_sub(1, Ordering::SeqCst);
        }
    }

    fn stopped(&self) -> bool {
        self.stop.load(Ordering::SeqCst)
    }
}

pub struct Server {
    work: Arc<Work>,
    threads: Vec<JoinHandle<()>>,
    pub addresses: Vec<SocketAddr>,
}

impl Server {
    /// Port 0 picks a free one, for tests.
    pub fn start(port: u16, names: Arc<Resolver>) -> io::Result<Self> {
        let work = Arc::new(Work { names, waiting: AtomicUsize::new(0), stop: AtomicBool::new(false) });
        let mut this = Self { work, threads: vec![], addresses: vec![] };
        this.listen(Ipv4Addr::LOCALHOST.into(), port)?;
        // Without IPv6 on this PC, nothing asks here either.
        let _ = this.listen(Ipv6Addr::LOCALHOST.into(), port);
        Ok(this)
    }

    fn listen(&mut self, ip: IpAddr, port: u16) -> io::Result<()> {
        let (udp, tcp) = pair(ip, port)?;
        let udp = Arc::new(udp);
        self.addresses.push(udp.local_addr()?);
        let (a, b) = (self.work.clone(), self.work.clone());
        self.threads.push(Builder::new().name("lookups".into()).stack_size(STACK).spawn(move || serve_udp(&a, &udp))?);
        self.threads.push(Builder::new().name("lookups-tcp".into()).stack_size(STACK).spawn(move || serve_tcp(&b, &tcp))?);
        Ok(())
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.work.stop.store(true, Ordering::SeqCst);
        // Each listener sleeps until something arrives, so send it something. A busy PC can lose that, so it
        // is sent again until every listener has stopped.
        let (end, mut rest) = (Instant::now() + STOP, Duration::from_millis(5));
        while self.threads.iter().any(|t| !t.is_finished()) && Instant::now() < end {
            for a in &self.addresses {
                if let Ok(s) = UdpSocket::bind((a.ip(), 0)) {
                    let _ = s.send_to(&[0], a);
                }
                let _ = TcpStream::connect_timeout(a, Duration::from_millis(200));
            }
            std::thread::sleep(rest);
            rest *= 2;
        }
    }
}

/// Both kinds of socket on one port. Port 0 means any, and then the free UDP port that Windows picks can be
/// taken for TCP, so it asks again.
fn pair(ip: IpAddr, port: u16) -> io::Result<(UdpSocket, TcpListener)> {
    let mut tries = if port == 0 { 20 } else { 1 };
    loop {
        let udp = UdpSocket::bind((ip, port))?;
        tries -= 1;
        match TcpListener::bind(udp.local_addr()?) {
            Ok(tcp) => return Ok((udp, tcp)),
            Err(e) if tries == 0 => return Err(e),
            Err(_) => {}
        }
    }
}

fn serve_udp(work: &Arc<Work>, socket: &Arc<UdpSocket>) {
    // One byte more than allowed, so a message that is too long shows.
    let mut b = vec![0; MAX_QUERY + 1];
    while !work.stopped() {
        let Ok((n, from)) = socket.recv_from(&mut b) else {
            // A caller that closed its port early, or a message that is too long. A short rest avoids a busy loop.
            std::thread::sleep(Duration::from_millis(2));
            continue;
        };
        let query = &b[..n];
        match work.names.decide(query) {
            Step::Answer(a) => drop(socket.send_to(&a, from)),
            Step::Ignore => {}
            Step::Ask(q) => {
                let (query, socket) = (query.to_vec(), socket.clone());
                work.spawn(move |w| {
                    let a = w.names.ask(&query, &q);
                    let fits = a.len() <= message::room(&query, &q);
                    let _ = socket.send_to(if fits { a } else { message::too_long(&query, &q) }.as_slice(), from);
                });
            }
        }
    }
}

fn serve_tcp(work: &Arc<Work>, listener: &TcpListener) {
    while !work.stopped() {
        match listener.accept() {
            Ok((s, _)) if !work.stopped() => work.spawn(move |w| drop(talk(w, s))),
            Ok(_) => {}
            Err(_) => std::thread::sleep(Duration::from_millis(20)),
        }
    }
}

fn talk(work: &Work, mut s: TcpStream) -> io::Result<()> {
    s.set_read_timeout(Some(Duration::from_secs(5)))?;
    s.set_write_timeout(Some(Duration::from_secs(5)))?;
    for _ in 0..100 {
        let mut size = [0; 2];
        s.read_exact(&mut size)?;
        let size = usize::from(u16::from_be_bytes(size));
        if work.stopped() || size > MAX_QUERY {
            break;
        }
        let mut query = vec![0; size];
        s.read_exact(&mut query)?;
        let a = match work.names.decide(&query) {
            Step::Answer(a) => a,
            Step::Ask(q) => work.names.ask(&query, &q),
            Step::Ignore => break,
        };
        let mut m = (a.len() as u16).to_be_bytes().to_vec();
        m.extend(a);
        s.write_all(&m)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::message::tests::{ask, reply};
    use crate::message::{addresses, question};
    use crate::resolver::Place;
    use crate::lists::ALL;
    use ld_core::blocklist::{NameList, YouTube};
    use ld_ipc::guard::Config;
    use std::sync::mpsc::channel;

    /// A name server that knows one address for every name, and answers `big.example` only over TCP.
    fn upstream() -> SocketAddr {
        let (udp, tcp) = pair(Ipv4Addr::LOCALHOST.into(), 0).unwrap();
        let at = udp.local_addr().unwrap();
        std::thread::spawn(move || {
            let mut b = [0; 1500];
            while let Ok((n, from)) = udp.recv_from(&mut b) {
                let (m, q) = (&b[..n], question(&b[..n]).unwrap());
                // A forged answer with the wrong ID comes first. Nobody may believe it.
                let mut forged = reply(m, &["203.0.113.66".parse().unwrap()]);
                forged[0] ^= 0xFF;
                udp.send_to(&forged, from).unwrap();
                let real = if q.name == "big.example" { message::too_long(m, &q) } else { reply(m, &["192.0.2.7".parse().unwrap()]) };
                udp.send_to(&real, from).unwrap();
            }
        });
        std::thread::spawn(move || {
            for s in tcp.incoming() {
                let mut s = s.unwrap();
                let mut size = [0; 2];
                s.read_exact(&mut size).unwrap();
                let mut m = vec![0; usize::from(u16::from_be_bytes(size))];
                s.read_exact(&mut m).unwrap();
                let ips: Vec<IpAddr> = (0..100).map(|i| Ipv4Addr::new(192, 0, 2, i).into()).collect();
                let a = reply(&m, &ips);
                s.write_all(&(a.len() as u16).to_be_bytes()).unwrap();
                s.write_all(&a).unwrap();
            }
        });
        at
    }

    fn started(servers: Vec<SocketAddr>) -> (Server, Arc<Resolver>) {
        let r = Arc::new(Resolver::new(channel().0));
        r.set_place(Place { servers, aside: None });
        r.set_list(ALL[0], NameList::new(["bad.example"], []));
        (Server::start(0, r.clone()).unwrap(), r)
    }

    /// Asks again after a while, as Windows does, because a busy PC can lose a message.
    fn lookup(to: SocketAddr, query: &[u8]) -> Vec<u8> {
        let s = UdpSocket::bind((to.ip(), 0)).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(4))).unwrap();
        let mut b = vec![0; 4096];
        for _ in 0..6 {
            s.send_to(query, to).unwrap();
            if let Ok(n) = s.recv(&mut b) {
                b.truncate(n);
                return b;
            }
        }
        panic!("no answer after six questions");
    }

    /// The same, and it also asks again when the server says that nobody answered it in time.
    fn resolved(to: SocketAddr, query: &[u8]) -> Vec<u8> {
        let mut a = lookup(to, query);
        for _ in 0..6 {
            if a[3] & 0xF != 2 {
                break;
            }
            a = lookup(to, query);
        }
        a
    }

    #[test]
    fn lookups_pass_through_and_bad_names_do_not() {
        let (server, r) = started(vec![upstream()]);
        for at in &server.addresses {
            let good = ask(0x1111, "good.example", 1);
            let a = resolved(*at, &good);
            let q = question(&good).unwrap();
            assert!(message::answers(&a, [0x11, 0x11], &good, &q));
            assert_eq!(addresses(&a, &q), ["192.0.2.7".parse::<IpAddr>().unwrap()], "the forged answer was not used");
            assert_eq!(lookup(*at, &ask(2, "www.bad.example", 1))[3] & 0xF, 3);
        }
        assert_eq!(r.sites(&["192.0.2.7".parse().unwrap()])[0].1, "good.example");
        let started = Instant::now();
        drop(server);
        assert!(started.elapsed() < STOP, "every listener was woken");
    }

    #[test]
    fn a_listed_site_is_remembered_briefly_during_a_pause() {
        let (server, r) = started(vec![upstream()]);
        r.pause(Some((Instant::now() + Duration::from_secs(600), 5)));
        // The fake name server lets every address live for 60 seconds. The number ends 6 bytes before the end.
        let life = |name: &str| {
            let a = resolved(server.addresses[0], &ask(6, name, 1));
            a[a.len() - 7]
        };
        assert_eq!((life("bad.example"), life("good.example")), (10, 60));
    }

    #[test]
    fn a_safe_twin_answers_under_the_usual_name() {
        let (server, r) = started(vec![upstream()]);
        r.set_extras(&Config { safe_search: true, youtube: YouTube::Strict, ..Default::default() });
        for name in ["www.google.com", "WWW.YouTube.com"] {
            let query = ask(9, name, 1);
            let q = question(&query).unwrap();
            // The second time, the address comes from memory.
            for _ in 0..2 {
                let a = resolved(server.addresses[0], &query);
                assert!(message::answers(&a, [0, 9], &query, &q));
                assert_eq!(addresses(&a, &q), ["192.0.2.7".parse::<IpAddr>().unwrap()]);
                assert_eq!((a[7], a[a.len() - 7]), (2, 60), "the other name and its address, for a minute");
            }
        }
        // During a pause the usual answer comes, and Windows forgets it soon.
        r.pause(Some((Instant::now() + Duration::from_secs(600), 5)));
        let a = resolved(server.addresses[0], &ask(9, "www.google.com", 1));
        assert_eq!((a[7], a[a.len() - 7]), (1, 10));
    }

    #[test]
    fn long_answers_go_over_tcp() {
        let (server, _) = started(vec![upstream()]);
        let query = ask(3, "big.example", 1);
        assert!(message::is_cut_short(&resolved(server.addresses[0], &query)));
        let mut s = TcpStream::connect(server.addresses[0]).unwrap();
        let mut ask = || {
            s.write_all(&(query.len() as u16).to_be_bytes()).unwrap();
            s.write_all(&query).unwrap();
            let mut size = [0; 2];
            s.read_exact(&mut size).unwrap();
            let mut a = vec![0; usize::from(u16::from_be_bytes(size))];
            s.read_exact(&mut a).unwrap();
            a
        };
        // Several questions on one connection. Two must bring the long answer, and none a wrong one.
        let answers: Vec<_> = (0..8).map(|_| ask()).filter(|a| a[3] & 0xF != 2).take(2).collect();
        assert_eq!(answers.len(), 2);
        for a in answers {
            assert_eq!(addresses(&a, &question(&query).unwrap()).len(), 64);
        }
    }

    #[test]
    fn a_silent_name_server_is_skipped_and_failure_is_said() {
        let silent = UdpSocket::bind("127.0.0.1:0").unwrap();
        let (server, _) = started(vec![silent.local_addr().unwrap(), upstream()]);
        let from = Instant::now();
        assert_eq!(resolved(server.addresses[0], &ask(4, "good.example", 1))[3] & 0xF, 0);
        assert!(from.elapsed() < Duration::from_millis(1200), "the second one was asked early: {:?}", from.elapsed());
        let (server, _) = started(vec![]);
        assert_eq!(lookup(server.addresses[0], &ask(5, "good.example", 1))[3] & 0xF, 2);
    }

    #[test]
    fn a_server_that_cannot_help_is_not_the_last_word() {
        let useless = UdpSocket::bind("127.0.0.1:0").unwrap();
        let at = useless.local_addr().unwrap();
        std::thread::spawn(move || {
            let mut b = [0; 1500];
            while let Ok((n, from)) = useless.recv_from(&mut b) {
                let _ = useless.send_to(&message::failed(&b[..n], &question(&b[..n]).unwrap()), from);
            }
        });
        let (server, _) = started(vec![at, upstream()]);
        assert_eq!(resolved(server.addresses[0], &ask(7, "good.example", 1))[3] & 0xF, 0);
        let (server, _) = started(vec![at]);
        assert_eq!(lookup(server.addresses[0], &ask(8, "good.example", 1))[3] & 0xF, 2, "alone, its answer counts");
    }

    #[test]
    fn rubbish_does_not_stop_the_server() {
        let (server, _) = started(vec![upstream()]);
        let s = UdpSocket::bind("127.0.0.1:0").unwrap();
        for n in [0, 1, 11, 12, 13, 600, 4096, 4097, 9000] {
            s.send_to(&vec![0xFF; n], server.addresses[0]).unwrap();
        }
        let mut t = TcpStream::connect(server.addresses[0]).unwrap();
        t.write_all(&[0xFF; 100]).unwrap();
        assert_eq!(resolved(server.addresses[0], &ask(6, "good.example", 1))[3] & 0xF, 0);
    }

    #[test]
    fn a_stop_ends_soon_even_with_an_open_connection() {
        let (server, _) = started(vec![]);
        let _open: Vec<_> = server.addresses.iter().map(|a| TcpStream::connect(a).unwrap()).collect();
        let from = Instant::now();
        drop(server);
        assert!(from.elapsed() < STOP);
    }
}
