// SPDX-License-Identifier: GPL-3.0-only
//! Reads and writes name lookup messages (RFC 1035). Every byte may come from an attacker, so each read
//! checks the length, sizes are fixed, and compression pointers are stepped over but never followed.

use std::net::IpAddr;

/// Questions are small. Anything longer is not one.
pub const MAX_QUERY: usize = 4096;
const HEAD: usize = 12;

pub struct Question {
    /// For comparing with lists only. Unusual bytes become `?`, which no list contains.
    pub name: String,
    /// 1 is an IPv4 address, 28 an IPv6 address.
    pub kind: u16,
    /// Where the question ends in the message.
    end: usize,
}

fn word(m: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*m.get(at)?, *m.get(at + 1)?]))
}

/// The one question of a normal lookup. `None` for every other kind of message.
pub fn question(m: &[u8]) -> Option<Question> {
    // 0xF8: the answer bit and the operation. Both are zero in a normal question.
    if m.len() > MAX_QUERY || *m.get(2)? & 0xF8 != 0 || word(m, 4)? != 1 {
        return None;
    }
    let (mut at, mut name) = (HEAD, String::new());
    loop {
        let n = usize::from(*m.get(at)?);
        at += 1;
        if n == 0 {
            break;
        }
        // Over 63 would be a compression pointer, which a question has no use for.
        if n > 63 || at + n - HEAD > 254 {
            return None;
        }
        if !name.is_empty() {
            name.push('.');
        }
        name.extend(m.get(at..at + n)?.iter().map(|b| if b.is_ascii_graphic() && *b != b'.' { b.to_ascii_lowercase() as char } else { '?' }));
        at += n;
    }
    let kind = word(m, at)?;
    word(m, at + 2)?;
    Some(Question { name, kind, end: at + 4 })
}

/// The largest answer this caller takes over UDP.
pub fn room(m: &[u8], q: &Question) -> usize {
    // An EDNS record directly after the question: empty name, type 41, then the size.
    let edns = word(m, 10) != Some(0) && m.get(q.end) == Some(&0) && word(m, q.end + 1) == Some(41);
    let size = if edns { word(m, q.end + 3).unwrap_or(512) } else { 512 };
    usize::from(size).clamp(512, 4096)
}

fn head(query: &[u8], end: usize, flags: u8, code: u8, answers: u8, authority: u8) -> Vec<u8> {
    let mut r = query[..2].to_vec();
    // An answer that keeps the caller's “recursion desired” bit, from a server that does recursion.
    r.extend([0x80 | flags | (query[2] & 1), 0x80 | code, 0, 1, 0, answers, 0, authority, 0, 0]);
    r.extend(&query[HEAD..end]);
    r
}

/// “There is no such name.” The record in it tells Windows to remember that for ten seconds only,
/// so a site the user allows works again almost at once.
pub fn refuse(query: &[u8], q: &Question) -> Vec<u8> {
    ten_seconds(head(query, q.end, 0, 3, 0, 1))
}

/// “That name exists, but has nothing of this kind.” Also for ten seconds.
pub fn nothing(query: &[u8], q: &Question) -> Vec<u8> {
    ten_seconds(head(query, q.end, 0, 0, 0, 1))
}

fn ten_seconds(mut r: Vec<u8>) -> Vec<u8> {
    r.extend([0, 0, 6, 0, 1, 0, 0, 0, 10, 0, 22, 0, 0]); // root, SOA, IN, 10 s, 22 bytes, two empty names
    for number in [1u32, 3600, 600, 86_400, 10] {
        r.extend(number.to_be_bytes());
    }
    r
}

/// How a name stands in a message. Only for names of our own, which are short and sound.
fn labels(name: &str) -> Vec<u8> {
    let mut out: Vec<u8> = name.split('.').flat_map(|l| std::iter::once(l.len() as u8).chain(l.bytes())).collect();
    out.push(0);
    out
}

/// The same question about another name.
pub fn rename(query: &[u8], q: &Question, name: &str) -> Vec<u8> {
    let mut m = query[..HEAD].to_vec();
    m.extend(labels(name));
    // Kind and class, and whatever the caller added behind the question.
    m.extend(&query[q.end - 4..]);
    m
}

/// “That name is another name for `name`, which has these addresses.” Good for a minute.
pub fn alias(query: &[u8], q: &Question, name: &str, ips: &[IpAddr]) -> Vec<u8> {
    let ips = &ips[..ips.len().min(16)];
    let mut r = head(query, q.end, 0, 0, 1 + ips.len() as u8, 0);
    let target = labels(name);
    r.extend([0xC0, HEAD as u8, 0, 5, 0, 1, 0, 0, 0, 60, 0, target.len() as u8]);
    // The addresses belong to the other name, and point at it.
    let at = (0xC000 | r.len() as u16).to_be_bytes();
    r.extend(target);
    for ip in ips {
        r.extend(at);
        match ip {
            IpAddr::V4(i) => {
                r.extend([0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
                r.extend(i.octets());
            }
            IpAddr::V6(i) => {
                r.extend([0, 28, 0, 1, 0, 0, 0, 60, 0, 16]);
                r.extend(i.octets());
            }
        }
    }
    r
}

/// Answers the health question with this PC's own address.
pub fn healthy(query: &[u8], q: &Question) -> Vec<u8> {
    let mut r = head(query, q.end, 0, 0, 1, 0);
    r.extend([0xC0, 12, 0, 1, 0, 1, 0, 0, 0, 0, 0, 4, 127, 0, 0, 1]);
    r
}

/// “The name server could not find out.”
pub fn failed(query: &[u8], q: &Question) -> Vec<u8> {
    head(query, q.end, 0, 2, 0, 0)
}

/// “The answer is too long. Ask again over TCP.”
pub fn too_long(query: &[u8], q: &Question) -> Vec<u8> {
    head(query, q.end, 2, 0, 0, 0)
}

/// For a message that is not a normal question.
pub fn not_understood(m: &[u8]) -> Option<Vec<u8>> {
    // Never answer an answer, or two servers could keep each other busy for ever.
    (m.len() >= HEAD && m[2] & 0x80 == 0).then(|| [m[0], m[1], 0x80 | (m[2] & 0x79), 0x84, 0, 0, 0, 0, 0, 0, 0, 0].to_vec())
}

/// True when `r` answers exactly this question, sent with this ID.
pub fn answers(r: &[u8], id: [u8; 2], query: &[u8], q: &Question) -> bool {
    r.len() >= q.end && r[..2] == id && r[2] & 0x80 != 0 && word(r, 4) == Some(1) && r[HEAD..q.end].eq_ignore_ascii_case(&query[HEAD..q.end])
}

pub fn is_cut_short(r: &[u8]) -> bool {
    r.get(2).is_some_and(|b| b & 2 != 0)
}

/// The server could not or would not find out. Another one may know.
pub fn is_no_help(r: &[u8]) -> bool {
    r.get(3).is_some_and(|b| matches!(b & 0xF, 2 | 5))
}

/// What makes two questions the same: everything but the ID and capital letters in the name.
pub fn key(query: &[u8], q: &Question) -> Vec<u8> {
    let mut k = query[2..].to_vec();
    // Without the kind and class at the end, because 65 is a kind there and no letter.
    k[HEAD - 2..q.end - 6].make_ascii_lowercase();
    k
}

/// How many seconds this answer may be used again. `None` for one without records, or that says so itself.
pub fn lifetime(r: &[u8], q: &Question) -> Option<u32> {
    let count = [6, 8, 10].into_iter().map(|at| usize::from(word(r, at).unwrap_or(0))).sum();
    let all = records(r, q, count);
    let sound = r[3] & 0xF == 0 && !is_cut_short(r) && word(r, 6) != Some(0) && all.len() == count;
    all.iter().filter(|x| x.0 != 41).map(|x| seconds(r, x.1)).min().filter(|s| sound && *s > 0)
}

/// An answer from before, for the same question now: with its ID and its spelling, and `age` seconds older.
pub fn again(r: &[u8], q: &Question, query: &[u8], age: u32) -> Vec<u8> {
    let mut r = r.to_vec();
    r[..2].copy_from_slice(&query[..2]);
    r[HEAD..q.end].copy_from_slice(&query[HEAD..q.end]);
    change_lives(&mut r, q, |left| left.saturating_sub(age));
    r
}

/// Kind, start and size of the first `count` records after the question. The start is behind the record's name:
/// kind, class, time to live and size take 10 bytes there, and then the data begins.
fn records(r: &[u8], q: &Question, count: usize) -> Vec<(u16, usize, usize)> {
    let mut out = Vec::new();
    let mut at = q.end;
    for _ in 0..count.min(64) {
        // Step over the record's name: labels, then a zero byte or a two-byte pointer.
        loop {
            match r.get(at) {
                Some(0) => break at += 1,
                Some(n) if *n >= 0xC0 => break at += 2,
                Some(n) if *n < 64 => at += 1 + usize::from(*n),
                _ => return out,
            }
        }
        let (Some(kind), Some(size)) = (word(r, at), word(r, at + 8)) else { return out };
        let size = usize::from(size);
        if r.len() < at + 10 + size {
            return out;
        }
        out.push((kind, at, size));
        at += 10 + size;
    }
    out
}

/// The addresses in an answer to `q`.
pub fn addresses(r: &[u8], q: &Question) -> Vec<IpAddr> {
    let address = |(kind, at, size)| {
        let data = &r[at + 10..at + 10 + size];
        match kind {
            1 => <[u8; 4]>::try_from(data).ok().map(IpAddr::from),
            28 => <[u8; 16]>::try_from(data).ok().map(IpAddr::from),
            _ => None,
        }
    };
    records(r, q, word(r, 6).unwrap_or(0).into()).into_iter().filter_map(address).collect()
}

/// The time to live of the record at `at`.
fn seconds(r: &[u8], at: usize) -> u32 {
    u32::from_be_bytes([r[at + 4], r[at + 5], r[at + 6], r[at + 7]])
}

fn change_lives(r: &mut [u8], q: &Question, new: impl Fn(u32) -> u32) {
    let count = [6, 8, 10].into_iter().map(|at| usize::from(word(r, at).unwrap_or(0))).sum();
    for (kind, at, _) in records(r, q, count) {
        // Type 41 is no real record, and keeps flags in this place.
        if kind != 41 {
            let left = new(seconds(r, at));
            r[at + 4..at + 8].copy_from_slice(&left.to_be_bytes());
        }
    }
}

/// Tells Windows to forget this answer after ten seconds. For a site on a list that is let through for now:
/// otherwise it would stay open long after a pause or a VPN has ended.
pub fn forget_soon(r: &mut [u8], q: &Question) {
    change_lives(r, q, |left| left.min(10));
}

#[cfg(test)]
pub mod tests {
    use super::*;

    pub fn ask(id: u16, name: &str, kind: u16) -> Vec<u8> {
        let mut m = id.to_be_bytes().to_vec();
        m.extend([1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
        for l in name.split('.') {
            m.push(l.len() as u8);
            m.extend(l.as_bytes());
        }
        m.push(0);
        m.extend(kind.to_be_bytes());
        m.extend([0, 1]);
        m
    }

    pub fn reply(query: &[u8], ips: &[IpAddr]) -> Vec<u8> {
        let q = question(query).unwrap();
        let mut r = head(query, q.end, 0, 0, ips.len() as u8, 0);
        for ip in ips {
            let data = match ip {
                IpAddr::V4(i) => i.octets().to_vec(),
                IpAddr::V6(i) => i.octets().to_vec(),
            };
            r.extend([0xC0, 12, 0, if ip.is_ipv4() { 1 } else { 28 }, 0, 1, 0, 0, 0, 60, 0, data.len() as u8]);
            r.extend(data);
        }
        r
    }

    #[test]
    fn a_question_reads_back() {
        let m = ask(7, "WWW.Example.com", 28);
        let q = question(&m).unwrap();
        assert_eq!((q.name.as_str(), q.kind, q.end), ("www.example.com", 28, m.len()));
        assert_eq!(room(&m, &q), 512);
        let mut e = m.clone();
        e[11] = 1;
        e.extend([0, 0, 41, 0x04, 0xD0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(room(&e, &question(&e).unwrap()), 1232);
    }

    #[test]
    fn answers_are_well_formed() {
        let m = ask(0xABCD, "bad.example", 1);
        let q = question(&m).unwrap();
        for (r, code) in [(refuse(&m, &q), 3), (failed(&m, &q), 2), (healthy(&m, &q), 0), (too_long(&m, &q), 0)] {
            assert!(answers(&r, [0xAB, 0xCD], &m, &q));
            assert_eq!(r[3] & 0xF, code);
        }
        // The last record of a refusal ends exactly at the end of the message.
        assert_eq!(refuse(&m, &q).len(), m.len() + 11 + 22);
        assert_eq!(addresses(&healthy(&m, &q), &q), ["127.0.0.1".parse::<IpAddr>().unwrap()]);
        assert!(is_cut_short(&too_long(&m, &q)) && !is_cut_short(&failed(&m, &q)));
    }

    #[test]
    fn one_name_can_stand_for_another() {
        let mut m = ask(7, "WWW.Google.com", 1);
        // An EDNS record behind the question goes along.
        m[11] = 1;
        m.extend([0, 0, 41, 0x04, 0xD0, 0, 0, 0, 0, 0, 0]);
        let q = question(&m).unwrap();
        let other = rename(&m, &q, "safe.example.org");
        let o = question(&other).unwrap();
        assert_eq!((o.name.as_str(), o.kind, room(&other, &o)), ("safe.example.org", 1, 1232));

        let ips: [IpAddr; 2] = ["192.0.2.1".parse().unwrap(), "2001:db8::1".parse().unwrap()];
        let r = alias(&m, &q, "safe.example.org", &ips);
        assert!(answers(&r, [0, 7], &m, &q));
        assert_eq!((addresses(&r, &q), lifetime(&r, &q)), (ips.to_vec(), Some(60)));
        let all = records(&r, &q, 3);
        assert_eq!(all.iter().map(|x| x.0).collect::<Vec<_>>(), [5, 1, 28]);
        let (_, at, size) = all[0];
        assert_eq!(&r[at + 10..at + 10 + size], labels("safe.example.org"));
        // The name of each address points at the start of that name.
        assert_eq!(usize::from(word(&r, all[1].1 - 2).unwrap() & 0x3FFF), at + 10);
        assert_eq!(all[2].1 + 10 + 16, r.len(), "nothing is left over");

        assert!(addresses(&alias(&m, &q, "safe.example.org", &[]), &q).is_empty());
        let none = nothing(&m, &q);
        assert!(answers(&none, [0, 7], &m, &q) && none[3] & 0xF == 0 && lifetime(&none, &q).is_none());
    }

    #[test]
    fn only_the_right_answer_counts() {
        let (m, other) = (ask(1, "a.example", 1), ask(1, "b.example", 1));
        let q = question(&m).unwrap();
        let good = reply(&m, &["192.0.2.1".parse().unwrap(), "2001:db8::1".parse().unwrap()]);
        assert!(answers(&good, [0, 1], &m, &q));
        assert!(!answers(&good, [0, 2], &m, &q), "another ID");
        assert!(!answers(&reply(&other, &[]), [0, 1], &m, &q), "another name");
        assert!(!answers(&m, [0, 1], &m, &q), "a question is no answer");
        assert_eq!(addresses(&good, &q).len(), 2);
    }

    #[test]
    fn a_short_life_changes_nothing_else() {
        let m = ask(1, "a.example", 1);
        let q = question(&m).unwrap();
        let mut r = reply(&m, &["192.0.2.1".parse().unwrap(), "2001:db8::1".parse().unwrap()]);
        // An EDNS record at the end: empty name, type 41, size, flags, no data.
        r[11] = 1;
        r.extend([0, 0, 41, 16, 0, 1, 2, 3, 4, 0, 0]);
        let mut short = r.clone();
        forget_soon(&mut short, &q);
        assert_eq!(addresses(&short, &q), addresses(&r, &q));
        let changed: Vec<_> = (0..r.len()).filter(|i| r[*i] != short[*i]).map(|i| (r[i], short[i])).collect();
        assert_eq!(changed, [(60, 10); 2], "60 seconds became 10, twice");
        let once = short.clone();
        forget_soon(&mut short, &q);
        assert_eq!(short, once, "a shorter life is never made longer");
    }

    #[test]
    fn an_answer_can_be_used_again() {
        let (first, second) = (ask(1, "a.Example", 65), ask(9, "A.example", 65));
        let (q, p) = (question(&first).unwrap(), question(&second).unwrap());
        assert_eq!(key(&first, &q), key(&second, &p));
        assert_ne!(key(&first, &q), key(&ask(1, "a.example", 97), &q), "65 is a kind here and no letter");
        assert_ne!(key(&first, &q), key(&ask(1, "b.example", 65), &q));

        let r = reply(&first, &["192.0.2.1".parse().unwrap()]);
        assert_eq!(lifetime(&r, &q), Some(60));
        let later = again(&r, &p, &second, 45);
        assert!(answers(&later, [0, 9], &second, &p) && later[HEAD..p.end] == second[HEAD..p.end]);
        assert_eq!((lifetime(&later, &p), addresses(&later, &p)), (Some(15), addresses(&r, &q)));

        for useless in [refuse(&first, &q), failed(&first, &q), too_long(&first, &q), healthy(&first, &q), reply(&first, &[]), r[..r.len() - 1].to_vec()] {
            assert_eq!(lifetime(&useless, &q), None);
        }
        assert!(is_no_help(&failed(&first, &q)) && !is_no_help(&refuse(&first, &q)) && !is_no_help(&r));
    }

    #[test]
    fn broken_messages_are_refused() {
        let good = ask(1, "a.example", 1);
        for cut in 0..good.len() {
            assert!(question(&good[..cut]).is_none(), "cut at {cut}");
        }
        let mut pointer = good.clone();
        pointer[12] = 0xC0;
        assert!(question(&pointer).is_none());
        let long = ask(1, &["a".repeat(63).as_str(); 5].join("."), 1);
        assert!(question(&long).is_none(), "a name is at most 255 bytes");
        let mut answer = good.clone();
        answer[2] |= 0x80;
        assert!(question(&answer).is_none() && not_understood(&answer).is_none());
        assert_eq!(question(&ask(1, "a\0b.exa mple", 1)).unwrap().name, "a?b.exa?mple");
    }

    /// 300,000 random and damaged messages. None may crash the reader or make it hang.
    #[test]
    fn random_input_never_breaks_the_reader() {
        let mut x = 0x9E37_79B9_7F4A_7C15u64;
        let mut next = move || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as usize
        };
        let base = ask(1, "www.some.example", 1);
        let full = reply(&base, &["192.0.2.1".parse().unwrap(), "2001:db8::1".parse().unwrap()]);
        for round in 0..300_000 {
            let mut m = match round % 3 {
                0 => (0..next() % 80).map(|_| next() as u8).collect(),
                1 => base.clone(),
                _ => full.clone(),
            };
            for _ in 0..next() % 4 {
                if !m.is_empty() {
                    let at = next() % m.len();
                    m[at] = next() as u8;
                }
            }
            m.truncate(m.len().saturating_sub(next() % 6));
            let _ = not_understood(&m);
            let _ = is_cut_short(&m);
            if let Some(q) = question(&m) {
                assert!(q.name.len() <= 255 && q.end <= m.len());
                let _ = (room(&m, &q), refuse(&m, &q), healthy(&m, &q), failed(&m, &q), too_long(&m, &q), key(&m, &q));
                let other = rename(&m, &q, "safe.example");
                assert_eq!(question(&other).map(|o| (o.name, o.kind)), Some(("safe.example".into(), q.kind)));
                assert!(answers(&alias(&m, &q, "safe.example", &["192.0.2.1".parse().unwrap()]), [m[0], m[1]], &m, &q));
            }
            // Damaged answers are read against the sound question they claim to answer.
            let q = question(&base).unwrap();
            if answers(&m, [0, 1], &base, &q) {
                let _ = (lifetime(&m, &q), again(&m, &q, &base, 5));
            }
            assert!(addresses(&m, &q).len() <= 64);
            forget_soon(&mut m, &q);
        }
    }
}
