// SPDX-License-Identifier: GPL-3.0-only
//! Frames: a 4-byte little-endian length, then a postcard body.

use serde::{Serialize, de::DeserializeOwned};
use std::io::{self, ErrorKind, Read, Write};

/// One message is at most 1 MB. The length is checked before any memory is reserved.
pub const MAX_FRAME: usize = 1024 * 1024;

pub fn send(w: &mut impl Write, message: &impl Serialize) -> io::Result<()> {
    let mut frame = vec![0u8; 4];
    frame = postcard::to_extend(message, frame).map_err(|e| io::Error::new(ErrorKind::InvalidInput, e))?;
    let body = frame.len() - 4;
    if body > MAX_FRAME {
        return Err(io::Error::new(ErrorKind::InvalidInput, "the message is larger than 1 MB"));
    }
    frame[..4].copy_from_slice(&(body as u32).to_le_bytes());
    // One write per frame, so two threads that share a lock never mix their bytes.
    w.write_all(&frame)?;
    w.flush()
}

pub fn recv<T: DeserializeOwned>(r: &mut impl Read) -> io::Result<T> {
    let mut head = [0u8; 4];
    r.read_exact(&mut head)?;
    let size = u32::from_le_bytes(head) as usize;
    if size > MAX_FRAME {
        return Err(io::Error::new(ErrorKind::InvalidData, "the message claims to be larger than 1 MB"));
    }
    let mut body = vec![0u8; size];
    r.read_exact(&mut body)?;
    match postcard::take_from_bytes(&body) {
        Ok((message, [])) => Ok(message),
        Ok(_) => Err(io::Error::new(ErrorKind::InvalidData, "the message has extra bytes at the end")),
        Err(e) => Err(io::Error::new(ErrorKind::InvalidData, e)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ClientMsg, ServerMsg};
    use ld_core::command::{Command, Secret};

    #[test]
    fn a_message_survives_the_trip() {
        let m = ClientMsg::Request { id: 7, command: Command::WifiJoin { name: "Café".into(), password: Secret::new("12345678"), auth: ld_core::wifi::Auth::Wpa2 } };
        let mut b = Vec::new();
        send(&mut b, &m).unwrap();
        assert_eq!(recv::<ClientMsg>(&mut b.as_slice()).unwrap(), m);
    }

    #[test]
    fn a_huge_length_is_refused_before_memory_is_taken() {
        let mut b = u32::MAX.to_le_bytes().to_vec();
        b.extend([0; 16]);
        assert_eq!(recv::<ClientMsg>(&mut b.as_slice()).unwrap_err().kind(), ErrorKind::InvalidData);
    }

    #[test]
    fn a_short_or_padded_message_is_refused() {
        let mut b = Vec::new();
        send(&mut b, &ClientMsg::Subscribe).unwrap();
        assert!(recv::<ClientMsg>(&mut &b[..b.len() - 1]).is_err());
        b.push(9);
        let size = (b.len() - 4) as u32;
        b[..4].copy_from_slice(&size.to_le_bytes());
        assert!(recv::<ClientMsg>(&mut b.as_slice()).is_err());
    }

    /// Bytes from an attacker must give an error, never a panic or a hang.
    #[test]
    fn random_bytes_never_panic() {
        let mut rng = 0x0DDB_1A5E_5BAD_5EEDu64;
        for _ in 0..60_000 {
            let mut body = Vec::new();
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            let len = (rng % 96) as usize;
            let mut x = rng;
            for _ in 0..len {
                x = x.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
                body.push((x >> 33) as u8);
            }
            // Small first bytes reach the deeper variants more often.
            if let Some(b) = body.first_mut() {
                *b %= 8;
            }
            let mut f = (body.len() as u32).to_le_bytes().to_vec();
            f.extend(&body);
            let _ = recv::<ClientMsg>(&mut f.as_slice());
            let _ = recv::<ServerMsg>(&mut f.as_slice());
            let _ = recv::<crate::broker::Request>(&mut f.as_slice()).map(|r| r.check());
            let _ = recv::<crate::guard::Call>(&mut f.as_slice());
        }
    }
}
