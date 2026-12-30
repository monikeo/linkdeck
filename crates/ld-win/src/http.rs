// SPDX-License-Identifier: GPL-3.0-only
//! HTTPS with Windows' own client, so certificates and proxies follow the system.

use ld_core::{Code, LdError, Result};
use std::ffi::c_void;
use windows::Win32::Networking::WinHttp::*;
use windows::core::{HSTRING, PCWSTR, h};

use crate::util::{Ctx, from_wide, wide};

struct Net(*mut c_void);

// SAFETY: WinHTTP handles may be used and closed from any thread.
unsafe impl Send for Net {}
unsafe impl Sync for Net {}

impl Drop for Net {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: opened by WinHTTP and closed once.
            let _ = unsafe { WinHttpCloseHandle(self.0) };
        }
    }
}

impl Net {
    fn new(h: *mut c_void) -> Result<Self> {
        if h.is_null() { Err(windows::core::Error::from_thread()).ctx("reach the server") } else { Ok(Self(h)) }
    }
}

struct Answer {
    status: u32,
    body: Vec<u8>,
    etag: Option<String>,
}

/// Keeps its connections open between requests, which saves a new handshake each time.
pub struct Client {
    session: Net,
}

impl Client {
    pub fn new(seconds: i32) -> Result<Self> {
        let null = PCWSTR::null();
        // SAFETY: plain calls with valid strings.
        unsafe {
            let session = Net::new(WinHttpOpen(h!("LinkDeck"), WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, null, null, 0))?;
            let ms = seconds * 1000;
            let _ = WinHttpSetTimeouts(session.0, ms, ms, ms, ms);
            let _ = WinHttpSetOption(Some(session.0), WINHTTP_OPTION_ENABLE_HTTP_PROTOCOL, Some(&WINHTTP_PROTOCOL_FLAG_HTTP2.to_le_bytes()));
            Ok(Self { session })
        }
    }

    /// Refuses plain HTTP, and bodies over `limit` bytes.
    fn send(&self, url: &str, headers: &[String], post: Option<&[u8]>, limit: usize) -> Result<Answer> {
        let rest = url.strip_prefix("https://").ok_or_else(|| LdError::new(Code::BadRequest, "LinkDeck only uses secure connections."))?;
        let (host, path) = rest.split_once('/').unwrap_or((rest, ""));
        let null = PCWSTR::null();
        // SAFETY: every handle is owned by `Net` and closed in reverse order. Buffers are passed with their sizes.
        unsafe {
            let server = Net::new(WinHttpConnect(self.session.0, &HSTRING::from(host), 443, 0))?;
            let verb = if post.is_some() { h!("POST") } else { h!("GET") };
            let request = Net::new(WinHttpOpenRequest(server.0, verb, &HSTRING::from(format!("/{path}")), null, null, std::ptr::null(), WINHTTP_FLAG_SECURE))?;
            // A redirect may never leave HTTPS.
            let policy = WINHTTP_OPTION_REDIRECT_POLICY_DISALLOW_HTTPS_TO_HTTP.to_le_bytes();
            WinHttpSetOption(Some(request.0), WINHTTP_OPTION_REDIRECT_POLICY, Some(&policy)).ctx("prepare the request")?;
            // Ask for compressed text and let Windows unpack it.
            let _ = WinHttpSetOption(Some(request.0), WINHTTP_OPTION_DECOMPRESSION, Some(&3u32.to_le_bytes()));
            for line in headers.iter().filter(|l| l.len() < 300 && !l.contains(['\r', '\n'])) {
                let line = wide(line);
                WinHttpAddRequestHeaders(request.0, &line[..line.len() - 1], WINHTTP_ADDREQ_FLAG_ADD).ctx("prepare the request")?;
            }
            let body = post.unwrap_or_default();
            let size = body.len() as u32;
            WinHttpSendRequest(request.0, None, post.map(|b| b.as_ptr().cast()), size, size, 0).ctx("reach the server")?;
            WinHttpReceiveResponse(request.0, std::ptr::null_mut()).ctx("get an answer from the server")?;

            let (mut status, mut size) = (0u32, 4);
            WinHttpQueryHeaders(request.0, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, null, Some((&raw mut status).cast()), &mut size, std::ptr::null_mut())
                .ctx("read the server's answer")?;
            let mut tag = [0u16; 256];
            let mut size = size_of_val(&tag) as u32;
            let etag = WinHttpQueryHeaders(request.0, WINHTTP_QUERY_ETAG, null, Some(tag.as_mut_ptr().cast()), &mut size, std::ptr::null_mut()).is_ok().then(|| from_wide(&tag));
            let mut body = Vec::new();
            let mut chunk = vec![0u8; 16 * 1024];
            loop {
                let mut n = 0;
                WinHttpReadData(request.0, chunk.as_mut_ptr().cast(), chunk.len() as u32, &mut n).ctx("finish the download")?;
                if n == 0 {
                    return Ok(Answer { status, body, etag });
                }
                if body.len() + n as usize > limit {
                    return Err(LdError::new(Code::Blocked, "The answer is larger than it should be, so it was dropped."));
                }
                body.extend_from_slice(&chunk[..n as usize]);
            }
        }
    }

    /// Sends one small message and returns the answer. For encrypted name lookups.
    pub fn post(&self, url: &str, kind: &str, message: &[u8], limit: usize) -> Result<Vec<u8>> {
        let a = self.send(url, &[format!("Content-Type: {kind}"), format!("Accept: {kind}")], Some(message), limit)?;
        if a.status == 200 { Ok(a.body) } else { Err(LdError::windows(a.status, format!("The server answered with code {}.", a.status))) }
    }
}

pub enum Download {
    /// The server says nothing changed since `etag`.
    Unchanged,
    New { body: Vec<u8>, etag: Option<String> },
}

/// Fetches `https://host/path`, refusing other status codes and bodies over `limit` bytes.
pub fn get(url: &str, etag: Option<&str>, limit: usize) -> Result<Download> {
    let headers: Vec<String> = etag.map(|t| format!("If-None-Match: {t}")).into_iter().collect();
    let a = Client::new(20)?.send(url, &headers, None, limit)?;
    match a.status {
        304 => Ok(Download::Unchanged),
        200 => Ok(Download::New { body: a.body, etag: a.etag }),
        s => Err(LdError::windows(s, format!("The server answered with code {s}. LinkDeck will try again tomorrow."))),
    }
}
