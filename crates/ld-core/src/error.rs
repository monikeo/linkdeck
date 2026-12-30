// SPDX-License-Identifier: GPL-3.0-only
//! One error type for every module: a stable code, a plain sentence, and the raw Windows code.

use serde::{Deserialize, Serialize};
use std::fmt;

/// Stable codes. Scripts depend on these names, so a name never changes meaning.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Code {
    NotFound,
    BadRequest,
    NeedsLocation,
    NeedsAdmin,
    NeedsBroker,
    NeedsGuard,
    NeedsConfirmation,
    Timeout,
    Cancelled,
    Unsupported,
    Blocked,
    Busy,
    Windows,
    Storage,
    Protocol,
}

impl Code {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NotFound => "not_found",
            Self::BadRequest => "bad_request",
            Self::NeedsLocation => "needs_location",
            Self::NeedsAdmin => "needs_admin",
            Self::NeedsBroker => "needs_broker",
            Self::NeedsGuard => "needs_guard",
            Self::NeedsConfirmation => "needs_confirmation",
            Self::Timeout => "timeout",
            Self::Cancelled => "cancelled",
            Self::Unsupported => "unsupported",
            Self::Blocked => "blocked",
            Self::Busy => "busy",
            Self::Windows => "windows_error",
            Self::Storage => "storage_error",
            Self::Protocol => "protocol_error",
        }
    }

    /// Exit code of the command line: 1 failure, 2 bad usage, 3 permission needed, 4 timeout.
    pub fn exit_code(self) -> i32 {
        match self {
            Self::BadRequest => 2,
            Self::NeedsLocation
            | Self::NeedsAdmin
            | Self::NeedsBroker
            | Self::NeedsGuard
            | Self::NeedsConfirmation => 3,
            Self::Timeout => 4,
            _ => 1,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LdError {
    pub code: Code,
    /// One plain sentence that says what happened and what to do next.
    pub message: String,
    /// The raw Windows code. Shown only under "Details".
    pub windows: Option<u32>,
}

pub type Result<T> = std::result::Result<T, LdError>;

impl LdError {
    pub fn new(code: Code, message: impl Into<String>) -> Self {
        Self { code, message: message.into(), windows: None }
    }

    pub fn windows(raw: u32, message: impl Into<String>) -> Self {
        Self { code: Code::Windows, message: message.into(), windows: Some(raw) }
    }

    pub fn not_found(what: impl fmt::Display) -> Self {
        Self::new(Code::NotFound, format!("Nothing called “{what}” was found. Check the name and try again."))
    }
}

impl fmt::Display for LdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for LdError {}
