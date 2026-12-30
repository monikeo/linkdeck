// SPDX-License-Identifier: GPL-3.0-only
//! Bytes per program, and the alerts drawn from them.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Bytes {
    pub sent: u64,
    pub received: u64,
}

impl Bytes {
    pub fn total(self) -> u64 {
        self.sent + self.received
    }
}

impl std::ops::AddAssign for Bytes {
    fn add_assign(&mut self, o: Self) {
        self.sent += o.sent;
        self.received += o.received;
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProgramRate {
    /// Full path of the program, or a Windows name such as `System`.
    pub app: String,
    pub per_second: Bytes,
    pub connections: u32,
    pub signed_by: Option<String>,
}

impl ProgramRate {
    pub fn short_name(&self) -> &str {
        short_name(&self.app)
    }
}

pub fn short_name(app: &str) -> &str {
    app.rsplit(['\\', '/']).next().unwrap_or(app)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Alert {
    FirstConnection { app: String, to: String, signed_by: Option<String> },
    Unsigned { app: String, to: String },
    UnusualUpload { app: String, sent: u64, usual: u64 },
}

impl Alert {
    pub fn app(&self) -> &str {
        let (Self::FirstConnection { app, .. } | Self::Unsigned { app, .. } | Self::UnusualUpload { app, .. }) = self;
        app
    }

    pub fn text(&self) -> String {
        use crate::text::human_bytes;
        match self {
            Self::FirstConnection { app, to, signed_by } => format!("{} went online for the first time, to {to}. Publisher: {}", short_name(app), signed_by.as_deref().unwrap_or("unknown")),
            Self::Unsigned { app, to } => format!("{} has no valid signature and went online, to {to}", short_name(app)),
            Self::UnusualUpload { app, sent, usual } => format!("{} sent {} today, against {} on a normal day", short_name(app), human_bytes(*sent), human_bytes(*usual)),
        }
    }
}

/// Running totals by program. Each reader keeps what it saw last, so readers never disturb each other.
#[derive(Default)]
pub struct Meter {
    totals: BTreeMap<String, Bytes>,
}

/// What one reader of a `Meter` has seen.
pub type Seen = BTreeMap<String, Bytes>;

impl Meter {
    /// Returns true when this program has not been seen before.
    pub fn add(&mut self, app: &str, bytes: Bytes) -> bool {
        if let Some(b) = self.totals.get_mut(app) {
            *b += bytes;
            return false;
        }
        self.totals.insert(app.to_string(), bytes);
        true
    }

    /// The bytes since this reader's last call, busiest first.
    pub fn since(&self, seen: &mut Seen) -> Vec<(String, Bytes)> {
        let mut v = Vec::new();
        for (app, now) in &self.totals {
            let old = seen.get(app).copied().unwrap_or_default();
            let new = Bytes { sent: now.sent - old.sent, received: now.received - old.received };
            if new.total() > 0 {
                v.push((app.clone(), new));
                seen.insert(app.clone(), *now);
            }
        }
        v.sort_by_key(|(_, b)| std::cmp::Reverse(b.total()));
        v
    }
}
/// First limit: 5 times the 7-day average, and at least 500 MB.
pub fn unusual_upload(sent_today: u64, daily_average_7d: u64) -> bool {
    sent_today >= 500_000_000 && sent_today >= daily_average_7d.saturating_mul(5)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn two_readers_each_get_every_byte() {
        let (mut m, mut a, mut b) = (Meter::default(), Seen::new(), Seen::new());
        assert!(m.add("x.exe", Bytes { sent: 10, received: 20 }));
        assert!(!m.add("x.exe", Bytes { sent: 10, received: 20 }));
        assert_eq!(m.since(&mut a), [("x.exe".into(), Bytes { sent: 20, received: 40 })]);
        assert!(m.since(&mut a).is_empty());
        m.add("y.exe", Bytes { sent: 0, received: 100 });
        assert_eq!(m.since(&mut a), [("y.exe".into(), Bytes { sent: 0, received: 100 })]);
        assert_eq!(m.since(&mut b).iter().map(|r| r.0.as_str()).collect::<Vec<_>>(), ["y.exe", "x.exe"]);
    }
    #[test]
    fn upload_alert_needs_both_limits() {
        assert!(!unusual_upload(400_000_000, 1));
        assert!(!unusual_upload(900_000_000, 200_000_000));
        assert!(unusual_upload(1_000_000_000, 200_000_000));
        assert!(unusual_upload(500_000_000, 0));
    }

    #[test]
    fn short_names() {
        assert_eq!(short_name(r"C:\Tools\x.exe"), "x.exe");
        assert_eq!(short_name("System"), "System");
    }
}
