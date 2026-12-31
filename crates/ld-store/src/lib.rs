// SPDX-License-Identifier: GPL-3.0-only
//! History and settings. Everything stays on this PC, for 30 days or 50 MB at most.

mod hash;
mod settings;

pub use ld_core::settings::Settings;
pub use settings::SettingsFile;

use ld_core::command::{ActionRow, BlockTarget, Command, DriverRow, Rule, TrafficRow};
use ld_core::model::{DeviceId, DeviceKind, Policy};
use ld_core::rules::DriverChange;
use ld_core::traffic::Bytes;
use ld_core::{Code, LdError, Result};
use rusqlite::{Connection, OptionalExtension, Row, params};
use std::path::Path;

const SCHEMA: &str = include_str!("schema.sql");
const VERSION: i64 = 2;
/// From version 1 to 2. A driver that comes back after another one gets a new row, and a rule can have any
/// number of filters.
const TO_2: &str = "CREATE TABLE driver_change_2 (
   id INTEGER PRIMARY KEY, device INTEGER NOT NULL REFERENCES device(id) ON DELETE CASCADE,
   version TEXT NOT NULL, inf TEXT NOT NULL, os_build TEXT NOT NULL, seen_at INTEGER NOT NULL
 ) STRICT;
 INSERT INTO driver_change_2 SELECT id, device, version, inf, os_build, seen_at FROM driver_change;
 DROP TABLE driver_change;
 ALTER TABLE driver_change_2 RENAME TO driver_change;
 CREATE INDEX driver_change_time ON driver_change (device, seen_at);
 ALTER TABLE block_rule ADD COLUMN filters TEXT NOT NULL DEFAULT '';
 UPDATE block_rule SET filters = trim(coalesce(filter_v4, '') || ' ' || coalesce(filter_v6, ''));
 ALTER TABLE block_rule DROP COLUMN filter_v4;
 ALTER TABLE block_rule DROP COLUMN filter_v6;";
const KEEP_DAYS: i64 = 30;
const MAX_BYTES: i64 = 50 * 1024 * 1024;
/// STRICT tables need this version. Windows 10 ships an older one, so releases bring their own.
const MIN_SQLITE: i32 = 3_037_000;

/// Hours and drops for each driver version. A connection that spans a change counts for both, in parts.
const JOURNAL: &str = "WITH v AS (SELECT id, version, os_build, seen_at, lead(seen_at, 1, 9000000000000) OVER (ORDER BY seen_at) AS until FROM driver_change WHERE device = ?1),
  t AS (SELECT v.*, sum(min(s.ended, v.until) - max(s.started, v.seen_at)) / 3600.0 AS hours, sum(s.dropped AND s.ended <= v.until) AS drops
   FROM v JOIN link_span s ON s.device = ?1 AND s.ended > v.seen_at AND s.started < v.until GROUP BY v.id)
 SELECT version, os_build, hours, drops / hours FROM t WHERE hours >= 10 ORDER BY seen_at DESC";

/// The share of the time with driver version ?2, the one in use, that was spent on networks used before it.
const SAME_NETWORKS: &str = "WITH cut AS (SELECT min(seen_at) AS t FROM driver_change WHERE device = ?1 AND seen_at >
   coalesce((SELECT max(seen_at) FROM driver_change WHERE device = ?1 AND version <> ?2), -1)),
  old AS (SELECT DISTINCT network FROM link_span, cut WHERE device = ?1 AND started < t AND network <> zeroblob(8)),
  new AS (SELECT network, ended - max(started, t) AS time FROM link_span, cut WHERE device = ?1 AND ended > t)
 SELECT coalesce(sum(time * (network IN (SELECT network FROM old))) * 1.0 / sum(time), 0.0) FROM new";

pub struct Store {
    db: Connection,
    salt: [u8; 16],
}

/// The action list keeps commands as TOML, which needs a table around them.
#[derive(serde::Serialize, serde::Deserialize)]
struct Back {
    command: Command,
}

/// A block rule with its numbers in the Windows filter.
#[derive(Clone, Debug, PartialEq)]
pub struct StoredRule {
    pub id: i64,
    pub target: BlockTarget,
    pub filters: Vec<u64>,
    pub created_at: i64,
    pub expires_at: Option<i64>,
}

fn storage(e: rusqlite::Error) -> LdError {
    LdError::new(Code::Storage, format!("LinkDeck could not use its history file ({e}). Close other copies of LinkDeck and try again."))
}

fn kind_number(k: DeviceKind) -> i64 {
    match k {
        DeviceKind::Wifi => 0,
        DeviceKind::Ethernet => 1,
        DeviceKind::Bluetooth => 2,
        DeviceKind::Usb => 3,
        DeviceKind::Other => 4,
    }
}

fn policy_from(n: i64) -> Policy {
    match n {
        1 => Policy::Ask,
        2 => Policy::Never,
        _ => Policy::Always,
    }
}

fn split_target(t: &BlockTarget) -> (i64, &str) {
    match t {
        BlockTarget::App(p) => (0, p),
        BlockTarget::Address(a) => (1, a),
        BlockTarget::Site(s) => (2, s),
    }
}

fn join_target(kind: i64, text: String) -> BlockTarget {
    match kind {
        0 => BlockTarget::App(text),
        1 => BlockTarget::Address(text),
        _ => BlockTarget::Site(text),
    }
}


impl Store {
    pub fn open(folder: &Path) -> Result<Self> {
        std::fs::create_dir_all(folder).map_err(|e| LdError::new(Code::Storage, format!("LinkDeck could not make its data folder ({e}).")))?;
        let path = folder.join("linkdeck.db");
        match Self::prepare(Connection::open(&path).map_err(storage)?) {
            // A damaged file is set aside once. Losing history is better than an agent that never starts.
            Err(e) if e.message.contains("malformed") || e.message.contains("not a database") => {
                let _ = std::fs::rename(&path, folder.join("linkdeck.damaged.db"));
                Self::prepare(Connection::open(&path).map_err(storage)?)
            }
            other => other,
        }
    }

    pub fn in_memory() -> Result<Self> {
        Self::prepare(Connection::open_in_memory().map_err(storage)?)
    }

    fn prepare(db: Connection) -> Result<Self> {
        if rusqlite::version_number() < MIN_SQLITE {
            return Err(LdError::new(Code::Unsupported, format!("This build uses Windows' own SQLite {}, which is too old. Install the release build of LinkDeck, which brings its own.", rusqlite::version())));
        }
        db.busy_timeout(std::time::Duration::from_secs(3)).map_err(storage)?;
        // auto_vacuum only works when it is set before the first table. The small cache saves memory while idle.
        db.execute_batch("PRAGMA auto_vacuum = INCREMENTAL; PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL; PRAGMA foreign_keys = ON; PRAGMA cache_size = -256;").map_err(storage)?;
        let version: i64 = db.query_row("PRAGMA user_version", [], |r| r.get(0)).map_err(storage)?;
        match version {
            0 => db.execute_batch(&format!("BEGIN; {SCHEMA} PRAGMA user_version = {VERSION}; COMMIT;")).map_err(storage)?,
            1 => db.execute_batch(&format!("BEGIN; {TO_2} PRAGMA user_version = {VERSION}; COMMIT;")).map_err(storage)?,
            VERSION => {}
            _ => return Err(LdError::new(Code::Storage, "The history file comes from a newer LinkDeck. Install the latest version.")),
        }
        let mut store = Self { db, salt: [0; 16] };
        store.salt = store.read_salt()?;
        Ok(store)
    }

    fn read_salt(&self) -> Result<[u8; 16]> {
        self.run("INSERT OR IGNORE INTO secret (id, salt) VALUES (1, randomblob(16))", [])?;
        self.db.query_row("SELECT salt FROM secret", [], |r| r.get(0)).map_err(storage)
    }

    fn run(&self, sql: &str, p: impl rusqlite::Params) -> Result<usize> {
        self.db.execute(sql, p).map_err(storage)
    }

    fn list<T>(&self, sql: &str, p: impl rusqlite::Params, read: impl FnMut(&Row<'_>) -> rusqlite::Result<T>) -> Result<Vec<T>> {
        let mut q = self.db.prepare(sql).map_err(storage)?;
        q.query_map(p, read).and_then(Iterator::collect).map_err(storage)
    }

    /// A salted hash of an access point or router. It never leaves this PC, and cannot be read back.
    pub fn network_hash(&self, address: &str) -> u64 {
        hash::siphash(&self.salt, address.as_bytes())
    }

    // ---- Devices and drivers -------------------------------------------------------------------

    /// Finds or adds a device, and returns its row number.
    pub fn device(&self, id: &DeviceId, kind: DeviceKind, name: &str, now: i64) -> Result<i64> {
        self.db
            .query_row(
                "INSERT INTO device (stable_id, kind, name, last_seen) VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT (stable_id) DO UPDATE SET name = excluded.name, last_seen = excluded.last_seen RETURNING id",
                params![id.0, kind_number(kind), name, now],
                |r| r.get(0),
            )
            .map_err(storage)
    }

    /// True when this PC had a device of this kind before, for example a Wi-Fi adapter that is missing now.
    pub fn knows(&self, kind: DeviceKind) -> bool {
        self.db.query_row("SELECT EXISTS (SELECT 1 FROM device WHERE kind = ?1)", [kind_number(kind)], |r| r.get(0)).unwrap_or(false)
    }

    pub fn policy(&self, id: &DeviceId) -> Policy {
        let n = self.db.query_row("SELECT policy FROM device WHERE stable_id = ?1", [&id.0], |r| r.get(0)).optional();
        policy_from(n.ok().flatten().unwrap_or(0))
    }

    pub fn set_policy(&self, device: i64, policy: Policy) -> Result<()> {
        let n = match policy {
            Policy::Always => 0,
            Policy::Ask => 1,
            Policy::Never => 2,
        };
        self.run("UPDATE device SET policy = ?2 WHERE id = ?1", params![device, n]).map(|_| ())
    }

    /// Notes the driver version in use. Returns true when it is another one than the last time.
    pub fn driver_seen(&self, device: i64, version: &str, inf: &str, os_build: &str, now: i64) -> Result<bool> {
        self.run(
            "INSERT INTO driver_change (device, version, inf, os_build, seen_at) SELECT ?1, ?2, ?3, ?4, ?5 WHERE (?2, ?4) IS NOT
             (SELECT version, os_build FROM driver_change WHERE device = ?1 ORDER BY seen_at DESC, id DESC LIMIT 1)",
            params![device, version, inf, os_build, now],
        )
        .map(|n| n > 0)
    }

    /// Notes the start of a connection and returns its row. `network` is 0 until the router is known.
    pub fn link_up(&self, device: i64, now: i64, network: u64, band: u8) -> Result<i64> {
        self.run("INSERT INTO link_span (device, started, ended, network, band) VALUES (?1, ?2, ?2, ?3, ?4)", params![device, now, network.to_le_bytes(), band])?;
        Ok(self.db.last_insert_rowid())
    }

    /// The connection still stands. Its end moves along, so a crash loses little.
    pub fn link_seen(&self, row: i64, now: i64, network: u64, band: u8) -> Result<()> {
        self.run("UPDATE link_span SET ended = ?2, network = ?3, band = ?4 WHERE id = ?1", params![row, now, network.to_le_bytes(), band]).map(|_| ())
    }

    pub fn link_down(&self, row: i64, now: i64, dropped: bool) -> Result<()> {
        self.run("UPDATE link_span SET ended = ?2, dropped = ?3 WHERE id = ?1", params![row, now, dropped]).map(|_| ())
    }

    /// Drops per hour for each driver version with at least ten hours of use, newest first.
    pub fn journal(&self, device: i64) -> Result<Vec<DriverRow>> {
        let name: String = self.db.query_row("SELECT name FROM device WHERE id = ?1", [device], |r| r.get(0)).optional().map_err(storage)?.unwrap_or_default();
        self.list(JOURNAL, [device], |r| {
            Ok(DriverRow { device: name.clone(), version: r.get(0)?, os_build: r.get(1)?, hours: r.get(2)?, drops_per_hour: r.get(3)? })
        })
    }

    /// The version in use and the one before it, for the “worse since a driver change” rule. `None` without
    /// enough hours of both.
    pub fn latest_change(&self, device: i64) -> Result<Option<DriverChange>> {
        let newest: Option<String> = self
            .db
            .query_row("SELECT version FROM driver_change WHERE device = ?1 ORDER BY seen_at DESC, id DESC LIMIT 1", [device], |r| r.get(0))
            .optional()
            .map_err(storage)?;
        let rows = self.journal(device)?;
        // Another Windows build has a row of its own, although the driver in it can be the same.
        let same = |rows: &[DriverRow]| rows.iter().take_while(|r| r.version == rows[0].version).count();
        let Some(current) = newest.filter(|v| rows.first().is_some_and(|r| r.version == *v)) else { return Ok(None) };
        let (now, older) = rows.split_at(same(&rows));
        let Some(previous) = older.first().map(|r| r.version.clone()) else { return Ok(None) };
        let before = &older[..same(older)];
        let rate = |rows: &[DriverRow]| rows.iter().map(|r| r.hours * r.drops_per_hour).sum::<f64>() / rows.iter().map(|r| r.hours).sum::<f64>();
        let shared: f64 = self.db.query_row(SAME_NETWORKS, params![device, current], |r| r.get(0)).map_err(storage)?;
        Ok(Some(DriverChange { drops_per_hour_before: rate(before), drops_per_hour_now: rate(now), same_networks: shared >= 0.7, previous, current }))
    }

    // ---- Actions -------------------------------------------------------------------------------

    /// Writes down what was done, and with `back` how to take it back.
    pub fn log_action(&self, now: i64, by_user: bool, action: &str, target: Option<&str>, ok: bool, back: Option<Command>) -> Result<i64> {
        let back = back.and_then(|command| toml::to_string(&Back { command }).ok());
        self.run("INSERT INTO action_log (at, origin, action, target, outcome, back) VALUES (?1, ?2, ?3, ?4, ?5, ?6)", params![now, i64::from(!by_user), action, target, i64::from(!ok), back])?;
        Ok(self.db.last_insert_rowid())
    }

    /// The command that takes an action back, once.
    pub fn way_back(&self, id: i64) -> Result<Command> {
        let row: Option<(Option<String>, bool)> = self.db.query_row("SELECT back, undone FROM action_log WHERE id = ?1", [id], |r| Ok((r.get(0)?, r.get(1)?))).optional().map_err(storage)?;
        match row {
            None => Err(LdError::new(Code::NotFound, "That action is not in the list any more.")),
            Some((_, true)) => Err(LdError::new(Code::BadRequest, "That action was undone already.")),
            Some((back, _)) => {
                let back = back.and_then(|t| toml::from_str::<Back>(&t).ok());
                back.map(|b| b.command).ok_or_else(|| LdError::new(Code::Unsupported, "LinkDeck cannot undo that action."))
            }
        }
    }

    pub fn mark_undone(&self, id: i64) -> Result<()> {
        self.run("UPDATE action_log SET undone = 1 WHERE id = ?1", [id]).map(|_| ())
    }

    pub fn actions(&self, limit: u32) -> Result<Vec<ActionRow>> {
        self.list("SELECT id, at, action, target, outcome, undone, back IS NOT NULL FROM action_log ORDER BY id DESC LIMIT ?1", [limit], |r| {
            let undone = r.get(5)?;
            Ok(ActionRow { id: r.get(0)?, at: r.get(1)?, action: r.get(2)?, target: r.get(3)?, ok: r.get::<_, i64>(4)? == 0, undone, can_undo: r.get(6)? && !undone })
        })
    }

    // ---- Traffic -------------------------------------------------------------------------------

    /// Totals per program and hour. The places a program contacted are never written down.
    pub fn add_traffic(&mut self, hour: i64, rows: &[(String, Bytes)]) -> Result<()> {
        let t = self.db.transaction().map_err(storage)?;
        {
            let mut q = t
                .prepare(
                    "INSERT INTO traffic_hour (app, hour, adapter, sent, received) VALUES (?1, ?2, 0, ?3, ?4)
                     ON CONFLICT DO UPDATE SET sent = sent + excluded.sent, received = received + excluded.received",
                )
                .map_err(storage)?;
            for (app, b) in rows {
                q.execute(params![app, hour, b.sent as i64, b.received as i64]).map_err(storage)?;
            }
        }
        t.commit().map_err(storage)
    }

    pub fn traffic(&self, now: i64, days: u32) -> Result<Vec<TrafficRow>> {
        self.list(
            "SELECT app, sum(sent), sum(received) FROM traffic_hour WHERE hour >= ?1 GROUP BY app ORDER BY sum(sent) + sum(received) DESC LIMIT 200",
            [now / 3600 - i64::from(days) * 24],
            |r| Ok(TrafficRow { app: r.get(0)?, bytes: Bytes { sent: r.get::<_, i64>(1)? as u64, received: r.get::<_, i64>(2)? as u64 } }),
        )
    }

    /// Bytes sent in the last 24 hours, and the average of the 7 days before.
    pub fn uploads(&self, now: i64) -> Result<Vec<(String, u64, u64)>> {
        let hour = now / 3600;
        self.list(
            "SELECT app, sum(CASE WHEN hour > ?1 - 24 THEN sent ELSE 0 END), sum(CASE WHEN hour <= ?1 - 24 THEN sent ELSE 0 END) / 7
             FROM traffic_hour WHERE hour > ?1 - 192 GROUP BY app",
            [hour],
            |r| Ok((r.get(0)?, r.get::<_, i64>(1)? as u64, r.get::<_, i64>(2)? as u64)),
        )
    }

    pub fn known_apps(&self) -> Result<Vec<String>> {
        self.list("SELECT app FROM known_app", [], |r| r.get(0))
    }

    /// When the first program was seen online. Devices in the network, which are noted here too, do not count.
    pub fn first_app(&self) -> Result<Option<i64>> {
        self.db.query_row("SELECT min(first_seen) FROM known_app WHERE app NOT LIKE 'lan:%'", [], |r| r.get(0)).map_err(storage)
    }

    pub fn remember_app(&self, app: &str, now: i64) -> Result<bool> {
        self.run("INSERT OR IGNORE INTO known_app (app, first_seen) VALUES (?1, ?2)", params![app, now]).map(|n| n > 0)
    }

    // ---- Block rules ---------------------------------------------------------------------------

    /// `install` tells one installation of LinkDeck from the next, see `forget_rules`.
    pub fn add_rule(&self, install: i64, target: &BlockTarget, filters: &[u64], now: i64, expires_at: Option<i64>) -> Result<i64> {
        let (kind, text) = split_target(target);
        let filters: Vec<String> = filters.iter().map(u64::to_string).collect();
        self.db
            .query_row(
                "INSERT INTO block_rule (kind, target, filters, origin, created_at, expires_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT DO UPDATE SET filters = excluded.filters, origin = excluded.origin, created_at = excluded.created_at, expires_at = excluded.expires_at RETURNING id",
                params![kind, text, filters.join(" "), install, now, expires_at],
                |r| r.get(0),
            )
            .map_err(storage)
    }

    pub fn rules(&self) -> Result<Vec<StoredRule>> {
        // Version 1 kept the numbers signed, so the largest ones came over with a minus.
        let number = |t: &str| t.parse::<u64>().ok().or_else(|| t.parse::<i64>().ok().map(|n| n as u64));
        self.list("SELECT id, kind, target, filters, created_at, expires_at FROM block_rule ORDER BY id", [], |r| {
            let filters = r.get::<_, String>(3)?.split(' ').filter_map(number).collect();
            Ok(StoredRule { id: r.get(0)?, target: join_target(r.get(1)?, r.get(2)?), filters, created_at: r.get(4)?, expires_at: r.get(5)? })
        })
    }

    pub fn find_rule(&self, target: &BlockTarget) -> Result<Option<StoredRule>> {
        let (kind, text) = split_target(target);
        Ok(self.rules()?.into_iter().find(|r| {
            let (k, t) = split_target(&r.target);
            k == kind && t.eq_ignore_ascii_case(text)
        }))
    }

    pub fn remove_rule(&self, id: i64) -> Result<()> {
        self.run("DELETE FROM block_rule WHERE id = ?1", [id]).map(|_| ())
    }

    /// Drops the rules for programs and addresses that another installation put into Windows, because its
    /// uninstaller removed them there. Websites stay: the guard gets their names from this list.
    /// With 0, for no installation at all, every such rule goes.
    pub fn forget_rules(&self, install: i64) -> Result<usize> {
        self.run("DELETE FROM block_rule WHERE kind <> 2 AND (origin <> ?1 OR ?1 = 0)", [install])
    }

    pub fn clear_rules(&self) -> Result<usize> {
        self.run("DELETE FROM block_rule", [])
    }

    // ---- Network profiles ----------------------------------------------------------------------

    pub fn save_profile(&self, router: &str, settings: &str) -> Result<()> {
        self.run("INSERT OR REPLACE INTO net_profile (network, settings) VALUES (?1, ?2)", params![self.network_hash(router).to_le_bytes(), settings]).map(|_| ())
    }

    pub fn profile(&self, router: &str) -> Result<Option<String>> {
        self.db.query_row("SELECT settings FROM net_profile WHERE network = ?1", [self.network_hash(router).to_le_bytes()], |r| r.get(0)).optional().map_err(storage)
    }

    // ---- Upkeep --------------------------------------------------------------------------------

    fn size(&self) -> Result<i64> {
        self.db.query_row("SELECT (SELECT page_count FROM pragma_page_count) * (SELECT page_size FROM pragma_page_size) - (SELECT freelist_count FROM pragma_freelist_count) * (SELECT page_size FROM pragma_page_size)", [], |r| r.get(0)).map_err(storage)
    }

    /// Drops everything older than 30 days, then the oldest rest until 50 MB are enough. Driver versions stay.
    pub fn trim(&self, now: i64) -> Result<()> {
        self.trim_to(now, MAX_BYTES)
    }

    fn trim_to(&self, now: i64, max: i64) -> Result<()> {
        let mut days = KEEP_DAYS;
        loop {
            let limit = now - days * 86_400;
            self.run("DELETE FROM link_span WHERE ended < ?1", [limit])?;
            self.run("DELETE FROM traffic_hour WHERE hour < ?1", [limit / 3600])?;
            self.run("DELETE FROM action_log WHERE at < ?1", [limit])?;
            if days <= 1 || self.size()? <= max {
                break;
            }
            days -= (days / 5).max(1);
        }
        self.db.execute_batch("PRAGMA incremental_vacuum; PRAGMA wal_checkpoint(TRUNCATE);").map_err(storage)
    }

    /// “Delete my history”: every record and the salt. Block rules stay, because Windows still enforces them,
    /// and so does what the person chose for a device, such as “never connect”.
    pub fn delete_history(&mut self) -> Result<()> {
        self.db
            .execute_batch(
                "PRAGMA secure_delete = ON; BEGIN; DELETE FROM link_span; DELETE FROM driver_change; DELETE FROM device WHERE policy = 0;
                 UPDATE device SET name = '', last_seen = 0; DELETE FROM action_log;
                 DELETE FROM traffic_hour; DELETE FROM known_app; DELETE FROM net_profile; DELETE FROM secret; COMMIT;
                 PRAGMA incremental_vacuum; PRAGMA wal_checkpoint(TRUNCATE);",
            )
            .map_err(storage)?;
        self.salt = self.read_salt()?;
        Ok(())
    }
}

/// How a rule looks to the user.
impl From<StoredRule> for Rule {
    fn from(r: StoredRule) -> Self {
        let kind = ["app", "address", "site"][split_target(&r.target).0 as usize];
        Self { id: r.id, kind: kind.into(), target: split_target(&r.target).1.into(), expires_at: r.expires_at }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const T0: i64 = 1_790_000_000 / 60 * 60;

    fn wifi(s: &Store) -> i64 {
        s.device(&DeviceId("wifi:1".into()), DeviceKind::Wifi, "MT7922", T0).unwrap()
    }

    /// Connections one after another, each `each` seconds long. Every one ends in a drop.
    fn spans(s: &Store, d: i64, from: i64, count: i64, each: i64, network: u64) {
        s.db.execute_batch("BEGIN").unwrap();
        for i in 0..count {
            let row = s.link_up(d, from + i * each, 0, 1).unwrap();
            s.link_seen(row, from + i * each + 1, network, 1).unwrap();
            s.link_down(row, from + (i + 1) * each, true).unwrap();
        }
        s.db.execute_batch("COMMIT").unwrap();
    }

    const HOUR: i64 = 3600;

    #[test]
    fn the_journal_compares_driver_versions() {
        let s = Store::in_memory().unwrap();
        let d = wifi(&s);
        assert!(s.driver_seen(d, "1.0", "a.inf", "26300", T0).unwrap());
        assert!(!s.driver_seen(d, "1.0", "a.inf", "26300", T0 + 5).unwrap());
        spans(&s, d, T0, 10, 2 * HOUR, 7);
        assert!(s.latest_change(d).unwrap().is_none());
        let t1 = T0 + 20 * HOUR;
        s.driver_seen(d, "2.0", "b.inf", "26300", t1).unwrap();
        spans(&s, d, t1, 59, 600, 7);
        assert_eq!(s.journal(d).unwrap().len(), 1, "under ten hours is not judged");
        spans(&s, d, t1 + 59 * 600, 61, 600, 7);
        let j = s.journal(d).unwrap();
        assert_eq!((j[0].version.as_str(), j[1].version.as_str(), j[0].hours), ("2.0", "1.0", 20.0));
        assert!((j[1].drops_per_hour - 0.5).abs() < 1e-9);
        let c = s.latest_change(d).unwrap().unwrap();
        assert!(c.same_networks && c.drops_per_hour_now > 5.0);
        let f = ld_core::rules::Facts { driver: Some(c), ..Default::default() };
        assert_eq!(ld_core::rules::diagnose(&f)[0].rule, ld_core::rules::RuleId::WorseDriver);
    }

    #[test]
    fn a_connection_across_a_driver_change_counts_for_both() {
        let s = Store::in_memory().unwrap();
        let d = wifi(&s);
        s.driver_seen(d, "1.0", "a", "1", T0).unwrap();
        // The new version is noticed 30 hours after the connection began, and the drop belongs to it.
        s.driver_seen(d, "2.0", "a", "1", T0 + 30 * HOUR).unwrap();
        let row = s.link_up(d, T0, 7, 1).unwrap();
        s.link_down(row, T0 + 50 * HOUR, true).unwrap();
        let j = s.journal(d).unwrap();
        assert_eq!((j[0].hours, j[1].hours, j[1].drops_per_hour), (20.0, 30.0, 0.0));
        assert!((j[0].drops_per_hour - 0.05).abs() < 1e-9);
    }

    #[test]
    fn an_action_is_undone_once() {
        let s = Store::in_memory().unwrap();
        let commands = [Command::WifiDisconnect, Command::BlockPause { seconds: 600 }, Command::Block { target: BlockTarget::Site("bad.example".into()), seconds: None }];
        for back in commands {
            let id = s.log_action(T0, true, "Test", Some("x"), true, Some(back.clone())).unwrap();
            assert!(s.actions(1).unwrap()[0].can_undo);
            assert_eq!(s.way_back(id).unwrap(), back);
            s.mark_undone(id).unwrap();
            let row = s.actions(1).unwrap().remove(0);
            assert!(row.id == id && row.undone && !row.can_undo);
            assert_eq!(s.way_back(id).unwrap_err().code, Code::BadRequest);
        }
        let id = s.log_action(T0, true, "Forget a network", None, true, None).unwrap();
        assert_eq!(s.way_back(id).unwrap_err().code, Code::Unsupported);
        assert_eq!(s.way_back(id + 1).unwrap_err().code, Code::NotFound);
    }

    #[test]
    fn a_driver_that_comes_back_starts_again() {
        let s = Store::in_memory().unwrap();
        let d = wifi(&s);
        let mut t = T0;
        for (version, each) in [("1.0", 2 * HOUR), ("2.0", 600), ("1.0", HOUR)] {
            assert!(s.driver_seen(d, version, "a", "1", t).unwrap(), "{version}");
            assert!(!s.driver_seen(d, version, "a", "1", t + 1).unwrap());
            spans(&s, d, t, 12 * HOUR / each, each, 7);
            t += 12 * HOUR;
        }
        let versions: Vec<_> = s.journal(d).unwrap().into_iter().map(|r| r.version).collect();
        assert_eq!(versions, ["1.0", "2.0", "1.0"]);
        let c = s.latest_change(d).unwrap().unwrap();
        assert_eq!((c.previous.as_str(), c.current.as_str()), ("2.0", "1.0"));
        assert!((c.drops_per_hour_now - 1.0).abs() < 1e-9 && c.drops_per_hour_before > 5.0);
        s.driver_seen(d, "3.0", "a", "1", t).unwrap();
        assert!(s.latest_change(d).unwrap().is_none(), "nothing is known about the version in use");
    }

    #[test]
    fn a_new_windows_is_not_a_new_driver() {
        let s = Store::in_memory().unwrap();
        let d = wifi(&s);
        let day = 12 * HOUR;
        s.driver_seen(d, "1.0", "a", "26100", T0).unwrap();
        spans(&s, d, T0, 12, HOUR, 7);
        assert!(s.driver_seen(d, "1.0", "a", "26300", T0 + day).unwrap(), "the journal shows it");
        spans(&s, d, T0 + day, 72, 600, 7);
        assert_eq!(s.journal(d).unwrap().len(), 2);
        assert!(s.latest_change(d).unwrap().is_none(), "there is no earlier driver to go back to");
        s.driver_seen(d, "2.0", "a", "26300", T0 + 2 * day).unwrap();
        spans(&s, d, T0 + 2 * day, 12, HOUR, 7);
        let c = s.latest_change(d).unwrap().unwrap();
        assert!((c.drops_per_hour_before - 3.5).abs() < 1e-9, "both parts of the old version count: {}", c.drops_per_hour_before);
    }

    #[test]
    fn version_1_is_brought_up_to_date() {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(include_str!("../tests/schema_1.sql")).unwrap();
        db.execute_batch(
            "PRAGMA user_version = 1;
             INSERT INTO device VALUES (1, 'wifi:1', 0, 'Wi-Fi', 2, 5);
             INSERT INTO driver_change VALUES (1, 1, '1.0', 'a', '26100', 5), (2, 1, '2.0', 'b', '26100', 9);
             INSERT INTO block_rule VALUES (4, 0, 'C:\\x.exe', 11, -2, 7, 100, NULL), (5, 2, 'bad.example', NULL, NULL, 7, 101, 200);",
        )
        .unwrap();
        let s = Store::prepare(db).unwrap();
        let rules = s.rules().unwrap();
        assert_eq!((rules[0].filters.clone(), rules[0].created_at, rules[0].expires_at), (vec![11, u64::MAX - 1], 100, None));
        assert_eq!((rules[1].filters.len(), rules[1].expires_at), (0, Some(200)));
        assert_eq!(s.policy(&DeviceId("wifi:1".into())), Policy::Never);
        assert!(!s.driver_seen(1, "2.0", "b", "26100", 20).unwrap() && s.driver_seen(1, "1.0", "a", "26100", 21).unwrap());
        s.add_rule(7, &rules[0].target, &[1, 2, 3, 4], 300, None).unwrap();
        assert_eq!(s.find_rule(&rules[0].target).unwrap().unwrap().filters, [1, 2, 3, 4]);
        assert_eq!(s.db.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0)).unwrap(), VERSION);
    }

    #[test]
    fn a_new_place_is_not_blamed_on_the_driver() {
        let s = Store::in_memory().unwrap();
        let d = wifi(&s);
        s.driver_seen(d, "1.0", "a", "1", T0).unwrap();
        spans(&s, d, T0, 12, HOUR, 1);
        let t1 = T0 + 12 * HOUR;
        s.driver_seen(d, "2.0", "a", "1", t1).unwrap();
        spans(&s, d, t1, 48, 900, 2);
        assert!(!s.latest_change(d).unwrap().unwrap().same_networks);
    }

    #[test]
    fn traffic_adds_up_and_uploads_are_compared() {
        let mut s = Store::in_memory().unwrap();
        let b = |sent| Bytes { sent, received: 1 };
        let hour = T0 / 3600;
        s.add_traffic(hour, &[("a.exe".into(), b(10)), ("b.exe".into(), b(5))]).unwrap();
        s.add_traffic(hour, &[("a.exe".into(), b(10))]).unwrap();
        s.add_traffic(hour - 48, &[("a.exe".into(), b(70))]).unwrap();
        let t = s.traffic(T0, 30).unwrap();
        assert_eq!((t[0].app.as_str(), t[0].bytes.sent, t.len()), ("a.exe", 90, 2));
        assert_eq!(s.traffic(T0, 1).unwrap()[0].bytes.sent, 20);
        assert!(s.uploads(T0).unwrap().contains(&("a.exe".into(), 20, 10)));
        s.remember_app("lan:02:00:5e:00:00:01", T0 - 9).unwrap();
        assert_eq!(s.first_app().unwrap(), None);
        assert!(s.remember_app("a.exe", T0).unwrap() && !s.remember_app("a.exe", T0).unwrap());
        s.remember_app("b.exe", T0 + 5).unwrap();
        assert_eq!(s.first_app().unwrap(), Some(T0));
    }

    #[test]
    fn rules_are_found_replaced_and_removed() {
        let s = Store::in_memory().unwrap();
        let app = BlockTarget::App(r"C:\Tools\X.exe".into());
        let a = s.add_rule(7, &app, &[11, 12], T0, None).unwrap();
        assert_eq!(s.add_rule(7, &app, &[u64::MAX - 1, 22], T0, Some(T0 + 60)).unwrap(), a, "one rule per target");
        let r = s.find_rule(&BlockTarget::App(r"c:\tools\x.exe".into())).unwrap().unwrap();
        assert_eq!((r.filters, r.expires_at), (vec![u64::MAX - 1, 22], Some(T0 + 60)));
        s.add_rule(7, &BlockTarget::Site("bad.example".into()), &[], T0, None).unwrap();
        assert_eq!(Rule::from(s.rules().unwrap().remove(1)).kind, "site");
        s.remove_rule(a).unwrap();
        assert_eq!(s.clear_rules().unwrap(), 1);
    }

    #[test]
    fn rules_of_an_earlier_install_are_forgotten() {
        let s = Store::in_memory().unwrap();
        let (app, site) = (BlockTarget::App(r"C:\Tools\X.exe".into()), BlockTarget::Site("bad.example".into()));
        s.add_rule(7, &app, &[11, 12], T0, None).unwrap();
        s.add_rule(7, &site, &[], T0, None).unwrap();
        assert_eq!(s.forget_rules(7).unwrap(), 0, "the same install");
        assert_eq!(s.forget_rules(8).unwrap(), 1, "Windows lost that rule");
        assert_eq!(s.rules().unwrap().remove(0).target, site, "the guard still gets the website from here");
        s.add_rule(7, &app, &[11, 12], T0, None).unwrap();
        s.add_rule(8, &app, &[13, 14], T0, None).unwrap();
        assert_eq!(s.forget_rules(8).unwrap(), 0, "blocked again after the new install");
        s.add_rule(0, &BlockTarget::Address("203.0.113.7".into()), &[15], T0, None).unwrap();
        assert_eq!(s.forget_rules(0).unwrap(), 2, "without an installation nothing is blocked");
        assert_eq!(s.rules().unwrap().len(), 1);
    }

    #[test]
    fn deleting_history_also_changes_the_salt() {
        let mut s = Store::in_memory().unwrap();
        let d = wifi(&s);
        spans(&s, d, T0, 5, 60, 1);
        s.set_policy(d, Policy::Never).unwrap();
        assert_eq!(s.policy(&DeviceId("wifi:1".into())), Policy::Never);
        s.save_profile("aa:bb", "x").unwrap();
        assert_eq!(s.profile("aa:bb").unwrap().as_deref(), Some("x"));
        let h = s.network_hash("aa:bb");
        assert_eq!(h, s.network_hash("aa:bb"));
        s.device(&DeviceId("bt:2".into()), DeviceKind::Bluetooth, "Buds", T0).unwrap();
        s.delete_history().unwrap();
        assert_ne!(h, s.network_hash("aa:bb"));
        assert_eq!(s.policy(&DeviceId("wifi:1".into())), Policy::Never, "a choice is not history");
        assert_eq!(s.list("SELECT name FROM device", [], |r| r.get::<_, String>(0)).unwrap(), [""]);
        assert_eq!(s.db.query_row("SELECT count(*) FROM link_span", [], |r| r.get::<_, i64>(0)).unwrap(), 0);
        assert!(s.profile("aa:bb").unwrap().is_none());
    }

    #[test]
    fn old_and_oversized_history_is_trimmed() {
        let s = Store::in_memory().unwrap();
        let d = wifi(&s);
        s.driver_seen(d, "1.0", "a", "1", T0 - 90 * 86_400).unwrap();
        spans(&s, d, T0 - 40 * 86_400, 100, 60, 1);
        spans(&s, d, T0 - 20 * 86_400, 20_000, 60, 1);
        s.trim(T0).unwrap();
        let count = || s.db.query_row("SELECT count(*) FROM link_span", [], |r| r.get::<_, i64>(0)).unwrap();
        assert_eq!(count(), 20_000);
        s.trim_to(T0, 300_000).unwrap();
        assert!(count() < 20_000 && s.size().unwrap() <= 300_000, "{} rows, {} bytes", count(), s.size().unwrap());
        assert_eq!(s.db.query_row("SELECT count(*) FROM driver_change", [], |r| r.get::<_, i64>(0)).unwrap(), 1);
    }

    #[test]
    fn a_damaged_file_is_set_aside() {
        let folder = std::env::temp_dir().join(format!("linkdeck-store-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        std::fs::write(folder.join("linkdeck.db"), vec![7u8; 8192]).unwrap();
        drop(Store::open(&folder).unwrap());
        assert!(folder.join("linkdeck.damaged.db").exists());
        let s = Store::open(&folder).unwrap();
        assert!(s.actions(5).unwrap().is_empty());
        drop(s);
        std::fs::remove_dir_all(&folder).unwrap();
    }
}
