-- SPDX-License-Identifier: GPL-3.0-only
-- Version 2. The six tables of the design, then three small ones of our own.
CREATE TABLE device (
  id INTEGER PRIMARY KEY, stable_id TEXT NOT NULL UNIQUE, kind INTEGER NOT NULL, name TEXT NOT NULL,
  policy INTEGER NOT NULL DEFAULT 0, last_seen INTEGER NOT NULL
) STRICT;
CREATE TABLE driver_change (
  id INTEGER PRIMARY KEY, device INTEGER NOT NULL REFERENCES device(id) ON DELETE CASCADE,
  version TEXT NOT NULL, inf TEXT NOT NULL, os_build TEXT NOT NULL, seen_at INTEGER NOT NULL
) STRICT;
CREATE INDEX driver_change_time ON driver_change (device, seen_at);
-- One row per connection, written when it starts, changes or ends. `dropped` means that nobody ended it.
CREATE TABLE link_span (
  id INTEGER PRIMARY KEY, device INTEGER NOT NULL REFERENCES device(id) ON DELETE CASCADE,
  started INTEGER NOT NULL, ended INTEGER NOT NULL, network BLOB NOT NULL, band INTEGER NOT NULL,
  dropped INTEGER NOT NULL DEFAULT 0
) STRICT;
CREATE INDEX link_span_time ON link_span (device, ended);
CREATE TABLE action_log (
  id INTEGER PRIMARY KEY, at INTEGER NOT NULL, origin INTEGER NOT NULL, action TEXT NOT NULL, target TEXT,
  outcome INTEGER NOT NULL, undone INTEGER NOT NULL DEFAULT 0,
  back TEXT -- the command that takes it back, if there is one
) STRICT;
CREATE TABLE traffic_hour (
  app TEXT NOT NULL, hour INTEGER NOT NULL, adapter INTEGER NOT NULL, sent INTEGER NOT NULL,
  received INTEGER NOT NULL, PRIMARY KEY (app, hour, adapter)
) STRICT, WITHOUT ROWID;
-- `origin` is the install that put the rule into Windows. An uninstall removes it there, but not here.
-- `filters` has the numbers of the rule's filters in Windows, with a space between them.
CREATE TABLE block_rule (
  id INTEGER PRIMARY KEY, kind INTEGER NOT NULL, target TEXT NOT NULL, filters TEXT NOT NULL DEFAULT '',
  origin INTEGER NOT NULL, created_at INTEGER NOT NULL, expires_at INTEGER, UNIQUE (kind, target)
) STRICT;

-- The salt of the network hashes. It is drawn once and goes away with the history.
CREATE TABLE secret (id INTEGER PRIMARY KEY CHECK (id = 1), salt BLOB NOT NULL) STRICT;
-- Programs that were seen online before, so an alert for a new one fires once.
CREATE TABLE known_app (app TEXT PRIMARY KEY, first_seen INTEGER NOT NULL) STRICT, WITHOUT ROWID;
-- Address settings per network, found by the salted hash of the router's hardware address.
CREATE TABLE net_profile (network BLOB PRIMARY KEY, settings TEXT NOT NULL) STRICT, WITHOUT ROWID;
