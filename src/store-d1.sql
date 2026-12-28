-- The relay's two tables (PROTOCOL.md § 19, § 22), for Cloudflare D1. Running this again changes nothing.
--
-- WITHOUT ROWID: a hidden row number would keep the order in which rows were written, and so show which handles
-- were ended together.

-- § 18.4: how many tickets were asked for, under a keyed hash of a token and a minute.
CREATE TABLE IF NOT EXISTS counts (name BLOB PRIMARY KEY, until INTEGER NOT NULL, n INTEGER NOT NULL) WITHOUT ROWID;

-- § 21.1: the fingerprint of each ended handle, and the day until which it is kept.
CREATE TABLE IF NOT EXISTS ended (fingerprint BLOB PRIMARY KEY, until INTEGER NOT NULL) WITHOUT ROWID;

-- So that forgetting reads only what it deletes. `counts` never holds more than a few minutes, and needs none.
CREATE INDEX IF NOT EXISTS ended_until ON ended (until);
