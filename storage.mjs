import { DatabaseSync } from 'node:sqlite';
import { g1FromBytes, g1ToBytes, gtToBytes } from './crypto.mjs';
import { wire } from './wire.mjs';

const SNAPSHOT_CACHE_SIZE = 64;

function check(condition, message) {
  if (!condition) throw new TypeError(message);
}

function checkEpoch(epoch) {
  check(Number.isSafeInteger(epoch) && epoch >= 1, 'invalid epoch');
}

function indexBytes(index) {
  if (typeof index === 'string') {
    check(/^[0-9a-f]{64}$/.test(index), 'invalid PBB index');
    return Buffer.from(index, 'hex');
  }
  check(index instanceof Uint8Array && index.length === 32, 'invalid PBB index');
  return index;
}

function checkTag(tag) {
  check(tag instanceof Uint8Array, 'tag must be bytes');
}

function freezeHeaderPart(value) {
  if (value === null || typeof value !== 'object') return value;
  check(!ArrayBuffer.isView(value), 'immutable PBB headers cannot expose byte views');
  for (const child of Object.values(value)) freezeHeaderPart(child);
  return Object.freeze(value);
}

export function createSqliteStore(path = ':memory:', { signedAuthorization = false } = {}) {
  check(typeof signedAuthorization === 'boolean', 'signedAuthorization must be a boolean');
  const headerCodec = signedAuthorization ? wire.signedEpochHeader : wire.epochHeader;
  const recordCodec = signedAuthorization ? wire.signedRecord : wire.record;
  const encodeUpdate = signedAuthorization ? wire.issueResponse.encode : g1ToBytes;
  const decodeUpdate = signedAuthorization ? wire.issueResponse.decode : g1FromBytes;
  const updateBytes = signedAuthorization ? 192 : 48;
  const db = new DatabaseSync(path, { timeout: 5_000 });
  try {
    db.exec(`
      PRAGMA foreign_keys = ON;
      PRAGMA busy_timeout = 5000;
      PRAGMA journal_mode = WAL;
      PRAGMA synchronous = FULL;
      BEGIN IMMEDIATE;
    `);
    // Existing point-based databases use SQLite's default user_version of 0.
    const expectedVersion = signedAuthorization ? 1 : 0;
    const { user_version: storedVersion } = db.prepare('PRAGMA user_version').get();
    const existingBoard = db.prepare("SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = 'pbb_header'").get();
    check(storedVersion === expectedVersion || (!existingBoard && storedVersion === 0),
      'database authorization mode does not match the requested mode');
    if (storedVersion !== expectedVersion) db.exec(`PRAGMA user_version = ${expectedVersion}`);
    db.exec(`
      CREATE TABLE IF NOT EXISTS current_context (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        epoch INTEGER NOT NULL CHECK (epoch >= 0),
        policy BLOB NOT NULL
      );
      INSERT INTO current_context (id, epoch, policy) VALUES (1, 0, x'00000000')
        ON CONFLICT(id) DO NOTHING;
      CREATE TABLE IF NOT EXISTS pbb_header (
        epoch INTEGER PRIMARY KEY CHECK (epoch > 0),
        header BLOB NOT NULL,
        update_count INTEGER NOT NULL CHECK (update_count >= 0)
      );
      CREATE TABLE IF NOT EXISTS pbb_update (
        epoch INTEGER NOT NULL REFERENCES pbb_header(epoch),
        idx BLOB NOT NULL CHECK (length(idx) = 32),
        update_point BLOB NOT NULL CHECK (length(update_point) = ${updateBytes}),
        PRIMARY KEY (epoch, idx)
      ) WITHOUT ROWID;
      CREATE TABLE IF NOT EXISTS spent (
        tag BLOB NOT NULL,
        serial BLOB NOT NULL CHECK (length(serial) = 576),
        epoch INTEGER NOT NULL,
        record BLOB,
        PRIMARY KEY (tag, serial)
      ) WITHOUT ROWID;
      COMMIT;
    `);
  } catch (error) {
    db.close();
    throw error;
  }

  const getCurrent = db.prepare('SELECT epoch, policy FROM current_context WHERE id = 1');
  const updateEpoch = db.prepare('UPDATE current_context SET epoch = ? WHERE id = 1 AND epoch < ?');
  const updatePolicy = db.prepare('UPDATE current_context SET policy = ? WHERE id = 1');
  const getHeader = db.prepare('SELECT header, update_count FROM pbb_header WHERE epoch = ?');
  const insertHeader = db.prepare('INSERT INTO pbb_header (epoch, header, update_count) VALUES (?, ?, ?)');
  const getUpdateRow = db.prepare('SELECT update_point FROM pbb_update WHERE epoch = ? AND idx = ?');
  const insertUpdate = db.prepare('INSERT INTO pbb_update (epoch, idx, update_point) VALUES (?, ?, ?)');
  const insertSpent = db.prepare(`
    INSERT INTO spent (tag, serial, epoch, record) VALUES (?, ?, ?, ?)
    ON CONFLICT(tag, serial) DO NOTHING
  `);
  const getRecord = db.prepare('SELECT record FROM spent WHERE tag = ? AND serial = ?');
  const countRows = db.prepare(`
    SELECT (SELECT count(*) FROM pbb_header) AS snapshots,
           (SELECT count(*) FROM pbb_update) AS updates,
           (SELECT count(*) FROM spent) AS spent
  `);
  const databasesPages = db.prepare('PRAGMA page_count');
  const databasePageSize = db.prepare('PRAGMA page_size');
  const snapshotCache = new Map();

  function atomic(write) {
    db.exec('BEGIN IMMEDIATE');
    try {
      const result = write();
      db.exec('COMMIT');
      return result;
    } catch (error) {
      db.exec('ROLLBACK');
      throw error;
    }
  }

  function getUpdate(epoch, index) {
    checkEpoch(epoch);
    const row = getUpdateRow.get(epoch, indexBytes(index));
    return row && decodeUpdate(row.update_point);
  }

  return Object.freeze({
    current() {
      const { epoch, policy } = getCurrent.get();
      return { epoch, policy: wire.policy.decode(policy) };
    },
    setEpoch(epoch) {
      checkEpoch(epoch);
      if (updateEpoch.run(epoch, epoch).changes !== 1) throw new Error('epoch must increase');
    },
    setPolicy(policy) {
      updatePolicy.run(wire.policy.encode(policy));
    },
    publish(snapshot) {
      const { epoch, entries } = snapshot;
      checkEpoch(epoch);
      check(entries instanceof Map, 'publishing requires a map of indexed PBB entries');
      const header = headerCodec.encode(snapshot);
      atomic(() => {
        if (getCurrent.get().epoch !== epoch) throw new Error('can only publish the active epoch');
        if (getHeader.get(epoch)) throw new Error('PBB already has an authorization snapshot for this epoch');
        insertHeader.run(epoch, header, entries.size);
        for (const [index, update] of entries) {
          insertUpdate.run(epoch, indexBytes(index), encodeUpdate(update));
        }
      });
    },
    read(epoch) {
      checkEpoch(epoch);
      const cached = snapshotCache.get(epoch);
      if (cached) return cached;
      const row = getHeader.get(epoch);
      if (!row) return undefined;
      const header = freezeHeaderPart(headerCodec.decode(row.header));
      const snapshot = Object.freeze({
        ...header,
        entries: Object.freeze({
          size: row.update_count,
          get: (index) => getUpdate(epoch, index),
        }),
      });
      snapshotCache.set(epoch, snapshot);
      if (snapshotCache.size > SNAPSHOT_CACHE_SIZE) {
        snapshotCache.delete(snapshotCache.keys().next().value);
      }
      return snapshot;
    },
    getUpdate,
    claim({ epoch, policy, tag, serial, record = null }) {
      checkEpoch(epoch);
      checkTag(tag);
      const policyBytes = wire.policy.encode(policy);
      const serialBytes = gtToBytes(serial);
      const recordBytes = record === null ? null : recordCodec.encode(record);
      return atomic(() => {
        const current = getCurrent.get();
        if (current.epoch !== epoch || !Buffer.from(current.policy).equals(policyBytes)) return 'stale';
        return insertSpent.run(tag, serialBytes, epoch, recordBytes).changes === 1 ? 'accepted' : 'spent';
      });
    },
    lookupRecord(tag, serial) {
      checkTag(tag);
      const row = getRecord.get(tag, gtToBytes(serial));
      return row?.record == null ? undefined : Buffer.from(row.record);
    },
    counts() {
      const { page_count: pageCount } = databasesPages.get();
      const { page_size: pageSize } = databasePageSize.get();
      return { ...countRows.get(), pageCount, pageSize };
    },
    close() {
      db.close();
    },
  });
}
