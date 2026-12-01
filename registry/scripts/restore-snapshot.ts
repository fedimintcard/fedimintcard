// Offline drill only. There is deliberately no public restore route.
import {SNAPSHOT_TABLES, SNAPSHOT_VERSION, type Snapshot} from '../src/backup.ts';
import {MIGRATIONS} from '../src/db.ts';

export function restoreSnapshot(storage: DurableObjectStorage, snap: Snapshot, now = Date.now()): void {
  // Format 5 is exported directly from the schema-15 registry with all slot holds.
  const cutover = snap.snapshot_version === 5 && snap.schema_version === 15;
  const legacy = snap.snapshot_version === 1 && (snap.schema_version === 15 || snap.schema_version === 16);
  const beforeGrants = cutover || legacy;
  const missingHolds = legacy || (snap.snapshot_version === 2 && snap.schema_version === 17);
  const hasHolds = snap.schema_version === MIGRATIONS.length && (snap.snapshot_version === 3 || snap.snapshot_version === SNAPSHOT_VERSION);
  const lacksHolderPin = beforeGrants && snap.schema_version === 15;
  const tables = SNAPSHOT_TABLES.filter(t =>
    !(missingHolds && (t === 'strandings' || t === 'restore_quarantine')) &&
    !(cutover && t === 'restore_quarantine') && !(beforeGrants && t === 'pending_attestations'));
  if (
    !Number.isSafeInteger(snap.created_at) ||
    snap.created_at <= 0 ||
    (!missingHolds && !hasHolds && !cutover) ||
    !snap.tables ||
    Object.keys(snap.tables).length !== tables.length ||
    !tables.every((t) => Array.isArray(snap.tables[t]))
  )
    throw new Error('Unsupported or incomplete snapshot');

  const sql = storage.sql;
  storage.transactionSync(() => {
    if (sql.exec<{version: number}>('SELECT version FROM schema_version').one().version !== MIGRATIONS.length) {
      throw new Error('Target schema differs from snapshot');
    }
    // Even an expired session or a pending transaction disqualifies this target.
    const existing = sql.exec<{name: string}>("SELECT name FROM sqlite_master WHERE type = 'table'").toArray();
    for (const {name} of existing) {
      if (name === 'schema_version' || name.startsWith('sqlite_') || name.startsWith('_cf_')) continue;
      if (!/^[a-z_]+$/.test(name)) throw new Error('Unexpected target table');
      if (sql.exec('SELECT 1 FROM "' + name + '" LIMIT 1').toArray().length)
        throw new Error('Target registry must be empty');
    }
    for (const table of tables) {
      // Identifiers come from the migrated registry, never from snapshot JSON.
      const columns = sql
        .exec<{name: string}>('PRAGMA table_info(' + table + ')')
        .toArray()
        .map((c) => c.name);
      const exported = columns.filter(c => c !== 'password_hash' && c !== 'token_hash' &&
        !(beforeGrants && table === 'tills' && c === 'slot_key_writer') &&
        !(lacksHolderPin && table === 'cards' && (c === 'holder_reserved' || c === 'holder_challenge')));
      const hasEligibility = table === 'tills' && (snap.snapshot_version === 4 || cutover);
      if (hasEligibility) exported.push('restore_receipts');
      const insert =
        'INSERT INTO ' +
        table +
        ' (' +
        columns.join(', ') +
        ') VALUES (' +
        columns.map(() => '?').join(', ') +
        ')';
      for (const row of snap.tables[table]!) {
        if (
          !row ||
          typeof row !== 'object' ||
          Object.keys(row).length !== exported.length ||
          !exported.every((c) => Object.hasOwn(row, c)) ||
          (hasEligibility && row.restore_receipts !== 0 && row.restore_receipts !== 1)
        )
          throw new Error('Invalid snapshot row in ' + table);
        const values = columns.map((c) => {
          if (lacksHolderPin && table === 'cards' && c === 'holder_reserved') return 0;
          if (lacksHolderPin && table === 'cards' && c === 'holder_challenge') return null;
          if (c === 'password_hash') return 'disabled';
          if (c === 'token_hash') {
            const eligible = hasEligibility ? row.restore_receipts === 1 : row.revoked_at === null;
            return (eligible ? 'disabled:restored:' : 'disabled:') + row.till_id;
          }
          if (table === 'tills' && c === 'slot_key_writer') return 0;
          if (table === 'tills' && c === 'revoked_at') return row.revoked_at ?? now;
          return row[c];
        });
        if (
          !values.every(
            (v): v is number | string | null =>
              v === null || typeof v === 'string' || (typeof v === 'number' && Number.isFinite(v)),
          )
        ) {
          throw new Error('Invalid snapshot value in ' + table);
        }
        sql.exec(insert, ...values);
      }
    }
    // The omitted observations can belong to any card and transaction. Never
    // infer their absence from the rows left in a legacy archive.
    if (missingHolds) {
      sql.exec('INSERT INTO restore_quarantine (id, source_schema, source_created_at) VALUES (1, ?, ?)',
        snap.schema_version, snap.created_at);
    }
  });
}
