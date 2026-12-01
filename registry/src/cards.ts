/**
 * Batches, card rows and card state (OPS-PLAN § 5).
 *
 * Card state is what the sidecar's `card_state.json` held
 * (`host/sidecar/src/state.rs`), per card instead of one file per data dir:
 * the slot keys (8 or 32), the notes behind them, and each charge a till made.
 * None of it is spendable here. A note is spent only with a BIP340 signature
 * from its slot key, which never leaves the card, behind the card's PIN. The
 * blinding keys of pending change notes unblind a signature; the note still
 * needs the card. The secret keys of a till's own outputs never come here.
 *
 * Writes follow the sidecar's write-ahead order (`glue.rs` `sign_and_submit`):
 * a till records its intent (the unsigned transaction; a txid does not cover
 * signatures) before the card signs, the signed bytes before it sends them,
 * and the outcome after the federation answers. Every write names the card `version` it read, and a
 * stale one is a 409, so two tills cannot both write against the same notes.
 * The federation's spent set stops a double spend whatever this says.
 */
import {
  BadRequest,
  Conflict,
  Forbidden,
  isCount,
  isHex,
  isPinPolicy,
  isPositiveInt,
  isShortId,
  NotFound,
} from './http';
import {checkChipOwner, isChip, linkChip} from './managerKeys';
import {adoptPendingAttestation, type CheckedNote} from './offline';
import {cardFederation, checkNotes, putMintKeys} from './mint';

/**
 * The slot counts a card can have: 8 for every applet before 2.1, 32 from
 * 2.1 on. Each card's own count is `cards.slot_count`, set at registration
 * from how many keys it sent.
 */
export const SLOT_COUNTS = [8, 32] as const;
/**
 * The fewest keys a registration carries: slots 0-7, which the install tap
 * always generates. A 32-slot card may arrive with only these; a till keys
 * the rest later, at a tap, through `addSlotKeys`.
 */
export const MIN_REGISTERED_KEYS = 8;
/**
 * The first of the slots kept for the change of offline sales: 24 to 31 of a 32-slot card.
 * A note under one of their keys is recorded from an offline sale's report. A holder's load
 * and a charge recorded before the card signs keep to the slots below.
 */
export const CHANGE_SLOT_MIN = 24;

/** The keys on record for the card's change slots, each as a note nonce (`02` and the key). */
export function changeSlotNonces(sql: Sql, shortId: string): Set<string> {
  return new Set(
    sql
      .exec('SELECT pubkey FROM card_slots WHERE short_id = ? AND slot >= ?', shortId, CHANGE_SLOT_MIN)
      .toArray()
      .map(r => '02' + String(r.pubkey)),
  );
}
/** A transaction's consensus encoding, hex; a charge's is a few KB. */
export const MAX_TX_HEX = 64 * 1024;

export {BadRequest, Conflict, NotFound};

type Sql = SqlStorage;

/* ------------------------------------------------------------------------- */
/* Batches                                                                   */
/* ------------------------------------------------------------------------- */

export interface RegistryBatch {
  readonly batch_id: number;
  readonly federation_id: string;
  readonly count: number;
  readonly pin_policy: 'batch' | 'perCard' | 'holder';
  readonly load_sha256: string;
  readonly created_at: number;
}

export function createBatch(
  sql: Sql,
  operatorId: number,
  r: Record<string, unknown>,
  now: number,
): RegistryBatch {
  // The federation's id, hex, as the app decodes it from the invite (OPS-PLAN
  // § 9.4). The first deployment took the whole invite; that is refused now.
  if (!isHex(r.federation_id, 32)) {
    throw new BadRequest('federation_id must be the 32-byte federation id, hex');
  }
  if (!isPositiveInt(r.count)) {
    throw new BadRequest('count must be a positive integer');
  }
  if (!isPinPolicy(r.pin_policy)) {
    throw new BadRequest("pin_policy must be 'batch', 'perCard' or 'holder'");
  }
  if (!isHex(r.load_sha256, 32)) {
    throw new BadRequest('load_sha256 must be 64 lower-case hex characters');
  }
  const row = sql
    .exec(
      `INSERT INTO batches (federation_id, count, pin_policy, load_sha256, created_at, operator_id)
       VALUES (?, ?, ?, ?, ?, ?) RETURNING batch_id`,
      r.federation_id,
      r.count,
      r.pin_policy,
      r.load_sha256,
      now,
      operatorId,
    )
    .one() as {batch_id: number};
  return {
    batch_id: Number(row.batch_id),
    federation_id: r.federation_id,
    count: r.count,
    pin_policy: r.pin_policy,
    load_sha256: r.load_sha256,
    created_at: now,
  };
}

export function listBatches(sql: Sql, operatorId: number): RegistryBatch[] {
  return sql
    .exec(
      `SELECT batch_id, federation_id, count, pin_policy, load_sha256, created_at
       FROM batches WHERE operator_id = ? ORDER BY batch_id`,
      operatorId,
    )
    .toArray()
    .map(r => ({
      batch_id: Number(r.batch_id),
      federation_id: String(r.federation_id),
      count: Number(r.count),
      pin_policy: String(r.pin_policy) as 'batch' | 'perCard' | 'holder',
      load_sha256: String(r.load_sha256),
      created_at: Number(r.created_at),
    }));
}

export function batchOwner(sql: Sql, batchId: number): number | null {
  const row = sql
    .exec('SELECT operator_id FROM batches WHERE batch_id = ?', batchId)
    .toArray()[0] as {operator_id: number} | undefined;
  return row ? Number(row.operator_id) : null;
}

/** The operator a card belongs to, through its batch; null for no such card. */
export function cardOwner(sql: Sql, shortId: string): number | null {
  const row = sql
    .exec(
      'SELECT b.operator_id FROM cards c JOIN batches b ON b.batch_id = c.batch_id WHERE c.short_id = ?',
      shortId,
    )
    .toArray()[0] as {operator_id: number} | undefined;
  return row ? Number(row.operator_id) : null;
}

/* ------------------------------------------------------------------------- */
/* Card rows                                                                 */
/* ------------------------------------------------------------------------- */

export interface CardBody {
  readonly short_id: string;
  readonly batch_id: number;
  readonly installed_at: number;
  readonly load_sha256: string;
  readonly pin_set: boolean;
  readonly pin_policy: 'batch' | 'perCard' | 'holder';
  readonly notes_issued: number;
  /** The slot keys as provisioned, 8 or 32; empty for a row from before O2. */
  readonly slot_pubkeys: readonly string[];
  /**
   * How many slots the card has, 8 or 32: the body's `slot_count`, else the keys' count,
   * else 8 for a row without keys. A 32-slot card may be registered with keys for a prefix
   * of its slots only (at least 8); the rest are keyed later (`addSlotKeys`).
   */
  readonly slot_count: number;
  /**
   * The chip's CPLC id (`managerKeys.ts`), which keys its card-manager set;
   * null on a row from before O5.
   */
  readonly chip: string | null;
}

export interface StoredCard extends CardBody {
  readonly received_at: number;
  /** When the provisioner took the card back to factory (`reset.ts`); its short id takes nothing new after. */
  readonly reset_at: number | null;
  /**
   * The short id the card was finished under when a resume tap re-keyed it
   * (`resume.ts`); this short id takes nothing new after.
   */
  readonly replaced_by: string | null;
}

/**
 * The card body, or why it is not one. Unknown keys are ignored, so a newer
 * app does not break an older server. `slot_pubkeys` is optional for rows an
 * older app queued before it sent them; slot 0's last 4 bytes must be the short id.
 *
 * `slot_count` (8 or 32) is optional for older apps. Without it the keys must
 * be all 8 or all 32, and their count is the slot count. With it, an 8-slot
 * card sends exactly 8 keys and a 32-slot card sends keys for slots 0 to k-1,
 * 8 <= k <= 32: the install tap keys 0-7 and a till keys the rest.
 */
export function parseCard(r: Record<string, unknown>): CardBody {
  if (!isShortId(r.short_id)) {
    throw new BadRequest('short_id must be 8 lower-case hex characters');
  }
  if (!isPositiveInt(r.batch_id)) {
    throw new BadRequest('batch_id must be a positive integer');
  }
  if (!isPositiveInt(r.installed_at)) {
    throw new BadRequest('installed_at must be epoch milliseconds');
  }
  if (!isHex(r.load_sha256, 32)) {
    throw new BadRequest('load_sha256 must be 64 lower-case hex characters');
  }
  if (typeof r.pin_set !== 'boolean') {
    throw new BadRequest('pin_set must be a boolean');
  }
  if (r.pin_policy === 'holder' && (r.pin_set !== false || r.notes_issued !== 0)) {
    throw new BadRequest('holder-PIN cards must be issued empty and unclaimed');
  }
  if (!isPinPolicy(r.pin_policy)) {
    throw new BadRequest("pin_policy must be 'batch', 'perCard' or 'holder'");
  }
  if (!isCount(r.notes_issued)) {
    throw new BadRequest('notes_issued must be a non-negative integer');
  }
  const declared = r.slot_count;
  if (declared !== undefined && !(SLOT_COUNTS as readonly unknown[]).includes(declared)) {
    throw new BadRequest('slot_count must be 8 or 32');
  }
  let slots: string[] = [];
  if (r.slot_pubkeys !== undefined) {
    const keys = r.slot_pubkeys;
    if (!Array.isArray(keys) || !keys.every(k => isHex(k, 32))) {
      throw new BadRequest('slot_pubkeys must be x-only keys, 64 lower-case hex each');
    }
    if (declared === undefined) {
      if (!(SLOT_COUNTS as readonly number[]).includes(keys.length)) {
        throw new BadRequest('slot_pubkeys must be 8 or 32 keys, or name slot_count');
      }
    } else if (
      keys.length < MIN_REGISTERED_KEYS ||
      keys.length > (declared as number) ||
      (declared === 8 && keys.length !== 8)
    ) {
      throw new BadRequest(
        `a ${declared as number}-slot card sends ${declared === 8 ? 'exactly 8' : `8 to ${declared as number}`} slot_pubkeys`,
      );
    }
    if (new Set(keys).size !== keys.length) {
      throw new BadRequest('slot_pubkeys name a key twice');
    }
    if ((keys[0] as string).slice(-8) !== r.short_id) {
      throw new BadRequest('short_id must be the last 4 bytes of slot 0’s key');
    }
    slots = keys as string[];
  }
  if (r.chip !== undefined && !isChip(r.chip)) {
    throw new BadRequest('chip must be the card’s CPLC id, cplc-v1: and 24 lower-case hex characters');
  }
  return {
    short_id: r.short_id,
    batch_id: r.batch_id,
    installed_at: r.installed_at,
    load_sha256: r.load_sha256,
    pin_set: r.pin_set,
    pin_policy: r.pin_policy,
    notes_issued: r.notes_issued,
    slot_pubkeys: slots,
    slot_count: declared !== undefined ? (declared as number) : slots.length > 0 ? slots.length : 8,
    chip: r.chip === undefined ? null : r.chip,
  };
}

export function storedCard(sql: Sql, shortId: string): StoredCard | null {
  const row = sql.exec('SELECT * FROM cards WHERE short_id = ?', shortId).toArray()[0];
  if (!row) {
    return null;
  }
  // The keys as provisioned, kept on the row; `card_slots` holds the current
  // ones, which change when a till renews a spent slot.
  const slots =
    row.slot_pubkeys === null || row.slot_pubkeys === undefined
      ? []
      : (JSON.parse(String(row.slot_pubkeys)) as string[]);
  return {
    short_id: String(row.short_id),
    batch_id: Number(row.batch_id),
    installed_at: Number(row.installed_at),
    load_sha256: String(row.load_sha256),
    pin_set: Number(row.pin_set) === 1,
    pin_policy: String(row.pin_policy) as 'batch' | 'perCard' | 'holder',
    notes_issued: Number(row.notes_issued),
    slot_pubkeys: slots,
    slot_count: Number(row.slot_count),
    chip: row.chip === null || row.chip === undefined ? null : String(row.chip),
    received_at: Number(row.received_at),
    reset_at: row.reset_at === null || row.reset_at === undefined ? null : Number(row.reset_at),
    replaced_by:
      row.replaced_by === null || row.replaced_by === undefined ? null : String(row.replaced_by),
  };
}

export function sameCard(a: CardBody, b: CardBody): boolean {
  return (
    a.chip === b.chip &&
    a.batch_id === b.batch_id &&
    a.installed_at === b.installed_at &&
    a.load_sha256 === b.load_sha256 &&
    (a.pin_policy === 'holder' || a.pin_set === b.pin_set) &&
    a.pin_policy === b.pin_policy &&
    a.notes_issued === b.notes_issued &&
    a.slot_count === b.slot_count &&
    a.slot_pubkeys.length === b.slot_pubkeys.length &&
    a.slot_pubkeys.every((k, i) => k === b.slot_pubkeys[i])
  );
}

/**
 * The idempotent upsert: an identical body answers the stored row, a
 * different one for a stored short id is a Conflict and stores nothing. The
 * batch must be this operator's. `received_at` is ours and never compared;
 * slot keys are compared as provisioned, so a renewal does not make the
 * outbox's re-post a conflict.
 */
export function postCard(
  storage: DurableObjectStorage,
  operatorId: number,
  r: Record<string, unknown>,
  now: number,
  /**
   * Runs in the same transaction, before the row is written: a resumed card
   * closes the row it supersedes here (`resume.ts`), and a throw stores nothing.
   */
  alongside?: (card: CardBody) => void,
): StoredCard {
  const card = parseCard(r);
  const sql = storage.sql;
  const owner = batchOwner(sql, card.batch_id);
  if (owner !== operatorId) {
    throw new NotFound(`no batch ${card.batch_id} for this operator`);
  }
  const batch = sql.exec('SELECT pin_policy FROM batches WHERE batch_id = ?', card.batch_id).one();
  if ((batch.pin_policy === 'holder') !== (card.pin_policy === 'holder')) {
    throw new BadRequest('holder-PIN policy differs from the batch policy');
  }
  return storage.transactionSync(() => {
    alongside?.(card);
    return insertCard(sql, operatorId, card, now);
  });
}

/**
 * The upsert's body, inside the caller's transaction: the stored row for an
 * identical body, a Conflict for a different one, else the new row with its
 * slots and version. A row that names its chip records it against that
 * chip's escrowed manager keys.
 */
export function insertCard(sql: Sql, operatorId: number, card: CardBody, now: number): StoredCard {
  const existing = storedCard(sql, card.short_id);
  if (existing) {
    if (sameCard(existing, card)) {
      return existing;
    }
    throw new Conflict(`card ${card.short_id} is already stored with different contents`);
  }
  if (card.chip !== null) {
    checkChipOwner(sql, card.chip, operatorId);
    // A supported resume closes the previous row in this same transaction.
    // Direct registration must not silently replace an active identity.
    if (sql.exec(
      'SELECT 1 FROM cards WHERE chip = ? AND reset_at IS NULL AND replaced_by IS NULL LIMIT 1', card.chip,
    ).toArray().length) throw new Conflict('this chip already has an active issuance; finish or reset that card first');
  }
  sql.exec(
    `INSERT INTO cards
       (short_id, batch_id, installed_at, load_sha256, pin_set, pin_policy, notes_issued, received_at, slot_pubkeys, chip, slot_count)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    card.short_id,
    card.batch_id,
    card.installed_at,
    card.load_sha256,
    card.pin_set ? 1 : 0,
    card.pin_policy,
    card.notes_issued,
    now,
    card.slot_pubkeys.length > 0 ? JSON.stringify(card.slot_pubkeys) : null,
    card.chip,
    card.slot_count,
  );
  card.slot_pubkeys.forEach((pubkey, slot) => {
    sql.exec(
      'INSERT INTO card_slots (short_id, slot, pubkey) VALUES (?, ?, ?)',
      card.short_id,
      slot,
      pubkey,
    );
  });
  sql.exec(
    'INSERT INTO card_versions (short_id, version) VALUES (?, 0)',
    card.short_id,
  );
  if (card.chip !== null) {
    linkChip(sql, card.chip, card.short_id, operatorId);
  }
  adoptPendingAttestation(sql, operatorId, card.short_id, card.slot_pubkeys[0], now);
  return {...card, received_at: now, reset_at: null, replaced_by: null};
}

export function listCards(
  sql: Sql,
  operatorId: number,
  batchId: number,
): StoredCard[] {
  if (batchOwner(sql, batchId) !== operatorId) {
    throw new NotFound(`no batch ${batchId} for this operator`);
  }
  return sql
    .exec('SELECT short_id FROM cards WHERE batch_id = ? ORDER BY received_at', batchId)
    .toArray()
    .map(r => storedCard(sql, String(r.short_id))!);
}

/* ------------------------------------------------------------------------- */
/* Card state                                                                */
/* ------------------------------------------------------------------------- */

export function versionOf(sql: Sql, shortId: string): number {
  const row = sql
    .exec('SELECT version FROM card_versions WHERE short_id = ?', shortId)
    .toArray()[0] as {version: number} | undefined;
  return row ? Number(row.version) : 0;
}

export function bump(sql: Sql, shortId: string): number {
  const next = versionOf(sql, shortId) + 1;
  sql.exec(
    `INSERT INTO card_versions (short_id, version) VALUES (?, ?)
     ON CONFLICT(short_id) DO UPDATE SET version = excluded.version`,
    shortId,
    next,
  );
  return next;
}

export function requireVersion(sql: Sql, shortId: string, version: unknown): void {
  if (!Number.isSafeInteger(version)) {
    throw new BadRequest('version must be the integer the state answered');
  }
  const current = versionOf(sql, shortId);
  if (version !== current) {
    throw new Conflict(`card ${shortId} is at version ${current}, not ${version}; read it again`);
  }
}

export interface NoteView {
  readonly slot: number;
  readonly amount_msat: number;
  readonly nonce: string;
  readonly signature: string | null;
  readonly blinding_key: string | null;
  readonly status: 'live' | 'pending' | 'spent' | 'dead';
  readonly txid: string | null;
  readonly out_idx: number | null;
  /** The registry's signature over the note (`noteMessage`), DER hex; null until it is signed. */
  readonly reg_sig: string | null;
}

/**
 * The card's own slot count (`cards.slot_count`). A short id with no row
 * answers 8, the count every card before 2.1 has; the caller's own lookup
 * refuses an unknown card.
 */
export function slotCount(sql: Sql, shortId: string): number {
  const row = sql.exec('SELECT slot_count FROM cards WHERE short_id = ?', shortId).toArray()[0];
  return row ? Number(row.slot_count) : 8;
}

/**
 * The slots below `count` with no key on record, ascending: a 32-slot card
 * registered with 8 keys has 8-31 here until a till keys them. Nothing may be
 * loaded into one; a till may key it (`addSlotKeys`).
 */
export function unkeyedSlots(count: number, keyed: Iterable<number>): number[] {
  const have = new Set(keyed);
  return Array.from({length: count}, (_, i) => i).filter(i => !have.has(i));
}

/* ------------------------------------------------------------------------- */
/* Strandings (docs/OFFLINE-PROTOCOL.md § 7)                                 */
/* ------------------------------------------------------------------------- */

/**
 * How long a stranded slot is held before it may be released, from the registry's first sight of
 * it: a phone's kit lasts 7 days and its sales are redeemed for 30 days after (the till's
 * `KitConfig`, `host/sidecar/src/pool.rs`), so a sale the phone could still sync is reported
 * within the grace.
 */
export const STRANDED_GRACE_MS = 37 * 24 * 60 * 60 * 1000;

/**
 * An offline report that counts as the registry having seen its transaction: any but the money
 * gate's refusal (`recordOfflineCharge`), whose conflicts are all `released`. The gate refuses a
 * transaction because a stranding of it was released, so its refusal leaves the transaction's
 * other held slots to their own release rather than holding them for good. A refusal for a change
 * nonce that already carries a note (`change_used`) is not either: the registry never took the
 * transaction, and the inputs the card spent under it come back through a stranding.
 */
const SEEN_REPORT = `IFNULL(json_extract(o.detail, '$.conflicts[0].status'), '') NOT IN ('released', 'change_used')`;

/**
 * Whether the registry has seen the transaction: a charge on record, or an offline report of it
 * for the card (`SEEN_REPORT`). A stranding is held only for a transaction it has not.
 */
export function txKnown(sql: Sql, shortId: string, txid: string): boolean {
  return (
    sql.exec('SELECT 1 FROM card_txs WHERE txid = ?', txid).toArray().length > 0 ||
    sql
      .exec(`SELECT 1 FROM offline_reports o WHERE o.txid = ? AND o.short_id = ? AND ${SEEN_REPORT}`, txid, shortId)
      .toArray().length > 0
  );
}

/**
 * The federation said a note the transaction spent is spent (`recordStranded` marks it spent under
 * the transaction): the transaction landed, so its change is real and is never released.
 */
export function landed(sql: Sql, shortId: string, txid: string): boolean {
  return sql.exec("SELECT 1 FROM notes WHERE short_id = ? AND txid = ? AND status = 'spent'", shortId, txid).toArray().length > 0;
}

/**
 * A stranding row is open (held) while the registry has still not seen its transaction (`txKnown`)
 * and no release is signed for its slot.
 */
const OPEN = `NOT EXISTS (SELECT 1 FROM card_txs t WHERE t.txid = s.txid)
  AND NOT EXISTS (SELECT 1 FROM offline_reports o WHERE o.txid = s.txid AND o.short_id = s.short_id AND ${SEEN_REPORT})
  AND NOT EXISTS (SELECT 1 FROM releases r WHERE r.short_id = s.short_id AND r.slot = s.slot AND r.txid = s.txid)`;

export interface Stranding {
  readonly slot: number;
  readonly kind: 'spent' | 'change';
  readonly txid: string;
  readonly first_seen: number;
}

/** The card's open stranding rows, by slot and txid. */
export function openStrandings(sql: Sql, shortId: string): Stranding[] {
  return sql
    .exec(`SELECT slot, kind, txid, first_seen FROM strandings s WHERE s.short_id = ? AND ${OPEN} ORDER BY slot, txid`, shortId)
    .toArray()
    .map(r => ({
      slot: Number(r.slot),
      kind: String(r.kind) as Stranding['kind'],
      txid: String(r.txid),
      first_seen: Number(r.first_seen),
    }));
}

/**
 * The open `change` rows by slot: a CHANGE slot on the card holds another transaction's change
 * opening, so nothing new may be planned into it, and a late report of that transaction puts its
 * change note under the slot's key.
 */
export function heldChangeSlots(sql: Sql, shortId: string): Map<number, string> {
  return new Map(
    sql
      .exec(`SELECT slot, txid FROM strandings s WHERE s.short_id = ? AND s.kind = 'change' AND ${OPEN}`, shortId)
      .toArray()
      .map(r => [Number(r.slot), String(r.txid)] as const),
  );
}

/** The refusal for change or a load into a held change slot. */
export function heldChange(shortId: string, slot: number, txid: string): Conflict {
  return new Conflict(
    `slot ${slot} of card ${shortId} is held: the card keeps the change of transaction ${txid} there, ` +
      'which the registry never saw (docs/OFFLINE-PROTOCOL.md § 7)',
  );
}

export function registeredAttestation(sql: Sql, shortId: string): string | null {
  const row = sql.exec('SELECT attest_cert FROM cards WHERE short_id = ?', shortId).toArray()[0];
  // The certificate is version, 32-byte slot zero, 33-byte compressed attestation key, signature.
  return typeof row?.attest_cert === 'string' ? row.attest_cert.slice(66, 132) : null;
}

export function cardState(sql: Sql, shortId: string, now: number) {
  const slots = sql
    .exec('SELECT slot, pubkey FROM card_slots WHERE short_id = ? ORDER BY slot', shortId)
    .toArray()
    .map(r => ({slot: Number(r.slot), pubkey: String(r.pubkey)}));
  // Live and pending notes, and the spent or dead ones still on a slot's current
  // key: that key is burned until a till renews the slot, and a till that never
  // saw the card learns it only from here (the sidecar's `overwritable_slots`).
  // A holder's load in flight shows as pending notes without txid or blinding key:
  // a till keeps off those slots but does not try to collect them (`loads.ts`).
  const notes: NoteView[] = sql
    .exec(
      `SELECT slot, amount_msat, nonce, signature, status, out_idx, reg_sig,
         CASE WHEN held THEN NULL ELSE txid END AS txid,
         CASE WHEN held THEN NULL ELSE blinding_key END AS blinding_key
       FROM (SELECT *, status = 'pending' AND txid IN (SELECT txid FROM holder_loads) AS held FROM notes)
       WHERE short_id = ? AND (status IN ('live', 'pending')
         OR nonce IN (SELECT '02' || pubkey FROM card_slots WHERE short_id = ?))
       ORDER BY slot`,
      shortId,
      shortId,
    )
    .toArray()
    .map(r => ({
      slot: Number(r.slot),
      amount_msat: Number(r.amount_msat),
      nonce: String(r.nonce),
      signature: r.signature === null ? null : String(r.signature),
      blinding_key: r.blinding_key === null ? null : String(r.blinding_key),
      status: String(r.status) as NoteView['status'],
      txid: r.txid === null ? null : String(r.txid),
      out_idx: r.out_idx === null ? null : Number(r.out_idx),
      reg_sig: r.reg_sig === null ? null : String(r.reg_sig),
    }));
  const open = sql
    .exec(
      "SELECT txid, till_id, client_ref, body, signed_hex, created_at FROM card_txs WHERE short_id = ? AND status = 'open'",
      shortId,
    )
    .toArray()
    .map(r => ({
      txid: String(r.txid),
      till_id: Number(r.till_id),
      client_ref: String(r.client_ref),
      // Null: the charge never left its till, so it can be recorded rejected.
      signed_hex: r.signed_hex === null ? null : String(r.signed_hex),
      created_at: Number(r.created_at),
      ...(JSON.parse(String(r.body)) as {tx_hex: string | null; inputs: string[]; change: ChangeOut[]}),
    }));
  // Releases (docs/OFFLINE-PROTOCOL.md § 6): a till sends each to the card at its next online
  // tap, where the slot still holds what the refused transaction left (SPENT or CHANGE).
  const releases = sql
    .exec(`SELECT r.slot, r.txid, r.sig FROM releases r WHERE r.short_id = ?
      AND NOT EXISTS (SELECT 1 FROM card_txs t WHERE t.short_id = r.short_id AND t.txid = r.txid
        AND t.status = 'rejected' AND t.signed_hex IS NOT NULL)
      ORDER BY r.slot, r.txid`, shortId)
    .toArray()
    .map(r => ({slot: Number(r.slot), txid: String(r.txid), sig: String(r.sig)}));
  // Strandings (docs/OFFLINE-PROTOCOL.md § 7): slots a till found SPENT or CHANGE for a
  // transaction the registry never saw. A till keeps its plans off them and reports them again
  // once `due`. A spent slot's note is still live here and carries its amount; a change slot's
  // amount is the card's, not the registry's. A change slot of a transaction found landed is never
  // due: no report releases it (`recordStranded`), so a till has nothing to post for it. A spent
  // slot of that transaction stays due after its grace, since the till's next federation check
  // answers `spent: true` and ends its row.
  const stranded = openStrandings(sql, shortId).map(s => {
    const note =
      s.kind === 'spent'
        ? sql
            .exec(
              `SELECT n.amount_msat FROM notes n JOIN card_slots k ON k.short_id = n.short_id AND n.nonce = '02' || k.pubkey
               WHERE n.short_id = ? AND k.slot = ? AND n.status = 'live'`,
              shortId,
              s.slot,
            )
            .toArray()[0]
        : undefined;
    const releaseAfter = s.first_seen + STRANDED_GRACE_MS;
    const heldForGood = s.kind === 'change' && landed(sql, shortId, s.txid);
    return {
      slot: s.slot,
      kind: s.kind,
      txid: s.txid,
      amount_msat: note ? Number(note.amount_msat) : null,
      since: s.first_seen,
      release_after: releaseAfter,
      due: !heldForGood && now >= releaseAfter,
    };
  });
  const count = slotCount(sql, shortId);
  const fed = cardFederation(sql, shortId);
  const row = sql.exec('SELECT pin_policy, pin_set, reset_at, replaced_by FROM cards WHERE short_id = ?',shortId).one();
  return {
    short_id: shortId,
    ...(row.pin_policy === 'holder' && row.reset_at === null && row.replaced_by === null ? {holder_pin_required: !row.pin_set} : {}),
    federation_id: fed?.federation_id,
    attest_key: registeredAttestation(sql, shortId),
    ...(fed?.mint_version ? {mint_version: fed.mint_version} : {}),
    version: versionOf(sql, shortId),
    slot_count: count,
    slots,
    unkeyed_slots: unkeyedSlots(count, slots.map(s => s.slot)),
    notes,
    open_txs: open,
    releases,
    stranded,
  };
}

export interface ChangeOut {
  readonly slot: number;
  readonly amount_msat: number;
  readonly nonce: string;
  readonly blinding_key: string;
  readonly out_idx: number;
}

export function parseIntent(r: Record<string, unknown>, slots: number) {
  if (!isHex(r.txid, 32)) {
    throw new BadRequest('txid must be 32 bytes, hex');
  }
  if (typeof r.client_ref !== 'string' || r.client_ref.length < 1 || r.client_ref.length > 128) {
    throw new BadRequest('client_ref must be 1 to 128 characters');
  }
  if (!Array.isArray(r.inputs) || !r.inputs.every(n => isHex(n, 33))) {
    throw new BadRequest('inputs must be the spent notes’ nonces, 33 bytes hex each');
  }
  // No inputs is a load: notes a till's own wallet issued to the card. The
  // wallet funds and signs it, so there are no unsigned bytes for anyone to
  // resubmit, and tx_hex is optional; a charge must carry them.
  const load = r.inputs.length === 0;
  if (
    !(load && r.tx_hex === undefined) &&
    (typeof r.tx_hex !== 'string' ||
      r.tx_hex.length === 0 ||
      r.tx_hex.length > MAX_TX_HEX ||
      r.tx_hex.length % 2 !== 0 ||
      !/^[0-9a-f]*$/.test(r.tx_hex))
  ) {
    throw new BadRequest('tx_hex must be the unsigned transaction, lower-case hex');
  }
  if (new Set(r.inputs).size !== r.inputs.length) {
    throw new BadRequest('inputs name a note twice');
  }
  if (!Array.isArray(r.change)) {
    throw new BadRequest('change must be a list');
  }
  const change: ChangeOut[] = r.change.map(c => {
    const o = c as Record<string, unknown>;
    if (
      typeof o !== 'object' ||
      o === null ||
      !Number.isSafeInteger(o.slot) ||
      (o.slot as number) < 0 ||
      (o.slot as number) >= slots ||
      !isPositiveInt(o.amount_msat) ||
      !isHex(o.nonce, 33) ||
      !isHex(o.blinding_key, 32) ||
      !isCount(o.out_idx)
    ) {
      throw new BadRequest(`each change output needs slot 0-${slots - 1}, amount_msat, nonce, blinding_key and out_idx`);
    }
    return {
      slot: o.slot as number,
      amount_msat: o.amount_msat,
      nonce: o.nonce,
      blinding_key: o.blinding_key,
      out_idx: o.out_idx,
    };
  });
  if (new Set(change.map(c => c.slot)).size !== change.length) {
    throw new BadRequest('change names a slot twice');
  }
  if (new Set(change.map(c => c.nonce)).size !== change.length) throw new BadRequest('change names a nonce twice');
  if (new Set(change.map(c => c.out_idx)).size !== change.length) throw new BadRequest('change names an output index twice');
  if (load && change.length === 0) {
    throw new BadRequest('a load (no inputs) needs at least one note');
  }
  return {
    txid: r.txid,
    client_ref: r.client_ref,
    body: {tx_hex: (r.tx_hex as string | undefined) ?? null, inputs: r.inputs as string[], change},
  };
}

/**
 * A till's charge, recorded before the card signs. Replaying the same intent
 * answers the current version; a different body under the same txid, a
 * stale version, a second open charge, an input that is not a live note of
 * this card, or change into an occupied, unknown or held slot is refused (a
 * held slot is a stranded CHANGE slot, docs/OFFLINE-PROTOCOL.md § 7).
 *
 * A charge's change keeps below the change slots (`CHANGE_SLOT_MIN`), by slot and by key: it is
 * refused here, before the card signs. A load (no inputs) is told to the registry after the
 * federation issued its notes, so one that names a change slot or its key is recorded all the
 * same, with the log line `ALERT load_in_change_slot`.
 */
export function recordIntent(
  storage: DurableObjectStorage,
  shortId: string,
  tillId: number,
  r: Record<string, unknown>,
  now: number,
): {version: number; replayed: boolean} {
  const sql = storage.sql;
  const intent = parseIntent(r, slotCount(sql, shortId));
  return storage.transactionSync(() => {
    const prior = sql
      .exec('SELECT short_id, client_ref, body FROM card_txs WHERE txid = ?', intent.txid)
      .toArray()[0] as {short_id: string; client_ref: string; body: string} | undefined;
    if (prior) {
      if (
        prior.short_id === shortId &&
        prior.client_ref === intent.client_ref &&
        prior.body === JSON.stringify(intent.body)
      ) {
        return {version: versionOf(sql, shortId), replayed: true};
      }
      throw new Conflict(`transaction ${intent.txid} is already recorded differently`);
    }
    if (sql.exec('SELECT 1 FROM releases WHERE short_id=? AND txid=? LIMIT 1', shortId, intent.txid).toArray().length) {
      throw new Conflict('this transaction already has a card slot release');
    }
    const heldInputs = new Set(openStrandings(sql, shortId).filter(s => s.kind === 'spent').map(s => s.slot));
    requireVersion(sql, shortId, r.version);
    const open = sql
      .exec("SELECT txid FROM card_txs WHERE short_id = ? AND status = 'open'", shortId)
      .toArray();
    if (open.length > 0) {
      throw new Conflict(`card ${shortId} has an open charge ${String(open[0]!.txid)}; resolve it first`);
    }
    for (const nonce of intent.body.inputs) {
      const note = sql
        .exec('SELECT status, slot FROM notes WHERE short_id = ? AND nonce = ?', shortId, nonce)
        .toArray()[0] as {status: string; slot: number} | undefined;
      if (note && heldInputs.has(note.slot)) throw new Conflict('input is held for settlement');
      if (!note || note.status !== 'live') {
        throw new Conflict(`input ${nonce} is not a live note of card ${shortId}`);
      }
    }
    const slots = new Set(
      sql
        .exec('SELECT slot FROM card_slots WHERE short_id = ?', shortId)
        .toArray()
        .map(s => Number(s.slot)),
    );
    const spentSlots = new Set(
      intent.body.inputs.map(n =>
        Number(
          (sql.exec('SELECT slot FROM notes WHERE short_id = ? AND nonce = ?', shortId, n).one() as {slot: number}).slot,
        ),
      ),
    );
    const strandedChange = heldChangeSlots(sql, shortId);
    const changeNonces = changeSlotNonces(sql, shortId);
    const kept = intent.body.change.filter(c => c.slot >= CHANGE_SLOT_MIN || changeNonces.has(c.nonce));
    if (kept.length > 0 && intent.body.inputs.length > 0) {
      throw new Conflict(
        `change in slot ${kept[0]!.slot} of card ${shortId} names a slot or key kept for offline change (slots ${CHANGE_SLOT_MIN} and up); use a lower slot`,
      );
    }
    for (const c of intent.body.change) {
      if (!slots.has(c.slot)) {
        throw new Conflict(`card ${shortId} has no key in slot ${c.slot} yet; key it first (POST /slots/${c.slot}/key)`);
      }
      // A CHANGE slot of a transaction the registry never saw: the card takes no change there.
      const strandedBy = strandedChange.get(c.slot);
      if (strandedBy !== undefined) {
        throw heldChange(shortId, c.slot, strandedBy);
      }
      const held = sql
        .exec(
          "SELECT nonce FROM notes WHERE short_id = ? AND slot = ? AND status IN ('live', 'pending')",
          shortId,
          c.slot,
        )
        .toArray();
      if (held.length > 0 || spentSlots.has(c.slot)) {
        throw new Conflict(`slot ${c.slot} of card ${shortId} already backs a note`);
      }
      // A key carries one note in its life: a spent or dead note's key is
      // renewed (PUT /slots/:n) before the slot takes another.
      const used = sql
        .exec('SELECT status FROM notes WHERE short_id = ? AND nonce = ?', shortId, c.nonce)
        .toArray();
      if (used.length > 0) {
        throw new Conflict(`the key behind change nonce ${c.nonce} already carried a note; renew slot ${c.slot} first`);
      }
    }
    sql.exec(
      `INSERT INTO card_txs (txid, short_id, till_id, client_ref, body, status, outcome, created_at, resolved_at)
       VALUES (?, ?, ?, ?, ?, 'open', NULL, ?, NULL)`,
      intent.txid,
      shortId,
      tillId,
      intent.client_ref,
      JSON.stringify(intent.body),
      now,
    );
    for (const c of intent.body.change) {
      sql.exec(
        `INSERT INTO notes (short_id, nonce, slot, amount_msat, signature, blinding_key, status, txid, out_idx)
         VALUES (?, ?, ?, ?, NULL, ?, 'pending', ?, ?)`,
        shortId,
        c.nonce,
        c.slot,
        c.amount_msat,
        c.blinding_key,
        intent.txid,
        c.out_idx,
      );
    }
    if (kept.length > 0) {
      const where = kept.map(c => c.slot).sort((a, b) => a - b).join(',');
      console.warn(`ALERT load_in_change_slot card=${shortId} till=${tillId} txid=${intent.txid} slots=${where}`);
    }
    return {version: bump(sql, shortId), replayed: false};
  });
}

function slotKey(sql: Sql, shortId: string, slot: number): string | null {
  const key = sql.exec('SELECT pubkey FROM card_slots WHERE short_id = ? AND slot = ?', shortId, slot).toArray()[0]?.pubkey;
  return typeof key === 'string' ? key : null;
}

function rejectedSlotKeys(sql: Sql, shortId: string, body: {inputs: string[]; change: ChangeOut[]}, historical: boolean) {
  const notes = body.inputs.flatMap(nonce => sql.exec('SELECT slot FROM notes WHERE short_id = ? AND nonce = ?', shortId, nonce)
    .toArray().map(row => ({slot: Number(row.slot), nonce})));
  const keys = new Map<number, string>();
  for (const {slot, nonce} of [...notes, ...body.change]) {
    const pubkey = slotKey(sql, shortId, slot);
    if (pubkey && (!historical || nonce === '02' + pubkey)) keys.set(slot, pubkey);
  }
  return [...keys].sort(([a], [b]) => a - b).map(([slot, pubkey]) => ({slot, pubkey}));
}

/**
 * What the federation decided. Accepted: the inputs are spent and each change
 * note becomes live with its unblinded signature. Rejected: the change notes
 * are dead and the inputs are live (an online charge never moved them; an
 * offline one held them pending under its txid, and they are live again).
 * Any till of the operator may record it, so a charge whose till died is
 * finished by the next one to see the card. A repeat of the recorded outcome
 * answers 200, and so does one that sends only some of its change (a till asks
 * again with the notes still waiting for a signature: `repeatMatches`); any
 * other is a 409.
 *
 * `release` names, for a charge newly recorded rejected, every slot the card
 * may have left SPENT (its inputs') or CHANGE (its change's) for it: the
 * caller signs a release for each (`recordReleases`). A load (no inputs) never
 * touched the card's slot states and has none.
 *
 * `sign` names, for an accepted charge, the change notes that passed the federation check and
 * are now live; on a repeat, those of them it sent still unsigned. The caller signs them (`signNotes`).
 */
export function recordOutcome(
  storage: DurableObjectStorage,
  shortId: string,
  r: Record<string, unknown>,
  now: number,
): {
  version: number;
  replayed: boolean;
  release: {txid: string; slots: number[]} | null;
  sign: CheckedNote[];
} {
  if (!isHex(r.txid, 32)) {
    throw new BadRequest('txid must be 32 bytes, hex');
  }
  if (typeof r.accepted !== 'boolean') {
    throw new BadRequest('accepted must be a boolean');
  }
  const observed = r.observed_signed_hex ?? null;
  if (!r.accepted && observed !== null && (
    typeof observed !== 'string' || observed.length === 0 || observed.length > MAX_TX_HEX ||
    observed.length % 2 !== 0 || !/^[0-9a-f]+$/.test(observed)
  )) {
    throw new BadRequest('observed_signed_hex must contain signed transaction bytes');
  }
  const signatures = new Map<string, string>();
  if (r.accepted) {
    if (!Array.isArray(r.change)) {
      throw new BadRequest('an accepted charge needs change: [{nonce, signature}]');
    }
    for (const c of r.change) {
      const o = c as Record<string, unknown>;
      if (typeof o !== 'object' || o === null || !isHex(o.nonce, 33) || !isHex(o.signature, 48)) {
        throw new BadRequest('each change note needs nonce (33 bytes) and signature (48 bytes), hex');
      }
      if (signatures.has(o.nonce)) throw new BadRequest('change names a nonce twice');
      signatures.set(o.nonce, o.signature);
    }
  }
  const outcome: {
    accepted: boolean;
    change: [string, string][];
    release_keys?: {slot: number; pubkey: string}[];
  } = {accepted: r.accepted, change: [...signatures].sort()};
  const sql = storage.sql;
  return storage.transactionSync(() => {
    const tx = sql
      .exec('SELECT short_id, body, status, outcome, signed_hex FROM card_txs WHERE txid = ?', r.txid)
      .toArray()[0] as {short_id: string; body: string; status: string; outcome: string | null; signed_hex: string | null} | undefined;
    if (!tx || tx.short_id !== shortId) {
      throw new NotFound(`no charge ${String(r.txid)} on card ${shortId}`);
    }
    const body = JSON.parse(tx.body) as {inputs: string[]; change: ChangeOut[]};
    if (!r.accepted && tx.signed_hex !== observed) {
      throw new Conflict('read the current charge and reconcile its submitted transaction');
    }
    // A signed charge can reach consensus after the reporting till loses its response.
    // Matching bytes identify it but do not prove a final rejection. This also prevents
    // a replay from completing a partial release written by a previous registry.
    if (!r.accepted && body.inputs.length && tx.signed_hex !== null && tx.status !== 'accepted') {
      throw new Conflict('signed payment awaits independent settlement; keep its inputs and change held');
    }
    if (tx.status !== 'open') {
      if (repeatMatches(tx.outcome, r.accepted as boolean, signatures)) {
        // Only the notes the repeat sent, all of them this charge's change.
        const sign = r.accepted ? unsignedLive(sql, shortId, [...signatures.keys()]) : [];
        const recorded = JSON.parse(tx.outcome!) as {releases_complete?: boolean; release_keys?: {slot: number; pubkey: string}[]};
        let release = null;
        if (!r.accepted && body.inputs.length && !recorded.releases_complete) {
          const keys = recorded.release_keys ?? rejectedSlotKeys(sql, shortId, body, true);
          const slots = keys.filter(k => slotKey(sql, shortId, k.slot) === k.pubkey).map(k => k.slot);
          release = {txid: String(r.txid), slots};
        }
        return {version: versionOf(sql, shortId), replayed: true, release, sign};
      }
      throw new Conflict(`charge ${String(r.txid)} is already resolved differently`);
    }
    let release: {txid: string; slots: number[]} | null = null;
    let sign: CheckedNote[] = [];
    if (r.accepted) {
      if (
        signatures.size !== body.change.length ||
        !body.change.every(c => signatures.has(c.nonce))
      ) {
        throw new BadRequest('an accepted charge needs a signature for every change note, and no others');
      }
      // Every live note in ops carries a signature the federation made (O4): a till's change
      // and loads are checked as a holder's load is.
      checkNotes(
        sql,
        shortId,
        body.change.map(c => ({nonce: c.nonce, amount_msat: c.amount_msat, signature: signatures.get(c.nonce)!})),
      );
      // Checked: the caller signs these once this transaction has made them live (`signNotes`).
      sign = body.change.map(c => ({slot: c.slot, nonce: c.nonce, amount_msat: c.amount_msat, signature: signatures.get(c.nonce)!}));
      for (const nonce of body.inputs) {
        sql.exec(
          "UPDATE notes SET status = 'spent' WHERE short_id = ? AND nonce = ?",
          shortId,
          nonce,
        );
      }
      for (const c of body.change) {
        sql.exec(
          "UPDATE notes SET status = 'live', signature = ? WHERE short_id = ? AND nonce = ?",
          signatures.get(c.nonce)!,
          shortId,
          c.nonce,
        );
      }
    } else {
      for (const c of body.change) {
        sql.exec(
          "UPDATE notes SET status = 'dead' WHERE short_id = ? AND nonce = ?",
          shortId,
          c.nonce,
        );
      }
      // An offline charge's inputs were pending under it (`recordOfflineCharge`).
      for (const nonce of body.inputs) {
        sql.exec(
          "UPDATE notes SET status = 'live' WHERE short_id = ? AND nonce = ? AND status = 'pending' AND txid = ?",
          shortId,
          nonce,
          r.txid,
        );
      }
      if (body.inputs.length > 0) {
        const keys = rejectedSlotKeys(sql, shortId, body, false);
        outcome.release_keys = keys;
        release = {txid: String(r.txid), slots: keys.map(k => k.slot)};
      }
    }
    sql.exec(
      'UPDATE card_txs SET status = ?, outcome = ?, resolved_at = ? WHERE txid = ?',
      r.accepted ? 'accepted' : 'rejected',
      JSON.stringify(outcome),
      now,
      r.txid,
    );
    return {version: bump(sql, shortId), replayed: false, release, sign};
  });
}

/** Older till clients ask for a rejection receipt before dropping a local signed claim.
 * Prior registry acknowledgments do not establish a final rejection at the federation.
 */
export function rejectionStatus(shortId: string, txid: unknown) {
  if (!isHex(txid, 32)) throw new BadRequest('txid must be 32 bytes, hex');
  return {short_id: shortId, txid, observed_signed_hex: null};
}

/**
 * Whether a repeat matches the outcome recorded (`recorded`, as `recordOutcome` and
 * `recordLoadOutcome` store it): the same `accepted`, and every sent `{nonce, signature}` among the
 * recorded ones. Fewer is a match: a till repeats with only the notes still waiting for the
 * registry's signature, which leaves out its spent ones and any already signed (an offline
 * charge's inputs carry its txid too, so "every note with the txid" is never the recorded set).
 * A note or a signature not recorded is no match.
 */
export function repeatMatches(recorded: string | null, accepted: boolean, sent: ReadonlyMap<string, string>): boolean {
  if (recorded === null) {
    return false;
  }
  const r = JSON.parse(recorded) as {accepted: boolean; change?: [string, string][]; notes?: [string, string][]};
  if (r.accepted !== accepted) {
    return false;
  }
  const pairs = new Map(r.change ?? r.notes ?? []);
  return [...sent].every(([nonce, signature]) => pairs.get(nonce) === signature);
}

/**
 * Of `nonces`, the card's live notes that still have no registry signature (a signing that failed,
 * or a key that was unset), checked again against the federation's keys, for a repeated outcome to
 * sign. Nothing when the check fails: the repeat answers as before and signs nothing.
 */
export function unsignedLive(sql: Sql, shortId: string, nonces: readonly string[]): CheckedNote[] {
  const wanted = new Set(nonces);
  const rows = sql
    .exec(
      `SELECT slot, nonce, amount_msat, signature FROM notes
       WHERE short_id = ? AND status = 'live' AND reg_sig IS NULL AND signature IS NOT NULL`,
      shortId,
    )
    .toArray()
    .map(r => ({slot: Number(r.slot), nonce: String(r.nonce), amount_msat: Number(r.amount_msat), signature: String(r.signature)}))
    .filter(n => wanted.has(n.nonce));
  try {
    checkNotes(sql, shortId, rows);
  } catch {
    return [];
  }
  return rows;
}

/**
 * The signed bytes of an open charge, posted after the card signs and before
 * the till sends them. A till sends only after this succeeds; a charge
 * resolved meanwhile (another till recorded it rejected) is a 409, and the
 * till must not send. Repeating the same bytes answers 200 while the charge is
 * open or accepted; a rejected charge is a 409 whatever bytes are posted.
 */
export function recordSubmitted(
  storage: DurableObjectStorage,
  shortId: string,
  r: Record<string, unknown>,
): {version: number; replayed: boolean} {
  if (!isHex(r.txid, 32)) {
    throw new BadRequest('txid must be 32 bytes, hex');
  }
  if (
    typeof r.tx_hex !== 'string' ||
    r.tx_hex.length === 0 ||
    r.tx_hex.length > MAX_TX_HEX ||
    r.tx_hex.length % 2 !== 0 ||
    !/^[0-9a-f]*$/.test(r.tx_hex)
  ) {
    throw new BadRequest('tx_hex must be the signed transaction, lower-case hex');
  }
  const sql = storage.sql;
  return storage.transactionSync(() => {
    const tx = sql
      .exec('SELECT short_id, status, signed_hex FROM card_txs WHERE txid = ?', r.txid)
      .toArray()[0] as {short_id: string; status: string; signed_hex: string | null} | undefined;
    if (!tx || tx.short_id !== shortId) {
      throw new NotFound(`no charge ${String(r.txid)} on card ${shortId}`);
    }
    // A rejected charge is not accepted for sending, whatever bytes are posted: its notes may
    // already pay another charge, and its slots are released.
    if (tx.status === 'rejected') {
      throw new Conflict(`charge ${String(r.txid)} is recorded rejected; do not send it`);
    }
    if (tx.signed_hex !== null) {
      if (tx.signed_hex === r.tx_hex) {
        return {version: versionOf(sql, shortId), replayed: true};
      }
      throw new Conflict(`charge ${String(r.txid)} already has other signed bytes`);
    }
    if (tx.status !== 'open') {
      throw new Conflict(`charge ${String(r.txid)} is already resolved; do not send it`);
    }
    sql.exec('UPDATE card_txs SET signed_hex = ? WHERE txid = ?', r.tx_hex, r.txid);
    return {version: bump(sql, shortId), replayed: false};
  });
}

/* ------------------------------------------------------------------------- */
/* Federation names                                                          */
/* ------------------------------------------------------------------------- */

/**
 * What a till read from the federation's config, kept per operator: its name, and the mint's
 * key per note tier (`tbs_pks`, see `mint.ts`). Either may be absent, not both: a federation
 * without a name still has keys.
 */
export function putFederationName(
  sql: Sql,
  operatorId: number,
  r: Record<string, unknown>,
  now: number,
  version: import('./tbs').MintVersion = 'v1',
): void {
  if (!isHex(r.federation_id, 32)) {
    throw new BadRequest('federation_id must be the decoded federation id, 32 bytes hex');
  }
  if (r.name === undefined && r.tbs_pks === undefined) {
    throw new BadRequest('expected a name, the mint keys (tbs_pks), or both');
  }
  if (r.name !== undefined) {
    const name = typeof r.name === 'string' ? r.name.trim() : '';
    if (name === '' || name.length > 128) {
      throw new BadRequest('name must be 1 to 128 characters');
    }
    sql.exec(
      `INSERT INTO federations (operator_id, federation_id, name, updated_at) VALUES (?, ?, ?, ?)
       ON CONFLICT (operator_id, federation_id) DO UPDATE SET name = excluded.name, updated_at = excluded.updated_at`,
      operatorId,
      r.federation_id,
      name,
      now,
    );
  }
  if (r.tbs_pks !== undefined) {
    putMintKeys(sql, operatorId, r.federation_id, r.tbs_pks, now, version, false);
  }
}

export function listFederationNames(
  sql: Sql,
  operatorId: number,
): {federation_id: string; name: string; updated_at: number}[] {
  return sql
    .exec(
      'SELECT federation_id, name, updated_at FROM federations WHERE operator_id = ? ORDER BY federation_id',
      operatorId,
    )
    .toArray()
    .map(r => ({
      federation_id: String(r.federation_id),
      name: String(r.name),
      updated_at: Number(r.updated_at),
    }));
}

/**
 * A slot's new key after the till renewed it (GEN_KEY with P2 = 01): only from
 * the key on record, and only for a slot that backs no live or pending note but
 * notes under the new key itself (`notesFitKey`).
 */
export function renewSlot(
  storage: DurableObjectStorage,
  shortId: string,
  slot: number,
  r: Record<string, unknown>,
  mayWrite: boolean,
): {version: number} {
  const slots = slotCount(storage.sql, shortId);
  if (!Number.isSafeInteger(slot) || slot < 0 || slot >= slots) {
    throw new BadRequest(`slot must be 0 to ${slots - 1}`);
  }
  // Slot 0's key names the card: its short id is the key's last 4 bytes, so
  // a renewed slot 0 would leave every till unable to find the card.
  if (slot === 0) {
    throw new Conflict('slot 0’s key is the card’s short id and is never renewed');
  }
  if (!isHex(r.old_pubkey, 32) || !isHex(r.pubkey, 32)) {
    throw new BadRequest('old_pubkey and pubkey must be x-only keys, 64 lower-case hex');
  }
  const newKey = r.pubkey;
  const sql = storage.sql;
  return storage.transactionSync(() => {
    const row = sql
      .exec('SELECT pubkey FROM card_slots WHERE short_id = ? AND slot = ?', shortId, slot)
      .toArray()[0] as {pubkey: string} | undefined;
    if (!row) {
      throw new NotFound(`card ${shortId} has no key in slot ${slot} on record; a first key is POST /slots/${slot}/key`);
    }
    if (row.pubkey === newKey) return {version: versionOf(sql, shortId)};
    if (!mayWrite) throw new Forbidden('this till has no slot-key writer grant');
    requireVersion(sql, shortId, r.version);
    if (row.pubkey !== r.old_pubkey) {
      throw new Conflict(`slot ${slot} of card ${shortId} does not hold that key`);
    }
    if (sql.exec('SELECT 1 FROM card_slots WHERE short_id = ? AND pubkey = ? AND slot != ?', shortId, newKey, slot).toArray().length) {
      throw new Conflict('that key is already on another slot of this card');
    }
    if (sql.exec('SELECT 1 FROM notes WHERE short_id = ? AND nonce = ?', shortId, '02' + newKey).toArray().length &&
        !notesFitKey(sql, shortId, slot, newKey)) throw new Conflict('the proposed slot key already has note history');
    const held = sql
      .exec(
        "SELECT nonce FROM notes WHERE short_id = ? AND slot = ? AND status IN ('live', 'pending')",
        shortId,
        slot,
      )
      .toArray();
    if (held.length > 0 && !notesFitKey(sql, shortId, slot, newKey)) {
      throw new Conflict(`slot ${slot} of card ${shortId} still backs a note`);
    }
    sql.exec(
      'UPDATE card_slots SET pubkey = ? WHERE short_id = ? AND slot = ?',
      newKey,
      shortId,
      slot,
    );
    // A new key: whatever the slot held for an old transaction is gone with the old one.
    sql.exec('DELETE FROM releases WHERE short_id = ? AND slot = ?', shortId, slot);
    sql.exec('DELETE FROM strandings WHERE short_id = ? AND slot = ?', shortId, slot);
    return {version: bump(sql, shortId)};
  });
}

/**
 * Whether `pubkey` may become `slot`'s key although the slot holds notes, or notes were recorded
 * under that key: the card made the key and a till put change under it before the registry heard
 * of it (a key another till made, a post of it that failed, a renewal still queued). It may when
 * every note ever recorded under the key is live or pending on that slot, and every live or pending
 * note on that slot is under the key. The note is then signed under it like any other (`signNotes`).
 */
function notesFitKey(sql: Sql, shortId: string, slot: number, pubkey: string): boolean {
  const nonce = '02' + pubkey;
  const under = sql.exec('SELECT slot, status FROM notes WHERE short_id = ? AND nonce = ?', shortId, nonce).toArray();
  if (under.some(n => Number(n.slot) !== slot || (n.status !== 'live' && n.status !== 'pending'))) return false;
  return sql
    .exec("SELECT nonce FROM notes WHERE short_id = ? AND slot = ? AND status IN ('live', 'pending')", shortId, slot)
    .toArray()
    .every(n => String(n.nonce) === nonce);
}

/** Most keys one `addSlotKeys` call takes: every slot of the largest card. */
const MAX_KEYS_PER_CALL = 32;

/**
 * The body of the slot-keying routes, as `{slot, pubkey}` pairs. The single
 * form (`POST /slots/:n/key`) is `{pubkey}` with the slot from the path; the
 * batch form (`POST /slot-keys`) is `{keys: [{slot, pubkey}, ...]}`.
 */
export function parseSlotKeys(r: Record<string, unknown>, pathSlot?: number): {slot: number; pubkey: string}[] {
  const raw: unknown[] =
    pathSlot !== undefined
      ? [{slot: pathSlot, pubkey: r.pubkey}]
      : Array.isArray(r.keys)
        ? r.keys
        : [];
  if (raw.length === 0 || raw.length > MAX_KEYS_PER_CALL) {
    throw new BadRequest(
      pathSlot !== undefined ? 'expected {pubkey}' : `keys must list 1 to ${MAX_KEYS_PER_CALL} {slot, pubkey}`,
    );
  }
  const keys = raw.map(k => {
    const o = k as Record<string, unknown>;
    if (typeof o !== 'object' || o === null || !Number.isSafeInteger(o.slot) || !isHex(o.pubkey, 32)) {
      throw new BadRequest('each key needs slot and pubkey, an x-only key, 64 lower-case hex');
    }
    return {slot: o.slot as number, pubkey: o.pubkey};
  });
  if (new Set(keys.map(k => k.slot)).size !== keys.length) {
    throw new BadRequest('keys name a slot twice');
  }
  if (new Set(keys.map(k => k.pubkey)).size !== keys.length) {
    throw new BadRequest('keys name a pubkey twice');
  }
  return keys;
}

/**
 * Keys for slots that never had one: a 32-slot card registered with keys for
 * slots 0-7 only gets the rest from a till, which generates them at a tap
 * (GEN_KEY, P2 = 00). All or nothing, in one transaction.
 *
 * - A slot must be below the card's slot count (400).
 * - A slot that already holds the same key is a replay and changes nothing; one
 *   holding another key is 409: replacing a key is a renewal (`renewSlot`).
 * - A key already on another slot of the card is 409, and so is one a note was
 *   ever recorded under, unless those notes are the slot's own (`notesFitKey`).
 * - Slot 0's key must end in the short id (409), though registration always keys it.
 *
 * No `version` is asked: filling an empty slot cannot clash with a charge,
 * which only uses keyed slots. The version is bumped when anything was added,
 * and the answer carries it, so the till charges against it next.
 */
export function addSlotKeys(
  storage: DurableObjectStorage,
  shortId: string,
  keys: readonly {slot: number; pubkey: string}[],
  mayWrite: boolean,
): {version: number; added: number[]; replayed: boolean; unkeyed_slots: number[]} {
  const sql = storage.sql;
  const count = slotCount(sql, shortId);
  for (const k of keys) {
    if (k.slot < 0 || k.slot >= count) {
      throw new BadRequest(`slot must be 0 to ${count - 1}`);
    }
  }
  return storage.transactionSync(() => {
    const current = new Map(
      sql
        .exec('SELECT slot, pubkey FROM card_slots WHERE short_id = ?', shortId)
        .toArray()
        .map(r => [Number(r.slot), String(r.pubkey)] as const),
    );
    const onCard = new Set(current.values());
    const added: {slot: number; pubkey: string}[] = [];
    for (const k of keys) {
      const have = current.get(k.slot);
      if (have !== undefined) {
        if (have !== k.pubkey) {
          throw new Conflict(`slot ${k.slot} of card ${shortId} already has a key; a new one is a renewal (PUT /slots/${k.slot})`);
        }
        continue;
      }
      if (!mayWrite) throw new Forbidden('this till has no slot-key writer grant');
      if (onCard.has(k.pubkey)) {
        throw new Conflict(`that key is already on another slot of card ${shortId}`);
      }
      if (
        sql.exec('SELECT 1 FROM notes WHERE short_id = ? AND nonce = ?', shortId, '02' + k.pubkey).toArray().length > 0 &&
        !notesFitKey(sql, shortId, k.slot, k.pubkey)
      ) {
        throw new Conflict(`a note was already recorded under the key for slot ${k.slot}`);
      }
      if (k.slot === 0 && k.pubkey.slice(-8) !== shortId) {
        throw new Conflict('slot 0’s key must end in the card’s short id');
      }
      added.push(k);
    }
    for (const k of added) {
      sql.exec('INSERT INTO card_slots (short_id, slot, pubkey) VALUES (?, ?, ?)', shortId, k.slot, k.pubkey);
      sql.exec('DELETE FROM releases WHERE short_id = ? AND slot = ?', shortId, k.slot);
      sql.exec('DELETE FROM strandings WHERE short_id = ? AND slot = ?', shortId, k.slot);
    }
    const version = added.length > 0 ? bump(sql, shortId) : versionOf(sql, shortId);
    const keyed = sql
      .exec('SELECT slot FROM card_slots WHERE short_id = ?', shortId)
      .toArray()
      .map(r => Number(r.slot));
    return {
      version,
      added: added.map(k => k.slot).sort((a, b) => a - b),
      replayed: added.length === 0,
      unkeyed_slots: unkeyedSlots(count, keyed),
    };
  });
}
