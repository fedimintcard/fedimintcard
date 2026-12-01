/**
 * Offline card payments, the registry's half (docs/OFFLINE-PROTOCOL.md § 2-3, 6-7).
 *
 * What lives here: the certificate that vouches for a card's attestation key
 * (signed with `CERT_SIGNING_KEY`), the route a till uses to report a charge
 * the card signed with no connection, the report log an operator reads, the
 * releases (§ 6), and the slots a till found stranded by a sale the registry
 * never saw, held and then released (§ 7).
 *
 * The registry cannot stop an offline double spend; the federation's spent set
 * does. What it does is decide, once the till is back online, whether the
 * card's inputs were still live. If so the charge enters the normal
 * intent/submitted/outcome flow already open and signed; if not it is refused
 * with the conflicting notes and kept as a report.
 */
import {
  bump,
  cardOwner,
  landed,
  MAX_TX_HEX,
  openStrandings,
  parseIntent,
  slotCount,
  STRANDED_GRACE_MS,
  txKnown,
  versionOf,
  type ChangeOut,
} from './cards';
import {
  BadRequest,
  Conflict,
  fromHex,
  isHex,
  isPositiveInt,
  NotFound,
  ServiceUnavailable,
  toHex,
} from './http';
import {cardFederation} from './mint';
import {guardianNoteStates} from './settlement';
import {keyUsed} from './loads';
import {sha256} from '@noble/hashes/sha2.js';

type Sql = SqlStorage;

const P256 = {name: 'ECDSA', namedCurve: 'P-256'} as const;
/** Domain separator of the certificate signature (OFFLINE-PROTOCOL § 2), 18 ASCII bytes. */
const CERT_DOMAIN = new TextEncoder().encode('fedimintcard/cert1');
const REPORTS_LIMIT = 200;

/* ------------------------------------------------------------------------- */
/* Certificate                                                               */
/* ------------------------------------------------------------------------- */

async function certKey(secret: string | undefined): Promise<CryptoKey> {
  if (!secret) {
    throw new ServiceUnavailable('CERT_SIGNING_KEY is not set; the registry cannot issue certificates');
  }
  try {
    // Extractable so the public point can be derived from the same import.
    return await crypto.subtle.importKey('pkcs8', fromBase64(secret), P256, true, ['sign']);
  } catch {
    throw new ServiceUnavailable('CERT_SIGNING_KEY is not a P-256 private key, PKCS#8 DER, base64');
  }
}

function fromBase64(text: string): Uint8Array {
  const bin = atob(text.trim());
  return Uint8Array.from(bin, c => c.charCodeAt(0));
}

function fromBase64Url(text: string): Uint8Array {
  return fromBase64(text.replace(/-/g, '+').replace(/_/g, '/'));
}

/** The certificate key's public point, 65 bytes uncompressed, hex (`GET /registry/cert-key`). */
export async function certPublicKey(secret: string | undefined): Promise<string> {
  const jwk = (await crypto.subtle.exportKey('jwk', await certKey(secret))) as JsonWebKey;
  return toHex(new Uint8Array([4, ...fromBase64Url(jwk.x!), ...fromBase64Url(jwk.y!)]));
}

/** A valid uncompressed P-256 point, hex; WebCrypto rejects an off-curve one. */
async function parseAttestKey(value: unknown): Promise<Uint8Array> {
  if (!isHex(value, 65) || !value.startsWith('04')) {
    throw new BadRequest('attest_pub must be an uncompressed P-256 point, 65 bytes hex starting 04');
  }
  const raw = fromHex(value);
  try {
    await crypto.subtle.importKey('raw', raw, P256, true, ['verify']);
  } catch {
    throw new BadRequest('attest_pub is not a point on P-256');
  }
  return raw;
}

/** `01 ‖ slot 0 x-only ‖ compressed attestation key ‖ r‖s` (130 bytes, hex). */
async function buildCert(secret: string | undefined, slot0: string, attest: Uint8Array): Promise<string> {
  const key = await certKey(secret);
  const compressed = new Uint8Array(33);
  compressed[0] = attest[64]! % 2 === 0 ? 2 : 3;
  compressed.set(attest.subarray(1, 33), 1);
  const x = fromHex(slot0);
  const message = new Uint8Array([...CERT_DOMAIN, ...x, ...compressed]);
  // WebCrypto's ECDSA output is already raw r ‖ s.
  const sig = new Uint8Array(await crypto.subtle.sign({name: 'ECDSA', hash: 'SHA-256'}, key, message));
  return toHex(new Uint8Array([1, ...x, ...compressed, ...sig]));
}

/**
 * Stores a card's attestation key and answers its certificate. The same key
 * again answers the stored certificate (ECDSA signatures are randomized, so
 * re-signing would give different bytes). A registered card keeps its original identity.
 */
export async function recordAttestation(
  storage: DurableObjectStorage,
  secret: string | undefined,
  operatorId: number,
  shortId: string,
  r: Record<string, unknown>,
  authorize: () => void,
): Promise<{cert: string}> {
  const sql = storage.sql;
  const attest = await parseAttestKey(r.attest_pub);
  authorize();
  const attestHex = toHex(attest);
  const named = r.slot0 === undefined ? null : r.slot0;
  if (named !== null && (!isHex(named, 32) || named !== named.toLowerCase())) {
    throw new BadRequest('slot0 must be slot 0\u2019s x-only key, 32 bytes lower-case hex');
  }
  const exists = sql.exec('SELECT 1 FROM cards WHERE short_id = ?', shortId).toArray().length > 0;
  if (!exists) {
    // The install tap asks before the app registers the card: certify the key the card
    // names, held until the card is stored with that slot 0 (`adoptPendingAttestation`).
    if (named === null) throw new NotFound(`no card ${shortId}`);
    return await recordPendingAttestation(storage, secret, operatorId, shortId, named, attest, attestHex, Date.now(), authorize);
  }
  const read = () => {
    authorize();
    if (cardOwner(sql, shortId) !== operatorId) throw new NotFound(`no card ${shortId}`);
    const lifecycle = sql.exec('SELECT reset_at, replaced_by FROM cards WHERE short_id = ?', shortId).one();
    if (lifecycle.reset_at !== null || lifecycle.replaced_by !== null) throw new Conflict('this card is closed');
    const slot0 = sql.exec('SELECT pubkey FROM card_slots WHERE short_id = ? AND slot = 0', shortId).toArray()[0];
    if (!slot0) throw new Conflict(`card ${shortId} has no slot 0 key on record`);
    if (named !== null && String(slot0.pubkey) !== named) {
      throw new Conflict(`card ${shortId}'s slot 0 on record is not the key named`);
    }
    const row = sql.exec('SELECT attest_pub, attest_cert FROM cards WHERE short_id = ?', shortId).one();
    return {slot0: String(slot0.pubkey), pub: row.attest_pub as string | null, cert: row.attest_cert as string | null};
  };
  const check = (cur: ReturnType<typeof read>): string | null => {
    if (cur.pub === attestHex && cur.cert) return cur.cert;
    if (cur.pub !== null && cur.pub !== attestHex) {
      throw new Conflict('a registered card keeps its original certified identity');
    }
    return null;
  };
  const first = read();
  const stored = check(first);
  if (stored) return {cert: stored};
  const cert = await buildCert(secret, first.slot0, attest);
  // Signing awaited: decide again on the rows as they are now.
  return storage.transactionSync(() => {
    const cur = read();
    if (cur.slot0 !== first.slot0) throw new Conflict('the registered slot key changed during signing');
    const again = check(cur);
    if (again) return {cert: again};
    sql.exec('UPDATE cards SET attest_pub = ?, attest_cert = ? WHERE short_id = ?', attestHex, cert, shortId);
    return {cert};
  });
}

/** Pending certificates older than this are dropped: an install tap that never registered its card. */
const PENDING_TTL_MS = 7 * 24 * 60 * 60 * 1000;

async function recordPendingAttestation(
  storage: DurableObjectStorage,
  secret: string | undefined,
  operatorId: number,
  shortId: string,
  slot0: string,
  attest: Uint8Array,
  attestHex: string,
  now: number,
  authorize: () => void,
): Promise<{cert: string}> {
  const sql = storage.sql;
  if (slot0.slice(-8) !== shortId) {
    throw new BadRequest(`slot0 is not card ${shortId}'s key (a short id is its last 8 hex digits)`);
  }
  const held = () => {
    authorize();
    if (sql.exec('SELECT 1 FROM cards WHERE short_id = ?', shortId).toArray().length) throw new Conflict('this card was registered while certifying it; retry');
    sql.exec('DELETE FROM pending_attestations WHERE created_at < ?', now - PENDING_TTL_MS);
    const row = sql.exec('SELECT * FROM pending_attestations WHERE short_id = ?', shortId).toArray()[0];
    if (!row) return null;
    if (Number(row.operator_id) !== operatorId) throw new Conflict(`card ${shortId} is being set up by another operator`);
    if (row.slot0 !== slot0 || row.attest_pub !== attestHex) throw new Conflict('this card has a different pending identity');
    return String(row.attest_cert);
  };
  const first = held();
  if (first) return {cert: first};
  const cert = await buildCert(secret, slot0, attest);
  return storage.transactionSync(() => {
    const again = held();
    if (again) return {cert: again};
    sql.exec(
      `INSERT INTO pending_attestations (short_id, operator_id, slot0, attest_pub, attest_cert, created_at)
       VALUES (?, ?, ?, ?, ?, ?)`,
      shortId, operatorId, slot0, attestHex, cert, now,
    );
    return {cert};
  });
}

/**
 * Inside `insertCard`'s transaction: a certificate the install tap asked for moves onto the new
 * card row only for the matching operator and key. Other live reservations block issuance.
 */
export function adoptPendingAttestation(sql: SqlStorage, operatorId: number, shortId: string, slot0: string | undefined, now: number): void {
  const row = sql.exec('SELECT * FROM pending_attestations WHERE short_id = ?', shortId).toArray()[0];
  if (!row) return;
  if (Number(row.created_at) >= now - PENDING_TTL_MS) {
    if (Number(row.operator_id) !== operatorId || !slot0 || row.slot0 !== slot0) {
      throw new Conflict('this card already has a different pending identity');
    }
    sql.exec('UPDATE cards SET attest_pub = ?, attest_cert = ? WHERE short_id = ?', row.attest_pub, row.attest_cert, shortId);
  }
  sql.exec('DELETE FROM pending_attestations WHERE short_id = ?', shortId);
}

/* ------------------------------------------------------------------------- */
/* Offline charges                                                           */
/* ------------------------------------------------------------------------- */

export interface Conflicts {
  readonly nonce: string;
  readonly status: string;
  readonly txid: string | null;
}

type RefusedRelease = {original: number; txid: string; slots: number[]; receipt: string; keys: string | null};

function fingerprint(value: unknown): string {
  return toHex(sha256(new TextEncoder().encode(JSON.stringify(value))));
}

/** Bind signing to the card and change keys registered when the refusal became final. */
function releaseKeyFingerprint(sql: Sql, shortId: string, slots: number[]): string | null {
  const keys = slotKeys(sql, shortId);
  const expected = [0, ...slots].map(slot => keys.get(slot));
  return expected.every(key => typeof key === 'string') ? fingerprint(expected) : null;
}

// An old identity is eligible only if the backup recorded it as active. Its
// token is disabled. An explicit revocation also cancels this recovery authority.
function replacementOwner(sql: Sql, original: number, replacement: number): number | null {
  const row = sql.exec(
    `SELECT old.operator_id FROM tills old JOIN tills fresh ON fresh.operator_id=old.operator_id
     WHERE old.till_id=? AND old.revoked_at IS NOT NULL AND old.token_hash='disabled:restored:' || old.till_id
       AND fresh.till_id=? AND fresh.revoked_at IS NULL`, original, replacement,
  ).toArray()[0];
  return row ? Number(row.operator_id) : null;
}

/** An operator may assign one saved receipt to its replacement till after restoring the registry. */
export function approveReportRecovery(storage: DurableObjectStorage, operatorId: number, body: Record<string, unknown> | null): void {
  if (!body || !isHex(body.short_id, 4) || !isHex(body.txid, 32) ||
      !isPositiveInt(body.original_till) || !isPositiveInt(body.replacement_till)) {
    throw new BadRequest('expected short_id, txid, original_till and replacement_till');
  }
  const {short_id, txid, original_till, replacement_till} = body;
  storage.transactionSync(() => {
    const sql = storage.sql;
    if (replacementOwner(sql, original_till, replacement_till) !== operatorId) throw new NotFound('no recoverable report');
    const update = sql.exec(
      `UPDATE offline_reports SET detail=json_set(detail,'$.resume_till',?,'$.resume_approved_at',?)
       WHERE short_id=? AND txid=? AND till_id=? AND json_type(detail,'$.receipt')='text'`,
      replacement_till, Date.now(), short_id, txid, original_till,
    );
    if (update.rowsWritten !== 1) throw new NotFound('no recoverable report');
  });
}

export type OfflineResult =
  | {recorded: true; version: number; replayed: boolean}
  | {recorded: false; conflicts: Conflicts[]; release: RefusedRelease | null};

/**
 * An offline charge reported after the fact. Unlike `recordIntent` it takes no
 * card version and ignores another till's open charge: the card already signed,
 * so the only question is whether every input is still live. The slot checks of
 * `recordIntent` are not repeated either (the card chose its change slots
 * offline); only a change nonce that already carried a note is refused, because
 * it would overwrite a note row.
 *
 * Retries must match the original reporting till and signed contents. A refused
 * payment keeps its original signing context until its change releases are durable.
 *
 * A transaction the registry released a stranded slot for (§ 7) is refused as
 * a double spend whose conflicts name every input `released`, whatever the
 * notes' state: it will never be accepted.
 */
export function recordOfflineCharge(
  storage: DurableObjectStorage,
  shortId: string,
  tillId: number,
  r: Record<string, unknown>,
  now: number,
): OfflineResult {
  const sql = storage.sql;
  const intent = parseIntent(r, slotCount(sql, shortId));
  if (intent.body.inputs.length === 0 || intent.body.tx_hex === null) {
    throw new BadRequest('an offline charge spends at least one note and carries its unsigned tx_hex');
  }
  const signed = r.signed_hex;
  if (
    typeof signed !== 'string' ||
    signed.length === 0 ||
    signed.length > MAX_TX_HEX ||
    signed.length % 2 !== 0 ||
    !/^[0-9a-f]*$/.test(signed)
  ) {
    throw new BadRequest('signed_hex must be the signed transaction, lower-case hex');
  }
  if (!isPositiveInt(r.signed_at)) {
    throw new BadRequest('signed_at must be the card’s signing time, a positive integer in ms');
  }
  const changeSlots = intent.body.change.map(c => c.slot).sort((a, b) => a - b);
  return storage.transactionSync((): OfflineResult => {
    const prior = sql.exec('SELECT short_id, till_id, client_ref, body, signed_hex FROM card_txs WHERE txid = ?', intent.txid).toArray()[0];
    const reports = sql.exec('SELECT till_id, result, detail FROM offline_reports WHERE txid = ? AND short_id = ? LIMIT 2', intent.txid, shortId).toArray();
    if (reports.length > 1) throw new ServiceUnavailable('multiple historical reports need reconciliation');
    const reported = reports[0];
    const saved = reported && JSON.parse(String(reported.detail));
    const original = reported ? Number(reported.till_id) : tillId;
    const receipt = fingerprint([shortId, original, intent.txid, intent.client_ref, intent.body, signed, r.signed_at]);
    const allowed = original === tillId || (saved?.resume_till === tillId && replacementOwner(sql, original, tillId) !== null);
    if (!allowed || (saved?.receipt && saved.receipt !== receipt)) {
      throw new ServiceUnavailable('this report differs from the original offline payment');
    }
    if (prior) {
      // Older accepted reports kept the signed bytes and parsed intent separately.
      if (prior.short_id !== shortId || prior.till_id !== original || reported?.result !== 'recorded' ||
          prior.client_ref !== intent.client_ref || prior.body !== JSON.stringify(intent.body) ||
          prior.signed_hex !== signed || saved?.signed_at !== r.signed_at) {
        throw new ServiceUnavailable('this report differs from the original offline payment');
      }
      return {recorded: true, version: versionOf(sql, shortId), replayed: true};
    }
    if (reported) {
      if (reported.result !== 'double_spend' || !saved?.receipt) {
        throw new ServiceUnavailable('this historical offline report needs reconciliation');
      }
      const release = saved.release_required && !saved.releases_complete
        ? {original, txid: intent.txid, slots: changeSlots, receipt, keys: saved.release_keys} : null;
      return {recorded: false, conflicts: saved.conflicts, release};
    }
    const report = (result: 'recorded' | 'double_spend', detail: Record<string, unknown>) =>
      sql.exec(
        'INSERT INTO offline_reports (txid, short_id, till_id, result, detail, created_at) VALUES (?, ?, ?, ?, ?, ?)',
        intent.txid, shortId, tillId, result,
        JSON.stringify({client_ref: intent.client_ref, signed_at: r.signed_at, inputs: intent.body.inputs, receipt, ...detail}), now,
      );
    const refuse = (conflicts: Conflicts[], needsRelease: boolean): OfflineResult => {
      const needsKeys = needsRelease && changeSlots.length > 0;
      const keys = needsKeys ? releaseKeyFingerprint(sql, shortId, changeSlots) : null;
      // No original key evidence means a later retry must never sign for newly enrolled keys.
      report('double_spend', {conflicts, release_required: needsKeys, release_keys: keys});
      return {recorded: false, conflicts, release: needsKeys ? {original, txid: intent.txid, slots: changeSlots, receipt, keys} : null};
    };
    // The money gate (§ 7): a release is the registry's word that this transaction will never be
    // accepted, and the card may already pay with the released note again. Here a release can only
    // be a stranding's (a charge on record or a refused report answered above, and neither row is
    // ever deleted), so the gate rests on `releases` alone, which the backup keeps. Its report's
    // conflicts are all `released`, which `txKnown` reads: the transaction's other held slots keep
    // to their own release.
    if (hasRelease(sql, shortId, intent.txid)) {
      const refused: Conflicts[] = intent.body.inputs.map(nonce => ({nonce, status: 'released', txid: intent.txid}));
      return refuse(refused, false);
    }
    const conflicts: Conflicts[] = [];
    for (const nonce of intent.body.inputs) {
      const note = sql
        .exec('SELECT status, txid FROM notes WHERE short_id = ? AND nonce = ?', shortId, nonce)
        .toArray()[0];
      if (!note) conflicts.push({nonce, status: 'missing', txid: null});
      else if (note.status !== 'live') {
        conflicts.push({nonce, status: String(note.status), txid: note.txid === null ? null : String(note.txid)});
      }
    }
    if (conflicts.length > 0) {
      return refuse(conflicts, true);
    }
    // A change nonce that already carries a note: a slot whose note waits for its registry signature
    // stays keyed on the card, so a till that cannot see that note may plan change into it. The sale
    // is refused like a double spend and its change slots are released, so the card can write the
    // waiting note again. Its inputs stay live here: the card holds them spent under this
    // transaction, and a stranding gives them back (`change_used` is not a report that counts as
    // seen, `SEEN_REPORT` in cards.ts).
    const used: Conflicts[] = [];
    for (const c of intent.body.change) {
      const note = sql.exec('SELECT txid FROM notes WHERE short_id = ? AND nonce = ?', shortId, c.nonce).toArray()[0];
      if (note) used.push({nonce: c.nonce, status: 'change_used', txid: note.txid === null ? null : String(note.txid)});
    }
    if (used.length > 0) {
      console.warn(`ALERT change_used card=${shortId} till=${tillId} txid=${intent.txid} slots=${changeSlots.join(',')}`);
      return refuse(used, true);
    }
    sql.exec(
      `INSERT INTO card_txs (txid, short_id, till_id, client_ref, body, status, outcome, created_at, resolved_at, signed_hex)
       VALUES (?, ?, ?, ?, ?, 'open', NULL, ?, NULL, ?)`,
      intent.txid, shortId, tillId, intent.client_ref, JSON.stringify(intent.body), now, signed,
    );
    for (const nonce of intent.body.inputs) {
      sql.exec("UPDATE notes SET status = 'pending', txid = ? WHERE short_id = ? AND nonce = ?", intent.txid, shortId, nonce);
    }
    for (const c of intent.body.change as ChangeOut[]) {
      sql.exec(
        `INSERT INTO notes (short_id, nonce, slot, amount_msat, signature, blinding_key, status, txid, out_idx)
         VALUES (?, ?, ?, ?, NULL, ?, 'pending', ?, ?)`,
        shortId, c.nonce, c.slot, c.amount_msat, c.blinding_key, intent.txid, c.out_idx,
      );
    }
    report('recorded', {});
    return {recorded: true, version: bump(sql, shortId), replayed: false};
  });
}

/* ------------------------------------------------------------------------- */
/* Releases (§ 6)                                                            */
/* ------------------------------------------------------------------------- */

/** Domain separator of a release, 17 ASCII bytes. */
const RELEASE_DOMAIN = new TextEncoder().encode('fedimintcard/rel1');

/** One INTEGER of a DER signature: minimal, positive (a leading 00 only before a high bit). */
function derInteger(bytes: Uint8Array): Uint8Array {
  let i = 0;
  while (i < bytes.length - 1 && bytes[i] === 0) i += 1;
  const v = bytes.subarray(i);
  const body = v[0]! & 0x80 ? new Uint8Array([0, ...v]) : v;
  return new Uint8Array([0x02, body.length, ...body]);
}

/** WebCrypto's ECDSA P-256 signature, raw r ‖ s (64 bytes), as DER, which the card verifies. */
export function rawToDer(raw: Uint8Array): Uint8Array {
  if (raw.length !== 64) throw new Error('a P-256 signature is 64 bytes, r ‖ s');
  const r = derInteger(raw.subarray(0, 32));
  const s = derInteger(raw.subarray(32));
  return new Uint8Array([0x30, r.length + s.length, ...r, ...s]);
}

/** A DER ECDSA P-256 signature as raw r ‖ s (64 bytes); throws on anything else. */
export function derToRaw(der: Uint8Array): Uint8Array {
  const fail = () => {
    throw new Error('not a DER P-256 signature');
  };
  if (der.length < 8 || der[0] !== 0x30 || der[1] !== der.length - 2) fail();
  const out = new Uint8Array(64);
  let at = 2;
  for (const half of [0, 32]) {
    if (der[at] !== 0x02) fail();
    const len = der[at + 1]!;
    const v = der.subarray(at + 2, at + 2 + len);
    if (len < 1 || v.length !== len || v[0]! & 0x80) fail();
    if (len > 1 && v[0] === 0 && !(v[1]! & 0x80)) fail();
    const trimmed = v[0] === 0 && len > 1 ? v.subarray(1) : v;
    if (trimmed.length > 32) fail();
    out.set(trimmed, half + 32 - trimmed.length);
    at += 2 + len;
  }
  if (at !== der.length) fail();
  return out;
}

/** What a release signs: the label, slot 0's x-only key, the slot, the txid. */
export function releaseMessage(slot0: string, slot: number, txid: string): Uint8Array {
  return new Uint8Array([...RELEASE_DOMAIN, ...fromHex(slot0), slot, ...fromHex(txid)]);
}

/**
 * Sign and keep a release for each of `slots` of card `shortId` for `txid`, a transaction the
 * registry has just recorded as never to be accepted. Signing awaits, so it happens outside the
 * transaction that recorded the refusal; the rows are written after, in a transaction that checks
 * `still` (the refusal is on record) and that slot 0 is the key that was signed over.
 *
 * Never throws: with no `CERT_SIGNING_KEY` (or any other failure) it logs and records nothing,
 * and the outcome or report it follows stands.
 */
export async function recordReleases(
  storage: DurableObjectStorage,
  secret: string | undefined,
  shortId: string,
  txid: string,
  slots: readonly number[],
  still: (sql: SqlStorage) => boolean,
  now: number,
  onRecorded?: (sql: SqlStorage) => void,
  authorize?: () => void,
): Promise<number> {
  if (slots.length === 0) return 0;
  const sql = storage.sql;
  try {
    if (!secret) {
      console.warn(`releases: CERT_SIGNING_KEY is not set; none signed for ${txid} on card ${shortId} (slots ${slots.join(', ')})`);
      return 0;
    }
    authorize?.();
    const owner = activeOwner(sql, shortId);
    if (owner === null) return 0;
    const keys = slotKeys(sql, shortId);
    const slot0 = keys.get(0);
    if (typeof slot0 !== 'string') {
      console.warn(`releases: card ${shortId} has no slot 0 key on record; none signed for ${txid}`);
      return 0;
    }
    const key = await certKey(secret);
    const signed: {slot: number; sig: string}[] = [];
    for (const slot of slots) {
      const raw = new Uint8Array(
        await crypto.subtle.sign({name: 'ECDSA', hash: 'SHA-256'}, key, releaseMessage(slot0, slot, txid)),
      );
      signed.push({slot, sig: toHex(rawToDer(raw))});
    }
    return storage.transactionSync(() => {
      authorize?.();
      if (activeOwner(sql, shortId) !== owner || !still(sql)) return 0;
      const current = slotKeys(sql, shortId);
      if (current.get(0) !== slot0 || slots.some(slot => current.get(slot) !== keys.get(slot))) return 0;
      for (const {slot, sig} of signed) {
        sql.exec(
          'INSERT OR IGNORE INTO releases (short_id, slot, txid, sig, created_at) VALUES (?, ?, ?, ?, ?)',
          shortId, slot, txid, sig, now,
        );
      }
      onRecorded?.(sql);
      return signed.length;
    });
  } catch (e) {
    console.warn(`releases: none recorded for ${txid} on card ${shortId}: ${e instanceof Error ? e.message : String(e)}`);
    return 0;
  }
}

/** A till may retire its local charge only after the required releases are durable. */
export async function recordRejectedReleases(
  storage: DurableObjectStorage,
  secret: string | undefined,
  shortId: string,
  txid: string,
  slots: readonly number[],
  now: number,
  authorize?: () => void,
): Promise<void> {
  const sql = storage.sql;
  const complete = (s: Sql) => {
    s.exec(
      "UPDATE card_txs SET outcome = json_set(outcome, '$.releases_complete', json('true')) WHERE short_id = ? AND txid = ? AND status = 'rejected'",
      shortId, txid,
    );
  };
  const missing = slots.filter(slot => !slotReleased(sql, shortId, slot, txid));
  if (missing.length === 0) {
    storage.transactionSync(() => complete(sql));
    return;
  }
  // A renewed slot's old releases are intentionally removed. Do not put them back if
  // its key changes while the signatures are being made.
  const keys = slotKeys(sql, shortId);
  const stillRejected = chargeRejected(txid);
  const still = (s: Sql) => {
    const current = slotKeys(s, shortId);
    return stillRejected(s) && slots.every(slot => keys.has(slot) && current.get(slot) === keys.get(slot));
  };
  const recorded = await recordReleases(storage, secret, shortId, txid, missing, still, now, complete, authorize);
  if (recorded !== missing.length) throw new ServiceUnavailable('card slot releases are pending; retry this charge outcome');
}

/* ------------------------------------------------------------------------- */
/* Note signatures (DESIGN § 6)                                              */
/* ------------------------------------------------------------------------- */

/** Domain separator of a note signature, 18 ASCII bytes. */
const NOTE_DOMAIN = new TextEncoder().encode('fedimintcard/note1');

/** A note that has passed the federation check (`checkNotes`) and is live. */
export interface CheckedNote {
  readonly slot: number;
  readonly nonce: string;
  readonly amount_msat: number;
  readonly signature: string;
}

/**
 * What a note signature signs, 106 bytes: the label (18), the slot's x-only key (32, the note's
 * nonce without its 02 prefix), the amount in msat (8, big-endian) and the federation's signature
 * (48). The last 56 are SET_NOTE's data, so the card builds the same message from its own slot key.
 */
export function noteMessage(nonce: string, amountMsat: number, signature: string): Uint8Array {
  if (!isHex(nonce, 33) || !isHex(signature, 48) || !Number.isSafeInteger(amountMsat) || amountMsat < 0) {
    throw new Error('a note is a 33-byte nonce, a whole msat amount and a 48-byte signature');
  }
  const m = new Uint8Array(106);
  m.set(NOTE_DOMAIN, 0);
  m.set(fromHex(nonce).subarray(1), 18);
  new DataView(m.buffer).setBigUint64(50, BigInt(amountMsat), false);
  m.set(fromHex(signature), 58);
  return m;
}

/** A signer of notes under the certificate key `secret`: DER hex over `noteMessage`. */
export async function noteSigner(secret: string | undefined): Promise<(note: CheckedNote) => Promise<string>> {
  const key = await certKey(secret);
  return async note => {
    const message = noteMessage(note.nonce, note.amount_msat, note.signature);
    return toHex(rawToDer(new Uint8Array(await crypto.subtle.sign({name: 'ECDSA', hash: 'SHA-256'}, key, message))));
  };
}

/**
 * Sign each of `notes` with the certificate key (ECDSA P-256, SHA-256, DER: what a release is) and
 * keep each signature in `notes.reg_sig`. The caller passes only notes its transaction has just
 * checked against the federation's keys and made live. A note is signed only when its nonce is
 * `02` and its slot's current key, the key the card checks the signature over; any other is left
 * unsigned. Signing awaits, so it runs after that transaction; the write checks that each note is
 * still live with the same amount and federation signature, still under its slot's current key,
 * and has no signature of ours yet.
 *
 * Never throws: with no `CERT_SIGNING_KEY` (or any other failure) it logs and writes nothing, and
 * the outcome it follows stands. Such a note stays unsigned; a repeat of the outcome signs it.
 */
export async function signNotes(
  storage: DurableObjectStorage,
  secret: string | undefined,
  shortId: string,
  notes: readonly CheckedNote[],
  authorize?: () => void,
): Promise<number> {
  if (notes.length === 0) return 0;
  const sql = storage.sql;
  try {
    if (!secret) {
      console.warn(`notes: CERT_SIGNING_KEY is not set; ${notes.length} note(s) on card ${shortId} left unsigned`);
      return 0;
    }
    authorize?.();
    const owner = activeOwner(sql, shortId);
    if (owner === null) return 0;
    // Only a note under its slot's current key, the key the card checks SET_NOTE against.
    const keys = slotKeys(sql, shortId);
    const keyed = notes.filter(n => keys.get(n.slot) !== undefined && n.nonce === '02' + keys.get(n.slot));
    if (keyed.length < notes.length) {
      console.warn(`notes: ${notes.length - keyed.length} note(s) on card ${shortId} not under their slot's key; left unsigned`);
    }
    if (keyed.length === 0) return 0;
    const sign = await noteSigner(secret);
    const signed: {note: CheckedNote; sig: string}[] = [];
    for (const note of keyed) {
      signed.push({note, sig: await sign(note)});
    }
    return storage.transactionSync(() => {
      authorize?.();
      if (activeOwner(sql, shortId) !== owner) return 0;
      let written = 0;
      for (const {note, sig} of signed) {
        const done = sql.exec(
          `UPDATE notes SET reg_sig = ?
           WHERE short_id = ? AND nonce = ? AND slot = ? AND status = 'live' AND amount_msat = ? AND signature = ? AND reg_sig IS NULL
             AND nonce = '02' || (SELECT pubkey FROM card_slots WHERE short_id = notes.short_id AND slot = notes.slot)`,
          sig, shortId, note.nonce, note.slot, note.amount_msat, note.signature,
        );
        if (done.rowsWritten > 0) written += 1;
      }
      return written;
    });
  } catch (e) {
    console.warn(`notes: none signed on card ${shortId}: ${e instanceof Error ? e.message : String(e)}`);
    return 0;
  }
}

/** A card's current slot keys (x-only, hex), by slot. */
function slotKeys(sql: Sql, shortId: string): Map<number, string> {
  return new Map(
    sql
      .exec('SELECT slot, pubkey FROM card_slots WHERE short_id = ?', shortId)
      .toArray()
      .map(r => [Number(r.slot), String(r.pubkey)] as const),
  );
}

function activeOwner(sql: Sql, shortId: string): number | null {
  const row = sql.exec(
    `SELECT b.operator_id FROM cards c JOIN batches b ON b.batch_id = c.batch_id
     WHERE c.short_id = ? AND c.reset_at IS NULL AND c.replaced_by IS NULL`, shortId,
  ).toArray()[0];
  return row ? Number(row.operator_id) : null;
}

/** The signed live notes of `txid` on a card, as an outcome answers them. */
export function noteSigs(sql: Sql, shortId: string, txid: string): {slot: number; nonce: string; reg_sig: string}[] {
  return sql
    .exec(
      `SELECT slot, nonce, reg_sig FROM notes
       WHERE short_id = ? AND txid = ? AND status = 'live' AND reg_sig IS NOT NULL ORDER BY slot`,
      shortId,
      txid,
    )
    .toArray()
    .map(r => ({slot: Number(r.slot), nonce: String(r.nonce), reg_sig: String(r.reg_sig)}));
}

/** Still true when the releases for a rejected charge are written. */
export const chargeRejected = (txid: string) => (sql: SqlStorage) =>
  sql.exec("SELECT 1 FROM card_txs WHERE txid = ? AND status = 'rejected' AND signed_hex IS NULL", txid).toArray().length > 0;

export async function finishRefusedRelease(
  storage: DurableObjectStorage, secret: string | undefined, shortId: string, tillId: number,
  plan: RefusedRelease, now: number, authorize: () => void,
): Promise<void> {
  const {original, txid, slots, receipt, keys} = plan;
  if (keys === null) throw new ServiceUnavailable('original slot keys unavailable; change needs reconciliation');
  const where = `short_id=? AND txid=? AND till_id=? AND result='double_spend'
    AND json_extract(detail,'$.receipt')=? AND json_extract(detail,'$.release_keys')=?
    AND (till_id=? OR json_extract(detail,'$.resume_till')=?)`;
  const args = [shortId, txid, original, receipt, keys, tillId, tillId];
  const completed = () => storage.sql.exec(`SELECT 1 FROM offline_reports WHERE ${where}
    AND json_extract(detail,'$.releases_complete')=1`, ...args).toArray().length > 0;
  const current = (sql: Sql) => sql.exec(`SELECT 1 FROM offline_reports WHERE ${where}
    AND json_extract(detail,'$.releases_complete') IS NULL`, ...args).toArray().length > 0 &&
    (original === tillId || replacementOwner(sql, original, tillId) !== null) && releaseKeyFingerprint(sql, shortId, slots) === keys;
  const complete = (sql: Sql) => sql.exec(`UPDATE offline_reports SET detail=json_set(detail,'$.releases_complete',json('true'))
    WHERE ${where}`, ...args);
  await recordReleases(storage, secret, shortId, txid, slots, current, now, complete, authorize);
  authorize();
  if ((original !== tillId && replacementOwner(storage.sql, original, tillId) === null) || !completed()) throw new ServiceUnavailable('payment refusal saved; change release is waiting for reconciliation');
}

/* ------------------------------------------------------------------------- */
/* Strandings (§ 7)                                                          */
/* ------------------------------------------------------------------------- */

/** Most slots one report names: every slot of the largest card. */
const MAX_STRANDED = 32;

/** A slot a till found SPENT or CHANGE for a transaction it could not account for. */
interface StrandedSlot {
  readonly slot: number;
  readonly kind: 'spent' | 'change';
  /** The slot's spent hash (SPENT) or its change opening's txid (CHANGE), hex. */
  readonly txid: string;
  /** A spent slot only: the federation answered that its note is unspent. */
  readonly unspent: boolean;
  /** A spent slot only: the federation answered that its note is spent. */
  readonly spent: boolean;
}

/** `{slots: [{slot, kind, txid, unspent?, spent?}]}`, 1 to 32 slots, each named once. */
function parseStranded(r: Record<string, unknown>, slots: number): StrandedSlot[] {
  if (!Array.isArray(r.slots) || r.slots.length === 0 || r.slots.length > MAX_STRANDED) {
    throw new BadRequest(`slots must list 1 to ${MAX_STRANDED} {slot, kind, txid}`);
  }
  // A flag is a boolean when sent; null reads as not sent.
  const isFlag = (v: unknown) => v === undefined || v === null || typeof v === 'boolean';
  const out = r.slots.map((e): StrandedSlot => {
    const o = e as Record<string, unknown>;
    if (
      typeof o !== 'object' ||
      o === null ||
      !Number.isSafeInteger(o.slot) ||
      (o.slot as number) < 0 ||
      (o.slot as number) >= slots ||
      (o.kind !== 'spent' && o.kind !== 'change') ||
      !isHex(o.txid, 32) ||
      !isFlag(o.unspent) ||
      !isFlag(o.spent)
    ) {
      throw new BadRequest(
        `each slot needs slot 0-${slots - 1}, kind 'spent' or 'change', txid (32 bytes hex), and unspent or spent only as booleans`,
      );
    }
    if (o.unspent === true && o.spent === true) {
      throw new BadRequest(`slot ${o.slot as number}: a note is not both spent and unspent`);
    }
    // The federation's answer is about a note: a change slot has none, so the flags mean nothing there.
    const note = o.kind === 'spent';
    return {slot: o.slot as number, kind: o.kind, txid: o.txid, unspent: note && o.unspent === true, spent: note && o.spent === true};
  });
  if (new Set(out.map(s => s.slot)).size !== out.length) {
    throw new BadRequest('slots name a slot twice');
  }
  return out;
}

/** Any release of the card for the transaction. */
function hasRelease(sql: Sql, shortId: string, txid: string): boolean {
  return sql.exec('SELECT 1 FROM releases WHERE short_id = ? AND txid = ?', shortId, txid).toArray().length > 0;
}

/** The release of one slot for the transaction. */
function slotReleased(sql: Sql, shortId: string, slot: number, txid: string): boolean {
  return sql.exec('SELECT 1 FROM releases WHERE short_id = ? AND slot = ? AND txid = ?', shortId, slot, txid).toArray().length > 0;
}

function liveNote(sql: Sql, shortId: string, nonce: string): boolean {
  return sql.exec("SELECT 1 FROM notes WHERE short_id = ? AND nonce = ? AND status = 'live'", shortId, nonce).toArray().length > 0;
}

/**
 * Still true when a stranding's releases are written (signing awaits between the decision and the
 * write): the registry has still never seen the transaction, so a late report that raced the
 * signing wins; every slot is still held for it (no renewal or reset meanwhile); and it has not
 * been found landed.
 */
export const strandingOpen = (shortId: string, txid: string, slots: readonly number[]) => (sql: SqlStorage) =>
  !txKnown(sql, shortId, txid) &&
  !landed(sql, shortId, txid) &&
  slots.every(
    slot => sql.exec('SELECT 1 FROM strandings WHERE short_id = ? AND slot = ? AND txid = ?', shortId, slot, txid).toArray().length > 0,
  );

/** The complete held-slot evidence for one transaction (at most one row per card slot).
 * The release decision can depend on a companion input or on its absence. Keep its
 * kind, original hold, key and note state stable until the signatures are committed.
 */
export function strandingEvidence(sql: Sql, shortId: string, txid: string): string {
  const rows = sql.exec(
    `SELECT s.slot, s.kind, s.first_seen, k.pubkey, n.status, n.txid AS note_txid
     FROM strandings s LEFT JOIN card_slots k ON k.short_id=s.short_id AND k.slot=s.slot
     LEFT JOIN notes n ON n.short_id=s.short_id AND n.nonce='02' || k.pubkey
     WHERE s.short_id=? AND s.txid=? ORDER BY s.slot`,
    shortId, txid,
  ).toArray();
  return JSON.stringify([hasRelease(sql, shortId, txid), rows]);
}

/** What one report did, by slot, ascending. */
export interface StrandedAnswer {
  /** The report's slots held after it. */
  readonly held: number[];
  /** Slots this report released, any of the card's: listed in its state for the next tap. */
  readonly released: number[];
  /** The report's slots whose note the federation said is spent: marked spent, held no more. */
  readonly spent: number[];
  /** The report's slots not held (see `recordStranded`). */
  readonly ignored: number[];
}

/**
 * `POST /cards/:short_id/stranded` (docs/OFFLINE-PROTOCOL.md § 7): the slots a till found SPENT or
 * CHANGE on the card for a transaction it could not account for, a phone's sale that never synced.
 *
 * One transaction records the rows, `first_seen = now`. A slot is ignored when the registry has
 * seen its transaction (`txKnown`) or released the slot for it; when it has no key; when it is
 * held for another transaction; and, for a SPENT slot, without a live note under its current key,
 * or for a CHANGE slot, when its key ever carried a note (`keyUsed`). A repeat changes nothing.
 * A reporting till's spent/unspent flags trigger an independent guardian lookup for the
 * registry's current note. Require agreement and recheck the original hold, ownership,
 * federation, slot key and transaction after the lookup and while signing.
 *
 * No version bump: the notes the card can pay are unchanged until the till sends a release. With
 * no `CERT_SIGNING_KEY` the rows are recorded and nothing is signed.
 */
export async function recordStranded(
  storage: DurableObjectStorage,
  secret: string | undefined,
  shortId: string,
  tillId: number,
  r: Record<string, unknown>,
  now: number,
  authorize: () => void,
  guardianConfig: string | undefined,
): Promise<StrandedAnswer> {
  const sql = storage.sql;
  const entries = parseStranded(r, slotCount(sql, shortId));
  const federation = cardFederation(sql, shortId);
  const first = storage.transactionSync(() => {
    const keys = new Map(
      sql
        .exec('SELECT slot, pubkey FROM card_slots WHERE short_id = ?', shortId)
        .toArray()
        .map(k => [Number(k.slot), String(k.pubkey)] as const),
    );
    const open = openStrandings(sql, shortId);
    const held: StrandedSlot[] = [];
    const lookup = new Map<number, string>();
    const ignored: number[] = [];
    for (const e of entries) {
      const pubkey = keys.get(e.slot);
      const nonce = pubkey === undefined ? null : '02' + pubkey;
      const takes =
        nonce !== null &&
        !txKnown(sql, shortId, e.txid) &&
        !slotReleased(sql, shortId, e.slot, e.txid) &&
        !open.some(s => s.slot === e.slot && (s.txid !== e.txid || s.kind !== e.kind)) &&
        (e.kind === 'spent' ? liveNote(sql, shortId, nonce) : !keyUsed(sql, shortId, nonce));
      if (!takes) {
        ignored.push(e.slot);
        continue;
      }
      sql.exec(
        'INSERT OR IGNORE INTO strandings (short_id, slot, txid, kind, first_seen, till_id) VALUES (?, ?, ?, ?, ?, ?)',
        shortId, e.slot, e.txid, e.kind, now, tillId,
      );
      held.push(e);
      if (e.spent || (e.unspent && open.some(s => s.slot === e.slot && s.first_seen + STRANDED_GRACE_MS <= now))) {
        lookup.set(e.slot, nonce!);
      }
    }
    const evidence = new Map(held.map(e => [e.txid, strandingEvidence(sql, shortId, e.txid)]));
    return {held, ignored, lookup, evidence};
  });
  const states = federation?.mint_version && first.lookup.size
    ? await guardianNoteStates(storage, guardianConfig, federation.federation_id, federation.mint_version, [...first.lookup.values()])
    : new Map<string, boolean>();
  const currentCard = () => {
    authorize();
    if (activeOwner(sql, shortId) !== federation?.operator_id || JSON.stringify(cardFederation(sql, shortId)) !== JSON.stringify(federation)) {
      throw new Conflict('card ownership or federation changed during settlement');
    }
  };
  const decided = storage.transactionSync(() => {
    currentCard();
    const stable = new Set([...first.evidence].filter(([txid,evidence]) =>
      !txKnown(sql, shortId, txid) && strandingEvidence(sql, shortId, txid) === evidence).map(([txid]) => txid));
    const unspent: StrandedSlot[] = [];
    const spent: number[] = [];
    const disputed = new Set<string>();
    for (const e of first.held) {
      const nonce = first.lookup.get(e.slot);
      if (!nonce || !stable.has(e.txid)) continue;
      const value = states.get(nonce);
      if (value === undefined) continue;
      if (value !== e.spent) { disputed.add(e.txid); continue; }
      if (value) {
        sql.exec("UPDATE notes SET status = 'spent', txid = ? WHERE short_id = ? AND nonce = ? AND status = 'live'", e.txid, shortId, nonce);
        sql.exec('DELETE FROM strandings WHERE short_id = ? AND slot = ? AND txid = ?', shortId, e.slot, e.txid);
        spent.push(e.slot);
      } else unspent.push(e);
    }
    const release = new Map<string, number[]>();
    for (const s of openStrandings(sql, shortId)) {
      if (!stable.has(s.txid) || disputed.has(s.txid) || s.first_seen + STRANDED_GRACE_MS > now || landed(sql, shortId, s.txid)) continue;
      const releasable =
        s.kind === 'spent'
          ? unspent.some(e => e.slot === s.slot && e.txid === s.txid)
          : unspent.some(e => e.txid === s.txid) || hasRelease(sql, shortId, s.txid);
      if (releasable) release.set(s.txid, [...(release.get(s.txid) ?? []), s.slot]);
    }
    const plans = Array.from(release, ([txid, slots]) => ({
      txid, slots, evidence: strandingEvidence(sql, shortId, txid),
    }));
    return {held: first.held, spent, ignored: first.ignored, plans};
  });
  const released: number[] = [];
  for (const {txid, slots, evidence} of decided.plans) {
    const open = strandingOpen(shortId, txid, slots);
    const still = (s: Sql) => open(s) && strandingEvidence(s, shortId, txid) === evidence;
    if ((await recordReleases(storage, secret, shortId, txid, slots, still, now, undefined, currentCard)) > 0) {
      released.push(...slots);
    }
  }
  // Read again after the signing: a late report that raced it leaves its rows no longer held.
  const open = new Set(openStrandings(sql, shortId).map(s => `${s.slot}:${s.txid}`));
  const asc = (a: number, b: number) => a - b;
  return {
    held: decided.held.filter(e => open.has(`${e.slot}:${e.txid}`)).map(e => e.slot).sort(asc),
    released: released.sort(asc),
    spent: decided.spent.sort(asc),
    ignored: decided.ignored.sort(asc),
  };
}

/* ------------------------------------------------------------------------- */
/* Reports                                                                   */
/* ------------------------------------------------------------------------- */

/** An operator's offline reports, newest first, for cards in their batches. */
export function listOfflineReports(sql: Sql, operatorId: number, shortId: string | null) {
  return sql
    .exec(
      `SELECT r.txid, r.short_id, r.till_id, r.result,
              json_remove(r.detail,'$.receipt','$.release_keys','$.release_required','$.releases_complete','$.resume_till','$.resume_approved_at') AS detail, r.created_at
       FROM offline_reports r
       JOIN cards c ON c.short_id = r.short_id
       JOIN batches b ON b.batch_id = c.batch_id
       WHERE b.operator_id = ? AND (? IS NULL OR r.short_id = ?)
       ORDER BY r.created_at DESC, r.rowid DESC LIMIT ${REPORTS_LIMIT}`,
      operatorId, shortId, shortId,
    )
    .toArray()
    .map(r => ({
      txid: String(r.txid),
      short_id: String(r.short_id),
      till_id: Number(r.till_id),
      result: String(r.result),
      detail: r.detail === null ? null : (JSON.parse(String(r.detail)) as unknown),
      created_at: Number(r.created_at),
    }));
}
