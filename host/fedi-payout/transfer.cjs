'use strict';

const { createHash, randomUUID, timingSafeEqual } = require('node:crypto');
const { DatabaseSync } = require('node:sqlite');

class Refusal extends Error {
  constructor(message, status = 409) {
    super(message);
    this.status = status;
  }
}

function requireThat(condition, message, status) {
  if (!condition) throw new Refusal(message, status);
}

const operationId = /^[0-9a-f]{64}$/;
const hash = value => createHash('sha256').update(value).digest('hex');

function identityFingerprint(user, pin) {
  return hash(JSON.stringify([user, pin.device, pin.ed, pin.curve]));
}

function validBearer(value, secret) {
  const expected = Buffer.from('Bearer ' + secret);
  const provided = Buffer.from(value || '');
  return expected.length === provided.length && timingSafeEqual(expected, provided);
}

// A new device must never receive the outbound Megolm key, even if it joined between
// reading the membership list and the encryption library preparing the key envelopes.
function checkKeyDelivery(type, messages, pins) {
  requireThat(type === 'm.room.encrypted', 'unexpected_device_event');
  for (const [user, devices] of Object.entries(messages)) {
    const pin = pins[user];
    requireThat(pin && Object.hasOwn(pins, user), 'unpaired_device');
    for (const [device, event] of Object.entries(devices)) {
      const curves = Object.keys(event.ciphertext || {});
      requireThat(device === pin.device && event.algorithm === 'm.olm.v1.curve25519-aes-sha2'
        && curves.length === 1 && curves[0] === pin.curve, 'unpaired_device');
    }
  }
}

function validateTransfer(id, input, binding) {
  requireThat(/^[a-zA-Z0-9_-]{1,96}$/.test(id), 'invalid_id', 400);
  requireThat(input && typeof input === 'object' &&
    input.recipient_id === binding.recipient_id && input.room_id === binding.room_id &&
    input.recipient_fingerprint === binding.recipient_fingerprint, 'recipient_changed');
  requireThat(operationId.test(input.federation_id) && operationId.test(input.sender_operation_id) &&
    Number.isSafeInteger(input.amount_msat) && input.amount_msat > 0 &&
    typeof input.ecash === 'string' && input.ecash.length > 0 && input.ecash.length <= 256 * 1024,
    'invalid_transfer', 400);
  return hash(JSON.stringify([binding.recipient_id, binding.room_id, binding.recipient_fingerprint,
    input.federation_id, input.sender_operation_id, input.amount_msat, hash(input.ecash)]));
}

class Outbox {
  constructor(file) {
    this.db = new DatabaseSync(file);
    this.db.exec(`PRAGMA journal_mode=WAL;
      PRAGMA synchronous=FULL;
      CREATE TABLE IF NOT EXISTS transfers(
        id TEXT PRIMARY KEY, digest TEXT NOT NULL, payment TEXT UNIQUE NOT NULL,
        federation TEXT NOT NULL, op TEXT NOT NULL, amount INTEGER NOT NULL, note_hash TEXT NOT NULL,
        envelope TEXT, event TEXT, receipt TEXT, receiver_op TEXT, history_cursor TEXT,
        UNIQUE(federation,op));`);
  }

  get(id) { return this.db.prepare('SELECT * FROM transfers WHERE id=?').get(id); }

  reserve(id, digest, input) {
    const previous = this.get(id);
    if (previous) {
      requireThat(previous.digest === digest, 'transfer_changed');
      return previous;
    }
    requireThat(!this.db.prepare('SELECT id FROM transfers WHERE federation=? AND op=?')
      .get(input.federation_id, input.sender_operation_id), 'operation_already_assigned');
    this.db.prepare('INSERT INTO transfers(id,digest,payment,federation,op,amount,note_hash) VALUES(?,?,?,?,?,?,?)')
      .run(id, digest, randomUUID(), input.federation_id, input.sender_operation_id, input.amount_msat, hash(input.ecash));
    return this.get(id);
  }

  acceptReceipt(event, sender, binding) {
    const c = event.content;
    if (event.type !== 'm.room.message' || event.sender !== binding.recipient_id ||
        c?.msgtype !== 'xyz.fedi.payment' || c.status !== 'received' ||
        c.recipientId !== binding.recipient_id || c.senderId !== sender ||
        typeof c.paymentId !== 'string' || typeof c.ecash !== 'string' ||
        !operationId.test(c.receiverOperationId) || !event.event_id) return false;
    const r = this.db.prepare('SELECT * FROM transfers WHERE payment=?').get(c.paymentId);
    if (!r || !r.envelope && !r.event || r.federation !== c.federationId || r.op !== c.senderOperationId ||
        r.amount !== c.amount || r.note_hash !== hash(c.ecash)) return false;
    this.db.prepare('UPDATE transfers SET receiver_op=?,receipt=?,history_cursor=NULL WHERE id=? AND receipt IS NULL')
      .run(c.receiverOperationId, event.event_id, r.id);
    return true;
  }
}

function reply(row) {
  if (row.receipt) return {state:'received', receiver_operation_id:row.receiver_op};
  return {state:row.event ? 'delivered' : 'pending'};
}

module.exports = { Outbox, Refusal, checkKeyDelivery, hash, identityFingerprint, operationId, reply, requireThat, validBearer, validateTransfer };
