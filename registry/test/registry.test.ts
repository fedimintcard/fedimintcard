import {env, runDurableObjectAlarm, runInDurableObject, SELF} from 'cloudflare:test';
import {afterEach, beforeEach, describe, expect, it, vi} from 'vitest';

import {bls12_381} from '@noble/curves/bls12-381.js';
import {p256} from '@noble/curves/nist.js';

import {applySetup, LOGIN_MAX_ATTEMPTS, parseSetup} from '../src/auth';
import {decrypt, nextBackupAt, snapshot} from '../src/backup';
import {migrate, MIGRATIONS} from '../src/db';
import {fromHex, sha256Hex, toHex} from '../src/http';
import {deriveManagerKeys, issueManagerKeys, parseMaster} from '../src/managerKeys';
import {derToRaw, noteMessage, noteSigner, rawToDer} from '../src/offline';
import {messageOf} from '../src/tbs';
import noteVectors from './note-sig-vectors.json';

/**
 * OPS-PLAN O2's done-line: a test for each route, including 409 on a stale
 * card version and on a changed row. They go through `SELF` (the real Worker,
 * routing and all) so the auth gate is part of what is proven; the setup
 * command is exercised on the object itself, as the constructor runs it.
 *
 * The operator `operator` is created by the bootstrap in vitest.config.ts.
 */

/** Set to print freshly made note-signature vectors (the `NOTE-SIG-VECTORS` line). */
const PRINT_VECTORS = false;

const PASSWORD = 'correct horse battery staple';
const SHA = 'a'.repeat(64);
const FED = 'b'.repeat(64);

/** A deterministic 32-byte key, hex, whose last 4 bytes are `tail`. */
function key(seed: number, tail = 'deadbeef'): string {
  return seed.toString(16).padStart(2, '0').repeat(28) + tail;
}

/** Slot keys (8 by default, or 32) for a card whose short id is `shortId`. */
function slots(shortId: string, count = 8): string[] {
  return Array.from({length: count}, (_, i) => key(i + 1, i === 0 ? shortId : i.toString(16).padStart(8, '0')));
}

const nonce = (n: number) => '02' + n.toString(16).padStart(2, '0').repeat(32);
const txid = (n: number) => n.toString(16).padStart(2, '0').repeat(32);

function card(over: Partial<Record<string, unknown>> = {}) {
  const shortId = (over.short_id as string | undefined) ?? '9c2f0a1b';
  return {
    short_id: shortId,
    batch_id: 1,
    installed_at: 1_760_000_000_000,
    load_sha256: SHA,
    pin_set: true,
    pin_policy: 'batch',
    notes_issued: 0,
    slot_pubkeys: slots(shortId),
    ...over,
  };
}

/**
 * A test mint: one secret key per note tier, the tier keys a till reports (`tbs_pks`), and the
 * unblinded signature the federation's blind flow ends in (`message * sk`), so outcomes carry
 * signatures that verify. `tbs.test.ts` holds the port itself to the Rust code's vectors.
 */
const TIERS = [1_000, 24_000, 1_024_000, 2_048_000, 4_096_000, 8_192_000];
const tierSecret = (amount: number) => BigInt(amount) * 0x1f2e3d4c5b6an + 7n;
const TBS_PKS = Object.fromEntries(
  TIERS.map(a => [String(a), toHex(bls12_381.G2.Point.BASE.multiply(tierSecret(a)).toBytes())]),
);
function sign(nonceHex: string, amount: number): string {
  return toHex(messageOf(fromHex(nonceHex)).multiply(tierSecret(amount)).toBytes());
}

function call(method: string, path: string, token: string | null, body?: unknown) {
  return SELF.fetch(`https://r.test${path}`, {
    method,
    headers: {
      'Content-Type': 'application/json',
      ...(token ? {Authorization: `Bearer ${token}`} : {}),
    },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
}
const post = (path: string, token: string | null, body: unknown) => call('POST', path, token, body);
const get = (path: string, token: string | null) => call('GET', path, token);

async function signIn(name = 'operator', password = PASSWORD): Promise<string> {
  const res = await post('/auth/operator/session', null, {name, password});
  expect(res.status).toBe(200);
  const body = (await res.json()) as {operator_id: number; token: string};
  expect(body.operator_id).toBeGreaterThan(0);
  return body.token;
}

async function newBatch(token: string): Promise<number> {
  const res = await post('/registry/batches', token, {
    federation_id: FED,
    count: 5,
    pin_policy: 'batch',
    load_sha256: SHA,
  });
  expect(res.status).toBe(200);
  return ((await res.json()) as {batch: {batch_id: number}}).batch.batch_id;
}

/** A till, which reports the test mint's keys for FED as a till does at startup. */
async function newTill(token: string, name = 'front desk', mintVersion: 'v1' | 'v2' = 'v1'): Promise<{till_id: number; token: string}> {
  const res = await post('/tills', token, {name});
  expect(res.status).toBe(200);
  const till = (await res.json()) as {till_id: number; token: string};
  expect((await post('/registry/federation-keys', token, {federation_id: FED, mint_version: mintVersion, tbs_pks: TBS_PKS})).status).toBe(200);
  expect((await call('PUT', `/tills/${till.till_id}/slot-key-access`, token, {enabled: true})).status).toBe(200);
  expect((await post(mintVersion === 'v2' ? '/federations/mintv2' : '/federations', till.token, {federation_id: FED, tbs_pks: TBS_PKS})).status).toBe(200);
  return till;
}

/** The test-only identity for vitest.config.ts's BACKUP_RECIPIENT. */
const BACKUP_IDENTITY = 'AGE-SECRET-KEY-1AHS3RTK9NEEFMWRWJY6RQDF9HZZ9RQTD3UW0CNCX8YHQFSLN08LSECDQ2E';

const stub = () => env.REGISTRY.get(env.REGISTRY.idFromName('registry'));
const hook = (path: string, body?: unknown) =>
  stub().fetch(`https://registry.internal${path}`, {
    method: 'POST',
    body: body === undefined ? undefined : JSON.stringify(body),
  });

/** A provisioned card with one live 1,024 sat note in slot 0. */
async function cardWithNote(token: string, shortId = '9c2f0a1b') {
  const batchId = await newBatch(token);
  expect((await post('/registry/cards', token, card({short_id: shortId, batch_id: batchId}))).status).toBe(200);
  await hook('/test/note', {
    short_id: shortId,
    nonce: nonce(1),
    slot: 0,
    amount_msat: 1_024_000,
    signature: 'c'.repeat(96),
  });
  return {batchId, shortId};
}

async function state(token: string, shortId: string) {
  const res = await get(`/cards/${shortId}/state`, token);
  expect(res.status).toBe(200);
  return (await res.json()) as {
    version: number;
    slots: {slot: number; pubkey: string}[];
    notes: {slot: number; nonce: string; status: string; amount_msat: number; signature: string | null}[];
    open_txs: {txid: string}[];
  };
}

/** A charge spending slot 0's note, with 24 sat change into slot 1. */
function intent(version: number, over: Partial<Record<string, unknown>> = {}) {
  return {
    version,
    txid: txid(7),
    client_ref: 'sale-1',
    tx_hex: 'ab'.repeat(100),
    inputs: [nonce(1)],
    change: [{slot: 1, amount_msat: 24_000, nonce: nonce(2), blinding_key: 'e'.repeat(64), out_idx: 1}],
    ...over,
  };
}

beforeEach(async () => {
  await hook('/test/reset');
});

describe('operator sessions', () => {
  it('answers an op_ token for the right name and password', async () => {
    expect(await signIn()).toMatch(/^op_[0-9a-f]{64}$/);
  });

  it('answers a wrong password and an unknown name alike, 401, no token', async () => {
    for (const body of [
      {name: 'operator', password: 'wrong'},
      {name: 'nobody', password: PASSWORD},
    ]) {
      const res = await post('/auth/operator/session', null, body);
      expect(res.status).toBe(401);
      expect(await res.json()).toEqual({ok: false, reason: 'the operator name or password is not correct'});
    }
  });

  it('refuses a body without both fields with 400', async () => {
    expect((await post('/auth/operator/session', null, {name: 'operator'})).status).toBe(400);
  });

  it('budgets sign-in: past the limit in a minute answers 429', async () => {
    for (let i = 0; i < LOGIN_MAX_ATTEMPTS; i += 1) {
      expect((await post('/auth/operator/session', null, {name: 'x', password: 'y'})).status).toBe(401);
    }
    const res = await post('/auth/operator/session', null, {name: 'operator', password: PASSWORD});
    expect(res.status).toBe(429);
  });

  it('answers 401 with no token, a forged one, and after sign-out', async () => {
    expect((await get('/registry/batches', null)).status).toBe(401);
    expect((await get('/registry/batches', `op_${'0'.repeat(64)}`)).status).toBe(401);
    const token = await signIn();
    expect((await get('/registry/batches', token)).status).toBe(200);
    expect((await post('/auth/operator/signout', token, {})).status).toBe(200);
    expect((await get('/registry/batches', token)).status).toBe(401);
  });

  it('expires a session after 12 hours', async () => {
    const token = await signIn();
    await runInDurableObject(stub(), async (_instance, state) => {
      state.storage.sql.exec('UPDATE sessions SET expires_at = ?', Date.now() - 1);
    });
    expect((await get('/registry/batches', token)).status).toBe(401);
  });
});

describe('the setup command', () => {
  it('refuses a malformed command without echoing it', () => {
    const raw = JSON.stringify({action: 'bootstrap', nonce: 'short', name: 'a', password: 'hunter2-secret'});
    expect(() => parseSetup(raw)).toThrow('OPERATOR_SETUP fields are invalid');
    try {
      parseSetup(raw);
    } catch (e) {
      expect(String(e)).not.toContain('hunter2');
    }
  });

  it('applies once per nonce, and a reused nonce for another command is refused', async () => {
    await runInDurableObject(stub(), async (_instance, state) => {
      const again = await applySetup(state.storage, env.OPERATOR_SETUP, Date.now());
      expect(again).toEqual({operator_id: 1, applied: false});
      const reused = JSON.stringify({
        action: 'recover',
        nonce: 'test-bootstrap-nonce-0001',
        name: 'operator',
        password: 'another long password',
      });
      await expect(applySetup(state.storage, reused, Date.now())).rejects.toThrow(/already used/);
    });
  });

  it('refuses a second bootstrap: recovery is explicit', async () => {
    await runInDurableObject(stub(), async (_instance, state) => {
      const second = JSON.stringify({
        action: 'bootstrap',
        nonce: 'second-bootstrap-0001',
        name: 'other',
        password: 'another long password',
      });
      await expect(applySetup(state.storage, second, Date.now())).rejects.toThrow(/use recover/);
    });
  });

  it('add makes another operator, with its own empty account, and refuses a name in use', async () => {
    await runInDurableObject(stub(), async (_instance, state) => {
      const add = JSON.stringify({action: 'add', nonce: 'add-reviewer-0000001', name: 'reviewer', password: 'a reviewer passphrase'});
      expect((await applySetup(state.storage, add, Date.now()))?.applied).toBe(true);
      // the same command again: already applied, nothing new
      expect((await applySetup(state.storage, add, Date.now()))?.applied).toBe(false);
      const taken = JSON.stringify({action: 'add', nonce: 'add-operator-000002', name: 'operator', password: 'yet another passphrase'});
      await expect(applySetup(state.storage, taken, Date.now())).rejects.toThrow(/new operator name/);
    });
    const reviewer = await signIn('reviewer', 'a reviewer passphrase');
    const res = await get('/registry/batches', reviewer);
    expect(res.status).toBe(200);
    expect(((await res.json()) as {batches: unknown[]}).batches).toEqual([]);
    // the first operator is untouched
    expect((await get('/registry/batches', await signIn())).status).toBe(200);
  });

  it('recover resets the password and revokes live sessions', async () => {
    const old = await signIn();
    await runInDurableObject(stub(), async (_instance, state) => {
      const recover = JSON.stringify({
        action: 'recover',
        nonce: `recover-${Date.now()}-0001`,
        name: 'operator',
        password: 'a brand new passphrase',
      });
      expect((await applySetup(state.storage, recover, Date.now()))?.applied).toBe(true);
    });
    expect((await get('/registry/batches', old)).status).toBe(401);
    expect((await post('/auth/operator/session', null, {name: 'operator', password: PASSWORD})).status).toBe(401);
    const fresh = await signIn('operator', 'a brand new passphrase');
    expect((await get('/registry/batches', fresh)).status).toBe(200);
    // Put the test password back for the tests after this one.
    await runInDurableObject(stub(), async (_instance, state) => {
      await applySetup(
        state.storage,
        JSON.stringify({action: 'recover', nonce: `restore-${Date.now()}-0001`, name: 'operator', password: PASSWORD}),
        Date.now(),
      );
    });
  });
});

describe('batches', () => {
  it('records the federation id and lists only this operator’s batches', async () => {
    const token = await signIn();
    const batchId = await newBatch(token);
    const res = await get('/registry/batches', token);
    const {batches} = (await res.json()) as {batches: {batch_id: number; federation_id: string}[]};
    expect(batches).toEqual([expect.objectContaining({batch_id: batchId, federation_id: FED})]);

    await hook('/test/operator', {name: 'second', password: 'another long password'});
    const other = await signIn('second', 'another long password');
    const theirs = (await (await get('/registry/batches', other)).json()) as {batches: unknown[]};
    expect(theirs.batches).toEqual([]);
  });

  it('refuses the invite text in place of the federation id', async () => {
    const token = await signIn();
    const res = await post('/registry/batches', token, {
      federation_id: 'fed11qgqyj3mfwfhksw309uekyvesvenrzdpjx93xvdf4xcex2d33xajx',
      count: 1,
      pin_policy: 'batch',
      load_sha256: SHA,
    });
    expect(res.status).toBe(400);
  });
});

describe('card rows', () => {
  it('stores a row with its slot keys and answers the identical body with the stored row', async () => {
    const token = await signIn();
    const batchId = await newBatch(token);
    const first = await post('/registry/cards', token, card({batch_id: batchId}));
    expect(first.status).toBe(200);
    const stored = ((await first.json()) as {stored: {received_at: number; slot_pubkeys: string[]}}).stored;
    expect(stored.slot_pubkeys).toHaveLength(8);
    const again = await post('/registry/cards', token, card({batch_id: batchId}));
    expect(again.status).toBe(200);
    expect(((await again.json()) as {stored: {received_at: number}}).stored.received_at).toBe(stored.received_at);
  });

  it('answers 409 for a changed body, including a changed key, and stores nothing', async () => {
    const token = await signIn();
    const batchId = await newBatch(token);
    await post('/registry/cards', token, card({batch_id: batchId}));
    const keys = slots('9c2f0a1b');
    keys[3] = key(99);
    for (const changed of [card({batch_id: batchId, pin_set: false}), card({batch_id: batchId, slot_pubkeys: keys})]) {
      expect((await post('/registry/cards', token, changed)).status).toBe(409);
    }
    const listed = (await (await get(`/registry/cards?batch_id=${batchId}`, token)).json()) as {
      cards: {pin_set: boolean; slot_pubkeys: string[]}[];
    };
    expect(listed.cards).toHaveLength(1);
    expect(listed.cards[0]!.pin_set).toBe(true);
    expect(listed.cards[0]!.slot_pubkeys[3]).toBe(slots('9c2f0a1b')[3]);
  });

  it('accepts a row without slot keys, as an older app queued it', async () => {
    const token = await signIn();
    const batchId = await newBatch(token);
    const {slot_pubkeys: _drop, ...older} = card({batch_id: batchId});
    expect((await post('/registry/cards', token, older)).status).toBe(200);
  });

  it('refuses keys whose slot 0 does not end in the short id', async () => {
    const token = await signIn();
    const batchId = await newBatch(token);
    const res = await post('/registry/cards', token, card({batch_id: batchId, slot_pubkeys: slots('11111111')}));
    expect(res.status).toBe(400);
  });

  it('refuses a malformed row with 400 rather than storing a default', async () => {
    const token = await signIn();
    const batchId = await newBatch(token);
    expect((await post('/registry/cards', token, card({batch_id: batchId, short_id: 'ABC'}))).status).toBe(400);
    expect((await post('/registry/cards', token, card({batch_id: batchId, slot_pubkeys: ['00']}))).status).toBe(400);
  });

  it('keeps operators apart: another operator’s batch is not found', async () => {
    const token = await signIn();
    const batchId = await newBatch(token);
    await post('/registry/cards', token, card({batch_id: batchId}));
    await hook('/test/operator', {name: 'second', password: 'another long password'});
    const other = await signIn('second', 'another long password');
    expect((await post('/registry/cards', other, card({batch_id: batchId, short_id: '22222222'}))).status).toBe(404);
    expect((await get(`/registry/cards?batch_id=${batchId}`, other)).status).toBe(404);
    expect((await get('/cards/9c2f0a1b/state', other)).status).toBe(404);
  });

  it('reads the row back from the object’s own storage', async () => {
    const token = await signIn();
    const batchId = await newBatch(token);
    await post('/registry/cards', token, card({batch_id: batchId}));
    const counted = await hook('/test/count');
    expect(((await counted.json()) as {cards: number}).cards).toBe(1);
  });
});

describe('tills', () => {
  it('issues a till_ token once, lists it, and revokes it', async () => {
    const token = await signIn();
    const till = await newTill(token);
    expect(till.token).toMatch(/^till_[0-9a-f]{64}$/);
    const {tills} = (await (await get('/tills', token)).json()) as {tills: {till_id: number; name: string; revoked_at: number | null}[]};
    expect(tills).toEqual([expect.objectContaining({till_id: till.till_id, name: 'front desk', revoked_at: null})]);
    expect(JSON.stringify(tills)).not.toContain(till.token);

    const {shortId} = await cardWithNote(token);
    expect((await get(`/cards/${shortId}/state`, till.token)).status).toBe(200);
    expect((await call('DELETE', `/tills/${till.till_id}`, token)).status).toBe(200);
    expect((await get(`/cards/${shortId}/state`, till.token)).status).toBe(401);
  });

  it('a till token cannot act as an operator', async () => {
    const token = await signIn();
    const till = await newTill(token);
    expect((await get('/registry/batches', till.token)).status).toBe(403);
    expect((await post('/tills', till.token, {name: 'x'})).status).toBe(403);
  });

  it('another operator cannot revoke a till, and their till cannot see this card', async () => {
    const token = await signIn();
    const mine = await newTill(token);
    const {shortId} = await cardWithNote(token);
    await hook('/test/operator', {name: 'second', password: 'another long password'});
    const other = await signIn('second', 'another long password');
    expect((await call('DELETE', `/tills/${mine.till_id}`, other)).status).toBe(404);
    const theirs = await newTill(other);
    expect((await get(`/cards/${shortId}/state`, theirs.token)).status).toBe(404);
    const route = `/cards/${shortId}/rejection-status`;
    expect((await post(route, null, {txid: txid(7)})).status).toBe(401);
    expect((await post(route, token, {txid: txid(7)})).status).toBe(403);
    expect((await post(route, theirs.token, {txid: txid(7)})).status).toBe(404);
    expect((await post(route, mine.token, {})).status).toBe(400);
  });
});

describe('till claims (docs/TILL-CLAIM.md)', () => {
  let ipSeq = 0;
  /** Each test's claims come from its own address, so the per-IP budget is the rate-limit test's alone. */
  const ip = () => `198.51.100.${(ipSeq += 1)}`;
  function start(name: unknown = 'StartOS till', from = ip()) {
    return SELF.fetch('https://r.test/till-claims', {
      method: 'POST',
      headers: {'Content-Type': 'application/json', 'CF-Connecting-IP': from},
      body: JSON.stringify({name}),
    });
  }
  type Started = {claim_id: string; code: string; poll_secret: string; expires_at: number};
  async function started(name = 'StartOS till'): Promise<Started> {
    const res = await start(name);
    expect(res.status).toBe(200);
    return (await res.json()) as Started;
  }
  const pollOf = (c: Started, secret = c.poll_secret) => post(`/till-claims/${c.claim_id}/poll`, null, {poll_secret: secret});

  it('checks claim expiration again when issuing the credential', async () => {
    const token = await signIn();
    const claim = await started();
    expect((await post(`/till-claims/${claim.code}/approve`, token, {})).status).toBe(200);
    const {pollClaim} = await import('../src/claims');
    await runInDurableObject(stub(), async (_, st) => {
      const expires = Number(st.storage.sql.exec('SELECT expires_at FROM till_claims WHERE claim_id=?', claim.claim_id).one().expires_at);
      const clock = vi.fn().mockReturnValueOnce(expires - 1).mockReturnValue(expires);
      await expect(pollClaim(st.storage, claim.claim_id, {poll_secret: claim.poll_secret}, clock)).rejects.toThrow('no claim');
      expect(st.storage.sql.exec('SELECT COUNT(*) AS n FROM tills').one().n).toBe(0);
    });
  });

  it('runs the whole flow: start, read, approve, poll pending then the token once, and the claim is gone', async () => {
    const c = await started('Front counter');
    expect(c.claim_id).toMatch(/^[0-9a-f]{32}$/);
    expect(c.poll_secret).toMatch(/^[0-9a-f]{64}$/);
    expect(c.code).toMatch(/^[2-9A-HJKMNP-Z]{4}-[2-9A-HJKMNP-Z]{4}$/);
    expect(c.expires_at - Date.now()).toBeGreaterThan(9 * 60 * 1000);

    expect(await (await pollOf(c)).json()).toEqual({ok: true, status: 'pending'});
    const token = await signIn();
    const read = await get(`/till-claims/${c.code}`, token);
    expect(read.status).toBe(200);
    expect(await read.json()).toEqual({ok: true, name: 'Front counter', created_at: expect.any(Number), expires_at: c.expires_at, status: 'pending'});
    expect((await post(`/till-claims/${c.code}/approve`, token, {})).status).toBe(200);
    expect(((await (await get(`/till-claims/${c.code}`, token)).json()) as {status: string}).status).toBe('approved');

    const res = await pollOf(c);
    expect(res.status).toBe(200);
    const done = (await res.json()) as {status: string; till_id: number; token: string};
    expect(done).toEqual(expect.objectContaining({status: 'approved', till_id: expect.any(Number)}));
    expect(done.token).toMatch(/^till_[0-9a-f]{64}$/);
    // Once: the claim is gone for the till and for the operator.
    expect((await pollOf(c)).status).toBe(404);
    expect((await get(`/till-claims/${c.code}`, token)).status).toBe(404);

    // The token is a till's like any other, listed under the approving operator.
    const {tills} = (await (await get('/tills', token)).json()) as {tills: {till_id: number; name: string}[]};
    expect(tills).toEqual([expect.objectContaining({till_id: done.till_id, name: 'Front counter'})]);
    expect((await post('/registry/federation-keys', token, {federation_id: FED, mint_version: 'v1', tbs_pks: TBS_PKS})).status).toBe(200);
    expect((await post('/federations', done.token, {federation_id: FED, tbs_pks: TBS_PKS})).status).toBe(200);
    const {shortId} = await cardWithNote(token);
    expect((await get(`/cards/${shortId}/state`, done.token)).status).toBe(200);
  });

  it('takes the code in any case, with or without the dash', async () => {
    const token = await signIn();
    const c = await started();
    const bare = c.code.replace('-', '');
    expect((await get(`/till-claims/${bare.toLowerCase()}`, token)).status).toBe(200);
    expect((await get(`/till-claims/${c.code.toLowerCase()}`, token)).status).toBe(200);
    expect((await post(`/till-claims/${bare}/approve`, token, {})).status).toBe(200);
    expect(((await (await pollOf(c)).json()) as {status: string}).status).toBe('approved');
  });

  it('answers a wrong poll secret, an unknown claim and a malformed one 404, alike', async () => {
    const c = await started();
    for (const res of [
      await pollOf(c, 'f'.repeat(64)),
      await post(`/till-claims/${'0'.repeat(32)}/poll`, null, {poll_secret: c.poll_secret}),
      await pollOf(c, 'nope'),
    ]) {
      expect(res.status).toBe(404);
      expect(await res.json()).toEqual({ok: false, reason: 'no claim'});
    }
    const token = await signIn();
    expect((await get('/till-claims/AAAA-AAAA', token)).status).toBe(404);
    expect((await get('/till-claims/0OIL-1234', token)).status).toBe(404);
    expect((await post('/till-claims/AAAA-AAAA/approve', token, {})).status).toBe(404);
    // The right secret still works after the wrong ones.
    expect((await pollOf(c)).status).toBe(200);
  });

  it('answers an expired claim 404 everywhere, and sweeps it', async () => {
    const token = await signIn();
    const c = await started();
    await runInDurableObject(stub(), async (_i, state) => {
      state.storage.sql.exec('UPDATE till_claims SET expires_at = ? WHERE claim_id = ?', Date.now() - 1, c.claim_id);
    });
    expect((await get(`/till-claims/${c.code}`, token)).status).toBe(404);
    expect((await post(`/till-claims/${c.code}/approve`, token, {})).status).toBe(404);
    expect((await pollOf(c)).status).toBe(404);
    await runInDurableObject(stub(), async (_i, state) => {
      expect(state.storage.sql.exec('SELECT COUNT(*) AS n FROM till_claims').one()).toEqual({n: 0});
    });
  });

  it('keeps an approved claim for a till that polls after the pending window, then lets it go', async () => {
    const token = await signIn();
    const late = await started('Asleep at approval');
    const never = await started('Never comes back');
    for (const c of [late, never]) expect((await post(`/till-claims/${c.code}/approve`, token, {})).status).toBe(200);
    const sevenDays = 7 * 24 * 60 * 60 * 1000;
    await runInDurableObject(stub(), async (_i, state) => {
      const row = state.storage.sql.exec('SELECT expires_at, approved_at FROM till_claims WHERE claim_id = ?', late.claim_id).one();
      expect(Number(row.expires_at) - Number(row.approved_at)).toBe(sevenDays);
      // Past both claims' first 10 minutes, and past the second one's approved window.
      state.storage.sql.exec('UPDATE till_claims SET created_at = created_at - ?', 60 * 60 * 1000);
      state.storage.sql.exec('UPDATE till_claims SET expires_at = ? WHERE claim_id = ?', Date.now() - 1, never.claim_id);
    });
    const res = await pollOf(late);
    expect(res.status).toBe(200);
    expect(((await res.json()) as {status: string}).status).toBe('approved');
    expect((await pollOf(never)).status).toBe(404);
  });

  it('answers a second approve 409; another operator neither sees nor approves an approved claim', async () => {
    const token = await signIn();
    const c = await started();
    await hook('/test/operator', {name: 'second', password: 'another long password'});
    const other = await signIn('second', 'another long password');
    expect((await post(`/till-claims/${c.code}/approve`, token, {})).status).toBe(200);
    const again = await post(`/till-claims/${c.code}/approve`, token, {});
    expect(again.status).toBe(409);
    expect((await get(`/till-claims/${c.code}`, other)).status).toBe(404);
    expect((await post(`/till-claims/${c.code}/approve`, other, {})).status).toBe(404);
    // The till lands under the operator who approved it.
    const done = (await (await pollOf(c)).json()) as {till_id: number};
    const theirs = (await (await get('/tills', other)).json()) as {tills: unknown[]};
    expect(theirs.tills).toEqual([]);
    const mine = (await (await get('/tills', token)).json()) as {tills: {till_id: number}[]};
    expect(mine.tills.map(t => t.till_id)).toEqual([done.till_id]);
  });

  it('is for operators only: no token is 401, a till token is 403', async () => {
    const token = await signIn();
    const till = await newTill(token);
    const c = await started();
    expect((await get(`/till-claims/${c.code}`, null)).status).toBe(401);
    expect((await post(`/till-claims/${c.code}/approve`, till.token, {})).status).toBe(403);
    expect((await get(`/till-claims/${c.code}`, till.token)).status).toBe(403);
  });

  it('refuses a name that is empty, too long or carries control characters', async () => {
    for (const name of ['', '   ', 'x'.repeat(65), 'bad\nname', 7, null]) {
      expect((await start(name)).status).toBe(400);
    }
    expect((await start('Café till ☕')).status).toBe(200);
  });

  it('rate limits starts per IP (429) while another address still gets through', async () => {
    const from = '203.0.113.9';
    for (let i = 0; i < 10; i += 1) expect((await start('t', from)).status).toBe(200);
    const res = await start('t', from);
    expect(res.status).toBe(429);
    expect(((await res.json()) as {ok: boolean}).ok).toBe(false);
    expect((await start('t', '203.0.113.10')).status).toBe(200);
  });

  it('caps pending claims across the registry (429); approved and expired ones stop counting', async () => {
    await runInDurableObject(stub(), async (_i, state) => {
      const sql = state.storage.sql;
      for (let i = 0; i < 200; i += 1) {
        sql.exec(
          `INSERT INTO till_claims (claim_id, code, name, poll_secret_hash, created_at, expires_at) VALUES (?, ?, 'x', ?, ?, ?)`,
          i.toString(16).padStart(32, '0'), `T${i.toString().padStart(7, '0')}`, 'a'.repeat(64), Date.now(), Date.now() + 600_000,
        );
      }
    });
    expect((await start()).status).toBe(429);
    // An approved claim waits for its till for days; it does not hold a pending place.
    await runInDurableObject(stub(), async (_i, state) => {
      state.storage.sql.exec('UPDATE till_claims SET approved_by = 1, approved_at = ? WHERE claim_id = ?', Date.now(), '0'.repeat(32));
    });
    expect((await start()).status).toBe(200);
    expect((await start()).status).toBe(429);
    await runInDurableObject(stub(), async (_i, state) => {
      state.storage.sql.exec('UPDATE till_claims SET expires_at = ? WHERE claim_id < ?', Date.now() - 1, '0'.repeat(30) + '10');
    });
    expect((await start()).status).toBe(200);
  });

  it('keeps claims and their secrets out of the backup', async () => {
    const token = await signIn();
    const pending = await started('pending one');
    const approved = await started('approved one');
    expect((await post(`/till-claims/${approved.code}/approve`, token, {})).status).toBe(200);
    const res = await stub().fetch('https://registry.internal/internal/backup', {method: 'POST'});
    expect(res.status).toBe(200);
    const {key} = (await res.json()) as {key: string};
    const snap = await decrypt(await (await env.BACKUPS!.get(key))!.text(), BACKUP_IDENTITY);
    expect(Object.keys(snap.tables)).not.toContain('till_claims');
    expect(Object.keys(snap.tables)).not.toContain('till_claim_budget');
    const text = JSON.stringify(snap);
    for (const c of [pending, approved]) {
      expect(text).not.toContain(c.claim_id);
      expect(text).not.toContain(c.poll_secret);
      expect(text).not.toContain(c.code);
      expect(text).not.toContain(await sha256Hex(c.poll_secret));
    }
    expect(text).not.toContain('poll_secret_hash');
  });
});

describe('card state', () => {
  it('starts at version 0 with the provisioned keys', async () => {
    const token = await signIn();
    const {shortId} = await cardWithNote(token);
    const s = await state(token, shortId);
    expect(s.version).toBe(0);
    expect(s.slots.map(x => x.pubkey)).toEqual(slots(shortId));
    expect(s.notes).toEqual([expect.objectContaining({slot: 0, status: 'live', amount_msat: 1_024_000})]);
  });

  it('only a till records a charge', async () => {
    const token = await signIn();
    const {shortId} = await cardWithNote(token);
    expect((await post(`/cards/${shortId}/intent`, token, intent(0))).status).toBe(403);
  });

  it('records an intent: change pending, version bumped, replay answers the same', async () => {
    const token = await signIn();
    const till = await newTill(token);
    const {shortId} = await cardWithNote(token);
    const res = await post(`/cards/${shortId}/intent`, till.token, intent(0));
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ok: true, version: 1, replayed: false});
    const s = await state(till.token, shortId);
    expect(s.open_txs.map(t => t.txid)).toEqual([txid(7)]);
    expect(s.notes.find(n => n.slot === 1)).toEqual(expect.objectContaining({status: 'pending', signature: null}));

    const replay = await post(`/cards/${shortId}/intent`, till.token, intent(0));
    expect(await replay.json()).toEqual({ok: true, version: 1, replayed: true});
  });

  it('answers 409 to a stale version', async () => {
    const token = await signIn();
    const till = await newTill(token);
    const {shortId} = await cardWithNote(token);
    const res = await post(`/cards/${shortId}/intent`, till.token, intent(3));
    expect(res.status).toBe(409);
    expect(((await res.json()) as {reason: string}).reason).toMatch(/version 0, not 3/);
  });

  it('answers 409 to a different body under a recorded txid, and to a second open charge', async () => {
    const token = await signIn();
    const till = await newTill(token);
    const {shortId} = await cardWithNote(token);
    await post(`/cards/${shortId}/intent`, till.token, intent(0));
    expect((await post(`/cards/${shortId}/intent`, till.token, intent(1, {client_ref: 'sale-2'}))).status).toBe(409);
    expect((await post(`/cards/${shortId}/intent`, till.token, intent(1, {txid: txid(8)}))).status).toBe(409);
  });

  it('answers 409 to an input that is not a live note, and to change into an occupied slot', async () => {
    const token = await signIn();
    const till = await newTill(token);
    const {shortId} = await cardWithNote(token);
    expect((await post(`/cards/${shortId}/intent`, till.token, intent(0, {inputs: [nonce(9)]}))).status).toBe(409);
    const occupied = intent(0, {
      change: [{slot: 0, amount_msat: 1_000, nonce: nonce(3), blinding_key: 'e'.repeat(64), out_idx: 1}],
    });
    expect((await post(`/cards/${shortId}/intent`, till.token, occupied)).status).toBe(409);
  });

  it.each(['v1', 'v2'] as const)('accepted %s charge keeps its spent input after a second till reports a late rejection', async version => {
    const token = await signIn();
    const till = await newTill(token, 'sale', version);
    const other = await newTill(token, 'reconciliation', version);
    const {shortId} = await cardWithNote(token);
    // The change goes under slot 1's current key, as a till's change does.
    const change = '02' + slots(shortId)[1]!;
    await post(`/cards/${shortId}/intent`, till.token, intent(0, {change: [{slot: 1, amount_msat: 24_000, nonce: change, blinding_key: 'e'.repeat(64), out_idx: 1}]}));
    expect((await post(`/cards/${shortId}/outcome`, till.token, {txid: txid(7), accepted: true, change: []})).status).toBe(400);
    const signed = {txid: txid(7), tx_hex: 'cd'.repeat(120)};
    expect((await post(`/cards/${shortId}/submitted`, till.token, signed)).status).toBe(200);
    const outcome = {txid: txid(7), accepted: true, change: [{nonce: change, signature: toHex(messageOf(fromHex(change), version).multiply(tierSecret(24_000)).toBytes())}]};
    const res = await post(`/cards/${shortId}/outcome`, till.token, outcome);
    // The answer carries the registry's signature on the new note (DESIGN § 6).
    const answered = (await res.json()) as {notes: {reg_sig: string}[]};
    expect(answered).toEqual({ok: true, version: 3, replayed: false, notes: [{slot: 1, nonce: change, reg_sig: expect.stringMatching(/^30[0-9a-f]+$/)}]});
    const s = await state(till.token, shortId);
    expect(s.open_txs).toEqual([]);
    expect(s.notes).toEqual([expect.objectContaining({slot: 1, status: 'live', signature: toHex(messageOf(fromHex(change), version).multiply(tierSecret(24_000)).toBytes()), amount_msat: 24_000})]);
    expect(await (await post(`/cards/${shortId}/outcome`, till.token, outcome)).json()).toEqual({ok: true, version: 3, replayed: true, notes: answered.notes});
    for (const path of ['rejection', 'outcome']) {
      const late = {txid: signed.txid, accepted: false, observed_signed_hex: signed.tx_hex};
      expect((await post(`/cards/${shortId}/${path}`, other.token, late)).status).toBe(409);
      expect(await state(other.token, shortId)).toEqual(s);
    }
    const releases = await runInDurableObject(stub(), (_, st) =>
      st.storage.sql.exec('SELECT 1 FROM releases WHERE short_id=? AND txid=?', shortId, signed.txid).toArray().length);
    expect(releases).toBe(0);
  });

  it('rejected: change dead, inputs still live', async () => {
    const token = await signIn();
    const till = await newTill(token);
    const {shortId} = await cardWithNote(token);
    await post(`/cards/${shortId}/intent`, till.token, intent(0));
    expect((await post(`/cards/${shortId}/outcome`, till.token, {txid: txid(7), accepted: false})).status).toBe(200);
    const s = await state(till.token, shortId);
    expect(s.notes).toEqual([expect.objectContaining({slot: 0, status: 'live'})]);
  });

  it('a second till finishes a charge the first one left open', async () => {
    const token = await signIn();
    const first = await newTill(token, 'first');
    const second = await newTill(token, 'second');
    const {shortId} = await cardWithNote(token);
    await post(`/cards/${shortId}/intent`, first.token, intent(0));
    const s = await state(second.token, shortId);
    expect(s.open_txs.map(t => t.txid)).toEqual([txid(7)]);
    const res = await post(`/cards/${shortId}/outcome`, second.token, {
      txid: txid(7),
      accepted: true,
      change: [{nonce: nonce(2), signature: sign(nonce(2), 24_000)}],
    });
    expect(res.status).toBe(200);
  });

  it('takes the signed bytes once for an open charge; a repeat replays, other bytes are 409', async () => {
    const token = await signIn();
    const till = await newTill(token);
    const {shortId} = await cardWithNote(token);
    await post(`/cards/${shortId}/intent`, till.token, intent(0));
    const signed = {txid: txid(7), tx_hex: 'cd'.repeat(120)};
    expect((await post(`/cards/${shortId}/submitted`, till.token, signed)).status).toBe(200);
    expect((await post(`/cards/${shortId}/submitted`, till.token, signed)).status).toBe(200);
    expect((await post(`/cards/${shortId}/submitted`, till.token, {...signed, tx_hex: 'ef'.repeat(120)})).status).toBe(409);
    const s = (await (await get(`/cards/${shortId}/state`, till.token)).json()) as {
      open_txs: {txid: string; signed_hex: string | null}[];
    };
    expect(s.open_txs).toEqual([expect.objectContaining({txid: txid(7), signed_hex: signed.tx_hex})]);
    expect((await post(`/cards/${shortId}/submitted`, token, signed)).status).toBe(403);
    expect((await post(`/cards/${shortId}/submitted`, till.token, {...signed, txid: txid(8)})).status).toBe(404);
  });

  it('refuses signed bytes for a charge another till already recorded rejected', async () => {
    const token = await signIn();
    const first = await newTill(token, 'first');
    const second = await newTill(token, 'second');
    const {shortId} = await cardWithNote(token);
    await post(`/cards/${shortId}/intent`, first.token, intent(0));
    const open = (await (await get(`/cards/${shortId}/state`, second.token)).json()) as {
      open_txs: {signed_hex: string | null}[];
    };
    expect(open.open_txs[0]!.signed_hex).toBeNull();
    await post(`/cards/${shortId}/outcome`, second.token, {txid: txid(7), accepted: false});
    const late = await post(`/cards/${shortId}/submitted`, first.token, {txid: txid(7), tx_hex: 'cd'.repeat(120)});
    expect(late.status).toBe(409);
    const status = await post(`/cards/${shortId}/rejection-status`, first.token, {txid: txid(7)});
    expect(await status.json()).toEqual({ok: true, short_id: shortId, txid: txid(7), observed_signed_hex: null});
  });

  it('keeps a reported signed rejection held and reconciles a later acceptance', async () => {
    const token = await signIn();
    const till = await newTill(token);
    const {shortId} = await cardWithNote(token);
    await post(`/cards/${shortId}/intent`, till.token, intent(0));
    const signed = {txid: txid(7), tx_hex: 'cd'.repeat(120)};
    expect((await post(`/cards/${shortId}/submitted`, till.token, signed)).status).toBe(200);
    const url = `/cards/${shortId}/rejection`;
    const reject = {txid: signed.txid, accepted: false};
    expect((await post(`/cards/${shortId}/outcome`, till.token, reject)).status).toBe(409);
    expect((await post(url, till.token, {...reject, accepted: true})).status).toBe(400);
    expect((await post(url, till.token, reject)).status).toBe(409);
    expect((await post(url, till.token, {...reject, observed_signed_hex: 'ab'})).status).toBe(409);
    const current = await state(till.token, shortId);
    expect(current.open_txs).toEqual([expect.objectContaining({signed_hex: signed.tx_hex})]);
    const checked = {...reject, observed_signed_hex: signed.tx_hex};
    for (const path of ['rejection', 'outcome']) {
      expect((await post(`/cards/${shortId}/${path}`, till.token, checked)).status).toBe(409);
      expect(await state(till.token, shortId)).toEqual(current);
    }
    const accepted = {txid: signed.txid, accepted: true, change: [{nonce: nonce(2), signature: sign(nonce(2), 24_000)}]};
    expect((await post(`/cards/${shortId}/outcome`, till.token, accepted)).status).toBe(200);
    expect((await state(till.token, shortId)).open_txs).toEqual([]);
  });

  it('leaves legacy signed rejection receipts inconclusive, including after a retry', async () => {
    const operator = await signIn();
    const till = await newTill(operator);
    const {shortId} = await cardWithNote(operator);
    const id = txid(7);
    const signed = 'cd'.repeat(120);
    await post(`/cards/${shortId}/intent`, till.token, intent(0));
    await post(`/cards/${shortId}/submitted`, till.token, {txid: id, tx_hex: signed});
    await runInDurableObject(stub(), (_, st) => {
      st.storage.sql.exec("UPDATE card_txs SET status='rejected', outcome=? WHERE txid=?",
        JSON.stringify({accepted:false,change:[],matched_signed_rejection:true,releases_complete:true}), id);
      st.storage.sql.exec('INSERT INTO releases VALUES (?,0,?,?,1)',shortId,id,'historical');
    });
    const state = await (await get(`/cards/${shortId}/state`,till.token)).json() as {releases: unknown[]};
    expect(state.releases).toEqual([]);
    const response = await post(`/cards/${shortId}/rejection-status`, till.token, {txid: id});
    expect(await response.json()).toMatchObject({observed_signed_hex: null});
    expect((await post(`/cards/${shortId}/rejection`, till.token, {txid:id,accepted:false,observed_signed_hex:signed})).status).toBe(409);
  });

  it('an accepted charge still answers 200 to a repeat of its bytes', async () => {
    const token = await signIn();
    const till = await newTill(token);
    const {shortId} = await cardWithNote(token);
    await post(`/cards/${shortId}/intent`, till.token, intent(0));
    const signed = {txid: txid(7), tx_hex: 'cd'.repeat(120)};
    expect((await post(`/cards/${shortId}/submitted`, till.token, signed)).status).toBe(200);
    const accepted = await post(`/cards/${shortId}/outcome`, till.token, {
      txid: txid(7),
      accepted: true,
      change: [{nonce: nonce(2), signature: sign(nonce(2), 24_000)}],
    });
    expect(accepted.status).toBe(200);
    const read = await post(`/cards/${shortId}/rejection-status`, till.token, {txid: signed.txid});
    expect(await read.json()).toEqual({ok: true, short_id: shortId, txid: signed.txid, observed_signed_hex: null});
    const again = await post(`/cards/${shortId}/submitted`, till.token, signed);
    expect(again.status).toBe(200);
    expect(await again.json()).toEqual(expect.objectContaining({ok: true, replayed: true}));
    expect((await post(`/cards/${shortId}/submitted`, till.token, {...signed, tx_hex: 'ef'.repeat(120)})).status).toBe(409);
  });

  it('renews a spent slot’s key, never one that backs a note, and only from the key on record', async () => {
    const token = await signIn();
    const till = await newTill(token);
    const {shortId} = await cardWithNote(token);
    await hook('/test/note', {short_id: shortId, nonce: nonce(5), slot: 2, amount_msat: 2_048_000, signature: 'c'.repeat(96)});
    const old = slots(shortId)[2]!;
    const renew = (version: number, over: Record<string, unknown> = {}) =>
      call('PUT', `/cards/${shortId}/slots/2`, till.token, {version, old_pubkey: old, pubkey: key(50), ...over});
    expect((await renew(0)).status).toBe(409); // slot 2 backs the live note

    const spend = intent(0, {
      inputs: [nonce(5)],
      change: [{slot: 3, amount_msat: 24_000, nonce: nonce(6), blinding_key: 'e'.repeat(64), out_idx: 1}],
    });
    await post(`/cards/${shortId}/intent`, till.token, spend);
    await post(`/cards/${shortId}/outcome`, till.token, {txid: txid(7), accepted: true, change: [{nonce: nonce(6), signature: sign(nonce(6), 24_000)}]});
    expect((await renew(2, {old_pubkey: key(77)})).status).toBe(409);
    expect((await renew(1)).status).toBe(409); // stale version
    const ok = await renew(2);
    expect(await ok.json()).toEqual({ok: true, version: 3});
    expect((await state(till.token, shortId)).slots[2]!.pubkey).toBe(key(50));
    // The provisioning row still re-posts cleanly: it is compared as provisioned.
    const batchId = ((await (await get('/registry/batches', token)).json()) as {batches: {batch_id: number}[]}).batches[0]!.batch_id;
    expect((await post('/registry/cards', token, card({batch_id: batchId}))).status).toBe(200);
  });
});

describe('O3: loads, burned keys and slot 0', () => {
  /** Slot `n`'s key as a note nonce (even parity), the way the sidecar writes it. */
  const keyNonce = (shortId: string, n: number) => '02' + slots(shortId)[n]!;

  it('takes a load (no inputs, no tx_hex) from a till and finishes it like a charge', async () => {
    const token = await signIn();
    const till = await newTill(token);
    const batchId = await newBatch(token);
    const shortId = '0a0b0c0d';
    await post('/registry/cards', token, card({short_id: shortId, batch_id: batchId}));
    const load = {
      version: 0,
      txid: txid(9),
      client_ref: 'issue-1',
      inputs: [],
      change: [{slot: 1, amount_msat: 4_096_000, nonce: keyNonce(shortId, 1), blinding_key: 'e'.repeat(64), out_idx: 0}],
    };
    const res = await post(`/cards/${shortId}/intent`, till.token, load);
    expect(await res.json()).toEqual({ok: true, version: 1, replayed: false});
    expect(await (await post(`/cards/${shortId}/intent`, till.token, load)).json()).toEqual({ok: true, version: 1, replayed: true});
    const sig = {txid: txid(9), accepted: true, change: [{nonce: keyNonce(shortId, 1), signature: sign(keyNonce(shortId, 1), 4_096_000)}]};
    expect((await post(`/cards/${shortId}/outcome`, till.token, sig)).status).toBe(200);
    const s = await state(till.token, shortId);
    expect(s.notes).toEqual([expect.objectContaining({slot: 1, status: 'live', amount_msat: 4_096_000})]);
    expect(s.open_txs).toEqual([]);
  });

  it('refuses a load with no notes, and a charge without tx_hex', async () => {
    const token = await signIn();
    const till = await newTill(token);
    const {shortId} = await cardWithNote(token);
    expect((await post(`/cards/${shortId}/intent`, till.token, intent(0, {inputs: [], change: []}))).status).toBe(400);
    expect((await post(`/cards/${shortId}/intent`, till.token, intent(0, {tx_hex: undefined}))).status).toBe(400);
  });

  it('reports a spent note while its key is unrenewed, and refuses change under that key', async () => {
    const token = await signIn();
    const till = await newTill(token);
    const batchId = await newBatch(token);
    const shortId = '0a0b0c0e';
    await post('/registry/cards', token, card({short_id: shortId, batch_id: batchId}));
    await hook('/test/note', {short_id: shortId, nonce: keyNonce(shortId, 2), slot: 2, amount_msat: 2_048_000, signature: 'c'.repeat(96)});
    const spend = intent(0, {
      inputs: [keyNonce(shortId, 2)],
      change: [{slot: 3, amount_msat: 24_000, nonce: keyNonce(shortId, 3), blinding_key: 'e'.repeat(64), out_idx: 1}],
    });
    await post(`/cards/${shortId}/intent`, till.token, spend);
    await post(`/cards/${shortId}/outcome`, till.token, {txid: txid(7), accepted: true, change: [{nonce: keyNonce(shortId, 3), signature: sign(keyNonce(shortId, 3), 24_000)}]});
    const s = await state(till.token, shortId);
    expect(s.notes.map(n => [n.slot, n.status])).toEqual([[2, 'spent'], [3, 'live']]);
    // Change back into slot 2 under its burned key is refused, not a 500.
    const reuse = intent(2, {
      txid: txid(8),
      inputs: [keyNonce(shortId, 3)],
      change: [{slot: 2, amount_msat: 1_000, nonce: keyNonce(shortId, 2), blinding_key: 'e'.repeat(64), out_idx: 1}],
    });
    const res = await post(`/cards/${shortId}/intent`, till.token, reuse);
    expect(res.status).toBe(409);
    expect(((await res.json()) as {reason: string}).reason).toMatch(/renew slot 2/);
    // Once renewed, the old key's history is no longer reported.
    const renewed = await call('PUT', `/cards/${shortId}/slots/2`, till.token, {version: 2, old_pubkey: slots(shortId)[2], pubkey: key(60)});
    expect(renewed.status).toBe(200);
    expect((await state(till.token, shortId)).notes.map(n => n.slot)).toEqual([3]);
  });

  it('never renews slot 0: its key is the short id', async () => {
    const token = await signIn();
    const till = await newTill(token);
    const batchId = await newBatch(token);
    const shortId = '0a0b0c0f';
    await post('/registry/cards', token, card({short_id: shortId, batch_id: batchId}));
    const res = await call('PUT', `/cards/${shortId}/slots/0`, till.token, {version: 0, old_pubkey: slots(shortId)[0], pubkey: key(61)});
    expect(res.status).toBe(409);
  });
});

describe('federation names', () => {
  it('a till reports the name; its operator reads it, another operator does not', async () => {
    const token = await signIn();
    const till = await newTill(token);
    expect((await post('/federations', till.token, {federation_id: FED, name: '  Island Bitcoin  '})).status).toBe(200);
    expect((await post('/federations', till.token, {federation_id: FED, name: 'Island Bitcoin Fed'})).status).toBe(200);
    const res = await get('/registry/federations', token);
    expect(res.status).toBe(200);
    expect(((await res.json()) as {federations: unknown[]}).federations).toEqual([
      expect.objectContaining({federation_id: FED, name: 'Island Bitcoin Fed'}),
    ]);
    await hook('/test/operator', {name: 'other', password: PASSWORD});
    const other = await signIn('other');
    expect(((await (await get('/registry/federations', other)).json()) as {federations: unknown[]}).federations).toEqual([]);
  });

  it('only a till reports a name, and only for a decoded id with a real name', async () => {
    const token = await signIn();
    const till = await newTill(token);
    expect((await post('/federations', token, {federation_id: FED, name: 'x'})).status).toBe(403);
    expect((await post('/federations', till.token, {federation_id: 'fed11abc', name: 'x'})).status).toBe(400);
    expect((await post('/federations', till.token, {federation_id: FED, name: '   '})).status).toBe(400);
    expect((await get('/registry/federations', till.token)).status).toBe(403);
  });
});

describe('O4: mint keys, and every live note verified', () => {
  it('takes a federation’s tier keys once; the same set replays, another set is 409', async () => {
    const token = await signIn();
    const till = await newTill(token); // posts TBS_PKS for FED
    expect((await post('/federations', till.token, {federation_id: FED, tbs_pks: TBS_PKS})).status).toBe(200);
    const other = {...TBS_PKS, '1000': TBS_PKS['24000']};
    expect((await post('/federations', till.token, {federation_id: FED, tbs_pks: other})).status).toBe(409);
    // Keys without a name are fine; neither is not; a key that is not a G2 point is refused.
    const fed2 = 'c'.repeat(64);
    expect((await post('/federations', till.token, {federation_id: fed2})).status).toBe(400);
    expect((await post('/federations', till.token, {federation_id: fed2, tbs_pks: {'1000': 'ab'.repeat(96)}})).status).toBe(400);
    expect((await post('/federations', till.token, {federation_id: fed2, tbs_pks: {'0': TBS_PKS['1000']}})).status).toBe(400);
    expect((await post('/federations', token, {federation_id: fed2, tbs_pks: TBS_PKS})).status).toBe(403);
    // Keys alone make no name row.
    expect(((await (await get('/registry/federations', token)).json()) as {federations: unknown[]}).federations).toEqual([]);
  });

  it('enrolls the initial mint configuration only under an operator session and scopes trust by operator', async () => {
    const token = await signIn();
    const {token: till} = await (await post('/tills', token, {name: 'front'})).json() as {token: string};
    const config = {federation_id: FED, mint_version: 'v1', tbs_pks: TBS_PKS};
    const approve = (where: string, keys = config) => post('/registry/federation-keys', where, keys);
    expect((await approve(till)).status).toBe(403);
    await hook('/test/operator', {name: 'second', password: PASSWORD});
    expect((await approve(await signIn('second'))).status).toBe(200);
    expect((await post('/federations', till, config)).status).toBe(409);
    expect((await approve(token)).status).toBe(200);
    expect((await approve(token)).status).toBe(200);
    expect((await post('/federations', till, config)).status).toBe(200);
    const conflicting = {...config, tbs_pks: {'1000': TBS_PKS['1000']!}};
    expect((await approve(token, conflicting)).status).toBe(409);
    expect((await post('/federations', till, config)).status).toBe(200);
  });

  it('keeps the card version and pending outcome intact when change contains repeated identifiers', async () => {
    const token = await signIn();
    const till = await newTill(token);
    const {shortId} = await cardWithNote(token);
    const path = `/cards/${shortId}`;
    const first = {slot: 1, nonce: nonce(2), amount_msat: 24000, blinding_key: 'e'.repeat(64), out_idx: 1};
    const second = {...first, slot: 2, nonce: nonce(3), out_idx: 2};
    for (const invalid of [{...second, nonce: first.nonce}, {...second, out_idx: first.out_idx}]) {
      expect((await post(path + '/intent', till.token, intent(0, {change: [first, invalid]}))).status).toBe(400);
    }
    expect((await state(token, shortId)).version).toBe(0);
    expect((await post(path + '/intent', till.token, intent(0))).status).toBe(200);
    const entry = {nonce: first.nonce, signature: sign(first.nonce, first.amount_msat)};
    const outcome = (change: typeof entry[]) => post(path + '/outcome', till.token, {txid: txid(7), accepted: true, change});
    expect((await outcome([entry, entry])).status).toBe(400);
    expect((await state(token, shortId)).version).toBe(1);
    expect((await outcome([entry])).status).toBe(200);
  });

  it('records each federation’s mint scheme with its keys and preserves it on replay', async () => {
    const token = await signIn();
    const till = await newTill(token);
    const report = {federation_id: 'c'.repeat(64), tbs_pks: TBS_PKS, mint_version: 'v2'};
    const v2 = '/federations/mintv2';
    expect((await post(v2, token, report)).status).toBe(403);
    expect((await post('/federations', till.token, report)).status).toBe(400);
    expect((await post(v2, till.token, {...report, federation_id: FED, name: 'invalid update'})).status).toBe(409);
    expect(await (await get('/registry/federations', token)).json()).toMatchObject({federations: []});
    expect((await post(v2, till.token, report)).status).toBe(409);
    expect((await post('/registry/federation-keys', token, report)).status).toBe(200);
    const registered = await post(v2, till.token, report);
    expect(registered.status).toBe(200);
    expect(await registered.json()).toEqual({ok: true, mint_version: 'v2', federation_id: report.federation_id});
    expect((await post(v2, till.token, report)).status).toBe(200);
    expect((await post('/federations', till.token, {...report, mint_version: 'v1'})).status).toBe(409);
  });

  it('refuses a till’s outcome whose change signature the federation did not make, and changes nothing', async () => {
    const token = await signIn();
    const till = await newTill(token);
    const {shortId} = await cardWithNote(token);
    await post(`/cards/${shortId}/intent`, till.token, intent(0));
    for (const signature of [
      'c'.repeat(96), // not a point
      sign(nonce(3), 24_000), // a real signature, on another nonce
      sign(nonce(2), 1_000), // the right nonce, another tier's key
    ]) {
      const res = await post(`/cards/${shortId}/outcome`, till.token, {txid: txid(7), accepted: true, change: [{nonce: nonce(2), signature}]});
      expect(res.status).toBe(422);
    }
    const s = await state(till.token, shortId);
    expect(s.open_txs.map(t => t.txid)).toEqual([txid(7)]);
    expect(s.notes.map(n => [n.slot, n.status])).toEqual([[0, 'live'], [1, 'pending']]);
    expect((await post(`/cards/${shortId}/outcome`, till.token, {txid: txid(7), accepted: true, change: [{nonce: nonce(2), signature: sign(nonce(2), 24_000)}]})).status).toBe(200);
  });

  it('refuses an accepted outcome while no till has reported the federation’s keys', async () => {
    const token = await signIn();
    const res = await post('/tills', token, {name: 'keyless'});
    const till = (await res.json()) as {token: string};
    const {shortId} = await cardWithNote(token);
    await post(`/cards/${shortId}/intent`, till.token, intent(0));
    const out = await post(`/cards/${shortId}/outcome`, till.token, {txid: txid(7), accepted: true, change: [{nonce: nonce(2), signature: sign(nonce(2), 24_000)}]});
    expect(out.status).toBe(422);
    expect(((await out.json()) as {reason: string}).reason).toMatch(/mint keys/);
    // A rejection needs no keys.
    expect((await post(`/cards/${shortId}/outcome`, till.token, {txid: txid(7), accepted: false})).status).toBe(200);
  });
});

describe('O4: holder loading', () => {
  const keyNonce = (shortId: string, n: number) => '02' + slots(shortId)[n]!;
  const BK = 'e'.repeat(64);

  /** A provisioned card with no notes, and a till of its operator that reported the mint keys. */
  async function freshCard(shortId = '1a2b3c4d') {
    const token = await signIn();
    const till = await newTill(token);
    const batchId = await newBatch(token);
    expect((await post('/registry/cards', token, card({short_id: shortId, batch_id: batchId}))).status).toBe(200);
    return {token, till, shortId};
  }

  function load(shortId: string, version: number, notes: [slot: number, amount: number][], t = txid(20)) {
    return {
      version,
      txid: t,
      notes: notes.map(([slot, amount], i) => ({slot, amount_msat: amount, nonce: keyNonce(shortId, slot), blinding_key: BK, out_idx: i})),
    };
  }
  function signed(shortId: string, notes: [slot: number, amount: number][], t = txid(20)) {
    return {txid: t, notes: notes.map(([slot, amount]) => ({nonce: keyNonce(shortId, slot), signature: sign(keyNonce(shortId, slot), amount)}))};
  }
  const slotsOf = async (shortId: string) => {
    const res = await get(`/cards/${shortId}/slots`, null);
    expect(res.status).toBe(200);
    return (await res.json()) as {version: number; federation_id: string; free: {slot: number; pubkey: string}[]};
  };

  it('answers the free slot keys without a token, and nothing about balances', async () => {
    const {shortId} = await freshCard();
    await hook('/test/note', {short_id: shortId, nonce: keyNonce(shortId, 2), slot: 2, amount_msat: 2_048_000, signature: 'c'.repeat(96)});
    const res = await get(`/cards/${shortId}/slots`, null);
    expect(res.status).toBe(200);
    const body = (await res.json()) as Record<string, unknown>;
    expect(Object.keys(body).sort()).toEqual(['federation_id', 'free', 'ok', 'slot_count', 'unkeyed_slots', 'version']);
    expect(body.slot_count).toBe(8);
    expect(body.unkeyed_slots).toEqual([]);
    expect(body.federation_id).toBe(FED);
    expect((body.free as {slot: number}[]).map(f => f.slot)).toEqual([0, 1, 3, 4, 5, 6, 7]);
    expect(JSON.stringify(body)).not.toMatch(/amount|signature|notes|2048000/);
  });

  it('binds an invoice to the registered key and verifies a tapped full key on request', async () => {
    const {shortId, token} = await freshCard();
    const pub = p256.getPublicKey(new Uint8Array(32).fill(7), false);
    const cert = (await (await post(`/registry/cards/${shortId}/attestation`, token, {attest_pub: toHex(pub)})).json() as {cert:string}).cert;
    const attest = cert.slice(66,132);
    const url = `https://r.test/cards/${shortId}/slots`;
    const slot0 = slots(shortId)[0]!;
    const topupId = '0123456789abcdef';
    const invoice = await SELF.fetch(url, {headers: {'X-Topup-Id': topupId}});
    expect(invoice.status).toBe(200);
    expect(await invoice.json()).toMatchObject({
      target_commitment: await sha256Hex(`fedimintcard/topup/v1/${topupId}/${slot0}/${attest}`),
    });
    const match = await SELF.fetch(url, {headers: {'X-Card-Identity': `${slot0}/${attest}`}});
    expect(await match.json()).toMatchObject({identity_checked: true});
    const wrong = await SELF.fetch(url, {headers: {'X-Card-Identity': `${key(9, shortId)}/${attest}`}});
    expect(wrong.status).toBe(409);
    const replacement = p256.getPublicKey(new Uint8Array(32).fill(8), false);
    expect((await post(`/registry/cards/${shortId}/attestation`, token, {attest_pub: toHex(replacement)})).status).toBe(409);
    expect((await SELF.fetch(url, {headers: {'X-Card-Identity': `${slot0}/${attest}`}})).status).toBe(200);
  });

  it('certifies a mint v2 holder note only after its v2 signature verifies', async () => {
    const token = await signIn();
    const till = await (await post('/tills', token, {name: 'v2 till'})).json() as {token: string};
    const amount = 1024;
    const pk = toHex(bls12_381.G2.Point.BASE.multiply(tierSecret(amount)).toBytes());
    expect((await post('/registry/federation-keys', token, {federation_id: FED, mint_version: 'v2', tbs_pks: {[amount]: pk}})).status).toBe(200);
    expect((await post('/federations/mintv2', till.token, {federation_id: FED, tbs_pks: {[amount]: pk}})).status).toBe(200);
    const shortId = '1a2b3c4d';
    expect((await post('/registry/cards', token, card({short_id: shortId, batch_id: await newBatch(token)}))).status).toBe(200);
    expect(await slotsOf(shortId)).toMatchObject({mint_version: 'v2'});
    expect(await state(till.token, shortId)).toMatchObject({federation_id: FED, mint_version: 'v2'});
    const notes: [number, number][] = [[1, amount]];
    expect((await post(`/cards/${shortId}/load`, null, load(shortId, 0, notes))).status).toBe(200);
    const outcome = signed(shortId, notes);
    const path = `/cards/${shortId}/load/outcome`;
    expect((await post(path, null, outcome)).status).toBe(422);
    expect((await state(till.token, shortId)).notes[0]?.status).toBe('pending');
    const note = outcome.notes[0]!;
    note.signature = toHex(messageOf(fromHex(note.nonce), 'v2').multiply(tierSecret(amount)).toBytes());
    const accepted = await post(path, null, outcome);
    expect(accepted.status).toBe(200);
    expect(await accepted.json()).toMatchObject({notes: [{nonce: note.nonce, reg_sig: expect.stringMatching(/^30[0-9a-f]+$/)}]});
    expect((await state(till.token, shortId)).notes[0]?.status).toBe('live');
  });

  it('answers 404 for an unknown card, and 400 for a malformed short id', async () => {
    await signIn();
    expect((await get('/cards/99999999/slots', null)).status).toBe(404);
    expect((await post('/cards/99999999/load', null, load('99999999', 0, [[1, 1_000]]))).status).toBe(404);
    expect((await post('/cards/99999999/load/outcome', null, signed('99999999', [[1, 1_000]]))).status).toBe(404);
    expect((await get('/cards/XYZ/slots', null)).status).toBe(400);
  });

  it('rejects repeated holder note IDs and leaves the original load available for a correct receipt', async () => {
    const {shortId} = await freshCard();
    const path = `/cards/${shortId}/load`;
    const tiers: [number, number][] = [[1, 4_096_000], [3, 1_024_000]];
    const request = load(shortId, 0, tiers);
    const pair = request.notes;
    const invalid = {...request, notes: [pair[0], {...pair[1], nonce: pair[0]!.nonce}]};
    expect((await post(path, null, invalid)).status).toBe(400);
    expect((await slotsOf(shortId)).version).toBe(0);
    expect((await post(path, null, request)).status).toBe(200);
    const receipt = {...signed(shortId, tiers), accepted: true};
    expect((await post(path + '/outcome', null, {...receipt, notes: [...receipt.notes, receipt.notes[0]]})).status).toBe(400);
    expect((await slotsOf(shortId)).version).toBe(1);
    expect((await post(path + '/outcome', null, receipt)).status).toBe(200);
  });

  it('loads from a holder’s wallet: pending, then live once every signature verifies', async () => {
    const {till, shortId} = await freshCard();
    const notes: [number, number][] = [[1, 4_096_000], [3, 1_024_000]];
    const res = await post(`/cards/${shortId}/load`, null, load(shortId, 0, notes));
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual(expect.objectContaining({ok: true, version: 1, replayed: false}));
    expect(await (await post(`/cards/${shortId}/load`, null, load(shortId, 0, notes))).json()).toEqual(expect.objectContaining({version: 1, replayed: true}));
    expect((await slotsOf(shortId)).free.map(f => f.slot)).toEqual([0, 2, 4, 5, 6, 7]);

    // A till sees the slots held, but neither the txid nor the blinding key, so it never tries
    // to collect a holder's notes; and it cannot put change there.
    const pending = await state(till.token, shortId);
    expect(pending.notes).toEqual([
      expect.objectContaining({slot: 1, status: 'pending', txid: null, blinding_key: null}),
      expect.objectContaining({slot: 3, status: 'pending', txid: null, blinding_key: null}),
    ]);

    const done = await post(`/cards/${shortId}/load/outcome`, null, signed(shortId, notes));
    // The answer carries the registry's signature on each new note (DESIGN § 6).
    const answered = (await done.json()) as {notes: {reg_sig: string}[]};
    expect(answered).toEqual({
      ok: true,
      version: 2,
      replayed: false,
      notes: [1, 3].map(slot => ({slot, nonce: keyNonce(shortId, slot), reg_sig: expect.stringMatching(/^30[0-9a-f]+$/)})),
    });
    const s = await state(till.token, shortId);
    expect(s.notes.map(n => [n.slot, n.status, n.amount_msat])).toEqual([[1, 'live', 4_096_000], [3, 'live', 1_024_000]]);
    expect(s.notes[0]!.signature).toBe(sign(keyNonce(shortId, 1), 4_096_000));
    expect(await (await post(`/cards/${shortId}/load/outcome`, null, signed(shortId, notes))).json()).toEqual({ok: true, version: 2, replayed: true, notes: answered.notes});
    expect((await post(`/cards/${shortId}/load/outcome`, null, {txid: txid(20), accepted: false})).status).toBe(409);
    // The loaded notes are spendable at a till like any other.
    const charge = intent(2, {inputs: [keyNonce(shortId, 1)], change: [{slot: 4, amount_msat: 24_000, nonce: keyNonce(shortId, 4), blinding_key: BK, out_idx: 1}]});
    expect((await post(`/cards/${shortId}/intent`, till.token, charge)).status).toBe(200);
  });

  it('refuses a forged signature (422) and changes nothing; the real ones still finish it', async () => {
    const {till, shortId} = await freshCard();
    const notes: [number, number][] = [[1, 4_096_000], [2, 1_000]];
    await post(`/cards/${shortId}/load`, null, load(shortId, 0, notes));
    const good = signed(shortId, notes);
    const forgeries = [
      // A flipped bit in one signature.
      {...good, notes: [good.notes[0]!, {...good.notes[1]!, signature: good.notes[1]!.signature.slice(0, 94) + 'ff'}]},
      // Each note's signature made under another tier's key: claims 4,096 sat for a 1-sat note.
      {...good, notes: [{...good.notes[0]!, signature: sign(keyNonce(shortId, 1), 1_000)}, good.notes[1]!]},
      // Real signatures, swapped between the two notes.
      {...good, notes: [{...good.notes[0]!, signature: good.notes[1]!.signature}, {...good.notes[1]!, signature: good.notes[0]!.signature}]},
    ];
    for (const forged of forgeries) {
      const res = await post(`/cards/${shortId}/load/outcome`, null, forged);
      expect(res.status).toBe(422);
    }
    const s = await state(till.token, shortId);
    expect(s.version).toBe(1);
    expect(s.notes.map(n => n.status)).toEqual(['pending', 'pending']);
    expect((await post(`/cards/${shortId}/load/outcome`, null, good)).status).toBe(200);
  });

  it('a load the federation refused frees its slots, keys unburned', async () => {
    const {till, shortId} = await freshCard();
    await post(`/cards/${shortId}/load`, null, load(shortId, 0, [[1, 1_000]]));
    expect(await (await post(`/cards/${shortId}/load/outcome`, null, {txid: txid(20), accepted: false})).json()).toEqual({ok: true, version: 2, replayed: false});
    expect((await state(till.token, shortId)).notes).toEqual([]);
    expect((await slotsOf(shortId)).free.map(f => f.slot)).toContain(1);
    // The same key takes the next load.
    expect((await post(`/cards/${shortId}/load`, null, load(shortId, 2, [[1, 1_000]], txid(21)))).status).toBe(200);
  });

  it('checks the version, the slots, the keys and the tiers', async () => {
    const {shortId} = await freshCard();
    await hook('/test/note', {short_id: shortId, nonce: keyNonce(shortId, 2), slot: 2, amount_msat: 2_048_000, signature: 'c'.repeat(96)});
    expect((await post(`/cards/${shortId}/load`, null, load(shortId, 5, [[1, 1_000]]))).status).toBe(409); // stale
    expect((await post(`/cards/${shortId}/load`, null, load(shortId, 0, [[2, 1_000]]))).status).toBe(409); // held
    const wrongKey = load(shortId, 0, [[1, 1_000]]);
    wrongKey.notes[0]!.nonce = keyNonce(shortId, 3);
    expect((await post(`/cards/${shortId}/load`, null, wrongKey)).status).toBe(409); // not slot 1's key
    expect((await post(`/cards/${shortId}/load`, null, load(shortId, 0, [[1, 3_000]]))).status).toBe(422); // no such tier
    expect((await post(`/cards/${shortId}/load`, null, load(shortId, 0, [[1, 1_000], [1, 1_000]]))).status).toBe(400);
    expect((await post(`/cards/${shortId}/load`, null, {...load(shortId, 0, []), notes: []})).status).toBe(400);
    expect((await slotsOf(shortId)).version).toBe(0);
  });

  it('allows one open load per card', async () => {
    const {shortId} = await freshCard();
    expect((await post(`/cards/${shortId}/load`, null, load(shortId, 0, [[1, 1_000]]))).status).toBe(200);
    const second = await post(`/cards/${shortId}/load`, null, load(shortId, 1, [[3, 1_000]], txid(21)));
    expect(second.status).toBe(409);
    expect(((await second.json()) as {reason: string}).reason).toMatch(/in flight/);
  });

  it('expires an open load: its slots are free again and another load can take them', async () => {
    const {till, shortId} = await freshCard();
    await post(`/cards/${shortId}/load`, null, load(shortId, 0, [[1, 1_000], [3, 24_000]]));
    await runInDurableObject(stub(), async (_i, st) => {
      st.storage.sql.exec('UPDATE holder_loads SET expires_at = ?', Date.now() - 1);
    });
    expect((await slotsOf(shortId)).free.map(f => f.slot)).toEqual([0, 1, 2, 3, 4, 5, 6, 7]);
    expect((await state(till.token, shortId)).notes).toEqual([]);
    expect((await post(`/cards/${shortId}/load`, null, load(shortId, 1, [[1, 1_000]], txid(21)))).status).toBe(200);
    // The expired load's wallet comes back late: slot 1 was used since, so it cannot finish.
    expect((await post(`/cards/${shortId}/load/outcome`, null, signed(shortId, [[1, 1_000], [3, 24_000]]))).status).toBe(409);
  });

  it('holds an expired load while an offline change opening is reserved on its slot', async () => {
    const {till, shortId} = await freshCard();
    const notes: [number, number][] = [[5, 8_192_000]];
    expect((await post(`/cards/${shortId}/load`, null, load(shortId, 0, notes))).status).toBe(200);
    await runInDurableObject(stub(), (_, st) => {
      st.storage.sql.exec('UPDATE holder_loads SET expires_at = ?', Date.now() - 1);
    });
    expect((await slotsOf(shortId)).free.map(s => s.slot)).toContain(5);
    const hold = await post(`/cards/${shortId}/stranded`, till.token, {slots: [{kind: 'change', slot: 5, txid: txid(66)}]});
    expect(hold.status).toBe(200);
    expect(await hold.json()).toMatchObject({held: [5]});
    const before = await state(till.token, shortId);
    expect((await post(`/cards/${shortId}/load/outcome`, null, signed(shortId, notes))).status).toBe(409);
    expect(await state(till.token, shortId)).toEqual(before);
  });

  it('finishes an expired load late while its slots are untouched', async () => {
    const {till, shortId} = await freshCard();
    await post(`/cards/${shortId}/load`, null, load(shortId, 0, [[5, 8_192_000]]));
    await runInDurableObject(stub(), async (_i, st) => {
      st.storage.sql.exec('UPDATE holder_loads SET expires_at = ?', Date.now() - 1);
    });
    expect((await slotsOf(shortId)).free.map(f => f.slot)).toContain(5);
    expect((await post(`/cards/${shortId}/load/outcome`, null, signed(shortId, [[5, 8_192_000]]))).status).toBe(200);
    expect((await state(till.token, shortId)).notes).toEqual([expect.objectContaining({slot: 5, status: 'live', amount_msat: 8_192_000})]);
  });

  it('budgets holder writes per card: past the limit in an hour answers 429', async () => {
    const {shortId} = await freshCard();
    for (let i = 0; i < 12; i += 1) {
      expect((await post(`/cards/${shortId}/load`, null, load(shortId, 99, [[1, 1_000]], txid(30 + i)))).status).toBe(409);
    }
    expect((await post(`/cards/${shortId}/load`, null, load(shortId, 0, [[1, 1_000]]))).status).toBe(429);
    expect((await get(`/cards/${shortId}/slots`, null)).status).toBe(200); // reading is not budgeted
  });
});

describe('backups', () => {
  const IDENTITY = BACKUP_IDENTITY;

  it('status is 503 before the first backup', async () => {
    const token = await signIn();
    const res = await get('/registry/backup-status', token);
    expect(res.status).toBe(503);
    expect(await res.json()).toEqual(expect.objectContaining({configured: true, last_success_at: null, stale: true}));
  });

  it('writes an encrypted snapshot to R2 that decrypts to every card row and no secret', async () => {
    const token = await signIn();
    const till = await newTill(token);
    const {shortId} = await cardWithNote(token);
    await post('/federations', till.token, {federation_id: FED, name: 'Island Bitcoin'});
    const res = await stub().fetch('https://registry.internal/internal/backup', {method: 'POST'});
    expect(res.status).toBe(200);
    const {key} = (await res.json()) as {key: string};
    const object = await env.BACKUPS!.get(key);
    const armored = await object!.text();
    expect(armored).toContain('BEGIN AGE ENCRYPTED FILE');
    expect(armored).not.toContain(shortId);
    const snap = await decrypt(armored, IDENTITY);
    expect(snap.schema_version).toBe(MIGRATIONS.length);
    expect(snap.tables.cards!.map(c => c.short_id)).toEqual([shortId]);
    expect(snap.tables.notes).toEqual([expect.objectContaining({short_id: shortId, status: 'live'})]);
    expect(snap.tables.federations).toEqual([expect.objectContaining({name: 'Island Bitcoin'})]);
    const text = JSON.stringify(snap);
    expect(text).not.toContain('password_hash');
    expect(text).not.toContain('token_hash');
    expect(text).not.toContain(till.token);
    const status = await get('/registry/backup-status', token);
    expect(status.status).toBe(200);
    expect(await status.json()).toEqual(expect.objectContaining({last_key: key, stale: false, last_error: null}));
  });

  it('the object arms its own nightly alarm, and the alarm backs up and re-arms', async () => {
    const token = await signIn();
    expect(await runDurableObjectAlarm(stub())).toBe(true);
    const status = (await (await get('/registry/backup-status', token)).json()) as {last_success_at: number; stale: boolean};
    expect(status.stale).toBe(false);
    await runInDurableObject(stub(), async (_i, state) => {
      expect(await state.storage.getAlarm()).toBe(nextBackupAt(status.last_success_at));
    });
  });

  it('schedules for 03:17 and 15:17 UTC, including at the slot boundaries', () => {
    expect(new Date(nextBackupAt(Date.UTC(2026, 10, 4, 1, 0))).toISOString()).toBe('2026-11-04T03:17:00.000Z');
    expect(new Date(nextBackupAt(Date.UTC(2026, 10, 4, 3, 17))).toISOString()).toBe('2026-11-04T15:17:00.000Z');
    expect(new Date(nextBackupAt(Date.UTC(2026, 10, 4, 15, 16, 59))).toISOString()).toBe('2026-11-04T15:17:00.000Z');
    expect(new Date(nextBackupAt(Date.UTC(2026, 10, 4, 15, 17))).toISOString()).toBe('2026-11-05T03:17:00.000Z');
  });

  it('the Worker never forwards /internal/', async () => {
    expect((await SELF.fetch('https://r.test/internal/backup', {method: 'POST'})).status).toBe(404);
  });

  it('a till cannot read backup status', async () => {
    const token = await signIn();
    const till = await newTill(token);
    expect((await get('/registry/backup-status', till.token)).status).toBe(403);
  });
});

describe('O5: per-card manager keys', () => {
  const CHIP = 'cplc-v1:4790d3213041093363205547';
  const OTHER_CHIP = 'cplc-v1:4790d3213180072976207515';
  /** vitest.config.ts's test master. */
  const MASTER = '00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff';
  type Keys = {chip: string; key_version: number; enc: string; mac: string; dek: string};
  const keysOf = async (res: Response) => {
    expect(res.status).toBe(200);
    return (await res.json()) as Keys & {ok: boolean};
  };

  it('derives with HKDF-SHA256 exactly as WebCrypto does: per chip, per master, 16 bytes each', async () => {
    const master = parseMaster(MASTER)!;
    const issuance = new Uint8Array(32).fill(3);
    const a = deriveManagerKeys(master, CHIP, issuance);
    expect(deriveManagerKeys(master, CHIP, issuance)).toEqual(a);
    const ikm = await crypto.subtle.importKey('raw', master, 'HKDF', false, ['deriveBits']);
    for (const [label, value] of [['gp-enc', a.enc], ['gp-mac', a.mac], ['gp-dek', a.dek]] as const) {
      const bits = await crypto.subtle.deriveBits(
        {
          name: 'HKDF',
          hash: 'SHA-256',
          salt: new TextEncoder().encode('fedimintcard/card-manager/v1'),
          info: new TextEncoder().encode(`${label}:${CHIP}:${toHex(issuance)}`),
        },
        ikm,
        128,
      );
      expect(value).toBe(toHex(new Uint8Array(bits)));
    }
    expect(new Set([a.enc, a.mac, a.dek]).size).toBe(3);
    const otherChip = deriveManagerKeys(master, OTHER_CHIP, issuance);
    const otherMaster = deriveManagerKeys(parseMaster('ff'.repeat(32))!, CHIP, issuance);
    for (const other of [otherChip, otherMaster]) {
      expect(other.enc).not.toBe(a.enc);
      expect(other.mac).not.toBe(a.mac);
      expect(other.dek).not.toBe(a.dek);
    }
    expect(parseMaster(undefined)).toBeNull();
    expect(parseMaster('00'.repeat(31))).toBeNull();
    expect(parseMaster('zz'.repeat(32))).toBeNull();
  });

  it('escrows on the first ask and answers the identical set on every repeat', async () => {
    const token = await signIn();
    const first = await keysOf(await post('/registry/manager-keys', token, {chip: CHIP}));
    expect(first).toMatchObject({ok: true, chip: CHIP, enc: expect.stringMatching(/^[0-9a-f]{32}$/)});
    expect(first.key_version).toBe(1);
    expect(await keysOf(await post('/registry/manager-keys', token, {chip: CHIP}))).toEqual(first);
    await runInDurableObject(stub(), async (_i, state) => {
      const rows = state.storage.sql.exec('SELECT * FROM manager_keys').toArray();
      expect(rows).toEqual([expect.objectContaining({chip: CHIP, operator_id: 1, key_version: 1, enc: first.enc, short_id: null})]);
      // A changed master does not change what was issued: the escrow answers, not a fresh derivation.
      const again = issueManagerKeys(state.storage, 1, 'ff'.repeat(32), {chip: CHIP}, Date.now(), () => null);
      expect(again.enc).toBe(first.enc);
    });
  });

  it('the first operator owns the chip: another gets 409 and no keys; a till gets 403', async () => {
    const token = await signIn();
    await keysOf(await post('/registry/manager-keys', token, {chip: CHIP}));
    await hook('/test/operator', {name: 'other', password: 'another long password'});
    const other = await signIn('other', 'another long password');
    const res = await post('/registry/manager-keys', other, {chip: CHIP});
    expect(res.status).toBe(409);
    const body = await res.text();
    expect(body).toContain('another operator');
    expect(body).not.toMatch(/[0-9a-f]{32}/);
    // Their own chip is theirs.
    expect((await post('/registry/manager-keys', other, {chip: OTHER_CHIP})).status).toBe(200);
    const till = await newTill(token);
    expect((await post('/registry/manager-keys', till.token, {chip: CHIP})).status).toBe(403);
    expect((await post('/registry/manager-keys', null, {chip: CHIP})).status).toBe(401);
  });

  it('refuses a malformed chip, and a short id that is not this operator’s card', async () => {
    const token = await signIn();
    for (const chip of [undefined, '4790d3213041093363205547', 'cplc-v1:XYZ', 'cplc-v1:' + 'a'.repeat(23)]) {
      expect((await post('/registry/manager-keys', token, {chip})).status).toBe(400);
    }
    expect((await post('/registry/manager-keys', token, {chip: CHIP, short_id: 'deadbeef'})).status).toBe(404);
    expect((await post('/registry/manager-keys', token, {chip: CHIP, short_id: 'XY'})).status).toBe(400);
  });

  it('answers 503 without a master, and nothing else stops working', async () => {
    const token = await signIn();
    await runInDurableObject(stub(), async instance => {
      const live = instance as unknown as {env: Record<string, unknown>};
      const saved = live.env;
      live.env = {...saved, CARD_MANAGER_MASTER: undefined};
      try {
        const call = (method: string, path: string, body?: unknown) =>
          instance.fetch(
            new Request(`https://registry.internal${path}`, {
              method,
              headers: {Authorization: `Bearer ${token}`, 'Content-Type': 'application/json'},
              body: body === undefined ? undefined : JSON.stringify(body),
            }),
          );
        const res = await call('POST', '/registry/manager-keys', {chip: CHIP});
        expect(res.status).toBe(503);
        expect(await res.text()).toContain('CARD_MANAGER_MASTER');
        expect((await call('POST', '/registry/batches', {federation_id: FED, count: 1, pin_policy: 'batch', load_sha256: SHA})).status).toBe(200);
        expect((await call('GET', '/registry/federations')).status).toBe(200);
        live.env = {...saved, CARD_MANAGER_MASTER: 'not hex'};
        expect((await call('POST', '/registry/manager-keys', {chip: CHIP})).status).toBe(503);
      } finally {
        live.env = saved;
      }
    });
    await runInDurableObject(stub(), async (_i, state) => {
      expect(state.storage.sql.exec('SELECT COUNT(*) AS n FROM manager_keys').one()).toEqual({n: 0});
    });
  });

  it('a card row that names its chip points the escrow at its short id', async () => {
    const token = await signIn();
    await keysOf(await post('/registry/manager-keys', token, {chip: CHIP}));
    const batchId = await newBatch(token);
    const row = card({short_id: '5e5e5e5e', batch_id: batchId, chip: CHIP});
    expect((await post('/registry/cards', token, row)).status).toBe(200);
    // the identical body replays; the same row naming another chip is a different row
    expect((await post('/registry/cards', token, row)).status).toBe(200);
    expect((await post('/registry/cards', token, {...row, chip: OTHER_CHIP})).status).toBe(409);
    expect((await post('/registry/cards', token, {...row, short_id: '6e6e6e6e', slot_pubkeys: slots('6e6e6e6e'), chip: 'cplc-v1:zz'})).status).toBe(400);
    await runInDurableObject(stub(), async (_i, state) => {
      expect(state.storage.sql.exec('SELECT short_id FROM manager_keys WHERE chip = ?', CHIP).one()).toEqual({short_id: '5e5e5e5e'});
    });
  });

  it('the nightly backup carries the escrow, encrypted', async () => {
    const token = await signIn();
    const keys = await keysOf(await post('/registry/manager-keys', token, {chip: CHIP}));
    const res = await stub().fetch('https://registry.internal/internal/backup', {method: 'POST'});
    const {key} = (await res.json()) as {key: string};
    const armored = await (await env.BACKUPS!.get(key))!.text();
    expect(armored).not.toContain(keys.enc);
    const snap = await decrypt(armored, 'AGE-SECRET-KEY-1AHS3RTK9NEEFMWRWJY6RQDF9HZZ9RQTD3UW0CNCX8YHQFSLN08LSECDQ2E');
    expect(snap.tables.card_resets).toEqual([]);
    expect(snap.tables.manager_keys).toEqual([
      expect.objectContaining({chip: CHIP, operator_id: 1, key_version: 1, enc: keys.enc, mac: keys.mac, dek: keys.dek}),
    ]);
  });
});

describe('O5: reset in the provisioner', () => {
  const CHIP = 'cplc-v1:4790d3213041093363205547';
  const OLD = '0a0b0c0d';

  async function provisioned(token: string, shortId = OLD) {
    const batchId = await newBatch(token);
    expect((await post('/registry/cards', token, card({short_id: shortId, batch_id: batchId, chip: CHIP}))).status).toBe(200);
    return batchId;
  }
  const check = async (token: string, shortId = OLD) => {
    const res = await get(`/registry/cards/${shortId}/reset-check`, token);
    expect(res.status).toBe(200);
    return (await res.json()) as {
      resettable: boolean;
      empty: boolean;
      reasons: string[];
      live_notes: number;
      pending_notes: number;
      open_charges: number;
      open_loads: number;
      chip: string | null;
    };
  };
  /** The completion the phone posts once the card is proved factory. */
  const done = (over: Partial<Record<string, unknown>> = {}) => ({
    short_id: OLD,
    chip: CHIP,
    gp_key_version: 1,
    manager_keys: 'factory',
    package: 'absent',
    verified_at: 1_770_000_000_000,
    ...over,
  });
  const other = async () => {
    await hook('/test/operator', {name: 'other', password: 'another long password'});
    return signIn('other', 'another long password');
  };

  it('an empty card may be reset; the check names its chip', async () => {
    const token = await signIn();
    await provisioned(token);
    expect(await check(token)).toEqual(
      expect.objectContaining({resettable: true, empty: true, reasons: [], chip: CHIP, live_notes: 0, open_loads: 0}),
    );
  });

  it('refuses while ops shows a live note, a pending note or an open charge, and says which', async () => {
    const token = await signIn();
    const till = await newTill(token);
    const {shortId} = await cardWithNote(token, OLD);
    let c = await check(token, shortId);
    expect(c).toEqual(expect.objectContaining({resettable: false, empty: false, live_notes: 1}));
    expect(c.reasons).toEqual(['1 live note, 1024000 msat']);
    expect((await post(`/cards/${shortId}/intent`, till.token, intent(0))).status).toBe(200);
    c = await check(token, shortId);
    expect(c).toEqual(expect.objectContaining({resettable: false, live_notes: 1, pending_notes: 1, open_charges: 1}));
    expect(c.reasons).toEqual(['1 live note, 1024000 msat', '1 pending note, 24000 msat', '1 open charge at a till']);
  });

  it('replays the original issuance, waits for its reset, then accepts the next identity', async () => {
    const token = await signIn();
    const first = await provisioned(token);
    const old = card({short_id: OLD, batch_id: first, chip: CHIP});
    expect((await post('/registry/cards', token, old)).status).toBe(200);
    const batch_id = await newBatch(token);
    const replacement = card({short_id: '33ea4002', chip: CHIP, batch_id});
    expect((await post('/registry/cards', token, replacement)).status).toBe(409);
    expect((await post(`/registry/cards/${OLD}/reset`, token, done())).status).toBe(200);
    expect((await post('/registry/cards', token, replacement)).status).toBe(200);
    expect((await post('/registry/cards', token, replacement)).status).toBe(200);
  });

  it('refuses while a holder’s load is open, and not once it has expired', async () => {
    const token = await signIn();
    await newTill(token);
    await provisioned(token);
    const load = {version: 0, txid: txid(30), notes: [{slot: 1, amount_msat: 1_000, nonce: '02' + slots(OLD)[1]!, blinding_key: 'e'.repeat(64), out_idx: 0}]};
    expect((await post(`/cards/${OLD}/load`, null, load)).status).toBe(200);
    expect(await check(token)).toEqual(expect.objectContaining({resettable: false, open_loads: 1, pending_notes: 1}));
    await runInDurableObject(stub(), async (_i, state) => {
      state.storage.sql.exec('UPDATE holder_loads SET expires_at = 0');
    });
    expect(await check(token)).toEqual(expect.objectContaining({resettable: true, open_loads: 0, pending_notes: 0}));
  });

  it('another operator’s card and an unknown card answer 404; a till cannot ask', async () => {
    const token = await signIn();
    await provisioned(token);
    const them = await other();
    expect((await get(`/registry/cards/${OLD}/reset-check`, them)).status).toBe(404);
    expect((await post(`/registry/cards/${OLD}/reset`, them, done())).status).toBe(404);
    expect((await get('/registry/cards/99999999/reset-check', token)).status).toBe(404);
    expect((await get('/registry/cards/XYZ/reset-check', token)).status).toBe(400);
    const till = await newTill(token);
    expect((await get(`/registry/cards/${OLD}/reset-check`, till.token)).status).toBe(403);
  });

  it('completes the reset: the old row reset, the chip released, the proof stored; a repeat changes nothing', async () => {
    const token = await signIn();
    const batchId = await provisioned(token);
    const keys = (await (await post('/registry/manager-keys', token, {chip: CHIP, short_id: OLD})).json()) as {enc: string};
    // Before the reset the chip is this operator's: another gets 409.
    const them = await other();
    expect((await post('/registry/manager-keys', them, {chip: CHIP})).status).toBe(409);

    const res = await post(`/registry/cards/${OLD}/reset`, token, done());
    expect(res.status).toBe(200);
    const body = (await res.json()) as {reset: Record<string, unknown>; stranded: {live_notes: number}; released: boolean};
    expect(body.reset).toEqual(
      expect.objectContaining({short_id: OLD, chip: CHIP, operator_id: 1, gp_key_version: 1, manager_keys: 'factory', package: 'absent', verified_at: 1_770_000_000_000}),
    );
    expect(body.stranded.live_notes).toBe(0);
    expect(body.released).toBe(true);
    await runInDurableObject(stub(), async (_i, state) => {
      const sql = state.storage.sql;
      expect(sql.exec('SELECT COUNT(*) AS n FROM manager_keys WHERE chip = ?', CHIP).one()).toEqual({n: 0});
      expect(sql.exec('SELECT short_id, chip, operator_id, gp_key_version, manager_keys, package FROM card_resets').toArray()).toEqual([
        {short_id: OLD, chip: CHIP, operator_id: 1, gp_key_version: 1, manager_keys: 'factory', package: 'absent'},
      ]);
      expect(sql.exec('SELECT COUNT(*) AS n FROM cards').one()).toEqual({n: 1});
    });

    // The repeat (an outbox retry) answers the stored record and changes nothing.
    const replay = await post(`/registry/cards/${OLD}/reset`, token, done({verified_at: 1_770_000_000_500}));
    expect(replay.status).toBe(200);
    const again = (await replay.json()) as {reset: {verified_at: number; completed_at: number}; released: boolean};
    expect(again.reset).toEqual(body.reset);
    expect(again.released).toBe(false);
    expect((await post(`/registry/cards/${OLD}/reset`, token, done({chip: 'cplc-v1:' + '1'.repeat(24)}))).status).toBe(409);

    const old = await check(token);
    expect(old).toEqual(expect.objectContaining({resettable: false}));
    expect(old.reasons).toEqual(['already reset: the card is blank, on its factory keys']);
    const listed = (await (await get(`/registry/cards?batch_id=${batchId}`, token)).json()) as {cards: {short_id: string; reset_at: number | null}[]};
    expect(listed.cards.map(c => [c.short_id, c.reset_at !== null])).toEqual([[OLD, true]]);

    // The chip is released: another operator now gets fresh keys and owns it.
    const theirs = (await (await post('/registry/manager-keys', them, {chip: CHIP})).json()) as {enc: string};
    expect(theirs.enc).not.toBe(keys.enc);
    expect((await post('/registry/manager-keys', token, {chip: CHIP})).status).toBe(409);
    // A late repeat from the first phone still changes nothing: their escrow stays.
    expect((await post(`/registry/cards/${OLD}/reset`, token, done())).status).toBe(200);
    await runInDurableObject(stub(), async (_i, state) => {
      const owner = state.storage.sql.exec('SELECT operator_id FROM manager_keys WHERE chip = ?', CHIP).one() as {operator_id: number};
      expect(owner.operator_id).not.toBe(1);
    });
  });

  it('refuses a completion that proves less than factory, or names another card or chip', async () => {
    const token = await signIn();
    await provisioned(token);
    for (const bad of [
      done({manager_keys: 'own'}),
      done({package: 'present'}),
      done({gp_key_version: 0}),
      done({gp_key_version: 'x'}),
      done({verified_at: undefined}),
      done({chip: 'cplc-v1:XYZ'}),
      done({short_id: '99999999'}),
    ]) {
      expect((await post(`/registry/cards/${OLD}/reset`, token, bad)).status).toBe(400);
    }
    expect((await post(`/registry/cards/${OLD}/reset`, token, done({chip: 'cplc-v1:' + '1'.repeat(24)}))).status).toBe(409);
    expect((await check(token)).resettable).toBe(true);
  });

  it('only the owner completes: another operator’s chip escrow, or a chip that carries another card, is 409', async () => {
    const token = await signIn();
    // a card row from before O5 names no chip, and the chip's escrow is someone else's
    const batchId = await newBatch(token);
    expect((await post('/registry/cards', token, card({short_id: OLD, batch_id: batchId}))).status).toBe(200);
    const them = await other();
    expect((await post('/registry/manager-keys', them, {chip: CHIP})).status).toBe(200);
    const res = await post(`/registry/cards/${OLD}/reset`, token, done());
    expect(res.status).toBe(409);
    expect(await res.text()).toContain('another operator');
    expect((await check(token)).resettable).toBe(true);
    await runInDurableObject(stub(), async (_i, state) => {
      expect(state.storage.sql.exec('SELECT COUNT(*) AS n FROM manager_keys').one()).toEqual({n: 1});
      expect(state.storage.sql.exec('SELECT COUNT(*) AS n FROM card_resets').one()).toEqual({n: 0});
    });
  });

  it('a chip whose escrow points at another live card is not released by this one', async () => {
    const token = await signIn();
    await provisioned(token);
    const batchId = await newBatch(token);
    const second = card({short_id: '5e5e5e5e', batch_id: batchId});
    expect((await post('/registry/cards', token, {...second, chip: CHIP})).status).toBe(409);
    // Older snapshots can already have two live identities on one chip.
    expect((await post('/registry/cards', token, second)).status).toBe(200);
    await runInDurableObject(stub(), (_, st) => {
      st.storage.sql.exec('UPDATE cards SET chip = ? WHERE short_id = ?', CHIP, '5e5e5e5e');
    });
    expect((await post('/registry/manager-keys', token, {chip: CHIP, short_id: '5e5e5e5e'})).status).toBe(200);
    expect((await post(`/registry/cards/${OLD}/reset`, token, done())).status).toBe(409);
  });

  it('after a reset the old short id takes no load and no charge (410); its state still reads', async () => {
    const token = await signIn();
    const till = await newTill(token);
    await provisioned(token);
    expect((await post(`/registry/cards/${OLD}/reset`, token, done())).status).toBe(200);
    expect((await get(`/cards/${OLD}/slots`, null)).status).toBe(410);
    expect((await post(`/cards/${OLD}/load`, null, {version: 0, txid: txid(31), notes: []})).status).toBe(410);
    expect((await post(`/cards/${OLD}/intent`, till.token, intent(0))).status).toBe(410);
    expect((await get(`/cards/${OLD}/state`, till.token)).status).toBe(200);
  });
});

describe('O5: reset by chip, a card that never reached a holder', () => {
  const CHIP = 'cplc-v1:4790d3213041093363205547';
  const OLD = '0a0b0c0d';
  const NEW = '1e1f2021';
  const other = async () => {
    await hook('/test/operator', {name: 'other', password: 'another long password'});
    return signIn('other', 'another long password');
  };
  type Check = {known: boolean; needs_holder_pin: boolean; resettable: boolean; reasons: string[]; chip: string | null; live_notes: number};
  const check = async (token: string, shortId = NEW, chip: string | null = CHIP) => {
    const res = await get(`/registry/cards/${shortId}/reset-check${chip === null ? '' : `?chip=${chip}`}`, token);
    return {status: res.status, body: res.status === 200 ? ((await res.json()) as Check) : null};
  };
  const done = (over: Partial<Record<string, unknown>> = {}) => ({
    short_id: NEW,
    chip: CHIP,
    gp_key_version: 1,
    manager_keys: 'factory',
    package: 'absent',
    verified_at: 1_770_000_000_000,
    ...over,
  });
  /** The stopped install's row: the card posted with its PIN not set. */
  async function stoppedRow(token: string, shortId = OLD, chip = CHIP) {
    const batchId = await newBatch(token);
    expect((await post('/registry/cards', token, card({short_id: shortId, batch_id: batchId, chip, pin_set: false}))).status).toBe(200);
  }
  const escrow = async (token: string) => expect((await post('/registry/manager-keys', token, {chip: CHIP})).status).toBe(200);

  it('needsReset: PIN set, short id unknown to ops, chip escrowed by the caller, nothing held: reset by chip without the PIN', async () => {
    const token = await signIn();
    await stoppedRow(token); // linked to the chip by the post
    await escrow(token);
    const c = await check(token);
    expect(c.status).toBe(200);
    expect(c.body).toEqual(
      expect.objectContaining({known: false, needs_holder_pin: false, resettable: true, reasons: [], chip: CHIP, live_notes: 0}),
    );
    // Without the chip the short id is unknown, as before.
    expect((await check(token, NEW, null)).status).toBe(404);

    const res = await post(`/registry/cards/${NEW}/reset`, token, done());
    expect(res.status).toBe(200);
    const body = (await res.json()) as {reset: Record<string, unknown>; released: boolean};
    expect(body.reset).toEqual(expect.objectContaining({short_id: NEW, chip: CHIP, operator_id: 1}));
    expect(body.released).toBe(true);
    await runInDurableObject(stub(), async (_i, state) => {
      const sql = state.storage.sql;
      expect(sql.exec('SELECT COUNT(*) AS n FROM manager_keys').one()).toEqual({n: 0});
      expect(sql.exec('SELECT short_id, chip FROM card_resets').toArray()).toEqual([{short_id: NEW, chip: CHIP}]);
      // The stopped row on the chip is closed too; no row is made for the unknown id.
      expect((sql.exec('SELECT reset_at FROM cards WHERE short_id = ?', OLD).one() as {reset_at: unknown}).reset_at).not.toBeNull();
      expect(sql.exec('SELECT COUNT(*) AS n FROM cards').one()).toEqual({n: 1});
    });
    expect((await get(`/cards/${OLD}/slots`, null)).status).toBe(410);

    // Idempotent: the repeat answers the stored record and releases nothing.
    const replay = await post(`/registry/cards/${NEW}/reset`, token, done({verified_at: 1_770_000_000_900}));
    expect(replay.status).toBe(200);
    const again = (await replay.json()) as {reset: Record<string, unknown>; released: boolean};
    expect(again.reset).toEqual(body.reset);
    expect(again.released).toBe(false);
    // The chip is anyone's again; a late repeat leaves the new owner's escrow alone.
    const them = await other();
    await escrow(them);
    expect((await post(`/registry/cards/${NEW}/reset`, token, done())).status).toBe(200);
    expect((await post(`/registry/cards/${NEW}/reset`, them, done())).status).toBe(404);
    await runInDurableObject(stub(), async (_i, state) => {
      expect(state.storage.sql.exec('SELECT operator_id FROM manager_keys WHERE chip = ?', CHIP).one()).not.toEqual({operator_id: 1});
    });
  });

  it('a stopped row the card still answers, or no row at all, needs no PIN either', async () => {
    const token = await signIn();
    await escrow(token);
    expect((await check(token)).body).toEqual(expect.objectContaining({known: false, needs_holder_pin: false, resettable: true}));
    await stoppedRow(token);
    expect((await check(token, OLD)).body).toEqual(expect.objectContaining({known: true, needs_holder_pin: false, resettable: true}));
    expect((await post(`/registry/cards/${OLD}/reset`, token, done({short_id: OLD}))).status).toBe(200);
  });

  it('another operator’s chip answers as if unknown', async () => {
    const token = await signIn();
    const them = await other();
    await stoppedRow(them);
    await escrow(them);
    expect((await check(token)).status).toBe(404);
    expect((await check(token, OLD)).status).toBe(404);
    expect((await post(`/registry/cards/${NEW}/reset`, token, done())).status).toBe(404);
    // A chip nobody escrowed is unknown too.
    expect((await check(token, NEW, 'cplc-v1:' + '1'.repeat(24))).status).toBe(404);
    expect((await get(`/registry/cards/${NEW}/reset-check?chip=nope`, token)).status).toBe(400);
    await runInDurableObject(stub(), async (_i, state) => {
      expect(state.storage.sql.exec('SELECT COUNT(*) AS n FROM manager_keys').one()).toEqual({n: 1});
      expect(state.storage.sql.exec('SELECT COUNT(*) AS n FROM card_resets').one()).toEqual({n: 0});
    });
  });

  it('a chip with a finished open card still needs the holder’s PIN, and is not closed by another id', async () => {
    const token = await signIn();
    const batchId = await newBatch(token);
    expect((await post('/registry/cards', token, card({short_id: OLD, batch_id: batchId, chip: CHIP}))).status).toBe(200);
    await escrow(token);
    expect((await check(token, OLD)).body).toEqual(expect.objectContaining({known: true, needs_holder_pin: true, resettable: true}));
    const stray = await check(token);
    expect(stray.body).toEqual(expect.objectContaining({known: false, needs_holder_pin: true, resettable: false}));
    expect(stray.body!.reasons).toEqual([`ops records card ${OLD} on this chip`]);
    expect((await post(`/registry/cards/${NEW}/reset`, token, done())).status).toBe(409);
    expect((await check(token, OLD)).body!.resettable).toBe(true);
  });

  it('a chip with value on an open row is refused', async () => {
    const token = await signIn();
    await stoppedRow(token);
    await escrow(token);
    await hook('/test/note', {short_id: OLD, nonce: nonce(7), slot: 0, amount_msat: 2_000, signature: 'c'.repeat(96)});
    const c = await check(token);
    expect(c.body).toEqual(expect.objectContaining({needs_holder_pin: true, resettable: false, live_notes: 1}));
    expect(c.body!.reasons).toEqual([`card ${OLD}: 1 live note, 2000 msat`]);
    expect((await check(token, OLD)).body).toEqual(expect.objectContaining({needs_holder_pin: true, resettable: false}));
  });
});

describe('O5: finishing a card lifted after its rotation', () => {
  const CHIP = 'cplc-v1:4790d3213041093363205547';
  const OLD = '0a0b0c0d';
  const NEW = '1e1f2021';

  const other = async () => {
    await hook('/test/operator', {name: 'other', password: 'another long password'});
    return signIn('other', 'another long password');
  };
  const resumeCheck = async (token: string, shortId = OLD, chip = CHIP) => {
    const res = await post('/registry/resume-check', token, {chip, short_id: shortId});
    expect(res.status).toBe(200);
    return (await res.json()) as {known: boolean; resumable: boolean; reasons: string[]; live_notes: number};
  };
  /** A row an older build could have posted: the card stopped with its PIN not set. */
  async function stoppedRow(token: string, shortId = OLD, chip = CHIP) {
    const batchId = await newBatch(token);
    expect((await post('/registry/cards', token, card({short_id: shortId, batch_id: batchId, chip, pin_set: false}))).status).toBe(200);
    return batchId;
  }
  const finished = (batchId: number, over: Partial<Record<string, unknown>> = {}) =>
    card({short_id: NEW, batch_id: batchId, chip: CHIP, supersedes: OLD, ...over});
  const replacedBy = async (shortId: string) => {
    let out: unknown;
    await runInDurableObject(stub(), async (_i, state) => {
      out = (state.storage.sql.exec('SELECT replaced_by FROM cards WHERE short_id = ?', shortId).one() as {replaced_by: unknown}).replaced_by;
    });
    return out;
  };

  it('withholds other operators’ stopped rows and amounts in reset and resume decisions', async () => {
    const token = await signIn();
    await stoppedRow(token);
    const foreignId = '78cd0012';
    const them = await other();
    const foreignBatch = await newBatch(them);
    const foreign = card({short_id: foreignId, batch_id: foreignBatch, pin_set: false});
    expect((await post('/registry/cards', them, {...foreign, chip: CHIP})).status).toBe(409);
    expect((await post('/registry/manager-keys', them, {chip: CHIP})).status).toBe(409);
    // A historical database may already carry two owners' records for one chip.
    expect((await post('/registry/cards', them, foreign)).status).toBe(200);
    await runInDurableObject(stub(), (_, st) => {
      st.storage.sql.exec('UPDATE cards SET chip = ? WHERE short_id = ?', CHIP, foreignId);
    });
    await hook('/test/note', {short_id: foreignId, nonce: nonce(13), slot: 0, amount_msat: 24000, signature: 'c'.repeat(96)});
    const reset = await (await get(`/registry/cards/${OLD}/reset-check?chip=${CHIP}`, token)).json();
    expect(reset).toMatchObject({resettable: false, live_notes: 0, live_msat: 0, reasons: ['this chip has an unresolved ownership conflict']});
    const resume = await resumeCheck(token);
    expect(resume).toMatchObject({resumable: false, live_notes: 0, reasons: ['this chip has an unresolved ownership conflict']});
    expect(JSON.stringify([reset, resume])).not.toContain(foreignId);
  });

  it('a card ops has no row for may be finished; the post stores the new card and nothing for the old id', async () => {
    const token = await signIn();
    expect(await resumeCheck(token)).toEqual(expect.objectContaining({known: false, resumable: true, reasons: []}));
    const batchId = await newBatch(token);
    expect((await post('/registry/cards', token, finished(batchId))).status).toBe(200);
    expect((await get(`/cards/${OLD}/slots`, null)).status).toBe(404);
    expect((await get(`/cards/${NEW}/slots`, null)).status).toBe(200);
  });

  it('closes the stopped row in the same transaction: the old id answers 410, and a repeat changes nothing', async () => {
    const token = await signIn();
    const till = await newTill(token);
    await stoppedRow(token);
    expect(await resumeCheck(token)).toEqual(expect.objectContaining({known: true, resumable: true, reasons: []}));
    const batchId = await newBatch(token);
    const res = await post('/registry/cards', token, finished(batchId));
    expect(res.status).toBe(200);
    expect(await replacedBy(OLD)).toBe(NEW);
    expect((await get(`/cards/${OLD}/slots`, null)).status).toBe(410);
    expect((await post(`/cards/${OLD}/load`, null, {version: 0, txid: txid(41), notes: []})).status).toBe(410);
    expect((await post(`/cards/${OLD}/intent`, till.token, intent(0))).status).toBe(410);
    // The new card is an ordinary one.
    expect((await get(`/cards/${NEW}/slots`, null)).status).toBe(200);
    // An outbox retry: the same row, the old one already closed by it.
    expect((await post('/registry/cards', token, finished(batchId))).status).toBe(200);
    expect(await replacedBy(OLD)).toBe(NEW);
    // The old id is closed for good: a check on it, or another card naming it, is refused.
    const again = await resumeCheck(token);
    expect(again.resumable).toBe(false);
    expect((await post('/registry/cards', token, card({short_id: '2a2b2c2d', batch_id: batchId, chip: CHIP, supersedes: OLD}))).status).toBe(409);
    // A reset check on the old id says why it is closed.
    const reset = (await (await get(`/registry/cards/${OLD}/reset-check`, token)).json()) as {resettable: boolean; reasons: string[]};
    expect(reset.resettable).toBe(false);
    expect(reset.reasons[0]).toContain(NEW);
  });

  it('refuses while the old row holds value, and stores nothing', async () => {
    const token = await signIn();
    await stoppedRow(token);
    await hook('/test/note', {short_id: OLD, nonce: nonce(7), slot: 0, amount_msat: 1_024_000, signature: 'c'.repeat(96)});
    const c = await resumeCheck(token);
    expect(c).toEqual(expect.objectContaining({resumable: false, live_notes: 1}));
    expect(c.reasons).toEqual(['1 live note, 1024000 msat']);
    const batchId = await newBatch(token);
    expect((await post('/registry/cards', token, finished(batchId))).status).toBe(409);
    expect((await get(`/cards/${NEW}/slots`, null)).status).toBe(404);
    expect(await replacedBy(OLD)).toBeNull();
  });

  it('refuses another operator’s row, a row with its PIN set, or one on another chip', async () => {
    const token = await signIn();
    const them = await other();
    await stoppedRow(them);
    const c = await resumeCheck(token);
    expect(c.resumable).toBe(false);
    expect(c.reasons).toEqual(['this chip has an unresolved ownership conflict']);
    const batchId = await newBatch(token);
    expect((await post('/registry/cards', token, finished(batchId))).status).toBe(409);
    expect(await replacedBy(OLD)).toBeNull();

    // This operator's row, but finished (PIN set): never closed by a resume.
    const pinned = '3a3b3c3d';
    expect((await post('/registry/cards', token, card({short_id: pinned, batch_id: batchId, chip: 'cplc-v1:' + '2'.repeat(24)}))).status).toBe(200);
    expect((await resumeCheck(token, pinned, 'cplc-v1:' + '2'.repeat(24))).reasons).toEqual([`ops records card ${pinned} with its PIN set`]);
    expect((await post('/registry/cards', token, card({short_id: NEW, batch_id: batchId, chip: 'cplc-v1:' + '2'.repeat(24), supersedes: pinned}))).status).toBe(409);

    // A stopped row of this operator's, on another chip than the one being finished.
    await stoppedRow(token, '4a4b4c4d', 'cplc-v1:' + '4'.repeat(24));
    expect((await resumeCheck(token, '4a4b4c4d', 'cplc-v1:' + '3'.repeat(24))).reasons).toContain('ops recorded card 4a4b4c4d on another chip');
  });

  it('refuses a malformed supersedes, one naming the card itself, or a finished row without its chip or PIN', async () => {
    const token = await signIn();
    const batchId = await newBatch(token);
    expect((await post('/registry/cards', token, finished(batchId, {supersedes: 'XYZ'}))).status).toBe(400);
    expect((await post('/registry/cards', token, finished(batchId, {supersedes: NEW}))).status).toBe(400);
    expect((await post('/registry/cards', token, finished(batchId, {chip: undefined}))).status).toBe(400);
    expect((await post('/registry/cards', token, finished(batchId, {pin_set: false}))).status).toBe(400);
    expect((await post('/registry/resume-check', token, {chip: 'nope', short_id: OLD})).status).toBe(400);
    const till = await newTill(token);
    expect((await post('/registry/resume-check', till.token, {chip: CHIP, short_id: OLD})).status).toBe(403);
  });

  it('a row whose PIN is not set takes no load and no charge', async () => {
    const token = await signIn();
    const till = await newTill(token);
    await stoppedRow(token);
    expect((await get(`/cards/${OLD}/slots`, null)).status).toBe(409);
    const load = {version: 0, txid: txid(42), notes: [{slot: 1, amount_msat: 1_000, nonce: '02' + slots(OLD)[1]!, blinding_key: 'e'.repeat(64), out_idx: 0}]};
    const res = await post(`/cards/${OLD}/load`, null, load);
    expect(res.status).toBe(409);
    expect(await res.text()).toContain('no PIN set');
    expect((await post(`/cards/${OLD}/intent`, till.token, intent(0))).status).toBe(409);
    await runInDurableObject(stub(), async (_i, state) => {
      expect(state.storage.sql.exec('SELECT COUNT(*) AS n FROM holder_loads').one()).toEqual({n: 0});
      expect(state.storage.sql.exec('SELECT COUNT(*) AS n FROM notes').one()).toEqual({n: 0});
    });
  });
});

describe('32-slot cards', () => {
  const BK = 'e'.repeat(64);
  const keyNonce32 = (shortId: string, n: number) => '02' + slots(shortId, 32)[n]!;

  async function card32(shortId = '3a3b3c3d') {
    const token = await signIn();
    const till = await newTill(token);
    const batchId = await newBatch(token);
    const res = await post('/registry/cards', token, card({short_id: shortId, batch_id: batchId, slot_pubkeys: slots(shortId, 32)}));
    expect(res.status).toBe(200);
    return {token, till, batchId, shortId, stored: ((await res.json()) as {stored: {slot_count: number; slot_pubkeys: string[]}}).stored};
  }

  it('registers 32 keys and records 32 slots; an 8-key row records 8, a keyless row 8', async () => {
    const {token, till, batchId, shortId, stored} = await card32();
    expect(stored.slot_count).toBe(32);
    expect(stored.slot_pubkeys).toHaveLength(32);
    const s = await state(till.token, shortId);
    expect(s.slots.map(x => x.slot)).toEqual(Array.from({length: 32}, (_, i) => i));
    expect((s as unknown as {slot_count: number}).slot_count).toBe(32);

    const eight = await post('/registry/cards', token, card({short_id: '8a8b8c8d', batch_id: batchId}));
    expect(((await eight.json()) as {stored: {slot_count: number}}).stored.slot_count).toBe(8);
    const {slot_pubkeys: _drop, ...older} = card({short_id: '0a0a0a0a', batch_id: batchId});
    const keyless = await post('/registry/cards', token, older);
    expect(((await keyless.json()) as {stored: {slot_count: number}}).stored.slot_count).toBe(8);
    // The identical 32-key body replays; the same keys cut to 8 are a different card.
    expect((await post('/registry/cards', token, card({short_id: shortId, batch_id: batchId, slot_pubkeys: slots(shortId, 32)}))).status).toBe(200);
    expect((await post('/registry/cards', token, card({short_id: shortId, batch_id: batchId, slot_pubkeys: slots(shortId, 32).slice(0, 8)}))).status).toBe(409);
  });

  it('refuses any key count but 8 or 32', async () => {
    const token = await signIn();
    const batchId = await newBatch(token);
    for (const n of [1, 7, 9, 16, 31, 33]) {
      const res = await post('/registry/cards', token, card({short_id: '5a5b5c5d', batch_id: batchId, slot_pubkeys: slots('5a5b5c5d', n)}));
      expect(res.status).toBe(400);
    }
  });

  it('bounds a charge’s change by the card’s own count: slot 32 nowhere on a 32-slot card, slot 8 nowhere on an 8-slot one', async () => {
    const {till, shortId} = await card32();
    await hook('/test/note', {short_id: shortId, nonce: nonce(1), slot: 0, amount_msat: 1_024_000, signature: 'c'.repeat(96)});
    const bad = await post(`/cards/${shortId}/intent`, till.token, intent(0, {change: [{slot: 32, amount_msat: 24_000, nonce: nonce(2), blinding_key: BK, out_idx: 1}]}));
    expect(bad.status).toBe(400);
    expect(await bad.text()).toContain('slot 0-31');
    const ok = await post(`/cards/${shortId}/intent`, till.token, intent(0, {change: [{slot: 23, amount_msat: 24_000, nonce: nonce(2), blinding_key: BK, out_idx: 1}]}));
    expect(ok.status).toBe(200);
    expect((await state(till.token, shortId)).notes.find(n => n.slot === 23)?.status).toBe('pending');

    const token = await signIn();
    const {shortId: eight} = await cardWithNote(token, '8a8b8c8e');
    const res = await post(`/cards/${eight}/intent`, till.token, intent(0, {txid: txid(8), change: [{slot: 8, amount_msat: 24_000, nonce: nonce(3), blinding_key: BK, out_idx: 1}]}));
    expect(res.status).toBe(400);
    expect(await res.text()).toContain('slot 0-7');
  });

  it('renews a two-digit slot on a 32-slot card; slot 8 of an 8-slot card is out of range', async () => {
    const {till, batchId, token, shortId} = await card32();
    const old = slots(shortId, 32)[20]!;
    const ok = await call('PUT', `/cards/${shortId}/slots/20`, till.token, {version: 0, old_pubkey: old, pubkey: key(90)});
    expect(await ok.json()).toEqual({ok: true, version: 1});
    expect((await state(till.token, shortId)).slots[20]!.pubkey).toBe(key(90));
    expect((await call('PUT', `/cards/${shortId}/slots/32`, till.token, {version: 1, old_pubkey: old, pubkey: key(91)})).status).toBe(400);

    await post('/registry/cards', token, card({short_id: '8a8b8c8f', batch_id: batchId}));
    const res = await call('PUT', '/cards/8a8b8c8f/slots/8', till.token, {version: 0, old_pubkey: key(9), pubkey: key(92)});
    expect(res.status).toBe(400);
    expect(await res.text()).toContain('0 to 7');
  });

  it('lists the 24 slots below the change slots as free and takes a 12-note holder load, which an 8-slot card could not hold', async () => {
    const {till, shortId} = await card32();
    const free = (await (await get(`/cards/${shortId}/slots`, null)).json()) as {free: {slot: number}[]};
    expect(free.free.map(f => f.slot)).toEqual(Array.from({length: 24}, (_, i) => i));
    const picked = Array.from({length: 12}, (_, i) => 12 + i); // slots 12-23
    const body = {
      version: 0,
      txid: txid(30),
      notes: picked.map((slot, i) => ({slot, amount_msat: 1_000, nonce: keyNonce32(shortId, slot), blinding_key: BK, out_idx: i})),
    };
    expect((await post(`/cards/${shortId}/load`, null, body)).status).toBe(200);
    const outcome = {txid: txid(30), notes: picked.map(slot => ({nonce: keyNonce32(shortId, slot), signature: sign(keyNonce32(shortId, slot), 1_000)}))};
    expect((await post(`/cards/${shortId}/load/outcome`, null, outcome)).status).toBe(200);
    expect((await state(till.token, shortId)).notes.filter(n => n.status === 'live').map(n => n.slot)).toEqual(picked);

    // Out of range is refused before the card's keys are read: slot 32 here, slot 8 and a ninth note on 8 slots.
    const over = {version: 2, txid: txid(31), notes: [{slot: 32, amount_msat: 1_000, nonce: nonce(4), blinding_key: BK, out_idx: 0}]};
    expect((await post(`/cards/${shortId}/load`, null, over)).status).toBe(400);
    const token = await signIn();
    const batchId = await newBatch(token);
    await post('/registry/cards', token, card({short_id: '8a8b8c90', batch_id: batchId}));
    const slot8 = {version: 0, txid: txid(32), notes: [{slot: 8, amount_msat: 1_000, nonce: nonce(5), blinding_key: BK, out_idx: 0}]};
    expect((await post('/cards/8a8b8c90/load', null, slot8)).status).toBe(400);
    const nine = {
      version: 0,
      txid: txid(33),
      notes: Array.from({length: 9}, (_, i) => ({slot: i, amount_msat: 1_000, nonce: nonce(10 + i), blinding_key: BK, out_idx: i})),
    };
    const res = await post('/cards/8a8b8c90/load', null, nine);
    expect(res.status).toBe(400);
    expect(await res.text()).toContain('1 to 8 notes');
  });
  describe('slots 24 to 31 are kept for the change of offline sales', () => {
    afterEach(() => {
      vi.restoreAllMocks();
    });
    const alerts = (warn: {mock: {calls: unknown[][]}}, name: string) =>
      warn.mock.calls.map(c => String(c[0])).filter(l => l.startsWith(`ALERT ${name} `));
    const out = (shortId: string, slot: number, over: Record<string, unknown> = {}) => ({
      slot,
      amount_msat: 1_000,
      nonce: keyNonce32(shortId, slot),
      blinding_key: BK,
      out_idx: 0,
      ...over,
    });

    it('refuses a holder load that names one, and records nothing', async () => {
      const {till, shortId} = await card32();
      for (const slot of [24, 31]) {
        const res = await post(`/cards/${shortId}/load`, null, {version: 0, txid: txid(40), notes: [out(shortId, slot)]});
        expect(res.status).toBe(409);
        expect(await res.text()).toContain('offline change');
      }
      const s = await state(till.token, shortId);
      expect(s.version).toBe(0);
      expect(s.notes).toEqual([]);
      const low = await post(`/cards/${shortId}/load`, null, {version: 0, txid: txid(40), notes: [out(shortId, 23)]});
      expect(low.status).toBe(200);
    });

    it('refuses a charge whose change names one or is under one’s key, before anything is recorded', async () => {
      const {till, shortId} = await card32();
      await hook('/test/note', {short_id: shortId, nonce: nonce(1), slot: 0, amount_msat: 1_024_000, signature: 'c'.repeat(96)});
      const before = await state(till.token, shortId);
      const bySlot = intent(before.version, {change: [out(shortId, 24, {nonce: nonce(2), out_idx: 1})]});
      const byKey = intent(before.version, {change: [out(shortId, 5, {nonce: keyNonce32(shortId, 30), out_idx: 1})]});
      for (const body of [bySlot, byKey]) {
        const res = await post(`/cards/${shortId}/intent`, till.token, body);
        expect(res.status).toBe(409);
        expect(await res.text()).toContain('offline change');
      }
      const after = await state(till.token, shortId);
      expect(after.version).toBe(before.version);
      expect(after.open_txs).toEqual([]);
      expect(after.notes.map(n => [n.slot, n.status])).toEqual([[0, 'live']]);
      const low = intent(before.version, {change: [out(shortId, 23, {out_idx: 1})]});
      expect((await post(`/cards/${shortId}/intent`, till.token, low)).status).toBe(200);
    });

    it('records a till’s load that names one or is under one’s key, and logs the alert once', async () => {
      const {till, shortId} = await card32();
      const warn = vi.spyOn(console, 'warn').mockImplementation(() => {});
      const load = {
        version: 0,
        txid: txid(41),
        client_ref: 'issue-1',
        inputs: [],
        change: [out(shortId, 24), out(shortId, 3, {nonce: keyNonce32(shortId, 25), out_idx: 1})],
      };
      const res = await post(`/cards/${shortId}/intent`, till.token, load);
      expect(res.status).toBe(200);
      expect(await res.json()).toEqual({ok: true, version: 1, replayed: false});
      const s = await state(till.token, shortId);
      expect(s.notes.map(n => [n.slot, n.status])).toEqual([[3, 'pending'], [24, 'pending']]);
      expect(s.open_txs.map(t => t.txid)).toEqual([txid(41)]);
      const lines = alerts(warn, 'load_in_change_slot');
      expect(lines).toHaveLength(1);
      expect(lines[0]).toContain(`card=${shortId}`);
      expect(lines[0]).toContain(`till=${till.till_id}`);
      expect(lines[0]).toContain(`txid=${txid(41)}`);
      expect(lines[0]).toContain('slots=3,24');
      // The same load again is a replay: nothing new is recorded or logged.
      expect(await (await post(`/cards/${shortId}/intent`, till.token, load)).json()).toEqual({ok: true, version: 1, replayed: true});
      expect(alerts(warn, 'load_in_change_slot')).toHaveLength(1);
      // It finishes like any load.
      const sig = {
        txid: txid(41),
        accepted: true,
        change: load.change.map(c => ({nonce: c.nonce, signature: sign(c.nonce, 1_000)})),
      };
      expect((await post(`/cards/${shortId}/outcome`, till.token, sig)).status).toBe(200);
      expect((await state(till.token, shortId)).notes.map(n => [n.slot, n.status])).toEqual([[3, 'live'], [24, 'live']]);
    });

    it('logs no alert for a till’s load below slot 24', async () => {
      const {till, shortId} = await card32();
      const warn = vi.spyOn(console, 'warn').mockImplementation(() => {});
      const load = {version: 0, txid: txid(42), client_ref: 'issue-2', inputs: [], change: [out(shortId, 23)]};
      expect((await post(`/cards/${shortId}/intent`, till.token, load)).status).toBe(200);
      expect(alerts(warn, 'load_in_change_slot')).toEqual([]);
    });

    it('GET /registry/change-slot-check lists the notes, and the open or expired holder loads, found there', async () => {
      const {token, shortId} = await card32();
      const check = async () => {
        const res = await get('/registry/change-slot-check', token);
        expect(res.status).toBe(200);
        return (await res.json()) as unknown;
      };
      expect((await get('/registry/change-slot-check', null)).status).toBe(401);
      expect(await check()).toEqual({ok: true, notes: [], loads: []});
      const note = (slot: number, n: string) =>
        hook('/test/note', {short_id: shortId, nonce: n, slot, amount_msat: 1_000, signature: 'c'.repeat(96)});
      await note(1, keyNonce32(shortId, 1));
      await note(2, keyNonce32(shortId, 27));
      await note(26, keyNonce32(shortId, 26));
      await runInDurableObject(stub(), (_, ctx) => {
        const row = (id: string, slot: number, status: string) =>
          ctx.storage.sql.exec(
            `INSERT INTO holder_loads (txid, short_id, body, status, outcome, created_at, expires_at, resolved_at)
             VALUES (?, ?, ?, ?, NULL, 1, 2, NULL)`,
            id, shortId, JSON.stringify([out(shortId, slot)]), status,
          );
        row(txid(50), 29, 'open');
        row(txid(51), 5, 'open');
        row(txid(52), 30, 'expired');
      });
      expect(await check()).toEqual({
        ok: true,
        notes: [
          {short_id: shortId, slot: 2, nonce: keyNonce32(shortId, 27), status: 'live', txid: null},
          {short_id: shortId, slot: 26, nonce: keyNonce32(shortId, 26), status: 'live', txid: null},
        ],
        loads: [
          {short_id: shortId, txid: txid(50), status: 'open', slots: [29], expires_at: 2},
          {short_id: shortId, txid: txid(52), status: 'expired', slots: [30], expires_at: 2},
        ],
      });
      // Another operator's cards are not listed.
      await hook('/test/operator', {name: 'second', password: 'another long password'});
      const other = await get('/registry/change-slot-check', await signIn('second', 'another long password'));
      expect(await other.json()).toEqual({ok: true, notes: [], loads: []});
    });

    it('lists an expired holder load on slot 24 until it is finished late, and logs the alert when it is', async () => {
      const {token, shortId} = await card32();
      const warn = vi.spyOn(console, 'warn').mockImplementation(() => {});
      const note = out(shortId, 24);
      // Recorded before the rule, then expired: its pending note is gone, so only the load row shows it.
      await runInDurableObject(stub(), (_, ctx) => {
        ctx.storage.sql.exec(
          `INSERT INTO holder_loads (txid, short_id, body, status, outcome, created_at, expires_at, resolved_at)
           VALUES (?, ?, ?, 'expired', NULL, 1, 2, 3)`,
          txid(53), shortId, JSON.stringify([note]),
        );
      });
      const check = async () => (await (await get('/registry/change-slot-check', token)).json()) as unknown;
      expect(await check()).toEqual({
        ok: true,
        notes: [],
        loads: [{short_id: shortId, txid: txid(53), status: 'expired', slots: [24], expires_at: 2}],
      });
      const finish = {txid: txid(53), notes: [{nonce: note.nonce, signature: sign(note.nonce, 1_000)}]};
      expect((await post(`/cards/${shortId}/load/outcome`, null, finish)).status).toBe(200);
      const lines = alerts(warn, 'load_in_change_slot');
      expect(lines).toHaveLength(1);
      expect(lines[0]).toContain(`card=${shortId}`);
      expect(lines[0]).toContain(`txid=${txid(53)}`);
      expect(lines[0]).toContain('slots=24');
      // A repeat is a replay: no second alert.
      expect((await post(`/cards/${shortId}/load/outcome`, null, finish)).status).toBe(200);
      expect(alerts(warn, 'load_in_change_slot')).toHaveLength(1);
      expect(await check()).toEqual({
        ok: true,
        notes: [{short_id: shortId, slot: 24, nonce: note.nonce, status: 'live', txid: txid(53)}],
        loads: [],
      });
    });

    it('logs no alert when an expired holder load below slot 24 is finished late', async () => {
      const {shortId} = await card32();
      const warn = vi.spyOn(console, 'warn').mockImplementation(() => {});
      const note = out(shortId, 5);
      await runInDurableObject(stub(), (_, ctx) => {
        ctx.storage.sql.exec(
          `INSERT INTO holder_loads (txid, short_id, body, status, outcome, created_at, expires_at, resolved_at)
           VALUES (?, ?, ?, 'expired', NULL, 1, 2, 3)`,
          txid(54), shortId, JSON.stringify([note]),
        );
      });
      const finish = {txid: txid(54), notes: [{nonce: note.nonce, signature: sign(note.nonce, 1_000)}]};
      expect((await post(`/cards/${shortId}/load/outcome`, null, finish)).status).toBe(200);
      expect(alerts(warn, 'load_in_change_slot')).toEqual([]);
    });
  });
});

describe('split keying: a 32-slot card registered with keys for slots 0-7', () => {
  const BK = 'e'.repeat(64);
  const SHORT = '4a4b4c4d';
  const all = slots(SHORT, 32);
  const keyNonce = (n: number) => '02' + all[n]!;
  type SlotsBody = {version: number; slot_count: number; free: {slot: number}[]; unkeyed_slots: number[]};
  type KeyAnswer = {ok: boolean; version: number; added: number[]; replayed: boolean; unkeyed_slots: number[]};

  async function split(over: Partial<Record<string, unknown>> = {}) {
    const token = await signIn();
    const till = await newTill(token);
    const batchId = await newBatch(token);
    const body = card({short_id: SHORT, batch_id: batchId, slot_count: 32, slot_pubkeys: all.slice(0, 8), ...over});
    const res = await post('/registry/cards', token, body);
    expect(res.status).toBe(200);
    return {token, till, batchId, body, stored: ((await res.json()) as {stored: {slot_count: number; slot_pubkeys: string[]}}).stored};
  }
  const range = (a: number, b: number) => Array.from({length: b - a}, (_, i) => a + i);

  it('registers slot_count 32 with 8 keys; state shows 8-31 unkeyed, /slots 8-23, none free', async () => {
    const {till, token, batchId, body, stored} = await split();
    expect(stored.slot_count).toBe(32);
    expect(stored.slot_pubkeys).toHaveLength(8);
    const s = (await state(till.token, SHORT)) as unknown as {slot_count: number; slots: {slot: number}[]; unkeyed_slots: number[]};
    expect(s.slot_count).toBe(32);
    expect(s.slots.map(x => x.slot)).toEqual(range(0, 8));
    expect(s.unkeyed_slots).toEqual(range(8, 32));
    const free = (await (await get(`/cards/${SHORT}/slots`, null)).json()) as SlotsBody;
    expect(free.slot_count).toBe(32);
    expect(free.free.map(f => f.slot)).toEqual(range(0, 8));
    expect(free.unkeyed_slots).toEqual(range(8, 24));
    // The outbox's re-post replays; the same keys as an 8-slot card are a different card.
    expect((await post('/registry/cards', token, body)).status).toBe(200);
    expect((await post('/registry/cards', token, {...body, slot_count: 8})).status).toBe(409);
    expect((await post('/registry/cards', token, card({short_id: SHORT, batch_id: batchId, slot_pubkeys: all.slice(0, 8)}))).status).toBe(409);
  });

  it('/slots never names a slot from 24 up, keyed or unkeyed; the card state still does', async () => {
    const {till} = await split();
    const keyed = [8, 9, 24, 25];
    expect((await post(`/cards/${SHORT}/slot-keys`, till.token, {keys: keyed.map(slot => ({slot, pubkey: all[slot]}))})).status).toBe(200);
    const free = (await (await get(`/cards/${SHORT}/slots`, null)).json()) as SlotsBody;
    expect(free.free.map(f => f.slot)).toEqual(range(0, 10));
    expect(free.unkeyed_slots).toEqual(range(10, 24));
    expect([...free.free.map(f => f.slot), ...free.unkeyed_slots].filter(slot => slot >= 24)).toEqual([]);
    // The till's spare reserve reads its unkeyed list from the card state: 26 to 31 are there to key.
    const s = (await state(till.token, SHORT)) as unknown as {slots: {slot: number}[]; unkeyed_slots: number[]};
    expect(s.slots.map(x => x.slot)).toEqual([...range(0, 10), 24, 25]);
    expect(s.unkeyed_slots).toEqual([...range(10, 24), ...range(26, 32)]);
    // Every slot keyed: /slots lists 0 to 23 free and nothing unkeyed.
    expect((await post(`/cards/${SHORT}/slot-keys`, till.token, {keys: [...range(10, 24), ...range(26, 32)].map(slot => ({slot, pubkey: all[slot]}))})).status).toBe(200);
    const full = (await (await get(`/cards/${SHORT}/slots`, null)).json()) as SlotsBody;
    expect(full.free.map(f => f.slot)).toEqual(range(0, 24));
    expect(full.unkeyed_slots).toEqual([]);
  });

  it('takes slot_count with a prefix of 8 to 32 keys; refuses fewer than 8, more than the count, and a bad count', async () => {
    const token = await signIn();
    const batchId = await newBatch(token);
    const id = '6a6b6c6d';
    const k = slots(id, 32);
    const row = (over: Record<string, unknown>) => post('/registry/cards', token, card({short_id: id, batch_id: batchId, ...over}));
    for (const [count, n] of [[32, 7], [32, 33], [8, 7], [8, 9], [8, 32], [16, 16], ['32', 8]] as const) {
      const res = await row({slot_count: count, slot_pubkeys: slots(id, n)});
      expect(res.status, `${count}/${n}`).toBe(400);
    }
    // Explicit 8 with 8 keys is what an old client's 8 keys record.
    expect(((await (await row({slot_count: 8, slot_pubkeys: k.slice(0, 8)})).json()) as {stored: {slot_count: number}}).stored.slot_count).toBe(8);
    const id2 = '7a7b7c7d';
    const res = await post('/registry/cards', token, card({short_id: id2, batch_id: batchId, slot_count: 32, slot_pubkeys: slots(id2, 12)}));
    expect(((await res.json()) as {stored: {slot_count: number}}).stored.slot_count).toBe(32);
    const s = (await state(token, id2)) as unknown as {unkeyed_slots: number[]};
    expect(s.unkeyed_slots).toEqual(range(12, 32));
    // A key named twice is refused.
    const dup = slots('8a7b7c7d', 8);
    dup[3] = dup[2]!;
    expect((await post('/registry/cards', token, card({short_id: '8a7b7c7d', batch_id: batchId, slot_pubkeys: dup}))).status).toBe(400);
  });

  it('a till keys one slot; the same key again replays; another key is 409; version bumps once', async () => {
    const {till} = await split();
    const r1 = await post(`/cards/${SHORT}/slots/8/key`, till.token, {pubkey: all[8]});
    expect(r1.status).toBe(200);
    expect(await r1.json()).toEqual({ok: true, version: 1, added: [8], replayed: false, unkeyed_slots: range(9, 32)});
    const again = await post(`/cards/${SHORT}/slots/8/key`, till.token, {pubkey: all[8]});
    expect(await again.json()).toEqual({ok: true, version: 1, added: [], replayed: true, unkeyed_slots: range(9, 32)});
    const other = await post(`/cards/${SHORT}/slots/8/key`, till.token, {pubkey: key(99)});
    expect(other.status).toBe(409);
    expect(await other.text()).toContain('renewal');
    // A provisioned slot is keyed already: also 409.
    expect((await post(`/cards/${SHORT}/slots/3/key`, till.token, {pubkey: key(98)})).status).toBe(409);
    const free = (await (await get(`/cards/${SHORT}/slots`, null)).json()) as SlotsBody;
    expect(free.version).toBe(1);
    expect(free.free.map(f => f.slot)).toEqual(range(0, 9));
  });

  it('only its operator may grant a reader key writes; revoking preserves identical replays', async () => {
    const {token} = await split();
    const fresh = await (await post('/tills', token, {name: 'second register'})).json() as {till_id: number; token: string};
    const grant = `/tills/${fresh.till_id}/slot-key-access`;
    const first = () => post(`/cards/${SHORT}/slots/8/key`, fresh.token, {pubkey: all[8]});
    const rotate = () => call('PUT', `/cards/${SHORT}/slots/8`, fresh.token,
      {version: 1, old_pubkey: all[8], pubkey: key(90)});
    expect(await (await get('/tills', token)).json()).toMatchObject({tills: expect.arrayContaining([
      expect.objectContaining({till_id: fresh.till_id, slot_key_writer: false}),
    ])});
    expect((await first()).status).toBe(403);
    await hook('/test/operator', {name: 'neighbour', password: PASSWORD});
    expect((await call('PUT', grant, await signIn('neighbour'), {enabled: true})).status).toBe(404);
    expect((await call('PUT', grant, fresh.token, {enabled: true})).status).toBe(403);
    expect((await call('PUT', grant, token, {enabled: true})).status).toBe(200);
    expect((await first()).status).toBe(200);
    expect((await call('PUT', grant, token, {enabled: false})).status).toBe(200);
    expect(await (await first()).json()).toMatchObject({version: 1, replayed: true});
    expect((await rotate()).status).toBe(403);
    expect((await call('PUT', grant, token, {enabled: true})).status).toBe(200);
    expect((await rotate()).status).toBe(200);
    expect((await call('PUT', grant, token, {enabled: false})).status).toBe(200);
    expect(await (await rotate()).json()).toMatchObject({version: 2});
    expect((await state(token, SHORT)).version).toBe(2);
  });

  it('keys several slots in one call, all or nothing', async () => {
    const {till} = await split();
    const batch = range(8, 12).map(slot => ({slot, pubkey: all[slot]}));
    const ok = (await (await post(`/cards/${SHORT}/slot-keys`, till.token, {keys: batch})).json()) as KeyAnswer;
    expect(ok).toEqual({ok: true, version: 1, added: [8, 9, 10, 11], replayed: false, unkeyed_slots: range(12, 32)});
    // One bad entry (slot 8 with another key) refuses the whole call: 12 stays unkeyed.
    const mixed = await post(`/cards/${SHORT}/slot-keys`, till.token, {keys: [{slot: 12, pubkey: all[12]}, {slot: 8, pubkey: key(97)}]});
    expect(mixed.status).toBe(409);
    expect(((await state(till.token, SHORT)) as unknown as {unkeyed_slots: number[]}).unkeyed_slots).toEqual(range(12, 32));
    // A replayed prefix with one new slot adds just the new one.
    const more = (await (await post(`/cards/${SHORT}/slot-keys`, till.token, {keys: [{slot: 11, pubkey: all[11]}, {slot: 12, pubkey: all[12]}]})).json()) as KeyAnswer;
    expect(more).toMatchObject({version: 2, added: [12], replayed: false});
    // The rest, 13-31, in one call.
    const rest = (await (await post(`/cards/${SHORT}/slot-keys`, till.token, {keys: range(13, 32).map(slot => ({slot, pubkey: all[slot]}))})).json()) as KeyAnswer;
    expect(rest).toMatchObject({version: 3, unkeyed_slots: []});
    expect((await state(till.token, SHORT)).slots.map(s => s.pubkey)).toEqual(all);
  });

  it('validates: slot in range, pubkey format, no duplicates, no key already on the card', async () => {
    const {till} = await split();
    expect((await post(`/cards/${SHORT}/slots/32/key`, till.token, {pubkey: all[31]})).status).toBe(400);
    expect((await post(`/cards/${SHORT}/slots/9/key`, till.token, {pubkey: 'AB'.repeat(32)})).status).toBe(400);
    expect((await post(`/cards/${SHORT}/slots/9/key`, till.token, {pubkey: '02' + all[9]})).status).toBe(400);
    expect((await post(`/cards/${SHORT}/slots/9/key`, till.token, {})).status).toBe(400);
    expect((await post(`/cards/${SHORT}/slot-keys`, till.token, {keys: []})).status).toBe(400);
    expect((await post(`/cards/${SHORT}/slot-keys`, till.token, {keys: [{slot: 9, pubkey: all[9]}, {slot: 9, pubkey: all[10]}]})).status).toBe(400);
    expect((await post(`/cards/${SHORT}/slot-keys`, till.token, {keys: [{slot: 9, pubkey: all[9]}, {slot: 10, pubkey: all[9]}]})).status).toBe(400);
    const taken = await post(`/cards/${SHORT}/slots/9/key`, till.token, {pubkey: all[2]});
    expect(taken.status).toBe(409);
    expect(await taken.text()).toContain('another slot');
    // Nothing above changed the card.
    expect((await state(till.token, SHORT)).version).toBe(0);
  });

  it('an 8-slot card has nothing to key: slot 8 is out of range, slot 0-7 are keyed', async () => {
    const token = await signIn();
    const till = await newTill(token);
    const batchId = await newBatch(token);
    await post('/registry/cards', token, card({short_id: '9a9b9c9d', batch_id: batchId}));
    const s = (await state(till.token, '9a9b9c9d')) as unknown as {slot_count: number; unkeyed_slots: number[]};
    expect(s).toMatchObject({slot_count: 8, unkeyed_slots: []});
    const res = await post('/cards/9a9b9c9d/slots/8/key', till.token, {pubkey: key(96)});
    expect(res.status).toBe(400);
    expect(await res.text()).toContain('0 to 7');
    expect((await post('/cards/9a9b9c9d/slots/7/key', till.token, {pubkey: key(96)})).status).toBe(409);
  });

  it('auth: a till or an operator of the card; no token 401, another operator’s till 404', async () => {
    const {token} = await split();
    expect((await post(`/cards/${SHORT}/slots/8/key`, null, {pubkey: all[8]})).status).toBe(401);
    await hook('/test/operator', {name: 'other', password: PASSWORD});
    const otherOp = await signIn('other');
    const otherTill = await newTill(otherOp, 'elsewhere');
    expect((await post(`/cards/${SHORT}/slots/8/key`, otherTill.token, {pubkey: all[8]})).status).toBe(404);
    expect((await post(`/cards/${SHORT}/slots/8/key`, otherOp, {pubkey: all[8]})).status).toBe(404);
    const byOperator = (await (await post(`/cards/${SHORT}/slots/8/key`, token, {pubkey: all[8]})).json()) as KeyAnswer;
    expect(byOperator).toMatchObject({version: 1, added: [8]});
    // An operator still cannot charge or renew.
    expect((await call('PUT', `/cards/${SHORT}/slots/8`, token, {version: 1, old_pubkey: all[8], pubkey: key(95)})).status).toBe(403);
  });

  it('refuses a card with no PIN (409), as every till write does', async () => {
    const {till} = await split({pin_set: false});
    expect((await post(`/cards/${SHORT}/slots/8/key`, till.token, {pubkey: all[8]})).status).toBe(409);
  });

  it('no load or change into an unkeyed slot until it is keyed; then both work', async () => {
    const {till} = await split();
    const holderLoad = (slot: number, version: number, t = txid(40)) => ({
      version,
      txid: t,
      notes: [{slot, amount_msat: 1_000, nonce: keyNonce(slot), blinding_key: BK, out_idx: 0}],
    });
    const refused = await post(`/cards/${SHORT}/load`, null, holderLoad(20, 0));
    expect(refused.status).toBe(409);
    expect(await refused.text()).toContain('no key in slot 20');
    await hook('/test/note', {short_id: SHORT, nonce: keyNonce(0), slot: 0, amount_msat: 1_024_000, signature: 'c'.repeat(96)});
    const change = (version: number, t = txid(41)) =>
      intent(version, {txid: t, inputs: [keyNonce(0)], change: [{slot: 21, amount_msat: 24_000, nonce: keyNonce(21), blinding_key: BK, out_idx: 1}]});
    const noChange = await post(`/cards/${SHORT}/intent`, till.token, change(0));
    expect(noChange.status).toBe(409);
    expect(await noChange.text()).toContain('no key in slot 21');

    const keyed = (await (await post(`/cards/${SHORT}/slot-keys`, till.token, {keys: [{slot: 20, pubkey: all[20]}, {slot: 21, pubkey: all[21]}]})).json()) as KeyAnswer;
    expect(keyed.version).toBe(1);
    expect((await post(`/cards/${SHORT}/intent`, till.token, change(1))).status).toBe(200);
    expect((await post(`/cards/${SHORT}/load`, null, holderLoad(20, 2))).status).toBe(200);
    // Renewing a never-keyed slot is not the way to key it.
    const renew = await call('PUT', `/cards/${SHORT}/slots/30`, till.token, {version: 3, old_pubkey: all[30], pubkey: key(94)});
    expect(renew.status).toBe(404);
    expect(await renew.text()).toContain('/slots/30/key');
  });

  it('takes a key its own slot’s notes are under; refuses one a note on another slot, or a spent note, was under', async () => {
    const {till} = await split();
    const note = (nonce: string, slot: number) => hook('/test/note', {short_id: SHORT, nonce, slot, amount_msat: 1_000, signature: 'c'.repeat(96)});
    await note(keyNonce(9), 9);
    await note(keyNonce(10), 11);
    await note(keyNonce(12), 12);
    await runInDurableObject(stub(), async (_instance, state) => {
      state.storage.sql.exec("UPDATE notes SET status = 'spent' WHERE short_id = ? AND nonce = ?", SHORT, keyNonce(12));
    });
    expect((await post(`/cards/${SHORT}/slots/10/key`, till.token, {pubkey: all[10]})).status).toBe(409);
    expect((await post(`/cards/${SHORT}/slots/12/key`, till.token, {pubkey: all[12]})).status).toBe(409);
    expect((await post(`/cards/${SHORT}/slots/9/key`, till.token, {pubkey: all[9]})).status).toBe(200);
  });
});

describe('migrations', () => {
  it('adopts the first deployment’s tables and rows, and gives its batches to operator 1', async () => {
    const legacy = env.REGISTRY.get(env.REGISTRY.idFromName('legacy-upgrade'));
    await runInDurableObject(legacy, async (_instance, state) => {
      const sql = state.storage.sql;
      // Back to exactly what the 2026-10-31 deployment had.
      for (const t of sql.exec("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' AND name NOT LIKE '_cf_%'").toArray()) {
        sql.exec(`DROP TABLE IF EXISTS "${String(t.name)}"`);
      }
      sql.exec(MIGRATIONS[0]!);
      sql.exec(
        "INSERT INTO batches (federation_id, count, pin_policy, load_sha256, created_at) VALUES ('fed11old', 1, 'batch', ?, 1)",
        SHA,
      );
      sql.exec(
        "INSERT INTO cards (short_id, batch_id, installed_at, load_sha256, pin_set, pin_policy, notes_issued, received_at) VALUES ('0abcdef1', 1, 1, ?, 1, 'batch', 0, 2)",
        SHA,
      );
      migrate(state.storage);
      expect(sql.exec('SELECT version FROM schema_version').one()).toEqual({version: MIGRATIONS.length});
      expect(sql.exec('SELECT operator_id FROM batches').one()).toEqual({operator_id: 1});
      expect(sql.exec('SELECT short_id, slot_pubkeys FROM cards').one()).toEqual({short_id: '0abcdef1', slot_pubkeys: null});
      migrate(state.storage); // a second run is a no-op
      expect(sql.exec('SELECT COUNT(*) AS n FROM cards').one()).toEqual({n: 1});
    });
  });

  it('v9 gives existing cards 8 slots and rebuilds card_slots for 0-31 without losing a row', async () => {
    const v8 = env.REGISTRY.get(env.REGISTRY.idFromName('v8-upgrade'));
    await runInDurableObject(v8, async (_instance, state) => {
      const sql = state.storage.sql;
      for (const t of sql.exec("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' AND name NOT LIKE '_cf_%'").toArray()) {
        sql.exec(`DROP TABLE IF EXISTS "${String(t.name)}"`);
      }
      // Exactly the schema v8 had, with two 8-slot cards on it, one renewed.
      for (const m of MIGRATIONS.slice(0, 8)) sql.exec(m);
      sql.exec('CREATE TABLE schema_version (version INTEGER NOT NULL)');
      sql.exec('INSERT INTO schema_version (version) VALUES (8)');
      sql.exec("INSERT INTO batches (federation_id, count, pin_policy, load_sha256, created_at) VALUES (?, 2, 'batch', ?, 1)", FED, SHA);
      const rows: [string, number, string][] = [];
      for (const id of ['11aa22bb', '33cc44dd']) {
        const keys = slots(id);
        sql.exec(
          "INSERT INTO cards (short_id, batch_id, installed_at, load_sha256, pin_set, pin_policy, notes_issued, received_at, slot_pubkeys) VALUES (?, 1, 1, ?, 1, 'batch', 0, 2, ?)",
          id, SHA, JSON.stringify(keys),
        );
        keys.forEach((k, slot) => rows.push([id, slot, slot === 5 && id === '33cc44dd' ? key(70) : k]));
      }
      for (const [id, slot, k] of rows) sql.exec('INSERT INTO card_slots (short_id, slot, pubkey) VALUES (?, ?, ?)', id, slot, k);
      expect(() => sql.exec("INSERT INTO card_slots (short_id, slot, pubkey) VALUES ('11aa22bb', 8, 'x')")).toThrow(/CHECK/);

      migrate(state.storage);
      expect(sql.exec('SELECT version FROM schema_version').one()).toEqual({version: MIGRATIONS.length});
      expect(sql.exec('SELECT short_id, slot_count FROM cards ORDER BY short_id').toArray()).toEqual([
        {short_id: '11aa22bb', slot_count: 8},
        {short_id: '33cc44dd', slot_count: 8},
      ]);
      const after = sql.exec('SELECT short_id, slot, pubkey FROM card_slots ORDER BY short_id, slot').toArray();
      expect(after.map(r => [r.short_id, r.slot, r.pubkey])).toEqual(rows);
      // The rebuilt table takes slots to 31, refuses 32, and keeps its key.
      sql.exec("INSERT INTO card_slots (short_id, slot, pubkey) VALUES ('11aa22bb', 31, 'x')");
      expect(() => sql.exec("INSERT INTO card_slots (short_id, slot, pubkey) VALUES ('11aa22bb', 32, 'x')")).toThrow(/CHECK/);
      expect(() => sql.exec("INSERT INTO card_slots (short_id, slot, pubkey) VALUES ('11aa22bb', 0, 'y')")).toThrow(/UNIQUE|PRIMARY/);
      expect(() => sql.exec("UPDATE cards SET slot_count = 16 WHERE short_id = '11aa22bb'")).toThrow(/CHECK/);
      expect(sql.exec("SELECT name FROM sqlite_master WHERE name = 'card_slots_v9'").toArray()).toEqual([]);
      migrate(state.storage); // a second run is a no-op
      expect(sql.exec('SELECT COUNT(*) AS n FROM card_slots').one()).toEqual({n: 17});
    });
  });
});

describe('the Worker', () => {
  it('answers /health without a session', async () => {
    expect((await get('/health', null)).status).toBe(200);
  });

  it('never forwards a test hook', async () => {
    expect((await post('/test/reset', null, {})).status).toBe(404);
  });
});

describe('note signatures (DESIGN § 6)', () => {
  const certPub = async () => fromHex(((await (await get('/registry/cert-key', null)).json()) as {key: string}).key);
  const verifies = (der: string, message: Uint8Array, pub: Uint8Array) =>
    p256.verify(fromHex(der), message, pub, {format: 'der', lowS: false});
  const keyNonce = (shortId: string, n: number) => '02' + slots(shortId)[n]!;
  type Note = {slot: number; nonce: string; status: string; amount_msat: number; signature: string | null; reg_sig: string | null};
  const notesOf = async (token: string, shortId: string) => (await state(token, shortId)).notes as Note[];

  it('signs exactly the label, the slot’s x-only key, the amount big-endian and the federation signature', () => {
    const x = '11'.repeat(32);
    const fed = 'ab'.repeat(48);
    const m = noteMessage('02' + x, 1_000_000, fed);
    expect(toHex(m)).toBe('666564696d696e74636172642f6e6f746531' + x + '00000000000f4240' + fed);
    expect(m.length).toBe(106);
    // The amount fills all 8 bytes, high byte first.
    expect(toHex(noteMessage('02' + x, 2 ** 53 - 1, fed)).slice(100, 116)).toBe('001fffffffffffff');
    expect(() => noteMessage('02' + x, -1, fed)).toThrow();
    expect(() => noteMessage('02' + x, 1.5, fed)).toThrow();
    expect(() => noteMessage(x, 1_000, fed)).toThrow();
    expect(() => noteMessage('02' + x, 1_000, 'ab'.repeat(47))).toThrow();
  });

  /** The default charge, its change under slot `slot`'s current key (or `changeNonce`). */
  const keyedIntent = (shortId: string, version: number, slot = 1, changeNonce = keyNonce(shortId, slot), t = txid(7)) =>
    intent(version, {txid: t, change: [{slot, amount_msat: 24_000, nonce: changeNonce, blinding_key: 'e'.repeat(64), out_idx: 1}]});
  const changeOutcome = (changeNonce: string, t = txid(7)) => ({txid: t, accepted: true, change: [{nonce: changeNonce, signature: sign(changeNonce, 24_000)}]});

  it('a till’s change is signed once it is live, under the certificate key, and the card state carries it', async () => {
    const token = await signIn();
    const till = await newTill(token);
    const {shortId} = await cardWithNote(token);
    const change = keyNonce(shortId, 1);
    await post(`/cards/${shortId}/intent`, till.token, keyedIntent(shortId, 0));
    // Pending change has nothing to sign yet.
    expect((await notesOf(till.token, shortId)).every(n => n.reg_sig === null)).toBe(true);
    const fed = sign(change, 24_000);
    const res = await post(`/cards/${shortId}/outcome`, till.token, {txid: txid(7), accepted: true, change: [{nonce: change, signature: fed}]});
    expect(res.status).toBe(200);
    const [answered] = ((await res.json()) as {notes: {slot: number; nonce: string; reg_sig: string}[]}).notes;
    expect(answered).toMatchObject({slot: 1, nonce: change});
    expect(verifies(answered!.reg_sig, noteMessage(change, 24_000, fed), await certPub())).toBe(true);
    // Not a signature over another amount, or another slot key.
    expect(verifies(answered!.reg_sig, noteMessage(change, 24_001, fed), await certPub())).toBe(false);
    expect(verifies(answered!.reg_sig, noteMessage(nonce(3), 24_000, fed), await certPub())).toBe(false);
    const notes = await notesOf(till.token, shortId);
    expect(notes.find(n => n.slot === 1)).toMatchObject({status: 'live', reg_sig: answered!.reg_sig});
    // Only the note that passed the federation check carries one.
    expect(notes.filter(n => n.reg_sig !== null).map(n => n.slot)).toEqual([1]);
  });

  it('a holder’s load is signed note by note, each over its own bytes', async () => {
    const token = await signIn();
    const till = await newTill(token);
    const shortId = '1a2b3c4d';
    expect((await post('/registry/cards', token, card({short_id: shortId, batch_id: await newBatch(token)}))).status).toBe(200);
    const notes: [number, number][] = [[1, 4_096_000], [3, 1_000]];
    const body = (slotAmounts: [number, number][]) => ({
      version: 0,
      txid: txid(20),
      notes: slotAmounts.map(([slot, amount_msat], i) => ({slot, amount_msat, nonce: keyNonce(shortId, slot), blinding_key: 'e'.repeat(64), out_idx: i})),
    });
    expect((await post(`/cards/${shortId}/load`, null, body(notes))).status).toBe(200);
    const res = await post(`/cards/${shortId}/load/outcome`, null, {
      txid: txid(20),
      notes: notes.map(([slot, amount]) => ({nonce: keyNonce(shortId, slot), signature: sign(keyNonce(shortId, slot), amount)})),
    });
    expect(res.status).toBe(200);
    const answered = ((await res.json()) as {notes: {slot: number; reg_sig: string}[]}).notes;
    expect(answered.map(n => n.slot)).toEqual([1, 3]);
    const pub = await certPub();
    for (const [i, [slot, amount]] of notes.entries()) {
      const fed = sign(keyNonce(shortId, slot), amount);
      expect(verifies(answered[i]!.reg_sig, noteMessage(keyNonce(shortId, slot), amount, fed), pub)).toBe(true);
    }
    expect((await notesOf(till.token, shortId)).map(n => n.reg_sig)).toEqual(answered.map(n => n.reg_sig));
  });

  it('signs nothing when the federation check fails', async () => {
    const token = await signIn();
    const till = await newTill(token);
    const {shortId} = await cardWithNote(token);
    await post(`/cards/${shortId}/intent`, till.token, intent(0));
    // A real signature, but for another tier: the check refuses it.
    const res = await post(`/cards/${shortId}/outcome`, till.token, {txid: txid(7), accepted: true, change: [{nonce: nonce(2), signature: sign(nonce(2), 1_000)}]});
    expect(res.status).toBe(422);
    expect(JSON.stringify(await res.json())).not.toMatch(/reg_sig/);
    expect((await notesOf(till.token, shortId)).every(n => n.reg_sig === null)).toBe(true);
  });

  it('without CERT_SIGNING_KEY the outcome stands unsigned, and a repeat signs it once the key is back', async () => {
    const token = await signIn();
    const till = await newTill(token);
    const {shortId} = await cardWithNote(token);
    await post(`/cards/${shortId}/intent`, till.token, keyedIntent(shortId, 0));
    const outcome = changeOutcome(keyNonce(shortId, 1));
    await hook('/test/cert-key', {off: true});
    expect(await (await post(`/cards/${shortId}/outcome`, till.token, outcome)).json()).toEqual({ok: true, version: 2, replayed: false, notes: []});
    expect((await notesOf(till.token, shortId)).find(n => n.slot === 1)).toMatchObject({status: 'live', reg_sig: null});
    await hook('/test/cert-key', {off: false});
    const again = (await (await post(`/cards/${shortId}/outcome`, till.token, outcome)).json()) as {replayed: boolean; notes: {reg_sig: string}[]};
    expect(again.replayed).toBe(true);
    expect(verifies(again.notes[0]!.reg_sig, noteMessage(keyNonce(shortId, 1), 24_000, outcome.change[0]!.signature), await certPub())).toBe(true);
    // A further repeat answers the stored signature, not a new one.
    expect(await (await post(`/cards/${shortId}/outcome`, till.token, outcome)).json()).toEqual(again);
  });

  it('never signs a till’s change whose nonce is not the slot’s current key, on the outcome or a repeat', async () => {
    const token = await signIn();
    const till = await newTill(token);
    // Another slot's key, and a key the card never had.
    for (const [i, id] of ['9c2f0a1b', '5e6f7a8b'].entries()) {
      const {shortId} = await cardWithNote(token, id);
      const other = i === 0 ? keyNonce(shortId, 2) : nonce(2);
      const t = txid(7 + i);
      expect((await post(`/cards/${shortId}/intent`, till.token, keyedIntent(shortId, 0, 1, other, t))).status).toBe(200);
      const res = await post(`/cards/${shortId}/outcome`, till.token, changeOutcome(other, t));
      expect(res.status).toBe(200);
      expect(((await res.json()) as {notes: unknown[]}).notes).toEqual([]);
      const again = await post(`/cards/${shortId}/outcome`, till.token, changeOutcome(other, t));
      expect(((await again.json()) as {replayed: boolean; notes: unknown[]})).toMatchObject({replayed: true, notes: []});
      expect((await notesOf(till.token, shortId)).find(n => n.nonce === other)).toMatchObject({status: 'live', reg_sig: null});
    }
  });

  it('signs a holder’s load that expired and is finished late', async () => {
    const token = await signIn();
    const till = await newTill(token);
    const shortId = '1a2b3c4d';
    expect((await post('/registry/cards', token, card({short_id: shortId, batch_id: await newBatch(token)}))).status).toBe(200);
    const n5 = keyNonce(shortId, 5);
    const loadBody = {version: 0, txid: txid(20), notes: [{slot: 5, amount_msat: 8_192_000, nonce: n5, blinding_key: 'e'.repeat(64), out_idx: 0}]};
    expect((await post(`/cards/${shortId}/load`, null, loadBody)).status).toBe(200);
    await runInDurableObject(stub(), async (_i, st) => {
      st.storage.sql.exec('UPDATE holder_loads SET expires_at = ?', Date.now() - 1);
    });
    const fed = sign(n5, 8_192_000);
    const res = await post(`/cards/${shortId}/load/outcome`, null, {txid: txid(20), notes: [{nonce: n5, signature: fed}]});
    expect(res.status).toBe(200);
    const answered = ((await res.json()) as {notes: {slot: number; reg_sig: string}[]}).notes;
    expect(answered.map(n => n.slot)).toEqual([5]);
    expect(verifies(answered[0]!.reg_sig, noteMessage(n5, 8_192_000, fed), await certPub())).toBe(true);
    expect((await notesOf(till.token, shortId)).find(n => n.slot === 5)).toMatchObject({status: 'live', reg_sig: answered[0]!.reg_sig});
  });

  it('a holder’s load finished without the key is signed by a repeat once the key is back', async () => {
    const token = await signIn();
    const till = await newTill(token);
    const shortId = '1a2b3c4d';
    expect((await post('/registry/cards', token, card({short_id: shortId, batch_id: await newBatch(token)}))).status).toBe(200);
    const n3 = keyNonce(shortId, 3);
    const loadBody = {version: 0, txid: txid(20), notes: [{slot: 3, amount_msat: 1_000, nonce: n3, blinding_key: 'e'.repeat(64), out_idx: 0}]};
    expect((await post(`/cards/${shortId}/load`, null, loadBody)).status).toBe(200);
    const outcome = {txid: txid(20), notes: [{nonce: n3, signature: sign(n3, 1_000)}]};
    await hook('/test/cert-key', {off: true});
    expect(await (await post(`/cards/${shortId}/load/outcome`, null, outcome)).json()).toMatchObject({replayed: false, notes: []});
    expect((await notesOf(till.token, shortId)).find(n => n.slot === 3)).toMatchObject({status: 'live', reg_sig: null});
    await hook('/test/cert-key', {off: false});
    const again = (await (await post(`/cards/${shortId}/load/outcome`, null, outcome)).json()) as {replayed: boolean; notes: {slot: number; reg_sig: string}[]};
    expect(again.replayed).toBe(true);
    expect(again.notes.map(n => n.slot)).toEqual([3]);
    expect(verifies(again.notes[0]!.reg_sig, noteMessage(n3, 1_000, outcome.notes[0]!.signature), await certPub())).toBe(true);
    expect(await (await post(`/cards/${shortId}/load/outcome`, null, outcome)).json()).toEqual(again);
  });

  it('a repeat signs only its own transaction’s notes, never another’s still unsigned', async () => {
    const token = await signIn();
    const till = await newTill(token);
    const {shortId} = await cardWithNote(token);
    await hook('/test/cert-key', {off: true});
    // A till's change into slot 1 (txid 7) and a holder's load into slot 3 (txid 20), both unsigned.
    await post(`/cards/${shortId}/intent`, till.token, keyedIntent(shortId, 0));
    const charge = changeOutcome(keyNonce(shortId, 1));
    const {version} = (await (await post(`/cards/${shortId}/outcome`, till.token, charge)).json()) as {version: number};
    const n3 = keyNonce(shortId, 3);
    const loadBody = {version, txid: txid(20), notes: [{slot: 3, amount_msat: 1_000, nonce: n3, blinding_key: 'e'.repeat(64), out_idx: 0}]};
    expect((await post(`/cards/${shortId}/load`, null, loadBody)).status).toBe(200);
    const loaded = {txid: txid(20), notes: [{nonce: n3, signature: sign(n3, 1_000)}]};
    expect((await post(`/cards/${shortId}/load/outcome`, null, loaded)).status).toBe(200);
    await hook('/test/cert-key', {off: false});
    const regSigs = async () => Object.fromEntries((await notesOf(till.token, shortId)).filter(n => n.status === 'live').map(n => [n.slot, n.reg_sig]));
    expect(await regSigs()).toEqual({1: null, 3: null});
    // The till's repeat signs slot 1 only.
    expect(((await (await post(`/cards/${shortId}/outcome`, till.token, charge)).json()) as {notes: {slot: number}[]}).notes.map(n => n.slot)).toEqual([1]);
    const afterCharge = await regSigs();
    expect(afterCharge[1]).not.toBeNull();
    expect(afterCharge[3]).toBeNull();
    // The holder's repeat signs slot 3 only, and leaves slot 1's signature as it was.
    expect(((await (await post(`/cards/${shortId}/load/outcome`, null, loaded)).json()) as {notes: {slot: number}[]}).notes.map(n => n.slot)).toEqual([3]);
    const afterLoad = await regSigs();
    expect(afterLoad[1]).toBe(afterCharge[1]);
    expect(afterLoad[3]).not.toBeNull();
  });

  it('a repeat that sends some of a charge’s recorded change replays and signs only those; anything else is 409', async () => {
    const token = await signIn();
    const till = await newTill(token);
    const {shortId} = await cardWithNote(token);
    const [c1, c2] = [keyNonce(shortId, 1), keyNonce(shortId, 2)];
    const out = (slot: number, n: string) => ({slot, amount_msat: 24_000, nonce: n, blinding_key: 'e'.repeat(64), out_idx: slot});
    expect((await post(`/cards/${shortId}/intent`, till.token, intent(0, {change: [out(1, c1), out(2, c2)]}))).status).toBe(200);
    const note = (n: string) => ({nonce: n, signature: sign(n, 24_000)});
    await hook('/test/cert-key', {off: true});
    expect((await post(`/cards/${shortId}/outcome`, till.token, {txid: txid(7), accepted: true, change: [note(c1), note(c2)]})).status).toBe(200);
    await hook('/test/cert-key', {off: false});
    const regSigs = async () => Object.fromEntries((await notesOf(till.token, shortId)).filter(n => n.status === 'live').map(n => [n.slot, n.reg_sig]));
    // The spent input with the change (as an offline charge's till once sent it), a note never
    // recorded, a recorded note under another signature, and a rejection: each is 409, signs nothing.
    for (const change of [[note(c2), note(nonce(1))], [note(nonce(9))], [{nonce: c2, signature: sign(c2, 1_000)}]]) {
      expect((await post(`/cards/${shortId}/outcome`, till.token, {txid: txid(7), accepted: true, change})).status).toBe(409);
    }
    expect((await post(`/cards/${shortId}/outcome`, till.token, {txid: txid(7), accepted: false})).status).toBe(409);
    expect(await regSigs()).toEqual({1: null, 2: null});
    // Only slot 2's note, still waiting: a replay that signs slot 2 and nothing else.
    const res = await post(`/cards/${shortId}/outcome`, till.token, {txid: txid(7), accepted: true, change: [note(c2)]});
    expect(res.status).toBe(200);
    const answer = (await res.json()) as {replayed: boolean; notes: {slot: number}[]};
    expect(answer.replayed).toBe(true);
    expect(answer.notes.map(n => n.slot)).toEqual([2]);
    const after = await regSigs();
    expect(after[1]).toBeNull();
    expect(after[2]).not.toBeNull();
  });

  it('a holder’s repeat that sends some of a load’s notes signs only those; a note never recorded is 409', async () => {
    const token = await signIn();
    const till = await newTill(token);
    const shortId = '1a2b3c4d';
    expect((await post('/registry/cards', token, card({short_id: shortId, batch_id: await newBatch(token)}))).status).toBe(200);
    const [n3, n5] = [keyNonce(shortId, 3), keyNonce(shortId, 5)];
    const loadBody = {
      version: 0,
      txid: txid(20),
      notes: [n3, n5].map((nonce, i) => ({slot: 3 + 2 * i, amount_msat: 1_000, nonce, blinding_key: 'e'.repeat(64), out_idx: i})),
    };
    expect((await post(`/cards/${shortId}/load`, null, loadBody)).status).toBe(200);
    const note = (n: string) => ({nonce: n, signature: sign(n, 1_000)});
    await hook('/test/cert-key', {off: true});
    expect((await post(`/cards/${shortId}/load/outcome`, null, {txid: txid(20), notes: [note(n3), note(n5)]})).status).toBe(200);
    await hook('/test/cert-key', {off: false});
    expect((await post(`/cards/${shortId}/load/outcome`, null, {txid: txid(20), notes: [note(n3), note(nonce(9))]})).status).toBe(409);
    const res = await post(`/cards/${shortId}/load/outcome`, null, {txid: txid(20), notes: [note(n5)]});
    expect(res.status).toBe(200);
    const answer = (await res.json()) as {replayed: boolean; notes: {slot: number}[]};
    expect(answer.replayed).toBe(true);
    expect(answer.notes.map(n => n.slot)).toEqual([5]);
    const live = (await notesOf(till.token, shortId)).filter(n => n.status === 'live');
    expect(live.find(n => n.slot === 3)!.reg_sig).toBeNull();
    expect(live.find(n => n.slot === 5)!.reg_sig).not.toBeNull();
  });

  it('a rejected charge answers no notes and signs nothing', async () => {
    const token = await signIn();
    const till = await newTill(token);
    const {shortId} = await cardWithNote(token);
    await post(`/cards/${shortId}/intent`, till.token, intent(0));
    expect(await (await post(`/cards/${shortId}/outcome`, till.token, {txid: txid(7), accepted: false})).json()).toEqual({ok: true, version: 2, replayed: false});
    expect((await notesOf(till.token, shortId)).every(n => n.reg_sig === null)).toBe(true);
  });

  it('makes the shared vectors from the real signer under a key made here', async () => {
    const pair = (await crypto.subtle.generateKey({name: 'ECDSA', namedCurve: 'P-256'}, true, ['sign', 'verify'])) as CryptoKeyPair;
    const pkcs8 = new Uint8Array((await crypto.subtle.exportKey('pkcs8', pair.privateKey)) as ArrayBuffer);
    const pub = new Uint8Array((await crypto.subtle.exportKey('raw', pair.publicKey)) as ArrayBuffer);
    const signer = await noteSigner(btoa(String.fromCharCode(...pkcs8)));
    const inputs: [nonce: string, amount: number][] = [
      ['02' + '79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798', 1_000],
      ['02' + slots('9c2f0a1b')[1]!, 1_024_000],
      ['02' + slots('1a2b3c4d')[5]!, 8_192_000],
      ['02' + 'c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5', 2_100_000_000_000_000],
    ];
    const valid = [];
    for (const [n, amount] of inputs) {
      const fed = sign(n, amount);
      const message = noteMessage(n, amount, fed);
      const regSig = await signer({slot: 0, nonce: n, amount_msat: amount, signature: fed});
      expect(verifies(regSig, message, pub)).toBe(true);
      expect(toHex(rawToDer(derToRaw(fromHex(regSig))))).toBe(regSig);
      valid.push({
        slot_xonly: n.slice(2),
        amount_msat: amount,
        amount_be: toHex(message.subarray(50, 58)),
        fed_sig: fed,
        message: toHex(message),
        reg_sig: regSig,
        valid: true,
      });
    }
    // The first case's signature over the second case's bytes: refused.
    const invalid = {...valid[1]!, reg_sig: valid[0]!.reg_sig, valid: false};
    expect(verifies(invalid.reg_sig, fromHex(invalid.message), pub)).toBe(false);
    const file = {public_key: toHex(pub), cases: [...valid, invalid]};
    if (PRINT_VECTORS) console.log(`NOTE-SIG-VECTORS ${JSON.stringify(file)}`);
  });

  it('the shared vectors file matches the real message and verifies as it says', () => {
    const pub = fromHex(noteVectors.public_key);
    expect(noteVectors.cases.filter(c => c.valid)).toHaveLength(4);
    expect(noteVectors.cases.filter(c => !c.valid)).toHaveLength(1);
    for (const c of noteVectors.cases) {
      const message = noteMessage('02' + c.slot_xonly, c.amount_msat, c.fed_sig);
      expect(toHex(message)).toBe(c.message);
      expect(toHex(message.subarray(50, 58))).toBe(c.amount_be);
      expect(verifies(c.reg_sig, message, pub)).toBe(c.valid);
    }
  });
});

describe('Atoll Recovery reader', () => {
  it('pairs once, lists and streams the same encrypted bytes and keeps registry credentials separate', async () => {
    const pairing = 'P'.repeat(43);
    const secret = 'S'.repeat(43);
    const claim = (s: string) => post('/recovery/claim', null, {code: pairing, secret: s});
    const first = await claim(secret);
    expect(first.status).toBe(200);
    expect(await (await claim(secret)).json()).toEqual(await first.json());
    expect((await claim('X'.repeat(43))).status).toBe(403);
    const token = await signIn();
    const till = await newTill(token);
    for (const unsuitable of [null, token, till.token, 'recovery-v1.' + 'T'.repeat(43)]) {
      expect((await get('/recovery/exports', unsuitable)).status).toBe(403);
    }
    const reader = 'recovery-v1.' + secret;
    expect((await get('/registry/cards?batch_id=1', reader)).status).toBe(401);
    expect((await post('/internal/backup', reader, {})).status).toBe(404);
    const {key} = (await (
      await stub().fetch('https://registry.internal/internal/backup', {method: 'POST'})
    ).json()) as {key: string};
    const object = await env.BACKUPS!.get(key);
    const page = (await (await get('/recovery/exports', reader)).json()) as {
      objects: {Name: string; Size: number}[];
    };
    const name = key
      .slice('backups/'.length)
      .replace(/T(\d\d)-(\d\d)-(\d\d)-(\d{3})Z/, 'T$1:$2:$3.$4Z')
      .replace('.json.age', '.age');
    expect(page.objects).toContainEqual({Name: name, Size: object!.size, IsDir: false});
    const downloaded = await get('/recovery/exports/' + encodeURIComponent(name), reader);
    expect(downloaded.status).toBe(200);
    expect(new Uint8Array(await downloaded.arrayBuffer())).toEqual(new Uint8Array(await object!.arrayBuffer()));
    expect((await get('/recovery/exports/not-a-backup.age', reader)).status).toBe(404);
  });
});

describe('offline snapshot restore', () => {
  it('restores on a fresh migrated object, locks old credentials and rolls back an incomplete row', async () => {
    const {restoreSnapshot} = await import('../scripts/restore-snapshot');
    const token = await signIn();
    await cardWithNote(token);
    const till = await newTill(token);
    const reservation = '80bb11aa';
    const slot0 = slots(reservation)[0]!;
    const attest_pub = toHex(p256.Point.BASE.toBytes(false));
    const issued = await post(`/registry/cards/${reservation}/attestation`, token, {slot0, attest_pub});
    expect(issued.status).toBe(200);
    const {cert} = await issued.json() as {cert: string};
    const r = await stub().fetch('https://registry.internal/internal/backup', {method: 'POST'});
    const {key} = (await r.json()) as {key: string};
    const snap = await decrypt(await (await env.BACKUPS!.get(key))!.text(), BACKUP_IDENTITY);
    const fresh = env.REGISTRY.get(env.REGISTRY.newUniqueId());
    await runInDurableObject(fresh, (_, st) => {
      // The fixture bootstraps even fresh test objects; a restore target has no operator setup.
      st.storage.sql.exec('DELETE FROM operators');
      st.storage.sql.exec('DELETE FROM operator_setup_commands');
      const bad = structuredClone(snap);
      delete bad.tables.notes![0]!.slot;
      expect(() => restoreSnapshot(st.storage, bad)).toThrow();
      expect(st.storage.sql.exec('SELECT * FROM operators').toArray()).toHaveLength(0);
      restoreSnapshot(st.storage, snap);
      // A restart of this fully restored database must keep it serviceable even
      // though the importer disabled its old credentials.
      migrate(st.storage);
      expect(st.storage.sql.exec('SELECT id FROM restore_quarantine').toArray()).toEqual([]);
      expect(st.storage.sql.exec('SELECT short_id, slot0, attest_cert FROM pending_attestations').one()).toEqual({
        short_id: reservation, slot0, attest_cert: cert,
      });
      expect(st.storage.sql.exec('SELECT short_id, status FROM notes').one()).toMatchObject({
        short_id: '9c2f0a1b',
        status: 'live',
      });
      expect(st.storage.sql.exec('SELECT revoked_at, slot_key_writer FROM tills').one()).toMatchObject({
        revoked_at: expect.any(Number), slot_key_writer: 0,
      });
      expect(st.storage.sql.exec('SELECT federation_id, tbs_pks FROM federation_keys').one()).toMatchObject({
        federation_id: FED, tbs_pks: JSON.stringify(TBS_PKS),
      });
      expect(() => restoreSnapshot(st.storage, snap)).toThrow('empty');
    });
    // Format 3 already carried holds, before repeated-restore eligibility was exported.
    const format3 = {...structuredClone(snap), snapshot_version: 3};
    for (const till of format3.tables.tills!) delete till.restore_receipts;
    const oldComplete = env.REGISTRY.get(env.REGISTRY.newUniqueId());
    await runInDurableObject(oldComplete, (_, st) => {
      st.storage.sql.exec('DELETE FROM operators');
      st.storage.sql.exec('DELETE FROM operator_setup_commands');
      restoreSnapshot(st.storage, format3);
      expect(st.storage.sql.exec('SELECT id FROM restore_quarantine').toArray()).toEqual([]);
    });
    for (const schema_version of [15, 16, 17]) {
      const prior = {...structuredClone(snap), snapshot_version: schema_version === 17 ? 2 : 1, schema_version};
      for (const t of prior.tables.tills!) delete t.restore_receipts;
      delete prior.tables.strandings;
      delete prior.tables.restore_quarantine;
      if (schema_version < 17) {
        delete prior.tables.pending_attestations;
        for (const row of prior.tables.tills!) delete row.slot_key_writer;
      }
      if (schema_version === 15) {
        for (const row of prior.tables.cards!) {
          delete row.holder_reserved;
          delete row.holder_challenge;
        }
      }
      if (schema_version === 15) {
        const complete = {...structuredClone(prior), snapshot_version: 5};
        for (const row of complete.tables.tills!) row.restore_receipts = 1;
        const target = env.REGISTRY.get(env.REGISTRY.newUniqueId());
        await runInDurableObject(target, (_, st) => {
          st.storage.sql.exec('DELETE FROM operators');
          st.storage.sql.exec('DELETE FROM operator_setup_commands');
          expect(() => restoreSnapshot(st.storage, complete)).toThrow('incomplete snapshot');
          complete.tables.strandings = [{short_id:'9c2f0a1b',slot:2,txid:txid(9),kind:'spent',first_seen:1,till_id:till.till_id}];
          restoreSnapshot(st.storage, complete);
          expect(st.storage.sql.exec('SELECT * FROM strandings').toArray()).toEqual(complete.tables.strandings);
          expect(st.storage.sql.exec('SELECT * FROM restore_quarantine').toArray()).toEqual([]);
          expect(st.storage.sql.exec('SELECT token_hash FROM tills').one().token_hash).toBe('disabled:restored:' + till.till_id);
        });
      }
      const previous = env.REGISTRY.get(env.REGISTRY.newUniqueId());
      await runInDurableObject(previous, (_, st) => {
        st.storage.sql.exec('DELETE FROM operators');
        st.storage.sql.exec('DELETE FROM operator_setup_commands');
        restoreSnapshot(st.storage, prior);
        expect(st.storage.sql.exec('SELECT slot_key_writer FROM tills').one()).toEqual({slot_key_writer: 0});
        expect(st.storage.sql.exec('SELECT federation_id FROM federation_keys').one()).toEqual({federation_id: FED});
        expect(st.storage.sql.exec('SELECT holder_reserved, holder_challenge FROM cards').one()).toEqual({
          holder_reserved: 0, holder_challenge: null,
        });
        expect(st.storage.sql.exec('SELECT source_schema, source_created_at FROM restore_quarantine').one()).toEqual({
          source_schema: schema_version, source_created_at: prior.created_at,
        });
      });
      const archivedAgain = await runInDurableObject(previous, (_, st) => snapshot(st.storage, Date.now()));
      const second = env.REGISTRY.get(env.REGISTRY.newUniqueId());
      await runInDurableObject(second, (_, st) => {
        st.storage.sql.exec('DELETE FROM operators');
        st.storage.sql.exec('DELETE FROM operator_setup_commands');
        restoreSnapshot(st.storage, archivedAgain);
      });
      for (const registry of [previous, second]) {
        for (const [method, path] of [['GET', '/health'], ['GET', '/cards/9c2f0a1b/state'],
                                     ['POST', '/cards/9c2f0a1b/stranded'], ['POST', '/auth/operator/session']] as const) {
          const result = await registry.fetch('https://registry.internal' + path, {method});
          expect(result.status).toBe(503);
          expect(await result.text()).toContain('omitted offline slot holds');
        }
      }
    }
    for (const old of [token, till.token]) {
      expect(
        (
          await fresh.fetch('https://registry.internal/registry/batches', {
            headers: {Authorization: 'Bearer ' + old},
          })
        ).status,
      ).toBe(401);
    }
  });
});

it('expires unclaimed grants, supports lost replies and revokes a reader on rotation or removal', async () => {
  const {recovery} = await import('../src/recovery');
  await runInDurableObject(stub(), async (_, st) => {
    const code = 'C'.repeat(43),
      secret = 'D'.repeat(43);
    const g = {
      issuer_id: '7eac9704-e6e1-486e-af67-a0ae6783833f',
      code_hash: await sha256Hex(code),
      expires_at: Date.now() - 1,
    };
    const call = (path: string, body?: unknown, raw: string | undefined = JSON.stringify(g)) =>
      recovery(
        new Request('https://local.test/recovery/' + path, {
          method: body ? 'POST' : 'GET',
          headers: {Authorization: 'Bearer recovery-v1.' + secret},
          body: body ? JSON.stringify(body) : undefined,
        }),
        {...env, REGISTRY: env.REGISTRY, BACKUPS: env.BACKUPS, ATOLL_RECOVERY_GRANT: raw},
        st.storage,
      );
    expect((await call('claim', {code, secret})).status).toBe(403);
    g.expires_at = Date.now() + 300000;
    expect((await call('claim', {code, secret})).status).toBe(200);
    g.expires_at = Date.now() - 1;
    expect((await call('claim', {code, secret})).status).toBe(200);
    expect((await call('exports')).status).toBe(200);
    expect((await call('exports', undefined, '')).status).toBe(404);
    g.code_hash = await sha256Hex('E'.repeat(43));
    expect((await call('exports')).status).toBe(403);
  });
});

describe('holder PIN activation', () => {
  it('requires separate empty and verified chip proofs and safely resumes a lost reply', async () => {
    const op = await signIn(), till = (await newTill(op)).token;
    const batch = await (await post('/registry/batches', op, {
      federation_id:FED, count:1, pin_policy:'holder', load_sha256:SHA,
    })).json() as {batch:{batch_id:number}};
    const id = 'aabbccdd';
    const row = card({short_id:id, batch_id:batch.batch.batch_id, pin_policy:'holder', pin_set:false});
    expect((await post('/registry/cards', op, {...row, pin_set:true})).status).toBe(400);
    expect((await post('/registry/cards', op, row)).status).toBe(200);
    const sk = p256.utils.randomSecretKey();
    const slot = row.slot_pubkeys[0]!;
    const pub = toHex(p256.getPublicKey(sk, true));
    expect((await post('/registry/cards/' + id + '/attestation', op, {attest_pub:toHex(p256.getPublicKey(sk,false))})).status).toBe(200);
    const base = '/cards/' + id, path = base + '/holder-pin/';
    const ident = {card_identity:slot + '/' + pub};
    expect((await get(base + '/slots', null)).status).toBe(200);
    expect(await (await get(base + '/slots', null)).json()).toMatchObject({holder_pin_required:true,free:[]});
    expect((await post(base + '/load', null, {})).status).toBe(409);
    expect((await post(path + 'begin', op, ident)).status).toBe(403);
    expect((await post(path + 'begin', till, {card_identity:slot})).status).toBe(409);
    const started = await (await post(path+'begin', till, ident)).json() as {challenge:string; reserved:boolean};
    expect(started.reserved).toBe(false);
    const {challenge} = started;
    const certKey = await (await get('/registry/cert-key', null)).json() as {key:string};
    const registryKey = p256.Point.fromBytes(fromHex(certKey.key)).toBytes(true);
    const proof = (domain:string, key = registryKey) => toHex(p256.sign(new Uint8Array([...new TextEncoder().encode(domain), ...fromHex(challenge), ...fromHex(slot), ...key]), sk, {format:'der'}));
    const claim = {...ident, challenge};
    const empty = {...claim,proof:proof('fedimintcard/pn0')};
    const set = {...claim,proof:proof('fedimintcard/pn1')};
    expect((await post(path+'reserve', till, {...claim,proof:proof('fedimintcard/at1')})).status).toBe(409);
    expect((await post(path+'reserve', till, {...claim,proof:proof('fedimintcard/pn0', p256.getPublicKey(sk, true))})).status).toBe(409);
    expect((await post(path+'finish', till, set)).status).toBe(409);
    expect((await post(path+'reserve', till, empty)).status).toBe(200);
    expect(await (await post(path+'begin', till, ident)).json()).toMatchObject({challenge,reserved:true});
    expect((await post(path+'finish', till, empty)).status).toBe(409);
    expect((await post(path+'finish', till, set)).status).toBe(200);
    expect((await post(path+'finish', till, set)).status).toBe(200);
    expect((await post(path+'begin', till, ident)).status).toBe(409);
    expect((await post('/registry/cards', op, row)).status).toBe(200);
    expect(await (await get(base+'/slots', null)).json()).toMatchObject({holder_pin_required:false});
  });
});

it('rebuilds normal operator and reader access after a restore while retaining the two pinned mint schemes', async () => {
  const token = await signIn();
  const oldTill = await newTill(token);
  const mint2 = {federation_id: 'd'.repeat(64), mint_version: 'v2', tbs_pks: TBS_PKS};
  expect((await post('/registry/federation-keys', token, mint2)).status).toBe(200);
  const shortId = '4ee40001';
  const chip = 'cplc-v1:' + '7'.repeat(24);
  const keys = slots(shortId, 32);
  const batchId = await newBatch(token);
  const originalEscrow = await (await post('/registry/manager-keys', token, {chip})).json();
  expect((await post('/registry/cards', token, card({batch_id: batchId, short_id: shortId, chip,
    slot_count: 32, slot_pubkeys: keys.slice(0, 8)}))).status).toBe(200);
  const exported = await stub().fetch('https://registry.internal/internal/backup', {method: 'POST'});
  expect(exported.status).toBe(200);
  const {key: objectKey} = (await exported.json()) as {key: string};
  const snap = await decrypt(await (await env.BACKUPS!.get(objectKey))!.text(), BACKUP_IDENTITY);
  const restored = env.REGISTRY.get(env.REGISTRY.newUniqueId());
  const {restoreSnapshot} = await import('../scripts/restore-snapshot');
  const restoredCall = (method: string, path: string, credential?: string, body?: unknown) =>
    restored.fetch('https://registry.internal' + path, {
      method,
      headers: {'Content-Type': 'application/json', ...(credential ? {Authorization: 'Bearer ' + credential} : {})},
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  await runInDurableObject(restored, (_, st) => {
    st.storage.sql.exec('DELETE FROM operators');
    st.storage.sql.exec('DELETE FROM operator_setup_commands');
    restoreSnapshot(st.storage, snap);
  });
  for (const credential of [token, oldTill.token]) expect((await restoredCall('GET', '/tills', credential)).status).toBe(401);
  const password = 'new local qualification passphrase';
  await runInDurableObject(restored, (_, st) => applySetup(st.storage, JSON.stringify({
    action: 'recover', nonce: 'qualification-restored-operator-1', name: 'operator', password,
  }), Date.now()));
  const session = await restoredCall('POST', '/auth/operator/session', undefined, {name: 'operator', password});
  expect(session.status).toBe(200);
  const op = ((await session.json()) as {token: string}).token;
  const old = await (await restoredCall('GET', '/tills', op)).json() as {tills: {slot_key_writer: boolean; revoked_at: number}[]};
  expect(old.tills).toHaveLength(1);
  expect(old.tills[0]).toMatchObject({slot_key_writer: false, revoked_at: expect.any(Number)});
  expect(await (await restoredCall('POST', '/registry/manager-keys', op, {chip, short_id: shortId})).json()).toEqual(originalEscrow);
  const registered = await restoredCall('POST', '/tills', op, {name: 'replacement bench reader'});
  expect(registered.status).toBe(200);
  const reader = ((await registered.json()) as {till_id: number; token: string});
  for (const [path, body] of [
    ['/federations', {federation_id: FED, tbs_pks: TBS_PKS}],
    ['/federations/mintv2', mint2],
  ] as const) expect((await restoredCall('POST', path, reader.token, body)).status).toBe(200);
  const write = (slot: number) => restoredCall('POST', `/cards/${shortId}/slots/${slot}/key`, reader.token, {pubkey: keys[slot]});
  expect((await write(8)).status).toBe(403);
  const grant = (enabled: boolean) => restoredCall('PUT', `/tills/${reader.till_id}/slot-key-access`, op, {enabled});
  expect((await grant(true)).status).toBe(200);
  expect((await write(8)).status).toBe(200);
  expect((await grant(false)).status).toBe(200);
  expect((await write(8)).status).toBe(200);
  expect((await write(9)).status).toBe(403);
});
