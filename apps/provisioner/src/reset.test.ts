// These regression cases exercise the issued 4.0 firmware. The simulated chip
// runs that version regardless of the bytes sent to its fake card manager.
jest.mock('./cardkit', () => {
  const kit = jest.requireActual<typeof import('./cardkit')>('./cardkit');
  return {...kit, FEDIMINT_PLAN: kit.fedimintPlan({...kit.FEDIMINT_LOAD_FILE, appletMinor: 0})};
});

import {FACTORY_KEYS, fromHex} from './cardkit';
import {NEEDS_CERT_KEY, NOT_GENUINE} from './sealedPin';
import {otherCertify, TEST_CERT_KEY} from './testing/sealedCard';
import {testOffline} from './testing/anchor';
import type {ManagerKeysReply, ResetCheck, ResetCompletion} from './ops';
import {
  flushOutbox,
  identifyCard,
  readJournal,
  readOutbox,
  RESET_JOURNAL_KEY,
  RESET_OUTBOX_KEY,
  resetTap,
  type JournalStorage,
  type ResetTapOptions,
} from './reset';
import {installTap} from './installTap';
import {shortIdOf} from './store';
import {RESET, WAIT} from './strings';
import {
  CASHU_APPLET,
  CASHU_PACKAGE,
  FakeGpCard,
  J3R180_CHIP,
  J3R180_CPLC,
  J3R452_CHIP,
  J3R452_CPLC,
} from './testing/fakeGpCard';

/**
 * Reset a card (OPS-PLAN O5) against a card that keeps its keys, applets and
 * PIN across taps, and an ops that answers what the test says: the card ends
 * factory (our package gone, the factory keys back, proved by a factory
 * login); refused with value or an open charge, a wrong PIN, the blocked-PIN
 * path; a tap lifted at every APDU and finished by the next; never an
 * EXTERNAL AUTHENTICATE with keys the card did not prove; the Cashu applet
 * beside ours never touched; and ops unreachable after the card is done.
 */

const OWN: ManagerKeysReply = {
  chip: J3R180_CHIP,
  key_version: 1,
  enc: '0f1e2d3c4b5a69788796a5b4c3d2e1f0',
  mac: '1f2e3d4c5b6a79889706b5c4d3e2f101',
  dek: '2f3e4d5c6b7a8998a716c5d4e3f20112',
};
const ownKeys = () => ({
  enc: fromHex(OWN.enc),
  mac: fromHex(OWN.mac),
  dek: fromHex(OWN.dek),
});
const HOLDER_PIN = '2468';
const DELETE = 0xe4;
const VERIFY = 0x40;
const PUT_KEY = 0xd8;
const EXTERNAL_AUTH = 0x82;
const PKG = 'F0464D43415244';

function memoryJournal(): JournalStorage & {map: Map<string, string>} {
  const map = new Map<string, string>();
  return {
    map,
    getItem: async k => map.get(k) ?? null,
    setItem: async (k, v) => void map.set(k, v),
    removeItem: async k => void map.delete(k),
  };
}

function check(shortId: string, over: Partial<ResetCheck> = {}): ResetCheck {
  return {
    short_id: shortId,
    chip: J3R180_CHIP,
    known: true,
    needs_holder_pin: true,
    empty: true,
    resettable: true,
    reasons: [],
    live_notes: 0,
    live_msat: 0,
    pending_notes: 0,
    pending_msat: 0,
    open_charges: 0,
    open_loads: 0,
    ...over,
  };
}

function setup(
  card: FakeGpCard,
  over: Partial<ResetTapOptions> = {},
  checked?: Partial<ResetCheck>,
) {
  const oldId = card.applet ? shortIdOf(card.applet.slots[0]!) : '00000000';
  const journal = memoryJournal();
  const ops = {
    resetCheck: jest.fn(async (id: string) => check(id, checked)),
    managerKeys: jest.fn(async (chip: string) => ({...OWN, chip})),
    completeReset: jest.fn(async (c: ResetCompletion) => ({
      short_id: c.short_id,
      released: true,
      stranded_notes: 0,
    })),
  };
  let t = 1_770_000_000_000;
  const options: ResetTapOptions = {
    operatorId: 1,
    expected: oldId,
    holderPin: HOLDER_PIN,
    certKey: TEST_CERT_KEY,
    blockedConfirmed: false,
    ops,
    journal,
    random: n => Array.from({length: n}, (_, i) => (i * 29 + 3) & 0xff),
    now: () => (t += 1000),
    ...over,
  };
  return {oldId, journal, ops, options};
}

/** A finished card on its own manager keys, as the install tap leaves it, with a Cashu applet beside. */
const ownCard = (scp: 2 | 3 = 2) =>
  new FakeGpCard({scp, keys: ownKeys()}).withCashu().withFinishedApplet(HOLDER_PIN);

/** Factory and blank: the factory keys at version 01, nothing of ours on it, the Cashu applet where it was. */
function expectFactory(card: FakeGpCard) {
  expect(card.sameKeys(FACTORY_KEYS)).toBe(true);
  expect(card.kvn).toBe(0x01);
  expect(card.packages.has(PKG)).toBe(false);
  expect([...card.instances.keys()].filter(a => a.startsWith(PKG))).toEqual([]);
  expect(card.packages.has(CASHU_PACKAGE)).toBe(true);
  expect(card.instances.has(CASHU_APPLET)).toBe(true);
  expect(card.failedAuths).toBe(0);
}

const resume = (options: ResetTapOptions): ResetTapOptions => ({
  ...options,
  expected: null,
  holderPin: null,
});

describe('identify', () => {
  it('reads the short id and the PIN’s state without spending a try', async () => {
    const card = new FakeGpCard().withFinishedApplet();
    const id = await identifyCard(card.transceive);
    expect(id).toEqual({
      ok: true,
      shortId: shortIdOf(card.applet!.slots[0]!),
      pin: 'set',
      chip: J3R180_CHIP,
      older: false,
    });
    expect(card.applet!.tries).toBe(3);
    // A blocked PIN exists only on an applet before 4.0, whose reset this app still offers.
    card.appletVersion = [0x03, 0x00];
    card.applet!.blocked = true;
    expect(await identifyCard(card.transceive)).toEqual(
      expect.objectContaining({ok: true, pin: 'blocked', older: true}),
    );
    expect(await identifyCard(new FakeGpCard().transceive)).toEqual(
      expect.objectContaining({ok: false, why: 'noApplet'}),
    );
  });
});

// The card-manager tests, against a J3R180 (SCP02) and against a J3R452 on
// the public default at version 01 (SCP03), with the same assertions.
describe.each([2, 3] as const)('SCP0%i', scp => {
  describe('reset', () => {
    it('takes the card to factory: ours deleted, factory keys back at 01, proved by a factory login; the Cashu applet untouched', async () => {
      const card = ownCard(scp);
      const {oldId, journal, ops, options} = setup(card);
      const r = await resetTap(card.transceive, options);
      expect(r).toEqual({
        ok: true,
        completion: {
          short_id: oldId,
          chip: J3R180_CHIP,
          gp_key_version: 1,
          manager_keys: 'factory',
          package: 'absent',
          verified_at: expect.any(Number),
        },
      });
      expectFactory(card);
      // only this card's two instances and its package, instances first
      const deleted = card.log
        .filter(a => a[1] === DELETE)
        .map(a =>
          a
            .slice(7, 7 + a[6])
            .map(b => b.toString(16).padStart(2, '0'))
            .join(''),
        );
      expect(deleted).toEqual([
        'f0464d4341524401',
        'f0464d434152444d',
        'f0464d43415244',
      ]);
      // PUT KEY in place, P1 01, new version 01; then a factory login, after it, that the card accepted
      const put = card.log.findIndex(a => a[1] === PUT_KEY);
      expect(card.log[put].slice(0, 4)).toEqual([0x84, 0xd8, 0x01, 0x81]);
      expect(card.log[put][5]).toBe(0x01);
      const auths = card.log
        .map((a, i) => [a[1], i] as const)
        .filter(([ins]) => ins === EXTERNAL_AUTH);
      expect(auths).toHaveLength(2);
      expect(auths[1][1]).toBeGreaterThan(put);
      // GET STATUS after the factory login: the proof that ours is absent
      expect(card.log.slice(auths[1][1]).some(a => a[1] === 0xf2)).toBe(true);
      // no new PIN, no keys made: nothing is installed
      expect(card.ins()).not.toContain(0x10);
      expect(card.ins()).not.toContain(0xe8);
      expect(ops.resetCheck).toHaveBeenCalledWith(oldId);
      expect(ops.managerKeys).toHaveBeenCalledWith(J3R180_CHIP, oldId);

      // the journal is gone; the outbox holds the proof, and no PIN or key
      expect(journal.map.has(RESET_JOURNAL_KEY)).toBe(false);
      const raw = journal.map.get(RESET_OUTBOX_KEY)!;
      for (const secret of [HOLDER_PIN, OWN.enc, OWN.mac, OWN.dek]) {
        expect(raw).not.toContain(secret);
      }
      expect(await readOutbox(journal)).toEqual([
        {...(r.ok ? r.completion : {}), operator_id: 1},
      ]);
      // ops gets it, then the outbox is empty
      const flushed = await flushOutbox(ops, journal, 1);
      expect(flushed).toEqual({
        recorded: [{short_id: oldId, released: true, stranded_notes: 0}],
        failed: null,
        left: [],
      });
      expect(ops.completeReset).toHaveBeenCalledWith(r.ok && r.completion);
      expect(journal.map.size).toBe(0);
    });

    it('refuses while ops shows value or an open charge: no PIN asked, nothing deleted, no journal', async () => {
      for (const reasons of [
        ['1 live note, 1024000 msat'],
        ['1 open charge at a till'],
      ]) {
        const card = ownCard(scp);
        const {journal, options} = setup(
          card,
          {},
          {resettable: false, empty: false, reasons},
        );
        const r = await resetTap(card.transceive, options);
        expect(r).toEqual({
          ok: false,
          stop: {kind: 'notResettable', reasons},
          resumable: false,
        });
        expect(card.ins()).not.toContain(VERIFY);
        expect(card.ins()).not.toContain(DELETE);
        expect(journal.map.size).toBe(0);
      }
    });

    it('a wrong PIN stops with the tries left, once, and touches nothing', async () => {
      const card = ownCard(scp);
      // Tries left, from 63CX, is an applet before 4.0's answer.
      card.appletVersion = [0x03, 0x00];
      const {journal, options} = setup(card, {holderPin: '1111'});
      const r = await resetTap(card.transceive, options);
      expect(r).toEqual({
        ok: false,
        stop: {kind: 'wrongPin', triesLeft: 2},
        resumable: false,
      });
      expect(card.ins().filter(i => i === VERIFY)).toHaveLength(1);
      expect(card.ins()).not.toContain(DELETE);
      expect(card.ins()).not.toContain(0xca);
      expect(journal.map.size).toBe(0);
    });

    it('a different card than the one identified is refused before anything', async () => {
      const card = ownCard(scp);
      const {options, ops} = setup(card, {expected: 'deadbeef'});
      const r = await resetTap(card.transceive, options);
      expect(r).toEqual(
        expect.objectContaining({
          ok: false,
          stop: expect.objectContaining({kind: 'differentCard'}),
        }),
      );
      expect(ops.resetCheck).not.toHaveBeenCalled();
    });

    it('a blocked PIN: refused until the operator confirms, then reset to factory when ops shows the card empty', async () => {
      const card = ownCard(scp);
      card.appletVersion = [0x03, 0x00];
      card.applet!.blocked = true;
      const first = setup(card, {holderPin: null});
      expect(await resetTap(card.transceive, first.options)).toEqual({
        ok: false,
        stop: {kind: 'pinBlocked', pin: 'blocked'},
        resumable: false,
      });
      expect(card.ins()).not.toContain(DELETE);

      // not empty at ops: the confirmation does not override the refusal
      card.reset();
      const full = setup(
        card,
        {holderPin: null, blockedConfirmed: true},
        {resettable: false, empty: false, reasons: ['1 pending note, 1000 msat']},
      );
      expect(await resetTap(card.transceive, full.options)).toEqual(
        expect.objectContaining({
          stop: expect.objectContaining({kind: 'notResettable'}),
        }),
      );

      // a holder PIN typed at a blocked card says so rather than spending anything
      card.reset();
      const typed = setup(card, {holderPin: HOLDER_PIN});
      expect(await resetTap(card.transceive, typed.options)).toEqual(
        expect.objectContaining({stop: {kind: 'pinBlocked', pin: 'blocked'}}),
      );

      card.reset();
      const confirmed = setup(card, {holderPin: null, blockedConfirmed: true});
      const r = await resetTap(card.transceive, confirmed.options);
      expect(r.ok).toBe(true);
      expectFactory(card);
    });

    it('the blocked path is not a way around a PIN that still works', async () => {
      const card = ownCard(scp);
      const {options} = setup(card, {holderPin: null, blockedConfirmed: true});
      expect(await resetTap(card.transceive, options)).toEqual({
        ok: false,
        stop: {kind: 'pinRequired'},
        resumable: false,
      });
      expect(card.ins()).not.toContain(DELETE);
    });

    it('own keys, ours still there (lifted at the first DELETE): the next tap carries on deleting, no PIN asked', async () => {
      const card = ownCard(scp);
      const {oldId, journal, options} = setup(card);
      card.pull(a => a[1] === DELETE, 'before');
      expect(await resetTap(card.transceive, options)).toEqual(
        expect.objectContaining({
          ok: false,
          resumable: true,
          stop: expect.objectContaining({kind: 'pulled'}),
        }),
      );
      expect(card.packages.has(PKG)).toBe(true);
      expect(await readJournal(journal)).toEqual(
        expect.objectContaining({
          schema: 2,
          old_short_id: oldId,
          chip: J3R180_CHIP,
        }),
      );
      // the journal holds no PIN and no key
      const raw = journal.map.get(RESET_JOURNAL_KEY)!;
      for (const secret of [HOLDER_PIN, OWN.enc, OWN.mac, OWN.dek]) {
        expect(raw).not.toContain(secret);
      }

      // The applet's instance is still there here, with the old short id: the
      // next tap would start over with consent. Lift it after the applet went.
      card.reset();
      card.pull(a => a[1] === DELETE && a[6] === 7, 'before'); // the package's DELETE
      const second = await resetTap(card.transceive, options);
      expect(second).toEqual(expect.objectContaining({ok: false}));
      expect(card.instances.has('F0464D4341524401')).toBe(false);
      expect(card.packages.has(PKG)).toBe(true);

      card.reset();
      const before = card.log.length;
      const r = await resetTap(card.transceive, resume(options));
      expect(r.ok).toBe(true);
      const after = card.log.slice(before).map(a => a[1]);
      expect(after).not.toContain(VERIFY);
      expect(after.filter(i => i === DELETE).length).toBeGreaterThan(0);
      expect(options.ops.resetCheck).toHaveBeenCalledTimes(2);
      expectFactory(card);
      expect(journal.map.has(RESET_JOURNAL_KEY)).toBe(false);
    });

    it('own keys, ours gone (lifted at PUT KEY): the next tap restores the factory keys without deleting', async () => {
      const card = ownCard(scp);
      const {journal, options} = setup(card);
      card.pull(a => a[1] === PUT_KEY, 'before');
      expect((await resetTap(card.transceive, options)).ok).toBe(false);
      expect(card.sameKeys(ownKeys())).toBe(true);
      expect(card.packages.has(PKG)).toBe(false);
      card.reset();
      const before = card.log.length;
      const r = await resetTap(card.transceive, resume(options));
      expect(r.ok).toBe(true);
      const after = card.log.slice(before).map(a => a[1]);
      expect(after).not.toContain(DELETE);
      expect(after.filter(i => i === PUT_KEY)).toHaveLength(1);
      expectFactory(card);
      expect(journal.map.has(RESET_JOURNAL_KEY)).toBe(false);
    });

    it('factory keys, ours gone (PUT KEY’s reply lost): the next tap writes nothing and only saves the completion', async () => {
      const card = ownCard(scp);
      const {oldId, journal, options} = setup(card);
      card.pull(a => a[1] === PUT_KEY, 'after');
      expect((await resetTap(card.transceive, options)).ok).toBe(false);
      expect(card.sameKeys(FACTORY_KEYS)).toBe(true);
      expect(await readOutbox(journal)).toEqual([]);
      card.reset();
      const before = card.log.length;
      const r = await resetTap(card.transceive, resume(options));
      expect(r.ok).toBe(true);
      const after = card.log.slice(before).map(a => a[1]);
      expect(after).not.toContain(DELETE);
      expect(after).not.toContain(PUT_KEY);
      expect(after.filter(i => i === EXTERNAL_AUTH)).toHaveLength(1);
      expectFactory(card);
      expect((await readOutbox(journal)).map(p => p.short_id)).toEqual([oldId]);
    });

    it('a tap lifted at any APDU, before or after the card acted, is finished by tapping again; never a failed login', async () => {
      const full = ownCard(scp);
      await resetTap(full.transceive, setup(full).options);
      const total = full.log.length;
      for (let n = 0; n < total; n++) {
        for (const when of ['before', 'after'] as const) {
          const card = ownCard(scp);
          const original = shortIdOf(card.applet!.slots[0]!);
          const {journal, ops, options} = setup(card);
          card.pull((_a, i) => i === n, when);
          const first = await resetTap(card.transceive, options).catch(
            () => null,
          );
          expect(first?.ok ?? false).toBe(false);
          card.reset();
          // Anything written to the card is covered by the journal.
          const touched =
            !card.sameKeys(ownKeys()) ||
            !card.packages.has(PKG) ||
            !card.instances.has('F0464D4341524401');
          if (touched) {
            expect(await readJournal(journal)).not.toBeNull();
          }
          let r = await resetTap(
            card.transceive,
            (await readJournal(journal)) ? resume(options) : options,
          );
          if (!r.ok && r.stop.kind === 'pinRequired') {
            // the journalled card still had its applet: the operator starts over with the PIN
            card.reset();
            await journal.removeItem(RESET_JOURNAL_KEY);
            r = await resetTap(card.transceive, options);
          }
          expect({n, when, ok: r.ok}).toEqual({n, when, ok: true});
          expectFactory(card);
          expect(journal.map.has(RESET_JOURNAL_KEY)).toBe(false);
          const outbox = await readOutbox(journal);
          expect(outbox.map(p => p.short_id)).toEqual([original]);
          expect((await flushOutbox(ops, journal, 1)).left).toEqual([]);
        }
      }
    });

    it('never sends EXTERNAL AUTHENTICATE for keys the card did not prove: a card on keys ops does not hold stops, untouched', async () => {
      const stranger = {
        enc: fromHex('77'.repeat(16)),
        mac: fromHex('77'.repeat(16)),
        dek: fromHex('77'.repeat(16)),
      };
      const card = new FakeGpCard({scp, keys: stranger}).withFinishedApplet(
        HOLDER_PIN,
      );
      const {journal, options} = setup(card);
      const r = await resetTap(card.transceive, options);
      expect(r).toEqual({
        ok: false,
        stop: expect.objectContaining({kind: 'wrongKeys'}),
        resumable: false,
      });
      expect(card.ins()).not.toContain(EXTERNAL_AUTH);
      expect(card.failedAuths).toBe(0);
      expect(card.ins()).not.toContain(DELETE);
      expect(journal.map.size).toBe(0);
    });

    it('factory keys with our applet still on stops safely: nothing deleted, no journal', async () => {
      const card = new FakeGpCard({scp}).withCashu().withFinishedApplet(HOLDER_PIN);
      const {journal, options} = setup(card);
      const r = await resetTap(card.transceive, options);
      expect(r).toEqual({
        ok: false,
        stop: expect.objectContaining({
          kind: 'guarded',
          reason: expect.stringMatching(
            /factory keys and still has the Fedimint applet/,
          ),
        }),
        resumable: false,
      });
      expect(card.ins()).not.toContain(DELETE);
      expect(card.ins()).not.toContain(PUT_KEY);
      expect(card.packages.has(PKG)).toBe(true);
      expect(card.failedAuths).toBe(0);
      expect(journal.map.size).toBe(0);
    });

    it('a journal that cannot be written stops before the first DELETE', async () => {
      const card = ownCard(scp);
      const {journal, options} = setup(card);
      journal.setItem = async () => {
        throw new Error('disk full');
      };
      expect(await resetTap(card.transceive, options)).toEqual({
        ok: false,
        stop: {kind: 'journal', reason: 'disk full'},
        resumable: false,
      });
      expect(card.ins()).not.toContain(DELETE);
      expect(card.sameKeys(ownKeys())).toBe(true);
    });

    it('an unfinished reset is finished only on its own chip, and only by its operator', async () => {
      const card = ownCard(scp);
      const {journal, options} = setup(card);
      card.pull(a => a[1] === PUT_KEY, 'before');
      await resetTap(card.transceive, options);
      const otherCplc = [...J3R180_CPLC];
      otherCplc[18] ^= 0x01; // another serial
      const other = new FakeGpCard({scp, cplc: otherCplc});
      const r = await resetTap(other.transceive, resume(options));
      expect(r).toEqual(
        expect.objectContaining({
          ok: false,
          stop: expect.objectContaining({kind: 'differentCard'}),
        }),
      );
      expect(other.ins()).not.toContain(EXTERNAL_AUTH);
      card.reset();
      expect(
        await resetTap(card.transceive, {...options, operatorId: 2}),
      ).toEqual({ok: false, stop: {kind: 'otherOperator'}, resumable: false});
      expect(journal.map.has(RESET_JOURNAL_KEY)).toBe(true);
    });

    it('ops unreachable after the card is factory: the card is done, the completion waits and is sent later', async () => {
      const card = ownCard(scp);
      const {oldId, journal, ops, options} = setup(card);
      expect((await resetTap(card.transceive, options)).ok).toBe(true);
      ops.completeReset.mockRejectedValueOnce(new Error('network down'));
      const failed = await flushOutbox(ops, journal, 1);
      expect(failed.failed).toEqual({short_id: oldId, reason: 'network down'});
      expect(failed.left.map(p => p.short_id)).toEqual([oldId]);
      // the card needs nothing more: the next reset of another card is not blocked by this one
      expect(journal.map.has(RESET_JOURNAL_KEY)).toBe(false);
      // another operator's waiting completion is not sent with this one's
      const later = await flushOutbox(ops, journal, 2);
      expect(later.recorded).toEqual([]);
      const sent = await flushOutbox(ops, journal, 1);
      expect(sent.recorded).toEqual([
        {short_id: oldId, released: true, stranded_notes: 0},
      ]);
      expect(sent.left).toEqual([]);
      expect(journal.map.size).toBe(0);
    });
  });

  describe('a card that never reached a holder (needsReset): ops finds it by its chip', () => {
    /** The install's stop: our applet, keyed, a PIN set that nobody holds, on its own keys. */
    const unfinished = () =>
      new FakeGpCard({scp, keys: ownKeys()}).withCashu().withFinishedApplet('9753');
    const pinFree = {known: false, needs_holder_pin: false};

    it('resets to factory without asking for a PIN; ops is asked by chip and keys are asked without the unknown short id', async () => {
      const card = unfinished();
      const {oldId, journal, ops, options} = setup(
        card,
        {holderPin: null, expectedChip: J3R180_CHIP},
        pinFree,
      );
      const r = await resetTap(card.transceive, options);
      expect(r).toEqual(
        expect.objectContaining({
          ok: true,
          completion: expect.objectContaining({short_id: oldId, chip: J3R180_CHIP}),
        }),
      );
      expectFactory(card);
      expect(card.ins()).not.toContain(VERIFY);
      expect(card.applet).toBeFalsy();
      expect(ops.resetCheck).toHaveBeenCalledWith(oldId, J3R180_CHIP);
      expect(ops.managerKeys).toHaveBeenCalledWith(J3R180_CHIP);
      expect(await readOutbox(journal)).toEqual([
        expect.objectContaining({short_id: oldId, chip: J3R180_CHIP, operator_id: 1}),
      ]);
    });

    it('a card on another chip than the one read is refused before ops is asked for keys', async () => {
      const card = unfinished();
      const {ops, journal, options} = setup(
        card,
        {holderPin: null, expectedChip: 'cplc-v1:' + '1'.repeat(24)},
        pinFree,
      );
      const r = await resetTap(card.transceive, options);
      expect(r).toEqual(
        expect.objectContaining({
          ok: false,
          resumable: false,
          stop: expect.objectContaining({kind: 'differentCard'}),
        }),
      );
      expect(ops.managerKeys).not.toHaveBeenCalled();
      expect(card.packages.has(PKG)).toBe(true);
      expect(journal.map.has(RESET_JOURNAL_KEY)).toBe(false);
    });

    it('when ops still wants the holder’s PIN, the chip changes nothing: no PIN, no reset', async () => {
      const card = unfinished();
      const {ops, options} = setup(card, {
        holderPin: null,
        expectedChip: J3R180_CHIP,
      });
      const r = await resetTap(card.transceive, options);
      expect(r).toEqual(
        expect.objectContaining({ok: false, stop: {kind: 'pinRequired'}}),
      );
      expect(ops.managerKeys).not.toHaveBeenCalled();
      expect(card.packages.has(PKG)).toBe(true);
    });

    it('lifted mid-reset: the journal remembers ops has no row, and the next tap finishes it the same way', async () => {
      const card = unfinished();
      const {oldId, journal, ops, options} = setup(
        card,
        {holderPin: null, expectedChip: J3R180_CHIP},
        pinFree,
      );
      card.pull(a => a[1] === DELETE && a[6] === 7, 'before'); // the package's DELETE
      expect(await resetTap(card.transceive, options)).toEqual(
        expect.objectContaining({ok: false, resumable: true}),
      );
      expect(await readJournal(journal)).toEqual(
        expect.objectContaining({old_short_id: oldId, chip: J3R180_CHIP, known: false}),
      );
      card.reset();
      const r = await resetTap(card.transceive, resume(options));
      expect(r.ok).toBe(true);
      expectFactory(card);
      expect(card.ins()).not.toContain(VERIFY);
      expect(ops.managerKeys.mock.calls.every(c => c.length === 1)).toBe(true);
      expect(journal.map.has(RESET_JOURNAL_KEY)).toBe(false);
      expect(await readOutbox(journal)).toEqual([
        expect.objectContaining({short_id: oldId, chip: J3R180_CHIP}),
      ]);
    });
  });
});

describe('a J3R452 that went through the install tap’s first contact', () => {
  it('resets to the public default in place at 01, with AES keys, and reports gp_key_version 1', async () => {
    // as it ships, on the public default at FF; the install tap moves it to its own keys at 01
    const card = new FakeGpCard({scp: 3, kvn: 0xff, cplc: J3R452_CPLC}).withCashu();
    let t = 0;
    const tap = await installTap(card.transceive, {
      pin: HOLDER_PIN,
      managerKeys: async chip => ({...OWN, chip}),
      random: n => Array.from({length: n}, (_, i) => (i * 37 + 11) & 0xff),
      now: () => (t += 5),
      offline: testOffline(),
    });
    expect(tap.installed).toEqual({ok: true});
    expect(tap.chip).toBe(J3R452_CHIP);
    expect(card.kvn).toBe(0x01);
    expect(card.sameKeys(ownKeys())).toBe(true);
    card.reset();
    expect(await identifyCard(card.transceive)).toEqual(
      expect.objectContaining({ok: true, pin: 'set', chip: J3R452_CHIP}),
    );
    card.reset();
    const {oldId, options} = setup(card);
    const r = await resetTap(card.transceive, options);
    expect(r).toEqual({
      ok: true,
      completion: {
        short_id: oldId,
        chip: J3R452_CHIP,
        gp_key_version: 1,
        manager_keys: 'factory',
        package: 'absent',
        verified_at: expect.any(Number),
      },
    });
    expectFactory(card);
    // first contact's PUT KEY (P1 00), then the reset's, in place at 01: three AES entries, Lc 4E
    expect(card.log.filter(a => a[1] === PUT_KEY).map(a => a.slice(0, 6))).toEqual([
      [0x84, 0xd8, 0x00, 0x81, 0x4e, 0x01],
      [0x84, 0xd8, 0x01, 0x81, 0x4e, 0x01],
    ]);
  });
});

describe('applet 4.0: the holder’s PIN with its wait', () => {
  const GET_STATE = 0x16;
  /** A finished 4.0 card that owes `owed` askings after `wrong` wrong tries in a row. */
  const owing = (wrong: number, owed: number) => {
    const card = ownCard();
    card.applet!.wrong = wrong;
    card.applet!.owed = owed;
    return card;
  };

  it('identifies the PIN from GET_STATE, never the three-byte VERIFY_PIN', async () => {
    const card = owing(1, 1);
    const id = await identifyCard(card.transceive);
    expect(id).toEqual(expect.objectContaining({ok: true, pin: 'set'}));
    expect(card.ins()).toContain(GET_STATE);
    expect(card.ins()).not.toContain(VERIFY);
  });

  it('a wrong PIN stops with the wrong tries in a row, never tries left or blocked', async () => {
    const card = ownCard();
    const {journal, options} = setup(card, {holderPin: '1111'});
    const r = await resetTap(card.transceive, options);
    expect(r).toEqual({ok: false, stop: {kind: 'wrongTries', inARow: 1}, resumable: false});
    expect(card.ins().filter(i => i === VERIFY)).toHaveLength(1);
    expect(card.ins()).not.toContain(DELETE);
    expect(journal.map.size).toBe(0);
    expect(RESET.stops.wrongTries(1)).toBe('Wrong PIN · 1 wrong try in a row');
    expect(RESET.stops.wrongTries(3)).not.toMatch(/left|block/i);
  });

  it('after a wrong PIN, the next tap serves the wait within the tap, shows it, and resets the card', async () => {
    const card = owing(6, 32);
    const waits: number[] = [];
    const {options} = setup(card, {onPinWait: s => waits.push(s)});
    const r = await resetTap(card.transceive, options);
    expect(r.ok).toBe(true);
    expectFactory(card);
    // 16 askings and the one that writes them down, then 16 and the one that tries the PIN.
    expect(card.ins().filter(i => i === VERIFY)).toHaveLength(34);
    expect(waits[0]).toBe(16);
    expect(waits[waits.length - 1]).toBe(0);
    expect([...waits].sort((a, b) => b - a)).toEqual(waits);
    expect(WAIT.hold(16)).toBe('Hold the card, about 16 s');
  });

  it('a tap lifted during the wait keeps the stretches it finished, and the next tap finishes the wait and the reset', async () => {
    const card = owing(6, 32);
    let verifies = 0;
    const lifting = async (apdu: number[]) => {
      if (apdu[0] === 0xb0 && apdu[1] === VERIFY && ++verifies > 20) {
        throw new Error('TagLost');
      }
      return card.transceive(apdu);
    };
    const first = setup(card);
    await expect(resetTap(lifting, first.options)).rejects.toThrow('TagLost');
    expect(card.applet!.owed).toBe(16);
    expect(card.ins()).not.toContain(DELETE);
    const r = await resetTap(card.transceive, setup(card).options);
    expect(r.ok).toBe(true);
    expectFactory(card);
  });

  it('with no PIN typed, a card whose PIN is set asks for it', async () => {
    const card = ownCard();
    const {options} = setup(card, {holderPin: null}, {needs_holder_pin: true});
    const r = await resetTap(card.transceive, options);
    expect(r).toEqual({ok: false, stop: {kind: 'pinRequired'}, resumable: false});
    expect(card.ins()).not.toContain(VERIFY);
  });
});

describe('the holder’s PIN is sealed only to a card that checks', () => {
  it('with no certificate key, a 4.0 card’s reset stops before the PIN: no VERIFY_PIN, nothing written', async () => {
    const card = ownCard();
    const {options} = setup(card, {certKey: null});
    expect(await resetTap(card.transceive, options)).toEqual(
      expect.objectContaining({ok: false, stop: expect.objectContaining({kind: 'refused', reason: NEEDS_CERT_KEY})}),
    );
    expect(card.sealedSent).toEqual([]);
    expect(card.applet!.wrong ?? 0).toBe(0);
    expect(card.packages.has(PKG)).toBe(true);
  });

  it('a card whose certificate the registry did not sign gets no PIN', async () => {
    const card = ownCard();
    card.applet!.cert = otherCertify(card.applet!.attest!, card.applet!.slots[0]!);
    const {options} = setup(card);
    expect(await resetTap(card.transceive, options)).toEqual(
      expect.objectContaining({ok: false, stop: expect.objectContaining({kind: 'refused', reason: NOT_GENUINE})}),
    );
    expect(card.sealedSent).toEqual([]);
    expect(card.packages.has(PKG)).toBe(true);
  });

  it('a good card takes the holder’s PIN as one sealed VERIFY_PIN', async () => {
    const card = ownCard();
    const {options} = setup(card);
    expect((await resetTap(card.transceive, options)).ok).toBe(true);
    expect(card.sealedSent).toEqual([0x40]);
  });
});
