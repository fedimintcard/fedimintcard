import {installTap, type TapOptions} from './installTap';
import {FakeGpCard, J3R452_CPLC} from './testing/fakeGpCard';
import {testOffline} from './testing/anchor';
import {FEDIMINT_PLAN} from './cardkit';

function holderTap(overrides: Partial<TapOptions> = {}): TapOptions {
  return {
    pin: null,
    offline: testOffline(),
    random: n => Array.from({length: n}, (_, i) => i + 1),
    now: () => 100,
    managerKeys: async chip => ({
      chip,
      key_version: 1,
      enc: '01'.repeat(16),
      mac: '02'.repeat(16),
      dek: '03'.repeat(16),
    }),
    resumeCheck: async (chip, short_id) => ({chip, short_id, known: false, resumable: true, reasons: []}),
    ...overrides,
  };
}

describe.each([2, 3] as const)('holder issuance with SCP0%i', scp => {
  const fresh = () => {
    const card = new FakeGpCard(scp === 2 ? {scp} : {scp, cplc: J3R452_CPLC});
    card.appletVersion = [4, 1];
    return card;
  };

  test('closes the empty card with no PIN and refuses to issue a registered card again', async () => {
    const card = fresh();
    expect(FEDIMINT_PLAN.checks[0].data).toEqual([4, 1]);
    const issued = await installTap(card.transceive, holderTap());
    expect(issued.setup).toMatchObject({ok: true});
    expect(card.applet?.pin).toBeNull();
    expect(card.applet?.cert).toBeTruthy();
    expect(card.applet?.registryKey).toBeTruthy();
    expect(card.ins()).not.toContain(0x41);
    card.reset();
    const managerKeys = jest.fn();
    const second = await installTap(card.transceive, holderTap({
      managerKeys,
      resumeCheck: async (chip, short_id) => ({chip, short_id, known: true, resumable: true, reasons: []}),
    }));
    expect(second.installed).toMatchObject({ok: false, kind: 'guarded'});
    expect(managerKeys).not.toHaveBeenCalled();
  });

  test('refuses issuance when the chip reports another verification key at close', async () => {
    const card = fresh();
    const result = await installTap(async apdu => {
      const reply = await card.transceive(apdu);
      if (apdu[0] === 0xb0 && apdu[1] === 0x46) {
        reply[0] ^= 1;
      }
      return reply;
    }, holderTap());
    expect(result.setup).toMatchObject({ok: false, step: 'attest'});
    expect(card.applet?.pin).toBeNull();
  });

  test('finishes a lost close response without re-keying or setting the limit again', async () => {
    const card = fresh();
    card.pull(apdu => apdu[0] === 0xb0 && apdu[1] === 0x34, 'after');
    await expect(installTap(card.transceive, holderTap())).rejects.toThrow();
    expect(card.applet?.registryKey).toBeTruthy();
    const firstKeys = card.applet!.slots.map(key => key?.join(','));
    card.reset();
    const start = card.log.length;
    const resumed = await installTap(card.transceive, holderTap());
    expect(resumed.setup).toMatchObject({ok: true, generated: []});
    expect(card.applet!.slots.map(key => key?.join(','))).toEqual(firstKeys);
    const writes = card.log.slice(start).filter(a => a[0] === 0xb0 && [0x10, 0x18, 0x31, 0x34, 0x41].includes(a[1]));
    expect(writes).toHaveLength(0);
  });
});

test('a holder batch stops at SELECT for an existing 4.0 card', async () => {
  const card = new FakeGpCard().withLiftedApplet(8, '5082');
  const result = await installTap(card.transceive, holderTap());
  expect(result.installed).toMatchObject({ok: false, kind: 'guarded'});
  expect(card.ins()).toEqual([0xa4]);
});

test.each([{sw: [0x69, 0x99]}, {sw: [0x64, 0x00]}, {sw: []}])('an ambiguous SELECT stops before install: %j', async ({sw}) => {
  const managerKeys = jest.fn();
  let commands = 0;
  const result = await installTap(async () => {
    commands++;
    return sw;
  }, holderTap({managerKeys}));
  expect(result.installed).toMatchObject({ok: false, kind: 'guarded'});
  expect(commands).toBe(1);
  expect(managerKeys).not.toHaveBeenCalled();
});
