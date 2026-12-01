import {p256} from '@noble/curves/nist.js';
import {BadRequest, Conflict, fromHex, toHex} from './http';

type Phase = 'begin' | 'reserve' | 'finish';

/** The signature domains are disjoint from ordinary ATTEST. Only the empty unclaimed chip
 * signs pn0, and only a holder-authenticated chip signs pn1. Persist the reservation before
 * SET_PIN so a lost card or network reply can resume without ever persisting a holder PIN. */
export function holderPin(storage: DurableObjectStorage, id: string, registryKey: string, phase: Phase, body: Record<string, unknown>) {
  return storage.transactionSync(() => {
    const sql = storage.sql;
    const row = sql.exec(
      'SELECT pin_policy, pin_set, reset_at, replaced_by, attest_cert, holder_challenge, holder_reserved FROM cards WHERE short_id = ?',
      id,
    ).one();
    const cert = row.attest_cert;
    if (row.pin_policy !== 'holder' || row.reset_at !== null || row.replaced_by !== null || typeof cert !== 'string') {
      throw new Conflict('only an active certified holder-PIN registration can be activated');
    }
    const slot = cert.slice(2, 66), pub = cert.slice(66, 132);
    if (body.card_identity !== slot + '/' + pub) throw new Conflict('the registered card identity differs');
    let challenge = row.holder_challenge as string | null;
    if (phase === 'begin') {
      if (Number(row.pin_set) !== 0) throw new Conflict('card already claimed');
      if (challenge === null) {
        challenge = toHex(crypto.getRandomValues(new Uint8Array(32)));
        sql.exec('UPDATE cards SET holder_challenge = ? WHERE short_id = ?', challenge, id);
      }
      return {challenge, reserved: Number(row.holder_reserved) === 1};
    }
    if (!challenge || body.challenge !== challenge) throw new Conflict('the activation challenge differs');
    if (typeof body.proof !== 'string' || !/^(?:[a-f0-9]{2}){8,72}$/.test(body.proof)) throw new BadRequest('invalid card proof');
    const domain = new TextEncoder().encode(phase === 'reserve' ? 'fedimintcard/pn0' : 'fedimintcard/pn1');
    const message = new Uint8Array([...domain, ...fromHex(challenge), ...fromHex(slot), ...p256.Point.fromBytes(fromHex(registryKey)).toBytes(true)]);
    let valid = false;
    try {
      valid = p256.verify(fromHex(body.proof), message, fromHex(pub), {format: 'der', lowS: false});
    } catch { /* malformed signature */ }
    if (!valid) throw new Conflict('the card did not confirm its holder PIN state');
    if (phase === 'reserve') {
      if (Number(row.pin_set) !== 0) throw new Conflict('card already claimed');
      sql.exec('UPDATE cards SET holder_reserved = 1 WHERE short_id = ?', id);
      return {reserved: true};
    }
    if (Number(row.holder_reserved) !== 1) throw new Conflict('the empty card was never confirmed');
    sql.exec('UPDATE cards SET pin_set = 1 WHERE short_id = ?', id);
    return {pin_set: true};
  });
}
