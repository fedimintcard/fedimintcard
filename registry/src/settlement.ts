// Read-only Fedimint guardian RPC. The deployment pins each complete peer set and
// module from an independently obtained client config. A till supplies no URL.
import {ripemd160} from '@noble/hashes/legacy.js';
import {sha256} from '@noble/hashes/sha2.js';
import {fromHex, isHex, toHex} from './http';
import type {MintVersion} from './tbs';

interface Access { origin: string; clientId: string; clientSecret: string }
interface Route { access?: Access; version: MintVersion; module: number; guardians: string[] }
export type NoteStates = Map<string, boolean>; // true = spent; missing = unknown
const PAGE = 256;
const PAGES_PER_CHECK = 3;

function routeFor(config: string, federation: string, version: MintVersion): Route | null {
  const r = JSON.parse(config)[federation] as Route | undefined;
  if (!r || r.version !== version || !Number.isInteger(r.module) || r.module < 0 || r.module > 65535 ||
      !Array.isArray(r.guardians) || !r.guardians.length || r.guardians.length > 32) return null;
  const urls = r.guardians.map(raw => new URL(raw));
  if (urls.some(u => u.protocol !== 'https:' || u.username || u.password || u.hash || u.search) ||
      new Set(urls.map(u => u.href)).size !== urls.length) return null;
  if (r.access && (urls.some((u, peer) => u.origin !== r.access!.origin || u.pathname !== '/guardians/' + peer) ||
      typeof r.access.clientId !== 'string' || !r.access.clientId ||
      typeof r.access.clientSecret !== 'string' || !r.access.clientSecret)) return null;
  return {version, module: r.module, guardians: urls.map(u => u.href), access: r.access};
}

async function readReply(response: Response): Promise<unknown> {
  if (!response.ok || !response.body) throw new Error('guardian unavailable');
  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  let size = 0, body = '';
  try {
    for (;;) {
      const next = await reader.read();
      if (next.done) return JSON.parse(body + decoder.decode());
      size += next.value.length;
      if (size > 192 * 1024) throw new Error('oversized guardian response');
      body += decoder.decode(next.value, {stream: true});
    }
  } finally { await reader.cancel(); }
}

// Request the same complete response from each guardian. Missing, malformed and
// contradictory votes cannot manufacture a quorum. The threshold uses the full pinned set.
async function quorum<T>(r: Route, federation: string, method: string, params: unknown[], decode: (value: unknown) => T): Promise<T[]> {
  const requests = params.map((p, id) => ({jsonrpc: '2.0', id, method: 'module_' + r.module + '_' + method, params: [{auth: null, params: p}]}));
  const identity = {jsonrpc: '2.0', id: requests.length, method: 'federation_id', params: [{auth: null, params: null}]};
  const body = JSON.stringify([...requests, identity]);
  const votes = await Promise.allSettled(r.guardians.map(async (url, peerIndex) => {
    const headers = new Headers({'Content-Type':'application/json'});
    if (r.access) {
      headers.set('CF-Access-Client-Id', r.access.clientId);
      headers.set('CF-Access-Client-Secret', r.access.clientSecret);
    }
    const response = await fetch(url, {method:'POST', headers, body,
      redirect:'manual', cache:'no-store', signal:AbortSignal.timeout(4000)});
    if (r.access && response.headers.get('x-settlement-peer') !== peerIndex + '/' + r.guardians.length)
      throw new Error('wrong guardian or incomplete bridge enrollment');
    const raw = await readReply(response);
    const replies = raw;
    if (!Array.isArray(replies) || replies.length !== requests.length + 1) throw new Error('incomplete guardian response');
    const ordered = replies.slice().sort((a,b) => a.id - b.id);
    const peer = ordered.pop();
    if (peer?.id !== identity.id || peer.jsonrpc !== '2.0' || 'error' in peer || peer.result !== federation) {
      throw new Error('wrong federation');
    }
    return ordered.map((e,i) => {
      if (e?.id !== i || e.jsonrpc !== '2.0' || 'error' in e) throw new Error('invalid guardian response');
      return decode(e.result);
    });
  }));
  const counts = new Map<string, number>();
  const needed = votes.length - Math.floor((votes.length - 1) / 3);
  for (const vote of votes) {
    if (vote.status !== 'fulfilled') continue;
    const key = JSON.stringify(vote.value);
    const count = (counts.get(key) ?? 0) + 1;
    if (count >= needed) return vote.value;
    counts.set(key, count);
  }
  throw new Error('guardian quorum unavailable');
}

function inputHashes(raw: unknown, length: number): string[] {
  if (!Array.isArray(raw) || raw.length !== length) throw new Error('incomplete recovery page');
  const inputs: string[] = [];
  for (const item of raw) {
    if (!item || Object.keys(item).length !== 1) throw new Error('invalid recovery item');
    if (item.Input && isHex(item.Input.nonce_hash, 20)) inputs.push(item.Input.nonce_hash);
    else if (!(item.Output && isHex(item.Output.nonce_hash, 20) &&
      Number.isInteger(item.Output.denomination) && item.Output.denomination >= 0 && item.Output.denomination < 64 &&
      Array.isArray(item.Output.tweak) && item.Output.tweak.length === 16 &&
      item.Output.tweak.every((v: number) => Number.isInteger(v) && v >= 0 && v <= 255))) throw new Error('unknown recovery item');
  }
  return inputs;
}

interface Cursor { through: number; spent: boolean }

export async function guardianNoteStates(storage: DurableObjectStorage, config: string | undefined,
  federation: string, version: MintVersion, nonces: string[]): Promise<NoteStates> {
  const states: NoteStates = new Map();
  if (!config || !nonces.length) return states;
  try {
    const r = routeFor(config, federation, version);
    if (!r) return states;
    if (version === 'v1') {
      const answers = await quorum(r, federation, 'note_spent', nonces, v => {
        if (typeof v !== 'boolean') throw new Error('invalid spent result');
        return v;
      });
      nonces.forEach((n,i) => states.set(n, answers[i]!));
      return states;
    }
    // These cursors are disposable. They are outside the financial backup and
    // scoped to the exact pin set. Missing cursors rebuild from genesis.
    const tag = toHex(sha256(new TextEncoder().encode(JSON.stringify([federation, r.version, r.module, r.guardians]))));
    const key = (n: string) => 'settlement:' + tag + ':' + n;
    const saved = await storage.get<Cursor>(nonces.map(key));
    const work = nonces.map(n => ({n, hash: toHex(ripemd160(sha256(fromHex(n)))), ...(saved.get(key(n)) ?? {through:0, spent:false})}));
    const [count] = await quorum(r, federation, 'recovery_count', [null], v => {
      if (typeof v !== 'number' || !Number.isSafeInteger(v) || v < 0) throw new Error('invalid recovery count');
      return v;
    });
    if (count === undefined || work.some(c => c.through > count)) return states;
    for (let i = 0; i < PAGES_PER_CHECK; i++) {
      const behind = work.filter(c => !c.spent && c.through < count);
      if (!behind.length) break;
      const start = Math.min(...behind.map(c => c.through));
      const end = Math.min(start + PAGE, count);
      const [hashes] = await quorum(r, federation, 'recovery_slice', [[start,end]], v => inputHashes(v, end - start));
      const seen = new Set(hashes);
      const progress: Record<string, Cursor> = {};
      for (const c of behind) {
        if (c.through >= end) continue;
        c.through = end;
        c.spent = seen.has(c.hash);
        progress[key(c.n)] = {through:end, spent:c.spent};
      }
      // A concurrent reader may already have verified a longer prefix.
      await storage.transaction(async tx => {
        const current = await tx.get<Cursor>(Object.keys(progress));
        for (const [k,c] of Object.entries(progress)) {
          const old = current.get(k);
          if (!old || (!old.spent && (c.spent || c.through > old.through))) await tx.put(k,c);
        }
      });
    }
    for (const c of work) if (c.spent || c.through === count) states.set(c.n,c.spent);
  } catch { /* Unknown leaves the card held; a later report resumes verified pages. */ }
  return states;
}
