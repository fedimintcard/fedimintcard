import {env, runInDurableObject} from 'cloudflare:test';
import {afterEach, describe, expect, it, vi} from 'vitest';
import {guardianNoteStates} from '../src/settlement';
import {fromHex,toHex} from '../src/http';
import {sha256} from '@noble/hashes/sha2.js';
import {ripemd160} from '@noble/hashes/legacy.js';

const fed = 'aa'.repeat(32);
const nonce = '02' + '31'.repeat(32);
const input = {Input: {nonce_hash:toHex(ripemd160(sha256(fromHex(nonce))))}};
const output = {Output:{denomination:10, nonce_hash:input.Input.nonce_hash, tweak:Array(16).fill(0)}};
type Rpc = {id:number; method:string; params:[{params:unknown}]};
const peers = Array.from({length:4},(_,i) => 'https://g'+i+'.test/');
const config = (version: 'v1'|'v2') => JSON.stringify({[fed]: {version,module:4,guardians:peers}});
function rpc(answer:(peer:number,r:Rpc)=>unknown, identity:(peer:number)=>string = () => fed) {
  return vi.spyOn(globalThis,'fetch').mockImplementation(async (url,init) => {
    const peer = peers.indexOf(String(url));
    if (peer < 0) throw new Error('unexpected destination');
    const batch = JSON.parse(String(init?.body)) as Rpc[];
    return Response.json(batch.map(r => ({jsonrpc:'2.0',id:r.id,result:r.method==='federation_id' ? identity(peer) : answer(peer,r)})).reverse());
  });
}
function check(label:string,version:'v1'|'v2',pins:string|undefined=config(version)) {
  const stub = env.REGISTRY.get(env.REGISTRY.idFromName(label));
  return runInDurableObject(stub,async (_,ctx) =>
    (await guardianNoteStates(ctx.storage,pins,fed,version,[nonce])).get(nonce));
}
afterEach(() => vi.restoreAllMocks());
describe('independent federation settlement', () => {
  it('requires a quorum from the complete pinned federation for each fresh v1 lookup',async () => {
    let count=3;
    const mock=rpc((i,r) => {
      expect(r.method).toBe('module_4_note_spent');
      expect(r.params[0].params).toBe(nonce);
      return i<count;
    });
    expect(await check('q','v1')).toBe(true);
    count=2;
    expect(await check('q','v1')).toBeUndefined();
    count=0;
    expect(await check('q','v1')).toBe(false);
    mock.mockRestore();
    rpc(()=>false,i=>i<2 ? fed : '99'.repeat(32));
    expect(await check('q','v1')).toBeUndefined();
  });

  it('keeps incomplete or unconfigured lookups unknown',async () => {
    const mock=rpc(()=>null);
    expect(await check('pin','v1','{}')).toBeUndefined();
    expect(await check('pin','v2',config('v1'))).toBeUndefined();
    expect(await check('pin','v1',config('v1').replaceAll('https:', 'http:'))).toBeUndefined();
    expect(mock).not.toHaveBeenCalled();
    expect(await check('pin','v1')).toBeUndefined();
  });

  it('sends bridge credentials only to their enrolled origin', async () => {
    const origin = 'https://bridge.test';
    const guardians = peers.map((_, i) => origin + '/guardians/' + i);
    const access = {origin,clientId:'test-id',clientSecret:'test-secret'};
    const mock = vi.spyOn(globalThis,'fetch').mockImplementation(async (url,init) => {
      const headers = new Headers(init?.headers);
      expect(headers.get('CF-Access-Client-Id')).toBe(access.clientId);
      expect(headers.get('CF-Access-Client-Secret')).toBe(access.clientSecret);
      expect(new Request(url,init).redirect).toBe('manual');
      const qs = JSON.parse(String(init?.body)) as Rpc[];
      return Response.json(qs.map(q=>({id:q.id,jsonrpc:'2.0',result:q.method==='federation_id'?fed:false})),
        {headers:{'x-settlement-peer':guardians.indexOf(String(url))+'/4'}});
    });
    const pins = (urls:string[])=>JSON.stringify({[fed]:{version:'v1',module:1,guardians:urls,access}});
    expect(await check('bridge','v1',pins([...guardians, 'https://other.test/']))).toBeUndefined();
    expect(await check('bridge','v1',pins([guardians[0]!,origin+'/guardians/00',...guardians.slice(2)]))).toBeUndefined();
    expect(mock).not.toHaveBeenCalled();
    expect(await check('bridge','v1',pins(guardians))).toBe(false);
    expect(mock).toHaveBeenCalledTimes(4);
    expect(await check('bridge','v1',pins(guardians.slice(0,2)))).toBeUndefined();
    mock.mockResolvedValue(Response.redirect('https://other.test/', 307));
    expect(await check('bridge','v1',pins(guardians))).toBeUndefined();
  });

  it('resumes quorum-agreed v2 pages and distinguishes a matching input from an output',async () => {
    let end=770, truncate=true;
    const from:number[]=[];
    rpc((peer,r)=>{
      if (r.method==='module_4_recovery_count') return end;
      expect(r.method).toBe('module_4_recovery_slice');
      const [lo,hi]=r.params[0].params as [number,number];
      if (!peer) from.push(lo);
      if (lo===256 && truncate) return [];
      return Array.from({length:hi-lo},(_,i)=>lo+i===770 ? input : output);
    });
    expect(await check('history','v2')).toBeUndefined();
    truncate=false;
    expect(await check('history','v2')).toBe(false);
    expect(from).toEqual([0,256,256,512,768]);
    end=771;
    expect(await check('history','v2')).toBe(true);
    end=1;
    expect(await check('history','v2')).toBeUndefined();
  });

  it('requires a complete history before returning unspent',async () => {
    let bad=false;
    rpc((_,r)=>{
      if (r.method==='module_4_recovery_count') return 769;
      const [lo,hi]=r.params[0].params as [number,number];
      return Array.from({length:hi-lo},()=>bad ? {Unknown:{}} : output);
    });
    expect(await check('budget','v2')).toBeUndefined();
    bad=true;
    expect(await check('budget','v2')).toBeUndefined();
    bad=false;
    expect(await check('budget','v2')).toBe(false);
  });
});
