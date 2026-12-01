import AsyncStorage from '@react-native-async-storage/async-storage';
import {RegistryClient, RegistryStoreApi, REGISTRY_ORIGINS} from './api';
import {DEFAULT_SETTINGS} from './settings';
import {TEST_REGISTRY_KEY} from './testing/anchor';
import trust from './registryTrust.json';
import type {BatchConfig, RecordRow} from './store';

const config: BatchConfig = {federation: 'a'.repeat(64), count: 2, pinPolicy: 'holder', dailyLimitSat: 500};
const slot0 = 'ab'.repeat(32);
const row: RecordRow = {
  id: slot0.slice(-8), at: 123, phase: 'done', ok: true, pinPolicy: 'holder',
  pinState: 'awaitingHolder', notesIssued: [], pending: true, chip: 'fixture-chip',
  slotKeys: Array(8).fill(slot0),
};

function environment() {
  const calls: string[] = [];
  let status = 200;
  let batchId = 0;
  let badAck = false;
  const create = (origin = 'https://one.invalid') => new RegistryStoreApi(new RegistryClient({
    baseUrl: origin,
    fetcher: async (url, init) => {
      let json: object;
      let code = 200;
      const raw = String(init?.body);
      if (url.endsWith('/session')) {
        const {name} = JSON.parse(raw);
        json = {operator_id: name === 'original' ? 1 : 2, token: 'session-' + name};
      } else if (url.endsWith('/batches')) {
        code = status;
        json = {batch: {batch_id: ++batchId}};
      } else if (url.endsWith('/cards')) {
        calls.push(raw);
        code = status;
        json = {stored: {...JSON.parse(raw), ...(badAck ? {short_id: 'other'} : {}), received_at: 42}};
      } else {
        throw new Error('unexpected call');
      }
      return {ok: code === 200, status: code, json: async () => json} as Response;
    },
  }), origin);
  return {create, calls, status: (v: number) => {status = v;}, badAck: (v: boolean) => {badAck = v;}};
}

beforeEach(() => AsyncStorage.clear());

test('a confirmed physical issuance survives 401, restart, and two wrong scopes until the exact original receipt is acknowledged', async () => {
  const env = environment();
  const first = env.create();
  await first.signIn('original', '');
  await first.postBatch(config);
  await first.prepareIssuance(row.chip!, slot0);
  env.status(401);
  await expect(first.postCard(row)).rejects.toMatchObject({status: 401});
  expect(await AsyncStorage.getAllKeys()).toHaveLength(1);
  for (const [origin, name] of [['https://two.invalid', 'original'], ['https://one.invalid', 'other']]) {
    const other = env.create(origin);
    await other.retryPending([], await other.signIn(name, ''));
  }
  expect(env.calls).toHaveLength(1);
  const restored = env.create();
  const session = await restored.signIn('original', '');
  env.status(200);
  env.badAck(true);
  expect(await restored.retryPending([], session)).toEqual([]);
  expect(await AsyncStorage.getAllKeys()).toHaveLength(1);
  env.badAck(false);
  await restored.retryPending([], session);
  await restored.retryPending([], session);
  expect(env.calls).toEqual(Array(3).fill(env.calls[0]));
  expect(await AsyncStorage.getAllKeys()).toEqual([]);
});

test('an interrupted physical close requires another successful card read and uses its original batch', async () => {
  const env = environment();
  const initial = env.create();
  await initial.signIn('original', '');
  await initial.postBatch(config);
  await initial.prepareIssuance(row.chip!, slot0);
  const resumed = env.create();
  const session = await resumed.signIn('original', '');
  await resumed.retryPending([], session);
  expect(env.calls).toEqual([]);
  await resumed.postBatch({...config, federation: 'b'.repeat(64)});
  await expect(resumed.prepareIssuance(row.chip!, slot0)).rejects.toThrow(/original/);
  await resumed.postBatch(config);
  await resumed.prepareIssuance(row.chip!, slot0);
  await resumed.postCard(row);
  expect(JSON.parse(env.calls[0]).batch_id).toBe(1);
  expect(await AsyncStorage.getAllKeys()).toEqual([]);
});

test('failure to open the next batch prevents assigning a card to the old one', async () => {
  const env = environment();
  const api = env.create();
  await api.signIn('original', '');
  await api.postBatch(config);
  env.status(503);
  await expect(api.postBatch(config)).rejects.toThrow();
  await expect(api.postCard(row)).rejects.toThrow(/before its batch/);
  expect(env.calls).toEqual([]);
});

test('production default and independent issuer pin gate the key used by the card', async () => {
  expect(DEFAULT_SETTINGS.registryEndpoint).toBe('production');
  const origin = REGISTRY_ORIGINS.production;
  const key = TEST_REGISTRY_KEY.map(b => b.toString(16).padStart(2, '0')).join('');
  const pins: Record<string, string> = trust.issuers;
  const saved = pins[origin];
  const client = new RegistryClient({baseUrl: origin, fetcher: async () =>
    ({ok: true, status: 200, json: async () => ({key})} as Response)});
  try {
    pins[origin] = '';
    await expect(client.registryCertKey()).rejects.toThrow(/trusted issuer/);
    pins[origin] = '04' + '11'.repeat(64);
    await expect(client.registryCertKey()).rejects.toThrow(/trusted issuer/);
    pins[origin] = key;
    await expect(client.registryCertKey()).resolves.toBe(key);
  } finally {
    pins[origin] = saved;
  }
});
