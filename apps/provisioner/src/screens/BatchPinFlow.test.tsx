import React from 'react';
import AsyncStorage from '@react-native-async-storage/async-storage';
import NfcManager, {NfcTech} from 'react-native-nfc-manager';
import TestRenderer, {act} from 'react-test-renderer';

import App from '../../App';
import * as installation from '../installTap';
import * as pin from '../pin';
import {SETTINGS_KEY} from '../settings';
import type {StoreApi} from '../store';
import {H900000_HEX, NOW_MS} from '../testing/anchor';

jest.mock('../api', () => ({
  ...jest.requireActual('../api'),
  RegistryStoreApi: jest.fn(() => mockRegistry),
}));

const mockRegistry = {
  serviceUrl: 'local-session',
  signIn: async () => ({operatorId: 1, token: 'test-session'}),
  registryCertKey: async () => '02'.padEnd(66, '0'),
  chainTip: async () => H900000_HEX,
  postBatch: jest.fn().mockResolvedValue(undefined),
  postCard: jest.fn().mockResolvedValue(undefined),
  retryPending: async () => [],
} satisfies StoreApi;

test('the first two cards receive the shared PIN, then closing clears it before a per-card batch', async () => {
  const sharedPin = '5082';
  const generatedPin = '9362';
  const generate = jest.spyOn(pin, 'generatePin').mockReturnValue(generatedPin);
  const holder = jest.spyOn(pin, 'useBatchPin');
  jest.spyOn(Date, 'now').mockReturnValue(NOW_MS);
  let cardNumber = 0;
  const install = jest
    .spyOn(installation, 'installTap')
    .mockImplementation(async () => {
      const publicKey = Array<number>(32).fill(++cardNumber);
      return {
        installed: {ok: true},
        setup: {ok: true, keys: [publicKey], slotCount: 8, generated: [0]},
      };
    });
  jest.mocked(NfcManager.requestTechnology).mockResolvedValue(NfcTech.IsoDep);
  jest.mocked(NfcManager.isoDepHandler.transceive).mockResolvedValue([0x90, 0]);
  await AsyncStorage.setItem(
    SETTINGS_KEY,
    JSON.stringify({
      federation: 'fed11qgqzxgthwden5te0v9cxjtt4v9ux2wfjxvnqq9u',
    }),
  );

  let tree!: TestRenderer.ReactTestRenderer;
  const control = (id: string) => tree.root.findByProps({testID: id});
  const press = (id: string) =>
    act(async () => {
      await control(id).props.onPress();
    });
  const enter = (id: string, value: string) =>
    act(async () => {
      control(id).props.onChangeText(value);
    });
  try {
    await act(async () => {
      tree = TestRenderer.create(<App />);
    });
    await enter('sign-in-name', 'operator');
    await enter('sign-in-password', 'test-password');
    await press('sign-in');
    await enter('batch-count', '2');
    await enter('pin-batch-input', sharedPin);
    await press('review-batch');
    await press('start-batch');
    expect(install.mock.calls.map(([, options]) => options.pin)).toEqual([
      sharedPin,
    ]);
    await press('install-card');
    expect(install.mock.calls.map(([, options]) => options.pin)).toEqual([
      sharedPin,
      sharedPin,
    ]);
    expect(generate).not.toHaveBeenCalled();
    expect(mockRegistry.postBatch).toHaveBeenCalledTimes(1);
    expect(mockRegistry.postCard).toHaveBeenCalledTimes(2);
    expect(
      JSON.stringify([
        mockRegistry.postBatch.mock.calls,
        mockRegistry.postCard.mock.calls,
      ]),
    ).not.toContain(sharedPin);
    const sharedHolder = holder.mock.results[0].value;
    expect(sharedHolder.value).toBe(sharedPin);
    await press('end-batch');
    await press('close-batch');
    expect(sharedHolder.value).toBeNull();

    await press('pin-perCard');
    await press('review-batch');
    await press('start-batch');
    expect(generate).toHaveBeenCalledTimes(1);
    expect(install.mock.calls[2][1].pin).toBe(generatedPin);
    expect(control('loop-pin-value').props.children).toBe(generatedPin);
  } finally {
    await act(async () => {
      tree?.unmount();
    });
    await AsyncStorage.clear();
    jest.restoreAllMocks();
  }
});
