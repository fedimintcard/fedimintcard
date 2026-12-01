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

test('Setup issues both cards for holder activation without choosing or generating a PIN', async () => {
  const generate = jest.spyOn(pin, 'generatePin');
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
    expect(tree.root.findAllByProps({testID: 'pin-batch-input'})).toHaveLength(0);
    await press('review-batch');
    await press('start-batch');
    await press('install-card');
    expect(install.mock.calls.map(([, options]) => options.pin)).toEqual([null, null]);
    expect(generate).not.toHaveBeenCalled();
    expect(mockRegistry.postBatch).toHaveBeenCalledWith(expect.objectContaining({pinPolicy: 'holder'}));
    expect(mockRegistry.postCard).toHaveBeenCalledTimes(2);
    expect(mockRegistry.postCard).toHaveBeenCalledWith(expect.objectContaining({pinPolicy: 'holder', pinState: 'awaitingHolder'}));
    expect(tree.root.findAllByProps({testID: 'loop-pin-value'})).toHaveLength(0);
  } finally {
    await act(async () => {
      tree?.unmount();
    });
    await AsyncStorage.clear();
    jest.restoreAllMocks();
  }
});
