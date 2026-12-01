import React from 'react';
import {StyleSheet} from 'react-native';
import NfcManager from 'react-native-nfc-manager';
import TestRenderer, {act} from 'react-test-renderer';

import {CardFigure} from '../CardFigure';
import {localStoreApi} from '../localSession';
import {BatchPinProvider} from '../pin';
import * as pin from '../pin';
import {StoreProvider, useStore} from '../store';
import {LOOP} from '../strings';
import {H900000_HEX, NOW_MS} from '../testing/anchor';
import {InstallScanScreen} from './InstallScanScreen';
import {LoopScreen} from './LoopScreen';

test('keeps the phase, real write progress, and Stop above the scan sheet', () => {
  const onStop = jest.fn();
  const scan = (status: string, fill: number) => (
    <InstallScanScreen
      card={2}
      total={3}
      status={status}
      fill={fill}
      onStop={onStop}
    />
  );
  const tree = TestRenderer.create(
    scan('Hold the card against the top of the phone', 0),
  );
  const top = tree.root.findByProps({testID: 'scan-top'});
  expect(StyleSheet.flatten(top.props.style).height).toBe('45%');
  expect(top.findByProps({testID: 'loop-status'}).props.children).toMatch(
    /Hold the card/,
  );
  expect(top.findAllByProps({children: 'Card 2 of 3'}).length).toBeGreaterThan(
    0,
  );

  const layoutArt = (height: number) =>
    act(() => {
      top.findByProps({testID: 'scan-figure'}).props.onLayout({
        nativeEvent: {layout: {width: 360, height}},
      });
    });
  layoutArt(100);
  act(() => tree.update(scan('Writing 42%', 0.42)));
  expect(top.findByProps({testID: 'loop-status'}).props.children).toBe(
    'Writing 42%',
  );
  expect(top.findByType(CardFigure).props.fill).toBe(0.42);

  // In a short window or at a large font size, the text gets the space first.
  layoutArt(20);
  expect(top.findAllByType(CardFigure)).toHaveLength(0);
  expect(top.findByProps({testID: 'loop-status'}).props.children).toBe(
    'Writing 42%',
  );
  act(() => top.findByProps({testID: 'screen-stop'}).props.onPress());
  expect(onStop).toHaveBeenCalledTimes(1);
  act(() => tree.unmount());
});

test('closing the native scanner before a tap restores the same batch ready to retry', async () => {
  const generatedPin = jest.spyOn(pin, 'generatePin').mockReturnValue('2468');
  const clock = jest.spyOn(Date, 'now').mockReturnValue(NOW_MS);
  let dismiss!: (error: Error) => void;
  jest.mocked(NfcManager.requestTechnology).mockImplementationOnce(
    () =>
      new Promise((_resolve, reject) => {
        dismiss = reject;
      }),
  );
  const api = {
    ...localStoreApi(),
    postBatch: async () => {},
    registryCertKey: async () => '02'.padEnd(66, '0'),
    chainTip: async () => H900000_HEX,
  };
  function Batch() {
    const {startBatch} = useStore();
    React.useEffect(() => {
      startBatch({count: 1, federation: 'test', pinPolicy: 'perCard'});
    }, [startBatch]);
    return <LoopScreen onSettings={() => {}} onSummary={() => {}} />;
  }
  let tree: TestRenderer.ReactTestRenderer | undefined;
  try {
    await act(async () => {
      tree = TestRenderer.create(
        <BatchPinProvider>
          <StoreProvider api={api}>
            <Batch />
          </StoreProvider>
        </BatchPinProvider>,
      );
    });
    const root = tree!.root;
    await act(async () => {
      root.findByProps({testID: 'install-card'}).props.onPress();
    });
    expect(root.findByProps({testID: 'loop-status'}).props.children).toBe(
      'Hold the card against the top of the phone',
    );
    expect(root.findByType(InstallScanScreen)).toBeDefined();
    expect(root.findAllByProps({testID: 'end-batch'})).toHaveLength(0);

    await act(async () => {
      dismiss(new Error('Scan closed'));
    });
    expect(root.findAllByType(InstallScanScreen)).toHaveLength(0);
    expect(root.findByProps({testID: 'loop-status'}).props.children).toBe(
      LOOP.noCard,
    );
    expect(root.findByProps({testID: 'counter'}).props.children).toBe('0 of 1');
    expect(root.findByProps({testID: 'install-card'}).props.disabled).toBe(
      false,
    );
  } finally {
    act(() => tree?.unmount());
    generatedPin.mockRestore();
    clock.mockRestore();
  }
});
