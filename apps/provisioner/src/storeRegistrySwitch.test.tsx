import React from 'react';
import TestRenderer, {act} from 'react-test-renderer';

import {BatchPinProvider, PinRevealProvider, useBatchPin, usePinReveal} from './pin';
import {StoreProvider, useStore, type StoreApi, type StoreShape} from './store';

function fakeApi(origin: string): StoreApi {
  return {
    serviceUrl: origin,
    signIn: async () => ({operatorId: 1, token: `tok-${origin}`}),
    postBatch: async () => undefined,
    postCard: async () => undefined,
    retryPending: async () => [],
  };
}

describe('switching registry', () => {
  it('signs out, because the session belongs to the old registry', async () => {
    let seen: StoreShape | null = null;
    const Probe = () => {
      seen = useStore();
      return null;
    };
    const live = fakeApi('https://live');
    let r!: TestRenderer.ReactTestRenderer;
    await act(async () => {
      r = TestRenderer.create(
        <StoreProvider api={live}>
          <Probe />
        </StoreProvider>,
      );
    });
    await act(async () => {
      await seen!.signIn('dread', 'pw');
    });
    expect(seen!.signedIn).toBe(true);

    // A re-render with the same client keeps the session.
    await act(async () => {
      r.update(
        <StoreProvider api={live}>
          <Probe />
        </StoreProvider>,
      );
    });
    expect(seen!.signedIn).toBe(true);

    await act(async () => {
      r.update(
        <StoreProvider api={fakeApi('https://staging')}>
          <Probe />
        </StoreProvider>,
      );
    });
    expect(seen!.signedIn).toBe(false);
  });
});

it.each(['sign out', 'switch registry'])('clears the active PINs on %s', async operation => {
  let store!: StoreShape;
  let shared!: ReturnType<typeof useBatchPin>;
  let reveal!: ReturnType<typeof usePinReveal>;
  function Probe() {
    store = useStore();
    shared = useBatchPin();
    reveal = usePinReveal();
    return null;
  }
  function Session({api}: {api: StoreApi}) {
    return (
      <PinRevealProvider>
        <BatchPinProvider>
          <StoreProvider api={api}>
            <Probe />
          </StoreProvider>
        </BatchPinProvider>
      </PinRevealProvider>
    );
  }
  let tree!: TestRenderer.ReactTestRenderer;
  await act(async () => {
    tree = TestRenderer.create(<Session api={fakeApi('https://live')} />);
  });
  try {
    await act(async () => {
      await store.signIn('operator', 'test');
    });
    shared.set('1234');
    reveal.grant('test-card', '567890');
    expect(shared.value).toBeTruthy();
    expect(reveal.current()).toBeTruthy();
    await act(async () => {
      if (operation === 'sign out') {
        store.signOut();
      } else {
        tree.update(<Session api={fakeApi('https://staging')} />);
      }
    });
    expect(store.signedIn).toBe(false);
    expect(shared.value).toBeNull();
    expect(reveal.current()).toBeNull();
  } finally {
    act(() => tree.unmount());
  }
});
