/**
 * S3. The loop: the card path, ported as is (plan § 5: "kept as is — it is the
 * card path").
 *
 * One card per tap, eleven phases, seven stops, and the counter that is the
 * batch's denominator. The phases are `store.tsx`'s `CARD_PHASES`:
 *
 *   probe → selectIsd → auth → sweep → load → install → verify → rotate →
 *   keySetup → setPin → done
 *
 * The tap itself is `installTap.ts`: the probe reads the chip and fetches the
 * card's own card-manager keys from ops; the next seven are cardkit's install
 * over the phone's NFC session (`session.ts` → `provision`), logged in with
 * the factory keys or the card's own; `rotate` moves a factory card to its
 * own keys (OPS-PLAN O5). `keySetup` and `setPin` follow in the same session
 * (`cardSetup.ts`): a freshly installed applet has empty slots (8 or 32), so the
 * phone asks the card to generate its keys, then sets and verifies the PIN.
 * No sidecar, no relay (docs/OPS-PLAN.md § 4). The provisioner loads no
 * value; the holder's wallet does (§ 6).
 *
 * The screen computes no card state. Every outcome goes to
 * `actions.recordCard`, the only way card state enters the store; the counter,
 * the stop list and the acknowledgement gate come back from `useBatch()`.
 *
 * A tap lifted while the card's keys or PIN were being written is not
 * recorded: the batch keeps its place, and the same card's next tap (in this
 * batch or a later one) resumes it (`installTap.ts`, `holdsPlace`). The PIN
 * such a tap sent is kept in `useAttemptedPin`'s ref for that chip, so the
 * next tap can prove a PIN whose answer was lost.
 *
 * A per-card PIN is generated here and written to `pin.ts`'s reveal slot. It
 * is shown with the finished card until the next card's tap starts, as the
 * Cashu provisioner shows it, and nowhere else. A batch PIN is read from the
 * batch-PIN slot and never copied. Neither value goes to the store, the
 * registry or a log.
 */
import React, {useCallback, useEffect, useRef, useState} from 'react';
import {Platform, ScrollView, StyleSheet, Text, View} from 'react-native';

import {CardFigure} from '../CardFigure';
import {InstallScanScreen} from './InstallScanScreen';

import {fromHex, toHex} from '../cardkit';
import {checkHeader} from '../header';
import {holdsPlace, installTap} from '../installTap';
import {generatePin, useAttemptedPin, useBatchPin, usePinReveal} from '../pin';
import {secureRandomBytes} from '../secureRandom';
import {phaseMessage, setCardMessage, withCard} from '../session';
import {CALM, LOOP, STATE, registryHeldWhat, stopLines, WAIT} from '../strings';
import {
  useLoop,
  type CardPhase,
  type CardStop,
  type RecordRow,
  dailyLimitOf,
  shortIdOf,
  useBatch,
  useStore,
} from '../store';
import {
  Card,
  Divider,
  FONT,
  GearButton,
  PrimaryButton,
  Screen,
  SectionHeader,
  SecondaryButton,
  useTheme,
} from '../ui';

/** What the stop list calls each kind: short, because it sits in a row. */
export const STOP_NAMES: Record<CardStop, string> = {
  pulled: 'Card left early',
  refused: 'Card refused',
  wrongKeys: 'Wrong manager keys',
  guarded: 'Card holds something',
  differentCard: 'Different card',
  pinNotSet: 'PIN not set',
  noManagerKeys: 'No manager keys',
  needsReset: 'Needs a reset',
};

/**
 * Where a stopped run stopped, in the store's phase vocabulary. cardkit reports
 * its own phase names (`installForLoad`, `installOpener`, …); the operator sees
 * seven.
 */
function foldedPhase(phase: string): CardPhase {
  switch (phase) {
    case 'managerKeys':
      return 'probe';
    case 'probe':
    case 'selectIsd':
    case 'auth':
    case 'sweep':
    case 'rotate':
      return phase;
    case 'installForLoad':
    case 'load':
      return 'load';
    case 'installOpener':
    case 'installCard':
    case 'installTag':
      return 'install';
    default:
      return 'verify';
  }
}

/**
 * The calm line, plus ops' own words when ops refused: its reasons are
 * service strings, never a key, and without them the stop cannot be told
 * from a dead connection.
 */
function stopWhat(stop: CardStop, reason: string | undefined): string {
  return stopLines(stop, reason).what;
}

export function LoopScreen({
  armFirst = false,
  onArmed,
  onSummary,
  onSettings,
}: {
  /** Arm card 1 on open: the review page's START already said "go". */
  armFirst?: boolean;
  onArmed?: () => void;
  onSummary: () => void;
  onSettings: () => void;
}) {
  const batch = useBatch();
  const {ops} = useStore();
  const liveLoop = useLoop();
  const batchPin = useBatchPin();
  const reveal = usePinReveal();
  const t = useTheme();

  const [busy, setBusy] = useState(false);
  // True from Install until the card first answers.
  const [waiting, setWaiting] = useState(false);
  const [line, setLine] = useState<string | null>(null);
  const [stopShown, setStopShown] = useState<CardStop | null>(null);
  // A tap that kept the batch's place for the same card: what to say about it.
  const [held, setHeld] = useState<{
    kind?: CardStop;
    reason?: string;
    registry?: boolean;
    anchor?: boolean;
    wait?: boolean;
  } | null>(null);
  const attempted = useAttemptedPin();
  const cancelled = useRef(false);
  // The registry's certificate key (SET_REGISTRY_KEY), fetched once before a
  // tap and kept for the batch: the NFC session makes no network call for it.
  const registryKey = useRef<number[] | null>(null);
  // Ends the wait for a card: `withCard` cancels the NFC request on abort.
  const abort = useRef<AbortController | null>(null);
  // The last finished card's generated PIN, read from the reveal slot. Bumped
  // to re-render when the slot changes, since the slot is a ref.
  const [shownPin, setShownPin] = useState<{n: number; id: string; pin: string} | null>(null);

  // Read once, before any early return: a component that returns early must
  // not call fewer hooks on the next pass.
  const config = batch?.config ?? null;
  const blockedBy = batch?.blockedBy ?? null;
  const actions = batch?.actions ?? null;

  const runCard = useCallback(async () => {
    if (!batch || !config || !actions || busy || blockedBy !== null) {
      return;
    }
    if (batch.records.length >= config.count) {
      return;
    }
    const policy = config.pinPolicy;
    const pin = policy === 'holder' ? null : policy === 'perCard' ? generatePin() : batchPin.value;
    if (policy !== 'holder' && pin === null) {
      setLine('Set the batch PIN before the first card.');
      return;
    }
    cancelled.current = false;
    if (registryKey.current === null) {
      setBusy(true);
      setLine(LOOP.fetchingKey);
      try {
        registryKey.current = fromHex(await ops.registryCertKey());
      } catch (e) {
        // Before any card is touched: nothing is recorded, nothing is lost.
        setLine(LOOP.registryKeyFailed(e instanceof Error ? e.message : String(e)));
        setBusy(false);
        return;
      }
      setBusy(false);
    }
    const certKey = registryKey.current;
    // The anchor: the latest block header, fetched and checked before the
    // tap, per card. Without one no card is touched: set-up needs the internet.
    let anchor: number[];
    setBusy(true);
    setLine(LOOP.fetchingHeader);
    try {
      anchor = fromHex(await ops.chainTip());
      const checked = checkHeader(anchor, Date.now());
      if (!checked.ok) {
        throw new Error(checked.reason);
      }
    } catch (e) {
      setLine(LOOP.headerFailed(e instanceof Error ? e.message : String(e)));
      setBusy(false);
      return;
    }
    setBusy(false);
    // The previous card's PIN leaves the screen as this card's tap starts.
    reveal.wipe();
    setShownPin(null);
    const controller = new AbortController();
    abort.current = controller;
    // Set once the card answered the session's SELECT: from then on a card is
    // on the phone, and a stop is that card's outcome. Before it, nothing was
    // touched.
    let touched = false;
    // Set once a wait the card owes before its PIN try is being served.
    let waited = false;
    setWaiting(true);
    setBusy(true);
    setStopShown(null);
    setHeld(null);
    actions.setLoop({phase: 'probe', cardActive: true, loadProgress: null});
    setLine(phaseMessage('probe'));

    // Where the run is, kept local: `actions.setLoop` is for the screen, and a
    // card's row must name the phase the engine actually reached.
    let phase: CardPhase = 'probe';
    let pubkey: readonly number[] | undefined;
    // The chip, once read; whether this tap's PIN went to it; whether it is a resume.
    let chipSeen: string | undefined;
    let pinSent = false;
    let resuming = false;
    // A lost tap whose PIN went out keeps it for the same card's next tap.
    const keepAttempt = () => {
      if (pin !== null && pinSent && chipSeen !== undefined) {
        attempted.remember(chipSeen, pin);
      }
    };
    // A card that finished or stopped for good drops the PIN kept for it.
    const dropAttempt = () => {
      if (chipSeen !== undefined && attempted.forChip(chipSeen) !== null) {
        attempted.wipe();
      }
    };
    const enter = (next: CardPhase, message: string) => {
      phase = next;
      actions.setLoop({phase: next, loadProgress: null});
      setLine(message);
      setCardMessage(message);
    };
    try {
      const {value: run} = await withCard(
        phaseMessage('probe'),
        tx => {
          // The session answered its SELECT before this runs: a card is here.
          touched = true;
          setWaiting(false);
          return installTap(tx, {
            pin,
            managerKeys: chip => ops.managerKeys(chip),
            resumeCheck: (chip, shortId) => ops.resumeCheck(chip, shortId),
            offline: {
              limitMsat: dailyLimitOf(config) * 1000,
              registryKey: certKey,
              beforeCertificate: async slot0 => {
                if (!chipSeen || !ops.prepareIssuance) throw new Error('missing issuance journal');
                await ops.prepareIssuance(chipSeen, toHex([...slot0]).toLowerCase());
              },
              header: anchor,
              certify: async (attestPub, slot0) =>
                fromHex(await ops.attestCard(shortIdOf(slot0), toHex([...attestPub]), toHex([...slot0]))),
            },
            attemptedPin: chip => attempted.forChip(chip),
            onPinWait: seconds => {
              waited = true;
              if (!cancelled.current) {
                const message = WAIT.hold(seconds);
                setLine(message);
                setCardMessage(message);
              }
            },
            onChip: chip => {
              chipSeen = chip;
            },
            onResume: () => {
              resuming = true;
            },
            random: secureRandomBytes,
            now: Date.now,
            onPhase: step => {
              if (!cancelled.current) {
                enter(foldedPhase(step), phaseMessage(step));
              }
            },
            onEvent: event => {
              if (cancelled.current) {
                return;
              }
              if (event.type === 'phase') {
                enter(foldedPhase(event.phase), phaseMessage(event.phase));
              } else if (event.type === 'block') {
                phase = 'load';
                actions.setLoop({
                  phase,
                  loadProgress: {index: event.index, of: event.of},
                });
                setLine(
                  `Writing ${Math.round((event.index / event.of) * 100)}%`,
                );
              }
            },
            onSetupStep: step => {
              if (step === 'setPin') {
                pinSent = true;
              }
              if (step === 'keys' || step === 'attest' || step === 'anchor') {
                enter('keySetup', LOOP.phaseKeys);
              } else if (step === 'setPin') {
                enter('setPin', LOOP.phasePin);
              }
            },
          });
        },
        Date.now,
        controller.signal,
      );
      if (cancelled.current) {
        throw new Error('CardSessionCancelled');
      }
      const {installed, setup, chip} = run;
      if (holdsPlace({lost: false, result: run})) {
        // Nothing recorded: the same card's next tap finishes it.
        keepAttempt();
        setHeld(
          installed.ok
            ? setup && !setup.ok
              ? {reason: setup.reason, registry: setup.registry === true, anchor: setup.step === 'anchor'}
              : {}
            : {kind: installed.kind, reason: installed.reason},
        );
        setLine(LOOP.sameCard);
        return;
      }
      if (!installed.ok) {
        dropAttempt();
        actions.recordCard({
          ok: false,
          phase: foldedPhase(installed.phase),
          stop: installed.kind,
          pinPolicy: policy,
          pinState: 'unknown',
          notesIssued: [],
          sw: installed.sw,
          reason: installed.reason,
          chip,
        });
        setStopShown(installed.kind);
        return;
      }
      if (!setup || !setup.ok) {
        // Installed, but its PIN refused: the card cannot be handed out.
        dropAttempt();
        const keysDone = setup !== null && setup.step !== 'select' &&
          setup.step !== 'keys' &&
          setup.step !== 'attest' &&
          setup.step !== 'anchor';
        actions.recordCard({
          ok: false,
          phase: keysDone ? 'setPin' : 'keySetup',
          stop: 'pinNotSet',
          pinPolicy: policy,
          pinState: 'notSet',
          notesIssued: [],
          sw: setup?.sw ?? undefined,
          reason: setup?.reason ?? 'key setup did not run',
          chip,
        });
        setStopShown('pinNotSet');
        return;
      }

      pubkey = setup.keys[0];
      const id = shortIdOf(pubkey);
      // The PIN on the card: this tap's, or the one a lifted tap sent it.
      const cardPin = run.finishedWithAttemptedPin && chip ? attempted.forChip(chip) : pin;
      dropAttempt();
      phase = 'done';
      const registration = actions.recordCard({
        ok: true,
        phase,
        pinPolicy: policy,
        pinState: policy === 'holder' ? 'awaitingHolder' : 'set',
        notesIssued: [],
        pubkey,
        slotKeys: setup.keys,
        slotCount: setup.slotCount,
        chip,
        supersedes:
          run.resumedFrom !== undefined && run.resumedFrom !== id ? run.resumedFrom : undefined,
      });
      if (policy === 'perCard' && cardPin !== null) {
        reveal.grant(id, cardPin);
        setShownPin({n: batch.records.length + 1, id, pin: cardPin});
      }
      setLine('Programmed. Checking registration…');
      if (!(await registration)) {
        setLine('Registration pending. Keep the card until the registry confirms it.');
        return;
      }
      setLine(policy === 'holder' ? 'Ready for its holder. Choose a PIN at first top-up.' : LOOP.finished(id));
    } catch (e) {
      // No card answered: stopped while waiting, or iOS closed its scan
      // sheet (about a minute) before a card arrived. No card was tried, so
      // nothing is recorded and the batch's count is untouched.
      if (!touched) {
        setLine(cancelled.current ? LOOP.waitStopped : LOOP.noCard);
        return;
      }
      // Widened back: `phase` and the flags are assigned inside callbacks TS
      // cannot follow.
      const reached = phase as CardPhase;
      if (holdsPlace({lost: true, phase: reached, resuming: resuming as boolean})) {
        // Lost while its keys or PIN were written, or while it was resumed:
        // the card is ours and finishes on its next tap, so the batch keeps
        // its place and nothing is recorded.
        keepAttempt();
        setHeld(waited ? {wait: true} : {});
        setLine(LOOP.sameCard);
        return;
      }
      // A cancelled run is still a card's outcome (`pulled`), and the store
      // refuses a failed record that names no stop: every branch here names one.
      const stop: CardStop = 'pulled';
      try {
        actions.recordCard({
          ok: false,
          phase: reached,
          stop,
          pinPolicy: policy,
          pinState: 'unknown',
          notesIssued: [],
          pubkey,
          reason:
            e instanceof Error ? e.message : String(e ?? 'the run stopped'),
        });
      } catch {
        // `recordCard` refuses a malformed row (an `ok` result with no key, a
        // stop it cannot name). That is a bug in this screen, not a card's
        // outcome, and it must not keep the loop from reporting the stop.
      }
      setStopShown(stop);
    } finally {
      setBusy(false);
      setWaiting(false);
      actions.setLoop({cardActive: false, loadProgress: null});
    }
  }, [actions, attempted, batch, batchPin, blockedBy, busy, config, ops, reveal]);

  // The shown PIN never outlives the screen.
  useEffect(() => () => reveal.wipe(), [reveal]);

  // A PIN kept for a lifted card never outlives its batch.
  const running = batch?.phase === 'running';
  useEffect(() => {
    if (!running) {
      attempted.wipe();
      setHeld(null);
    }
  }, [running, attempted]);

  // Once, on the first render after START: arm card 1 without a third press.
  const armed = useRef(false);
  useEffect(() => {
    if (!armFirst || armed.current || !batch || batch.records.length > 0) {
      return;
    }
    armed.current = true;
    onArmed?.();
    void runCard();
  }, [armFirst, batch, onArmed, runCard]);

  if (!batch || !config || !actions) {
    return null;
  }

  const {summary, stops, records} = batch;
  const loop = liveLoop;
  // The write's own progress, and 1 once the card is written. A batch with no
  // card on the phone yet shows a blank face.
  const figureFill =
    !busy && records.length > 0 && records[records.length - 1]?.ok
      ? 1
      : loop?.loadProgress
        ? loop.loadProgress.index / Math.max(1, loop.loadProgress.of)
        : 0;
  const figureState = stopShown || held
    ? 'danger'
    : !busy && records.length > 0 && records[records.length - 1]?.ok
      ? 'done'
      : busy
        ? 'running'
        : 'idle';
  const left = Math.max(0, config.count - records.length);
  const cardNumber = Math.min(records.length + 1, config.count);
  // The card the figure is about: the one on the phone while a run is going,
  // otherwise the last one tried, so its result line reads under its own
  // number (not "Card 3 of 3" above card 2's "Done"). Before any card, card 1.
  const figureCard = busy || records.length === 0 ? cardNumber : records.length;
  const finished = left === 0;
  const stoppedCount = summary.failed + summary.unspendable;
  // One status line under the card: the live phase while a card is on the
  // phone, the instruction otherwise. Never the same sentence twice.
  const status = busy
    ? line ?? (loop?.phase ? phaseMessage(loop.phase) : LOOP.tap)
    : finished
      ? LOOP.allDone
      : held
        ? LOOP.sameCard
        : stopShown
          ? LOOP.tryNext
          : line ?? LOOP.tap;

  const stopScan = () => {
    cancelled.current = true;
    abort.current?.abort();
    setLine(LOOP.stopping);
  };

  if (Platform.OS === 'ios' && busy && loop?.cardActive) {
    return (
      <InstallScanScreen
        card={figureCard}
        total={config.count}
        status={status}
        fill={figureFill}
        onStop={stopScan}
      />
    );
  }

  return (
    <Screen
      title={LOOP.title}
      headerRight={busy ? undefined : <GearButton onPress={onSettings} />}
      onStop={busy ? stopScan : undefined}>
      <ScrollView contentContainerStyle={local.scroll} testID="loop-scroll">
        {/* The counter is the screen's headline: the batch's own denominator,
            with the run's real progress under it. */}
        <View style={local.head}>
          <Text testID="counter" style={[local.counter, {color: t.ink}]}>
            {LOOP.of(records.length, config.count)}
          </Text>
          <View style={[local.track, {backgroundColor: t.line}]}>
            <View
              style={[
                local.fill,
                {
                  backgroundColor: t.accent,
                  width: `${Math.round(
                    (records.length / Math.max(1, config.count)) * 100,
                  )}%`,
                },
              ]}
            />
          </View>
          <View style={local.tally}>
            <Tally color={t.accent} label={LOOP.programmed(summary.spendable + summary.readyForHolder)} />
            <Tally color={stoppedCount > 0 ? t.danger : t.dim} label={LOOP.stopped(stoppedCount)} />
          </View>
        </View>

        {/* The card itself, filling as the write's blocks land. The sweep is
            `loadProgress`, the block the card last acknowledged — never a
            timed estimate, so a slow card looks slow. */}
        <View style={local.figureWrap}>
          <CardFigure fill={figureFill} state={figureState} />
          <Text style={[local.cardNumber, {color: t.dim}]}>
            {LOOP.next(figureCard, config.count)}
          </Text>
          <Text
            style={[local.phase, {color: t.ink}]}
            accessibilityLiveRegion="polite"
            testID="loop-status">
            {status}
          </Text>
        </View>

        {shownPin && !busy ? (
          <View
            style={[local.pinCard, {backgroundColor: t.card, borderColor: t.accent}]}
            testID="loop-pin">
            <View style={local.pinText}>
              <Text style={[local.pinLabel, {color: t.ink}]}>{LOOP.pinTitle(shownPin.n)}</Text>
              <Text style={[local.small, local.left, {color: t.dim}]}>{LOOP.pinBody}</Text>
            </View>
            <Text
              style={[local.pinValue, {color: t.accent}]}
              selectable={false}
              testID="loop-pin-value">
              {shownPin.pin}
            </Text>
          </View>
        ) : null}

        {blockedBy ? (
          <StopPanel
            title={LOOP.paused}
            name={STOP_NAMES[blockedBy]}
            what={CALM[blockedBy]}
            now={STATE[blockedBy]}
            testID="loop-blocked">
            <PrimaryButton
              title={LOOP.acknowledge}
              testID="acknowledge-stop"
              onPress={() => actions.acknowledgeStop(blockedBy)}
            />
          </StopPanel>
        ) : held ? (
          <StopPanel
            title={LOOP.heldTitle}
            name={LOOP.heldName}
            what={
              registryHeldWhat(held) ??
              (held.kind === 'noManagerKeys' ? stopWhat(held.kind, held.reason) : LOOP.heldWhat)
            }
            now={LOOP.heldNow}
            testID="loop-held"
          />
        ) : stopShown ? (
          <StopPanel
            title={LOOP.cardStopped}
            name={STOP_NAMES[stopShown]}
            what={stopWhat(stopShown, records[records.length - 1]?.reason)}
            now={stopLines(stopShown, records[records.length - 1]?.reason).now}
            testID="loop-stop"
          />
        ) : null}

        {records.length > 0 ? (
          <View style={local.section}>
            <SectionHeader>{LOOP.thisBatch}</SectionHeader>
            <Card testID="loop-record">
              {records.map((row, k) => (
                <React.Fragment key={row.id}>
                  {k > 0 ? <Divider /> : null}
                  <RecordLine row={row} n={k + 1} />
                </React.Fragment>
              ))}
            </Card>
          </View>
        ) : null}

        {stops.length > 0 ? (
          <View style={local.section}>
            <SectionHeader>{LOOP.stops}</SectionHeader>
            <Card testID="loop-stops">
              {stops.map((stop, k) => (
                <React.Fragment key={stop.kind}>
                  {k > 0 ? <Divider /> : null}
                  <View style={local.row}>
                    <View
                      style={[
                        local.dot,
                        {backgroundColor: stop.blocksBatch ? t.danger : t.dim},
                      ]}
                    />
                    <Text style={[local.rowLabel, {color: t.ink}]}>
                      {STOP_NAMES[stop.kind]}
                    </Text>
                    <Text style={[local.count, {color: t.dim}]}>{String(stop.cards)}</Text>
                  </View>
                </React.Fragment>
              ))}
            </Card>
          </View>
        ) : null}
      </ScrollView>

      <View style={local.footer}>
        {!finished && !blockedBy ? (
          <PrimaryButton
            title={
              busy
                ? waiting
                  ? LOOP.waiting
                  : LOOP.keepStill
                : held
                  ? LOOP.finishCard(cardNumber)
                  : LOOP.install(cardNumber)
            }
            onPress={() => {
              void runCard();
            }}
            disabled={busy}
            testID="install-card"
          />
        ) : null}
        {/* Opening the summary does not end the batch: the summary's own
            Close batch does, once the operator has read the numbers. */}
        {finished ? (
          <PrimaryButton title={LOOP.summary} onPress={onSummary} testID="end-batch" />
        ) : (
          <SecondaryButton
            title={LOOP.end}
            onPress={onSummary}
            disabled={busy}
            testID="end-batch"
          />
        )}
        {!finished && records.length > 0 && !busy ? (
          <Text style={[local.small, {color: t.dim}]}>{LOOP.ended(left)}</Text>
        ) : null}
      </View>
    </Screen>
  );
}

function Tally({color, label}: {color: string; label: string}) {
  const t = useTheme();
  return (
    <View style={local.tallyItem}>
      <View style={[local.dot, {backgroundColor: color}]} />
      <Text style={[local.small, {color: t.dim}]}>{label}</Text>
    </View>
  );
}

/** A stop, said the way the app's rule says it: what happened, what the card is now. */
function StopPanel({
  title,
  name,
  what,
  now,
  testID,
  children,
}: {
  title: string;
  name: string;
  what: string;
  now: string;
  testID: string;
  children?: React.ReactNode;
}) {
  const t = useTheme();
  return (
    <View
      style={[local.stop, {backgroundColor: t.card, borderColor: t.danger}]}
      testID={testID}
      accessibilityLiveRegion="assertive">
      <Text style={[local.stopEyebrow, {color: t.danger}]}>{title}</Text>
      <Text style={[local.stopName, {color: t.ink}]}>{name}</Text>
      <Text style={[local.stopBody, {color: t.ink}]}>{what}</Text>
      <Text style={[local.stopBody, {color: t.dim}]}>{now}</Text>
      {children}
    </View>
  );
}

/** One card's row: its number, its short id, and how it ended. */
function RecordLine({row, n}: {row: RecordRow; n: number}) {
  const t = useTheme();
  return (
    <View style={local.row}>
      <View style={[local.dot, {backgroundColor: row.ok ? t.accent : t.danger}]} />
      <Text style={[local.rowLabel, {color: t.ink}]}>{LOOP.cardRow(n, row.id)}</Text>
      <Text style={[local.count, {color: row.ok ? t.accent : t.danger}]}>
        {row.ok ? LOOP.programmedOne : STOP_NAMES[row.stop ?? 'refused']}
      </Text>
    </View>
  );
}

const local = StyleSheet.create({
  pinCard: {
    gap: 10,
    borderWidth: 1.5,
    borderRadius: 16,
    padding: 16,
  },
  pinText: {gap: 4},
  left: {textAlign: 'left'},
  pinLabel: {fontFamily: FONT.semibold, fontSize: 16},
  pinValue: {fontFamily: FONT.tabular, fontSize: 34, letterSpacing: 8},
  scroll: {gap: 18, paddingBottom: 20, flexGrow: 1},
  section: {gap: 10},
  head: {alignItems: 'stretch', gap: 10, marginTop: 2},
  counter: {
    fontFamily: FONT.semibold,
    fontVariant: ['tabular-nums'],
    fontSize: 46,
    letterSpacing: -1,
    textAlign: 'center',
  },
  track: {height: 6, borderRadius: 3, overflow: 'hidden'},
  fill: {height: '100%', borderRadius: 3},
  tally: {flexDirection: 'row', justifyContent: 'center', gap: 18},
  tallyItem: {flexDirection: 'row', alignItems: 'center', gap: 6},
  figureWrap: {
    alignItems: 'center',
    gap: 8,
    marginVertical: 8,
    flex: 1,
    justifyContent: 'center',
  },
  cardNumber: {
    fontFamily: FONT.semibold,
    fontSize: 13,
    letterSpacing: 1.6,
    textTransform: 'uppercase',
    marginTop: 10,
  },
  phase: {
    fontFamily: FONT.medium,
    fontSize: 18,
    lineHeight: 25,
    textAlign: 'center',
    minHeight: 50,
    paddingHorizontal: 12,
  },
  stop: {borderRadius: 16, borderWidth: 1.5, padding: 16, gap: 6},
  stopEyebrow: {
    fontFamily: FONT.semibold,
    fontSize: 12,
    letterSpacing: 1.2,
    textTransform: 'uppercase',
  },
  stopName: {fontFamily: FONT.semibold, fontSize: 19, marginBottom: 2},
  stopBody: {fontFamily: FONT.regular, fontSize: 15, lineHeight: 21},
  row: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: 10,
    paddingHorizontal: 16,
    paddingVertical: 13,
  },
  dot: {width: 8, height: 8, borderRadius: 4},
  rowLabel: {flex: 1, fontFamily: FONT.medium, fontSize: 15},
  count: {fontFamily: FONT.medium, fontSize: 14},
  small: {fontFamily: FONT.regular, fontSize: 13, lineHeight: 19, textAlign: 'center'},
  footer: {paddingTop: 10, paddingBottom: 8, gap: 10},
});
