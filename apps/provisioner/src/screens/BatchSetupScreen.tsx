/**
 * S2. Batch setup, in two presses as the Cashu provisioner does it: the form
 * (federation, count, daily limit), then a review page whose one button
 * starts the batch. Nothing reaches a card or the registry before that press.
 *
 * The federation is shown by its short id, decoded from the invite on the
 * phone, never as the raw invite. The reasons behind each
 * field live in (i) panels on the section headers, not under the fields.
 *
 */
import React, {useRef, useState} from 'react';
import {
  KeyboardAvoidingView,
  Pressable,
  ScrollView,
  StyleSheet,
  Text,
  TextInput,
  View,
} from 'react-native';

import {digitsOnly, PIN_POLICY_LABEL} from '../pin';
import {FederationPicker} from '../FederationPicker';
import {
  DEFAULT_FEDERATION,
  isInviteCode,
  LOAD_LINE,
  MAX_COUNT,
  settingsAreReady,
  useSettings,
} from '../settings';
import {DEFAULT_DAILY_LIMIT_SAT} from '../cardSetup';
import {SETUP} from '../strings';
import {useStore} from '../store';
import {
  Card,
  Divider,
  FONT,
  GearButton,
  PrimaryButton,
  Screen,
  SecondaryButton,
  SectionHeader,
  styles,
  useTheme,
  ValueRow,
  type Theme,
} from '../ui';
import {useFederation} from '../useFederation';

export function BatchSetupScreen({
  onStart,
  onSettings,
  onStop,
}: {
  onStart: () => void;
  onSettings: () => void;
  onStop?: () => void;
}) {
  const app = useStore();
  const settings = useSettings();
  const t = useTheme();
  const s = styles(t);

  // The invite string, exactly as `Settings.federation` stores it.
  const [federation, setFederation] = useState<string>(
    settings.federation || DEFAULT_FEDERATION,
  );
  const [count, setCount] = useState('1');
  const [limit, setLimit] = useState(String(DEFAULT_DAILY_LIMIT_SAT));
  const scroll = useRef<ScrollView>(null);
  const opening = useRef(false);
  const [reviewing, setReviewing] = useState(false);
  const [startFailed, setStartFailed] = useState<string | null>(null);
  const fed = useFederation(federation);

  const countNumber = Number(count);
  const validCount =
    /^\d+$/.test(count) &&
    Number.isSafeInteger(countNumber) &&
    countNumber >= 1 &&
    countNumber <= MAX_COUNT;

  const limitNumber = Number(limit);
  const validLimit = /^\d{1,9}$/.test(limit);

  const inviteReady = isInviteCode(federation);
  const ready =
    validCount &&
    validLimit &&
    settingsAreReady({...settings, federation: federation.trim()});

  // What the operator still has to do, one line, in screen order.
  const missing = !inviteReady
    ? SETUP.needFederation
    : !validCount
      ? SETUP.needCount(MAX_COUNT)
      : !validLimit
          ? SETUP.needLimit
          : null;

  // A scanned or pasted invite is the batch's federation and the saved one:
  // choosing it is the operator's decision, as tapping a preset was.
  const choose = (invite: string) => {
    setFederation(invite);
    settings.setFederation(invite);
  };

  const start = async () => {
    if (!ready || opening.current) return;
    opening.current = true;
    try {
      await app.startBatch({
        federation: federation.trim(),
        count: countNumber,
        pinPolicy: 'holder',
        dailyLimitSat: limitNumber,
      });
      onStart();
    } catch (e) {
      setStartFailed(e instanceof Error ? e.message : SETUP.startFailed);
    } finally {
      opening.current = false;
    }
  };

  if (reviewing) {
    return (
      <Screen title={SETUP.reviewTitle} onBack={() => setReviewing(false)} onStop={onStop}>
        <ScrollView contentContainerStyle={local.scroll} testID="review-scroll">
          <View style={local.section}>
            <SectionHeader help={SETUP.reviewHelp} testID="review-help">
              {SETUP.reviewHeader}
            </SectionHeader>
            <Card testID="review-card">
              <ValueRow label={SETUP.federation} value={fed.title} valueTone="ink" />
              <Divider />
              <ValueRow
                label={SETUP.countLabel}
                value={String(countNumber)}
                valueTone="ink"
                testID="review-count"
              />
              <Divider />
              <ValueRow
                label={SETUP.pin}
                value={PIN_POLICY_LABEL.holder}
                valueTone="ink"
              />
              <Divider />
              <ValueRow
                label={SETUP.limit}
                value={SETUP.limitValue(limitNumber)}
                valueTone="ink"
                testID="review-limit"
              />
            </Card>
            <Text style={[local.small, {color: t.dim}]}>
              {SETUP.reviewLine(countNumber)}
            </Text>
          </View>
        </ScrollView>
        <View style={local.footer}>
          <PrimaryButton title={SETUP.start} onPress={start} testID="start-batch" />
          <SecondaryButton
            title={SETUP.edit}
            onPress={() => setReviewing(false)}
            testID="edit-batch"
          />
          {startFailed ? (
            <Text style={s.failed} testID="start-failed">
              {startFailed}
            </Text>
          ) : null}
        </View>
      </Screen>
    );
  }

  return (
    <KeyboardAvoidingView
      // On Android too: drawn edge to edge (Android 15+), the window no longer
      // shrinks for the keyboard (adjustResize), and the limit field, last on
      // the screen, sat under it.
      style={local.grow}
      behavior="padding">
      <Screen
        title={SETUP.title}
        onStop={onStop}
        headerRight={<GearButton onPress={onSettings} />}>
        <ScrollView
          ref={scroll}
          contentContainerStyle={local.scroll}
          keyboardShouldPersistTaps="handled"
          keyboardDismissMode="on-drag"
          // fits one screen on a phone; no rubber band when it does
          alwaysBounceVertical={false}
          testID="setup-scroll">
          <View style={local.section}>
            <SectionHeader help={SETUP.federationHelp} testID="federation-help">
              {SETUP.federation}
            </SectionHeader>
            <FederationPicker
              fed={fed}
              hasInvite={inviteReady}
              onChoose={choose}
            />
          </View>

          <View style={local.section}>
            <SectionHeader help={SETUP.countHelp(MAX_COUNT)} testID="count-help">
              {SETUP.count}
            </SectionHeader>
            <Card>
              <View style={local.fieldRow}>
                <Text style={[local.fieldLabel, {color: t.ink}]}>{SETUP.countLabel}</Text>
                <Stepper
                  t={t}
                  value={count}
                  valid={validCount}
                  onChange={v => setCount(digitsOnly(v))}
                  onStep={d =>
                    setCount(String(validCount ? Math.min(MAX_COUNT, Math.max(1, countNumber + d)) : 1))
                  }
                  min={countNumber <= 1}
                  max={countNumber >= MAX_COUNT}
                />
              </View>
            </Card>
          </View>

          <View style={local.section}>
            <SectionHeader help={SETUP.limitHelp} testID="limit-help">
              {SETUP.limit}
            </SectionHeader>
            <Card>
              <View style={local.fieldRow}>
                <Text style={[local.fieldLabel, {color: t.ink}]}>{SETUP.limitLabel}</Text>
                <TextInput
                  value={limit}
                  onChangeText={v => setLimit(digitsOnly(v).slice(0, 9))}
                  keyboardType="number-pad"
                  autoComplete="off"
                  maxLength={9}
                  // the last field: once the keyboard is up, show it above it
                  onFocus={() => setTimeout(() => scroll.current?.scrollToEnd({animated: true}), 250)}
                  style={[s.input, local.limitInput]}
                  testID="limit-input"
                />
              </View>
            </Card>
          </View>

        </ScrollView>
        <View style={local.footer}>
          <PrimaryButton
            title={SETUP.review}
            disabled={!ready}
            onPress={() => {
              setStartFailed(null);
              setReviewing(true);
            }}
            testID="review-batch"
          />
          <Text style={[local.small, local.center, {color: t.dim}]} testID="setup-missing">
            {missing ?? SETUP.buildLine(LOAD_LINE)}
          </Text>
        </View>
      </Screen>
    </KeyboardAvoidingView>
  );
}

function Stepper({
  t,
  value,
  valid,
  onChange,
  onStep,
  min,
  max,
}: {
  t: Theme;
  value: string;
  valid: boolean;
  onChange: (v: string) => void;
  onStep: (delta: number) => void;
  min: boolean;
  max: boolean;
}) {
  const step = (delta: number, off: boolean, label: string, id: string) => (
    <Pressable
      accessibilityRole="button"
      accessibilityLabel={label}
      accessibilityState={{disabled: off}}
      disabled={off}
      onPress={() => onStep(delta)}
      hitSlop={6}
      style={[local.step, {borderColor: t.line, backgroundColor: t.bg}, off && local.off]}
      testID={id}>
      <Text style={[local.stepText, {color: t.ink}]}>{delta < 0 ? '−' : '+'}</Text>
    </Pressable>
  );
  return (
    <View style={local.stepper}>
      {step(-1, !valid || min, 'Fewer cards', 'batch-count-decrement')}
      <TextInput
        value={value}
        onChangeText={onChange}
        keyboardType="number-pad"
        selectTextOnFocus
        accessibilityLabel="Cards in batch"
        style={[local.countInput, {color: valid ? t.ink : t.danger}]}
        testID="batch-count"
      />
      {step(1, max, 'More cards', 'batch-count-increment')}
    </View>
  );
}

const local = StyleSheet.create({
  grow: {flex: 1},
  scroll: {gap: 16, paddingTop: 2, paddingBottom: 8},
  section: {gap: 8},
  center: {textAlign: 'center'},
  inset: {paddingHorizontal: 18, paddingBottom: 14},
  small: {fontFamily: FONT.regular, fontSize: 13, lineHeight: 19},
  warn: {fontFamily: FONT.medium, fontSize: 14, lineHeight: 20},
  fieldRow: {
    flexDirection: 'row',
    alignItems: 'center',
    justifyContent: 'space-between',
    paddingHorizontal: 18,
    paddingVertical: 8,
    minHeight: 54,
  },
  fieldLabel: {fontFamily: FONT.medium, fontSize: 16},
  stepper: {flexDirection: 'row', alignItems: 'center', gap: 6},
  step: {
    width: 40,
    height: 40,
    borderRadius: 20,
    borderWidth: 1.5,
    alignItems: 'center',
    justifyContent: 'center',
  },
  stepText: {fontFamily: FONT.medium, fontSize: 22, lineHeight: 26},
  off: {opacity: 0.35},
  countInput: {
    minWidth: 52,
    textAlign: 'center',
    fontFamily: FONT.semibold,
    fontSize: 22,
    fontVariant: ['tabular-nums'],
    paddingVertical: 4,
  },
  limitInput: {fontSize: 16, minHeight: 46},
  notes: {flexDirection: 'row', flexWrap: 'wrap', gap: 8, padding: 14},
  noteChip: {
    fontFamily: FONT.medium,
    fontSize: 13,
    fontVariant: ['tabular-nums'],
    borderWidth: 1,
    borderRadius: 8,
    paddingHorizontal: 8,
    paddingVertical: 4,
    overflow: 'hidden',
  },
  footer: {gap: 10, paddingBottom: 8, paddingTop: 4},
});
