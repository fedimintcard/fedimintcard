import React from 'react';
import {
  Pressable,
  StatusBar,
  StyleSheet,
  Text,
  View,
  useWindowDimensions,
} from 'react-native';
import {SafeAreaView} from 'react-native-safe-area-context';

import {CardFigure} from '../CardFigure';
import {LOOP} from '../strings';
import {FONT, useTheme} from '../theme';

/** Core NFC covers the lower screen. Give the instruction first claim on the
 * visible space, and draw the card in the space left underneath it. */
export function InstallScanScreen({
  card,
  total,
  status,
  fill,
  onStop,
}: {
  card: number;
  total: number;
  status: string;
  fill: number;
  onStop: () => void;
}) {
  const t = useTheme();
  const {height, fontScale} = useWindowDimensions();
  const compact = height < 700 || fontScale > 1.3;
  const [figureWidth, setFigureWidth] = React.useState(0);

  return (
    <View style={[s.page, {backgroundColor: t.bg}]}>
      <StatusBar barStyle="light-content" />
      <SafeAreaView
        testID="scan-top"
        edges={['top', 'left', 'right']}
        style={s.top}>
        <View style={s.row}>
          <Text
            style={[s.cardNumber, {color: t.dim}]}
            adjustsFontSizeToFit
            numberOfLines={1}>
            {LOOP.next(card, total)}
          </Text>
          <Pressable
            onPress={onStop}
            testID="screen-stop"
            accessibilityRole="button"
            accessibilityLabel="Stop current operation"
            style={s.stop}>
            <Text style={[s.stopLabel, {color: t.accent}]}>Stop</Text>
          </Pressable>
        </View>
        <Text
          style={[s.status, compact && s.compactStatus, {color: t.ink}]}
          adjustsFontSizeToFit
          numberOfLines={4}
          testID="loop-status"
          accessibilityRole="header"
          accessibilityLiveRegion="polite">
          {status}
        </Text>
        <View
          style={s.art}
          testID="scan-figure"
          accessible={false}
          accessibilityElementsHidden
          onLayout={({nativeEvent: {layout}}) => {
            setFigureWidth(
              Math.floor(Math.min(170, layout.width, layout.height * 1.55)),
            );
          }}>
          {figureWidth >= 64 && (
            <CardFigure state="running" fill={fill} width={figureWidth} />
          )}
        </View>
      </SafeAreaView>
    </View>
  );
}

const s = StyleSheet.create({
  page: {flex: 1},
  top: {height: '45%', paddingHorizontal: 20, gap: 6},
  row: {
    flexDirection: 'row',
    alignItems: 'center',
    justifyContent: 'space-between',
    gap: 8,
  },
  cardNumber: {fontFamily: FONT.semibold, fontSize: 16, flexShrink: 1},
  stop: {
    minWidth: 44,
    minHeight: 44,
    alignItems: 'flex-end',
    justifyContent: 'center',
  },
  stopLabel: {fontFamily: FONT.medium, fontSize: 16},
  status: {
    fontFamily: FONT.semibold,
    fontSize: 26,
    lineHeight: 32,
    flexShrink: 1,
  },
  compactStatus: {fontSize: 20, lineHeight: 25},
  art: {
    flex: 1,
    alignItems: 'center',
    justifyContent: 'center',
    overflow: 'hidden',
  },
});
