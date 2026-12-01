/**
 * The two classes of setting, kept apart on purpose (docs/PROVISIONER-PLAN.md
 * § 5): what the operator varies between batches and relaunches, and what has
 * exactly one correct value for this build.
 *
 * - Build-time (`BUILD`): applet and package AIDs, the load file's sha256, the
 *   cardkit version, the app identity. Frozen. A change here is a new build and
 *   a store review, because it means "this app installs different card
 *   software" or "this is a different app".
 * - Runtime (`Settings`): federation and registry endpoint.
 *   Persisted under one AsyncStorage key, read by a provider and written through
 *   a hook. These are operational decisions; freezing them would make a copy of
 *   the app's own config cost a review cycle.
 *
 * Nothing here comes from the network, so the module resolves at import and the
 * first render has its values; only the stored runtime block arrives a tick
 * later, behind `loading`.
 */
import React, {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
} from 'react';
import trust from './registryTrust.json';
import AsyncStorage from '@react-native-async-storage/async-storage';

import {LOAD_FILE_SHA256, LOAD_FILE_SIZE} from './cardkit';

/* ------------------------------------------------------------------------- */
/* Build-time constants. Frozen: never editable, never persisted.             */
/* ------------------------------------------------------------------------- */

/**
 * The app identity (plan § 8.6, decided 2026-10-28): the reverse-domain root
 * `org.fedimintcard` already ships as `android-relay`'s, and `.provisioner` is a
 * sibling so both apps install side by side and neither can capture the other's
 * intents. Android `applicationId` + `namespace`, iOS
 * `PRODUCT_BUNDLE_IDENTIFIER`, and the RN `name`/`displayName` are all set from
 * this one value at native-project level; this constant is what Settings shows.
 */
export const APP_IDENTITY = Object.freeze({
  androidApplicationId: 'org.fedimintcard.provisioner',
  androidNamespace: 'org.fedimintcard.provisioner',
  iosBundleIdentifier: 'org.fedimintcard.provisioner',
  reactNativeName: 'FedimintProvisioner',
  displayName: 'Fedimint Card Setup',
} as const);

/**
 * The AIDs, from `tools/cardkit/gp/aids.ts` (`CARD_AID`, `OPENER_AID`,
 * `FEDIMINT_PACKAGE_AID`, `ISD_AID`); the card's own three come from
 * `applet/build.xml`, which is the only file that states them. They are written
 * here as hex strings rather than converted from the engine's bytes because the
 * iOS entitlement and the Android manifest take strings, and a hex string is
 * what a reviewer can diff against the build file.
 *
 *   package F0 46 4D 43 41 52 44      (F0 then "FMCARD")
 *   opener  F0 46 4D 43 41 52 44 4D   (instantiated first; the J3R180 will not
 *                                      take the applet as its package's first
 *                                      instance)
 *   applet  F0 46 4D 43 41 52 44 01   (what hosts SELECT)
 */
export const BUILD = Object.freeze({
  appIdentity: APP_IDENTITY,
  /**
   * The applet: what hosts SELECT, and what the iOS entitlement must list.
   * Hex as written above, not re-derived from bytes.
   */
  appletAid: 'F0464D4341524401',
  /** The card's package, F0 then "FMCARD". */
  packageAid: 'F0464D43415244',
  /** The opener, instantiated before the applet. */
  openerAid: 'F0464D434152444D',
  /** The card manager, never deleted. Also listed in the iOS entitlement. */
  isdAid: 'A000000151000000',
  /** sha256 of the load file this build sends. cardkit re-hashes before sending. */
  loadSha256: LOAD_FILE_SHA256,
  /** The load file's size in bytes; 23 LOAD commands at 247 bytes. */
  loadSize: LOAD_FILE_SIZE,
  /** The engine version (`tools/cardkit/package.json`). */
  cardkitVersion: '0.2.0',
});

/**
 * The two AIDs the iOS NFC entitlement's `iso7816.select-identifiers` must list
 * (plan § 7): the applet *and* the card manager are both selected.
 */
export const SELECT_IDENTIFIERS: readonly string[] = Object.freeze([
  BUILD.appletAid,
  BUILD.isdAid,
] as const);

/** The one line Settings shows about what the build installs. */
export const LOAD_LINE = `${LOAD_FILE_SHA256.slice(0, 8)} · ${LOAD_FILE_SIZE} bytes`;

/**
 * These bytes are not a custody claim. The README's warning, repeated in About
 * (Guideline 2.3.3): the app programs a card and sets its PIN and daily limit;
 * a card leaves it empty, and the app stores and secures no funds.
 */
export const EXPERIMENTAL_WARNING =
  'Experimental software. This app installs card software on a card and sets ' +
  'its PIN and optional daily spending limit. Cards leave this app empty: a ' +
  'holder loads a card later from a wallet or at a till. The card signs a ' +
  'payment only after the PIN set here.';

/* ------------------------------------------------------------------------- */
/* Runtime settings. Persisted, editable in Settings.                         */
/* ------------------------------------------------------------------------- */

export type RegistryEndpoint = 'test' | 'production';

/**
 * The two registry deployments. There is no registry origin in this repo yet
 * (P1c builds it), so the endpoint is stored as a *name*, not a URL typed here:
 * a made-up host would be a constant that routes provisioning records nowhere
 * and a store disclosure naming a server that does not exist. `src/api.ts`
 * supplies the origin for each name, and the single place the URL lives.
 */
export const REGISTRY_ENDPOINTS: readonly RegistryEndpoint[] = Object.freeze([
  'test',
  'production',
] as const);

/**
 * The federation, as an invite string the picker also accepts typed by hand
 * (plan § 5: a second federation is expected; a rebuild to switch is a trap).
 *
 * The default is *empty*, and the picker requires one: this repo records no
 * invite string for any federation it ships (docs/DEMO.md rehearses against the
 * Island Bitcoin Community federation but names no URL), and a checked-in
 * invite for a federation the operator does not run would send a card's notes
 * to the wrong issuer. `settingsAreReady` refuses to start a batch without one.
 * The picker's presets live in `federation.ts`, next to the type, because they
 * too are empty for that reason.
 */
export const DEFAULT_FEDERATION = '';

/** Everything the operator can change, and nothing else. */
export interface Settings {
  /** The federation invite. Required; empty until the operator picks one. */
  federation: string;
  registryEndpoint: RegistryEndpoint;
}

export const DEFAULT_SETTINGS: Readonly<Settings> = Object.freeze({
  federation: DEFAULT_FEDERATION,
  registryEndpoint: trust.defaultEndpoint === 'production' ? 'production' : 'test',
} as const);

/**
 * Whether the batch can start: a federation is chosen. BatchSetup shows this as
 * the enabled state of its start button, so a batch never begins against a
 * blank invite. The provisioner loads no value (docs/OPS-PLAN.md § 6), so there
 * is no amount to check.
 */
export function settingsAreReady(settings: Settings): boolean {
  return isInviteCode(settings.federation);
}

/**
 * The batch's denominator's upper bound: the P6 campaign is 50 cards (plan
 * § 6), and the loop's own counter is the only thing this bounds.
 */
export const MAX_COUNT = 50;

/** The picker's presets, their framing and their names live in `federation.ts`. */
import {isInviteCode, normalizeInvite} from './federation';

export {
  federationLabel,
  federationOptions,
  isInviteCode,
  KNOWN_FEDERATIONS,
  normalizeInvite,
} from './federation';
export type {Federation} from './federation';

/** The one AsyncStorage key. Bumping the suffix discards older shapes. */
export const SETTINGS_KEY = 'prov.settings.v1';

/**
 * Startup read. Every field is validated on the way in: storage is a place an
 * older build, a half-finished write or a person with a debugger writes. A field that fails falls
 * back to its default silently; the app never refuses to start over a setting.
 */
export function parseSettings(raw: string | null): Settings {
  if (!raw) {
    return DEFAULT_SETTINGS;
  }
  let json: unknown;
  try {
    json = JSON.parse(raw);
  } catch {
    return DEFAULT_SETTINGS;
  }
  if (!json || typeof json !== 'object') {
    return DEFAULT_SETTINGS;
  }
  const o = json as Record<string, unknown>;
  const federation =
    typeof o.federation === 'string' && isInviteCode(o.federation)
      ? (normalizeInvite(o.federation) as string)
      : DEFAULT_SETTINGS.federation;
  const registryEndpoint = REGISTRY_ENDPOINTS.includes(
    o.registryEndpoint as RegistryEndpoint,
  )
    ? (o.registryEndpoint as RegistryEndpoint)
    : DEFAULT_SETTINGS.registryEndpoint;
  // A stored `theme` from before the brand palette, or a `topupSats` from
  // before the provisioner stopped loading value, is ignored.
  return {federation, registryEndpoint};
}

/** What the rest of the app sees. */
export interface SettingsState extends Settings {
  /** True until the stored settings have been read; the app shows no form before. */
  loading: boolean;
  setFederation(invite: string): void;
  setRegistryEndpoint(endpoint: RegistryEndpoint): void;
  /** One atomic write of everything; `set*` go through it. */
  update(patch: Partial<Settings>): void;
}

const Ctx = createContext<SettingsState | null>(null);

/**
 * Reads once, writes on change. A write is debounced by nothing: each setter is
 * one small JSON object, and a lost write on a kill is the one thing an operator
 * would have to redo. A failed write is not surfaced as an error: the running
 * app already holds the new value, and storage is best-effort by contract.
 */
export function SettingsProvider({
  children,
  storage = AsyncStorage,
}: {
  children: React.ReactNode;
  /** Injectable for tests. */
  storage?: {
    getItem(key: string): Promise<string | null>;
    setItem(key: string, value: string): Promise<void>;
  };
}) {
  const [settings, setSettings] = useState<Settings>(DEFAULT_SETTINGS);
  const [loading, setLoading] = useState(true);
  /** The last value written, so an in-flight read cannot overwrite an edit. */
  const touched = useRef(false);

  useEffect(() => {
    let live = true;
    storage
      .getItem(SETTINGS_KEY)
      .then(raw => {
        if (live && !touched.current) {
          setSettings(parseSettings(raw));
        }
      })
      .catch(() => {
        /* an unreadable store keeps the defaults */
      })
      .finally(() => {
        if (live) {
          setLoading(false);
        }
      });
    return () => {
      live = false;
    };
  }, [storage]);

  const update = useCallback(
    (patch: Partial<Settings>) => {
      setSettings(current => {
        const next = {...current, ...patch};
        // Marked before the write is issued so a read still in flight cannot
        // land a stale block over this edit.
        touched.current = true;
        storage.setItem(SETTINGS_KEY, JSON.stringify(next)).catch(() => {
          /* best-effort: the value is live in memory either way */
        });
        return next;
      });
    },
    [storage],
  );

  const setFederation = useCallback(
    (federation: string) => update({federation}),
    [update],
  );
  const setRegistryEndpoint = useCallback(
    (registryEndpoint: RegistryEndpoint) => update({registryEndpoint}),
    [update],
  );

  const value = useMemo<SettingsState>(
    () => ({
      ...settings,
      loading,
      setFederation,
      setRegistryEndpoint,
      update,
    }),
    [
      settings,
      loading,
      setFederation,
      setRegistryEndpoint,
      update,
    ],
  );

  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}

export function useSettings(): SettingsState {
  const value = useContext(Ctx);
  if (!value) {
    throw new Error(
      'useSettings: no SettingsProvider above. The screens and the store ' +
        'must sit inside one; tests wrap the tree in SettingsProvider.',
    );
  }
  return value;
}
