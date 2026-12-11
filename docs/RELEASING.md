# Releasing the POS and Setup apps

Store builds of Fedimint Card POS and Fedimint Card Setup are made by hand on the Mac that holds the
signing keys, from `main` at the commit being released. The POS scripts build the offline core
(`host/pos-core`) from that checkout into their app. The artifacts land in `dist/`, which git
ignores. Tags and store submissions are made by hand.

## Before any build

Release builds run in a worktree of their own at the release commit, never in a checkout used for
anything else: the POS scripts run cargo in the checkout's `host/target` (or in `CARGO_TARGET_DIR`
when it is set), and every script builds whatever the tree holds.

```sh
git fetch origin
git worktree add --detach ../fedimintcard-release origin/main
cd ../fedimintcard-release
git status --short     # prints nothing
git log -1 --oneline   # the commit to tag
```

For a later release, fetch again and run `git switch --detach origin/main` in that worktree. A new
worktree has none of the gitignored files another checkout holds, such as `local.properties` in the
two Android projects: copy them in, or set `ANDROID_HOME`.

Only the Setup iOS script refuses a tree with changes or untracked files itself. The POS scripts
and the Android script do not check, so `git status --short` must print nothing before them.

## Versions

For store builds, bump the versions on `main` before building. The bump is the last change merged before the builds,
and nothing merges between it and them, so every build comes from the bump's commit.

- POS, iOS: `MARKETING_VERSION` and `CURRENT_PROJECT_VERSION` in `ios-pos/project.yml`, then
  `xcodegen generate` in `ios-pos/` and commit the regenerated
  `FedimintCardPOS.xcodeproj/project.pbxproj`. The release script stops when the two disagree.
- POS, Android: `versionName` and `versionCode` in `android-relay/app/build.gradle.kts`.
- Setup, both platforms: `version` and `provisionerBuild` in `apps/provisioner/package.json`, then
  write them into the Android and Xcode projects and check them:

  ```sh
  cd apps/provisioner && node scripts/sync-version.cjs && node scripts/sync-version.cjs --check
  ```

Each store refuses a build number it already has, so each new number must be above the newest one
the store holds: look in TestFlight (App Store Connect) and in Play Console's App bundle explorer
before the bump merges.

The bump also sets the floors in `scripts/test-release-scripts.sh` (`floor_setup`, `floor_pos_ios`
and `floor_pos_android`) to those newest builds, in the same change as the numbers. `floor_setup` is
the higher of the two stores' newest Setup builds, because one build number goes to both. The
suite's last case checks each build against its floor (Tests): a floor left behind lets it pass a
build number the store already holds, and a floor raised without the numbers fails it, because the
floor then equals the build the checkout names.

## iOS: POS app, TestFlight

```sh
ios-pos/scripts/release-ios.sh
```

| Environment | What it holds |
|---|---|
| `ASC_KEY_PATH` | the App Store Connect API key file (`.p8`) |
| `ASC_KEY_ID` | that key's ID |
| `ASC_ISSUER_ID` | the issuer ID of the key's team |

One run archives and uploads: running the script is the TestFlight upload, and it has no
archive-only mode. It refuses to start without the three `ASC_` variables or the key file. It builds
the core from the checkout on every run, because a core an earlier build left in `ios-pos/Packages`
is gitignored and can come from another commit. It archives with automatic signing, then exports
with `ios-pos/ExportOptions.plist` and uploads the build to App Store Connect itself. The API key
authenticates both steps: with it, automatic signing fetches the archive's development profile, so
no Apple ID has to be signed in to Xcode. The archive is signed with the team's Apple Development
certificate from the login keychain. Store exports use the matching Apple Distribution identity and the app-specific profile named in each export plist. The script needs Xcode and the Rust targets
`aarch64-apple-ios`, `aarch64-apple-ios-sim` and `x86_64-apple-ios`.

Artifacts:

- `dist/ios/FedimintCardPOS-<version>-<build>.xcarchive`, the archive; its path is the script's last
  line. After the upload its `Info.plist` records the build (`uploadedBuildNumber`).

The upload leaves no export folder. xcodebuild gets `dist/ios/export-<version>-<build>` as its
export path and writes nothing there when the export's destination is `upload`: the 1.0.0 uploads,
made with Xcode 26.6, created no folder. The export's logs are in a `.xcdistributionlogs` folder in
the temporary directory, and xcodebuild prints its path when the export starts.

## iOS: Setup app, TestFlight

Two runs, with the same three `ASC_` variables as the POS script. The first archives and checks the
archive, and never uploads:

```sh
apps/provisioner/scripts/release-ios.sh build
```

It refuses to start without the `ASC_` variables or the key file. Then it stops at the first of
these that fails, before anything slow runs:

1. `git status` shows nothing, untracked files included. It prints the commit.
2. `SKIP_BUNDLING` is unset; with it set, the archive would carry no JS bundle.
3. `dist/ios/FedimintProvisioner-<version>-<build>.xcarchive` and its `.commit` do not exist yet,
   with the version and build from `apps/provisioner/package.json`, so a rebuild never replaces an
   archive that records an upload.
4. Node is 22 or newer.
5. The release gates the Android build runs pass: `node scripts/sync-version.cjs --check` and
   `node scripts/configure-service.cjs --check --production`.
6. `tools/cardkit/gp/load-file.ts` names the load file's sha256.

Then it removes the installed copy of cardkit, runs `yarn install --frozen-lockfile --check-files`
(yarn copies `tools/cardkit` at install time, and a stale copy ships the old applet) and checks the
new copy matches `tools/cardkit` file for file. It runs `yarn test` and `pod install`, then stops if
`git status` shows any change (a file the preparation rewrote belongs in a commit on `main` first)
or HEAD is no longer the commit it printed. It archives the workspace with automatic signing and
checks the archive: the bundle id is `org.fedimintcard.provisioner`, the version and build are
`package.json`'s, and the app's `main.jsbundle` holds every registry origin the configuration gate
printed and the load file hash. The archive holds whatever the tree held while xcodebuild ran, so
it checks `git status` and HEAD once more when xcodebuild returns: a change still in the worktree
then, or a new commit, stops it with no `.commit` written. A change made and undone while the
archive ran goes unseen, so leave the worktree alone until the build ends. Then it writes the
commit to the `.commit` file and prints a summary: bundle id, version and build, commit and team.
Its last line is the archive's path.

Read the summary. The upload is the release itself, so it waits for the decision to release; then
upload that archive in a second run:

```sh
apps/provisioner/scripts/release-ios.sh upload dist/ios/FedimintProvisioner-<version>-<build>.xcarchive
```

It refuses an archive without the `.commit` a build writes, an archive of another app, and an
archive that records an upload of its build. It prints the bundle id, version, build and commit it
will upload, then exports with `apps/provisioner/ios/ExportOptions.plist` and uploads the build to
App Store Connect. Its last line is the path of the archive it uploaded. The script needs Xcode,
CocoaPods, yarn and Node 22 or newer.

Artifacts:

- `dist/ios/FedimintProvisioner-<version>-<build>.xcarchive`, the archive; its path is the last line
  of `build`, and of `upload` once the upload is done. After the upload its `Info.plist` records the
  build (`uploadedBuildNumber`); that record is what a second `upload` refuses.
- `dist/ios/FedimintProvisioner-<version>-<build>.commit`, the commit it was built from.

As with the POS app, the upload leaves no export folder. xcodebuild gets
`dist/ios/export-FedimintProvisioner-<version>-<build>` as its export path and writes nothing there.

App Store Connect processes an upload before TestFlight offers it. Each app's `Info.plist` answers
export compliance. What to Test and the external testing groups are set in App Store Connect; the
first build of a version added to an external group goes to Beta App Review.

## Android POS on GitHub

The [till 0.1.0 release](https://github.com/fedimintcard/fedimintcard/releases/tag/till-v0.1.0) distributes a signed release APK for `org.fedimintcard.pos`, version **1.1.0 (8)**. Its POS code and native offline core match the release source at `931ce6693767f95fc9a494b34f5c3b79a51eff52`. The distribution build set Android `versionCode` to 8 at build time. The Gradle file in that tag defaults to 5.

For a subsequent Android POS release, use a version code greater than both the latest GitHub APK and the highest code already uploaded to Play Console. Record the application ID, version name, version code, source revision and APK checksum with the release. Check the manifest version and signer on the signed file before publishing. Google Play signs the APKs it distributes, so Play installations update through Play. A GitHub APK can update an existing installation signed with the same certificate.

To verify the GitHub download, put the [APK](https://github.com/fedimintcard/fedimintcard/releases/download/till-v0.1.0/FedimintCard-POS-1.1.0-8.apk) and its [checksum file](https://github.com/fedimintcard/fedimintcard/releases/download/till-v0.1.0/FedimintCard-POS-1.1.0-8.apk.sha256) in the same directory. With Android SDK Build Tools on your path, run the following checks.

```sh
shasum -a 256 -c FedimintCard-POS-1.1.0-8.apk.sha256
apksigner verify --verbose --print-certs FedimintCard-POS-1.1.0-8.apk
```

The SHA-256 fingerprint of the APK signing certificate for this release is `7a34e2be4d9117e4b5fa6a7516385a87f6a4679f58f730654bed75bdf958b702`.

## Android: POS app, Play

```sh
scripts/release-android.sh pos
```

| Environment | What it holds |
|---|---|
| `ANDROID_NDK_HOME` | the NDK the core builds with; unset, the newest under `~/Library/Android/sdk/ndk` |
| `FEDIMINTCARD_ANDROID_UPLOAD_KEYSTORE` | the upload keystore; the script has a default |
| `FEDIMINTCARD_ANDROID_UPLOAD_KEY_ALIAS` | the upload key's alias; the script has a default |

The upload key's password lives in the macOS Keychain, service `fedimintcard-android-upload`. The
script reads it into Gradle's environment and never prints it. With no NDK the script stops before
it reads the Keychain or starts Gradle. It needs JDK 17, the Android SDK, `cargo-ndk` and the Rust
targets `aarch64-linux-android` and `x86_64-linux-android`. With no argument it also builds the
Setup app's bundle.

The artifact is `dist/android/pos-<versionName>-<versionCode>.aab`; its path is the script's last
line. The script checks the bundle holds `libfedimint_card_pos_core.so` under `base/lib/arm64-v8a`
and `base/lib/x86_64`, and stops before copying a bundle without them.

Upload the bundle by hand in Play Console, to the track the release is for, with its release notes.
Play re-signs it with the app-signing key, and its review follows.

## Android: Setup app, Play

The Android script neither checks the tree nor refreshes the app's copy of cardkit, so prepare the
app first:

```sh
cd apps/provisioner
rm -rf node_modules/@fedimintcard/cardkit && yarn install --frozen-lockfile --check-files && yarn test
(cd android && ./gradlew -q generateCodegenArtifactsFromSchema && rm -rf app/.cxx)
cd ../..
scripts/release-android.sh provisioner
```

The `yarn` line installs a fresh copy of cardkit and runs the unit tests, which fail while the copy
differs from `tools/cardkit`. The `gradlew` line, needed after any `yarn install`, regenerates the
codegen sources and drops the native build cache. The script signs with the same upload key as the
POS bundle, from the same Keychain item. Gradle refuses the release build when the upload key's
variables are missing, when `sync-version.cjs --check` fails, or when
`configure-service.cjs --check --production` fails.

The artifact is `dist/android/provisioner-<versionName>-<versionCode>.aab`; its path is the
script's last line. Upload it by hand in Play Console, as for the POS app.

## Order of a release

1. Merge what the release carries, then the version bump last.
2. Merge nothing between the bump and the builds.
3. Build from the bump's commit, in a worktree of its own (Before any build): the POS iOS script,
   which uploads; the Setup iOS `build`, its summary read, then `upload`; the two Android bundles.
4. Upload the Android bundles by hand, and tag the commit by hand.

Where the bump changes an app's version, the first iOS build of that version goes to Beta App Review
(above) before external testers get it.

## Tests

`scripts/test-release-scripts.sh` runs the three scripts (`scripts/release-android.sh`,
`ios-pos/scripts/release-ios.sh` and `apps/provisioner/scripts/release-ios.sh`) against stand-ins
for Gradle, xcodebuild, the core build, the Keychain, node, yarn and CocoaPods, so it builds, signs
and uploads nothing. The Setup cases run in a scratch git checkout. The suite's last case runs no
script: it reads this checkout's own version files, and checks that they agree with each other and
that each build is above its floor (Versions). CI runs the suite on macOS, where the scripts get
`/bin/bash` 3.2 and the BSD tools as on the release Mac, and on Linux after `shellcheck`.

## Till image and distribution

The Card 4.0 till requires a Card 4.0 registry and accepts Card 4.0 and compatible later 4.x cards only. Merchants with 3.0 cards or a 3.0 registry should continue using their 3.0 till.

The **Release till image** workflow also accepts a manual dispatch on `main`. Supply the full SHA at the head of `main` after review to publish the tested index as `ghcr.io/fedimintcard/till:sha-FULL_COMMIT_SHA`. The Git tag remains the owner’s release step.

The till owner pushes the release tag `till-vX.Y.Z` at the reviewed source commit. The till image workflow builds native amd64 and arm64 images, runs the same offline startup and storage test against both, and publishes their index at `ghcr.io/fedimintcard/till:X.Y.Z`. Record the index digest from the release job summary. Confirm the package visibility permits anonymous pulls on both architectures before distributing packages. Update the Compose default to the version being released.

Prepare the official Umbrel App Store PR from the package templates under `packaging/umbrel/fedimintcard-till/`. After the owner authorizes the submission and GitHub assigns the PR number, render the verified release files into a clean output directory, then copy the generated app directory into the store checkout:

```sh
python3 packaging/umbrel/prepare.py X.Y.Z /path/to/empty-output --digest sha256:RELEASE_INDEX_DIGEST \
  --submission-url https://github.com/getumbrel/umbrel-apps/pull/PR_NUMBER
```

When distributing an already published commit image ahead of an owner tag, supply `--revision FULL_COMMIT_SHA` to the same command. Keep the package version in X.Y.Z form and use the digest of `ghcr.io/fedimintcard/till:sha-FULL_COMMIT_SHA`.

Run the official package linter there with `npm run lint:apps -- fedimintcard-till --check-images`. Install the package on a disposable umbrelOS, launch the web page over HTTPS, sign in with Umbrel's displayed app password and test first setup, phone connectivity, restart and data persistence. The app proxy protects the admin listener. Umbrel supplies its LAN device domain to the till, and the POS pairing code uses that domain and the separately published TCP port 9877. Test the QR with a LAN phone. A remote deployment can set TILL_POS_PUBLIC_URL to the phone-facing HTTPS proxy origin. The host-facing admin port and POS port must both pass the official store's conflict checks. Attach screenshots to the submission. Official acceptance follows maintainer review.

The StartOS package has an independent package revision. Follow its UPDATING.md to pin the same release index and test both architectures. Approve publication and production rollout separately.
