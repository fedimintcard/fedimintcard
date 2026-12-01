# android-relay

The Android POS uses the phone’s NFC reader during an authorized foreground operation.

## Install Fedimint Card POS

For a fresh installation or an update signed with the same certificate, download [Android POS 1.1.0 (8)](https://github.com/fedimintcard/fedimintcard/releases/download/till-v0.1.0/FedimintCard-POS-1.1.0-8.apk). For a Play installation, keep the app and its data and update through Play when a compatible build is available. After installing, open **Settings → Pair with till** and scan the POS pairing QR from Till admin. [APK checksum](https://github.com/fedimintcard/fedimintcard/releases/download/till-v0.1.0/FedimintCard-POS-1.1.0-8.apk.sha256) · [Till installation](../README.md#install-the-till-and-pos)

## Build

JDK 17, Android SDK with platform 36, and the Rust that builds the phone's offline core
(`host/pos-core`, docs/POS-OFFLINE.md § Android): rustup (the toolchain `host/rust-toolchain.toml`
pins), its Android targets, cargo-ndk 4.1.2 and an NDK r27 or newer.

```sh
rustup target add --toolchain 1.91.1 aarch64-linux-android x86_64-linux-android
cargo install cargo-ndk --locked --version 4.1.2
export ANDROID_NDK_HOME=$HOME/Library/Android/sdk/ndk/<r27 or newer>
cd android-relay
echo "sdk.dir=$HOME/Library/Android/sdk" > local.properties
./gradlew test assembleDebug
```

Every build runs `host/scripts/pos-core-mobile.sh bindings kotlin` first (Rust only: the unit tests
need no NDK), and packaging runs `pos-core-mobile.sh android` for arm64-v8a and x86_64; Gradle
skips both while nothing the core is built from has changed.
Both write under `host/target/pos-core-mobile/` and are never committed: the bindings and the
libraries must come from one tree. The first build compiles the core (a few minutes).

APK: `android-relay/app/build/outputs/apk/debug/app-debug.apk` (arm64-v8a and x86_64 only; check
the 16 KB alignment with `zipalign -c -P 16 -v 4 <apk>` from build-tools 35 or newer).

## Pair and take a payment

In Settings, select **Pair with till** and scan the pairing QR from Till admin. Charges, balance reads and top-ups each use a link to the paired till. A card operation ends when it completes, the card leaves, the operation is cancelled, or POS leaves the foreground. Pair again from Settings to switch tills.

Once paired and equipped with a current offline kit, the phone can take a compatible 4.x card payment when the till cannot be reached ("Paid offline") and
syncs it when the till answers again; Settings shows the offline kit, what waits on the phone and
any charge the till refused (docs/POS-OFFLINE.md § Android).

Keep the app in the foreground while a card is being charged. The power button, Recents and
pulling down notifications drop the NFC reader mode and with it the card. The till copes: the
charge ends as `no_card` (nothing moved) or `undecided`/outcome unknown, in which case the app
keeps the sale's `client_ref`, polls `/v1/sales` and shows the receipt as soon as the sale
appears. "Try again" re-sends the same `client_ref`, so the card is never charged twice.
