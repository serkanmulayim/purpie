# Purpie

[![Android Tests](https://github.com/serkanmulayim/purpie/actions/workflows/tests.yml/badge.svg)](https://github.com/serkanmulayim/purpie/actions/workflows/tests.yml)
[![iOS Tests](https://github.com/serkanmulayim/purpie/actions/workflows/ios.yml/badge.svg)](https://github.com/serkanmulayim/purpie/actions/workflows/ios.yml)

<img src="shared/brand/logo.png" alt="Purpie logo" width="160">

Android, iPhone and iPad app for chatting with your own [Hermes Agent](https://github.com/NousResearch/hermes-agent) through the
[Izmir](https://github.com/serkanmulayim/izmir) plugin. There is no Purpie server: the app talks directly to your
Hermes.

- Messages, chat names and files are **encrypted between the app and Izmir** (AES-256-GCM), in addition to HTTPS
  pinned to Izmir's own certificate. Izmir decrypts them and passes them to Hermes and to the model provider. For a
  Hermes behind an HTTPS proxy such as Cloudflare Tunnel (Izmir's setup route 3), the app checks the proxy's
  certificate against public certificate authorities instead; the pairing code says which.
- **QR pairing** from `hermes izmir pair`, with the pairing passphrase when the Hermes has one; one QR covers every
  profile of that Hermes.
- **Post-quantum cryptography (PQC)** on Android 17 or newer and iOS 26 or newer: ML-KEM-1024 and ML-DSA-87 next
  to P-256 for pairing, key delivery and signatures
  ([Izmir setup](https://github.com/serkanmulayim/izmir/blob/main/docs/chapters/setup.md#post-quantum)). Older
  systems can only use elliptic-curve cryptography (ECC, P-256). Izmir refuses such phones unless its setup
  allows them (`hermes izmir setup --ecc-only-phones`); Settings shows which one a pairing uses. When a phone
  becomes capable, the app suggests pairing again and revokes its old entry on Izmir itself.
- **Several Hermes deployments** and their **profiles**, each with its own chats.
- **Chats:** Markdown, slash commands, files both ways, approval and question cards, delivery status, offline
  sending, per-reply statistics.
- **Message bar like WhatsApp**: 📎 files, 📷 photos, 😊 emojis; **voice messages** (hold the mic, slide left to cancel, up to lock; Hermes transcribes them), **unread badges**, and `/model` or `/reasoning`
  pickers as cards.
- **Notifications** (Settings → Notifications):
  - **Android:** "Notify in the background" shows replies and approvals at once, and a tap opens the chat.
  - **iPhone and iPad:** the same notifications arrive when iOS lets the app check (about every 15 minutes or
    more).
  - **Through ntfy** (experimental, off by default, mostly for iPhones): "You have messages in Purpie" at once,
    from the [ntfy](https://ntfy.sh) server that Izmir runs on the Hermes machine; a tap opens Purpie. See
    [Izmir's notifications chapter](https://github.com/serkanmulayim/izmir/blob/main/docs/chapters/notifications.md)
    for details.
- **Chats stored on the phone, still encrypted** as received: they open at once and can be read offline. The
  newest 500 messages per chat are kept (Settings → Chats on this phone); older ones load while scrolling up.
- **Files kept encrypted** too: tap a file to open it; long-press for **Save to…** (any folder, Google Drive) or
  **Share…**. Kept 1 week, 1 month or forever (Settings).
- **Device keys held by the device's key store** (Android Keystore; Secure Enclave on iPhone and iPad): they sign
  every call and receive the encryption keys. Android has no ML-KEM in its key store, so that key is a software key
  saved encrypted by a Keystore key; Settings, under the Hermes, says where each key is. On iPhone and iPad (iOS 26)
  the saved encryption keys open only with a secret that the Secure Enclave computes.
- **App lock** (optional, Settings → App lock): fingerprint, face or the device's own screen lock when Purpie
  opens, and again after it was off the screen for a time you choose (immediately, 1, 5 or 30 minutes). While it
  is on, the list of recent apps shows no content, Android blocks screenshots, and notifications show only the
  profile's name and "New message" or "Hermes is waiting for your answer" (no message text, no chat name).

**Status:** early development.

## Get started

1. Install Purpie:
   - **Android** (12 or newer): open the latest
     [release](https://github.com/serkanmulayim/purpie/releases/latest) on the phone, download
     `purpie-<version>.apk` and open it. Allow installs from your browser or file app when asked. Later releases
     install over it.
   - **iPhone and iPad** (iOS 17 or newer): build it with Xcode, see [iPhone and iPad](#iphone-and-ipad). There
     is no App Store or TestFlight build yet.
2. On the Hermes machine, set up Izmir: [Izmir install](https://github.com/serkanmulayim/izmir#install).
3. In Purpie: **Add a Hermes** → **Scan QR code**; it pairs as soon as the scan succeeds. Without a camera, paste
   the text printed under the QR in **Or enter it by hand** (with the address if needed) and tap **Pair**.

The phone must reach Izmir's address (same network, Tailscale or an SSH tunnel). Emulator and phone details:
[testing](docs/chapters/testing.md).

## Android

Runs on Android 12 or newer. Building requires the Android SDK (API 37) and JDK 17.

```
cd android && ./gradlew testDebugUnitTest installDebug
```

Folders: `android/` (Android app), `ios/` (iPhone and iPad app), `macos/` (builds the Mac app from `ios/`), `shared/` (logo, icon and Izmir's test vectors,
used by both).

Releases: **Actions → Android Release → Run workflow** (patch, minor or major; patch by default). It takes the next
version after the last `v*` tag (the first is `v0.0.1`), runs the unit tests, builds the APK signed with the release
key (repository secrets) and publishes it with install steps and the changes since the previous release.
An app installed with `installDebug` has another signature: uninstall it once before installing a release.

## iPhone and iPad

The iOS app is in [`ios/`](ios) (iOS 17 or newer). It has the same features. Notifications come from background checks, which iOS schedules, or at once through ntfy (Settings → Notifications).
Building requires Xcode and [XcodeGen](https://github.com/yonaskolb/XcodeGen) (`brew install xcodegen`):

```
cd ios && xcodegen && open Purpie.xcodeproj
```

Put your Apple team id (Xcode → Settings → Accounts) in `ios/Config/Local.xcconfig` as
`DEVELOPMENT_TEAM = <id>`, connect the iPhone or iPad and press **Run**. Details:
[testing](docs/chapters/testing.md#6-iphone-and-ipad).

## Mac

The Mac app is the iOS app built for the Mac (Mac Catalyst), so its code is in [`ios/`](ios); [`macos/`](macos) holds
the build script. Its window shows the Hermes (a menu), its profiles (one row each, in a section that folds) and the chat list on the left, and the open
chat on the right. It pairs with the pasted pairing text (no QR scanning) and has no camera button. Return sends a message
(Shift+Return starts a new line); one click on the mic starts a voice message, 🗑 deletes it and ↑ sends it. It needs the same
Apple team id in `ios/Config/Local.xcconfig` as above:

```
macos/scripts/build.sh --install     # builds macos/build/Purpie.app and copies it to /Applications
```

## License

MIT. See [LICENSE](LICENSE).
