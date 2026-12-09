# Purpie

[![Android Tests](https://github.com/serkanmulayim/purpie/actions/workflows/tests.yml/badge.svg)](https://github.com/serkanmulayim/purpie/actions/workflows/tests.yml)
[![iOS Tests](https://github.com/serkanmulayim/purpie/actions/workflows/ios.yml/badge.svg)](https://github.com/serkanmulayim/purpie/actions/workflows/ios.yml)

<img src="shared/brand/logo.png" alt="Purpie logo" width="160">

Purpie is a client app (Android, iOS, macOS) for chatting with your own agent. It speaks SSMP (the Sealwing Secure
Messaging Protocol), and the agent is any server that speaks it too:
[Sealwing](https://github.com/serkanmulayim/sealwing), or
[Hermes Agent](https://github.com/NousResearch/hermes-agent) with the
[Sealish](https://github.com/serkanmulayim/sealish) plugin. There is no Purpie server: the app talks directly to
your agent. SSMP is specified in Sealwing's documentation (`docs/protocol/`).

- Messages, chat names and files are **encrypted between the app and the agent** (AES-256-GCM), in addition to
  HTTPS pinned to the agent's own certificate. The agent decrypts them and passes them to the model provider. For
  an agent behind an HTTPS proxy such as Cloudflare Tunnel (Sealish's setup route 3), the app checks the proxy's
  certificate against public certificate authorities instead; the pairing code says which.
- **QR pairing** from `sealwing pair` or `hermes sealish pair`, with the pairing passphrase when the agent has
  one; one QR covers every profile of that agent. The encryption keys come with the pairing (Sealish: one set for
  all profiles) or are fetched from each profile when it is first opened (Sealwing: a set per profile);
  [the two kinds of server](docs/chapters/testing.md#5-automated-tests).
- **Post-quantum cryptography (PQC)** on Android 17 or newer and iOS 26 or newer: ML-KEM-1024 and ML-DSA-87 next to
  P-256 for pairing, key delivery and signatures ([Sealish
  setup](https://github.com/serkanmulayim/sealish/blob/main/docs/chapters/setup.md#post-quantum)). Older systems
  can only use elliptic-curve cryptography (ECC, P-256). Sealwing refuses such phones; Sealish refuses them unless
  its setup allows them (`hermes sealish setup --ecc-only-phones`). Settings shows which one a pairing uses. When a
  phone becomes capable, the app suggests pairing again and revokes its old entry on the agent itself.
- **Several agents** and their **profiles**, each with its own chats.
- **Chats:** Markdown, slash commands, files both ways, approval and question cards, delivery status, offline
  sending, per-reply statistics.
- **Message bar like WhatsApp**: 📎 files, 📷 photos, 😊 emojis; **voice messages** (hold the mic, slide left to cancel, up to lock; the agent transcribes them), **unread badges**, and `/model` or `/reasoning`
  pickers as cards.
- **Notifications** (Settings → Notifications):
  - **Android:** "Notify in the background" shows replies and approvals at once, and a tap opens the chat.
  - **iOS:** the same notifications arrive when iOS lets the app check (about every 15 minutes or
    more).
  - **Through ntfy** (experimental, off by default, mostly for iOS): "You have messages in Purpie" at once,
    from the [ntfy](https://ntfy.sh) server that Sealish runs on the agent's machine; a tap opens Purpie. See
    [Sealish's notifications chapter](https://github.com/serkanmulayim/sealish/blob/main/docs/chapters/notifications.md)
    for details.
- **Chats stored on the phone, still encrypted** as received: they open at once and can be read offline. The
  newest 500 messages per chat are kept (Settings → Chats on this phone); older ones load while scrolling up.
- **Files kept encrypted** too: tap a file to open it; long-press for **Save to…** (any folder, Google Drive) or
  **Share…**. Kept 1 week, 1 month or forever (Settings).
- **Device keys held by the device's key store** (Android Keystore; Secure Enclave on iOS): they sign
  every call and receive the encryption keys. Android has no ML-KEM in its key store, so that key is a software key
  saved encrypted by a Keystore key; Settings, under the agent, says where each key is. On iOS 26
  the saved encryption keys open only with a secret that the Secure Enclave computes.
- **No spell checking in the app:** its text fields ask the keyboard for no corrections and no suggestions; the
  message box only starts sentences with a capital letter. The keyboard app itself still sees what is typed.
- **App lock** (optional, Settings → App lock): fingerprint, face or the device's own screen lock when Purpie
  opens, and again after it was off the screen for a time you choose (immediately, 1, 5 or 30 minutes). While it
  is on, the list of recent apps shows no content, Android blocks screenshots, and notifications show only the
  profile's name and "New message" or "The agent is waiting for your answer" (no message text, no chat name).

## Get started

1. Install Purpie:
   - **Android** (12 or newer): open the latest
     [release](https://github.com/serkanmulayim/purpie/releases/latest) on the phone, download
     `purpie-<version>.apk` and open it. Allow installs from your browser or file app when asked. Later releases
     install over it.
   - **iOS** (17 or newer): build it with Xcode, see [iOS](#ios). There
     is no App Store or TestFlight build yet.
2. On the agent's machine, set up the agent: Sealwing (`sealwing setup`, `sealwing run`, `sealwing pair`), or
   Hermes with Sealish ([Sealish install](https://github.com/serkanmulayim/sealish#install)).
3. In Purpie: **Add an agent** → **Scan QR code**; it pairs as soon as the scan succeeds. Without a camera, paste
   the text printed under the QR in **Or enter it by hand** (with the address if needed) and tap **Pair**.

The phone must reach the agent's address (same network, Tailscale or an SSH tunnel). Emulator and phone details:
[testing](docs/chapters/testing.md).

## Android

Runs on Android 12 or newer. Building requires the Android SDK (API 37) and JDK 17.

```
cd android && ./gradlew testDebugUnitTest installDebug
```

Folders: `android/` (Android app), `ios/` (iOS app), `macos/` (builds the Mac app from `ios/`), `shared/` (logo, icon and the SSMP test vectors,
used by both).

Releases: **Actions → Android Release → Run workflow** (patch, minor or major; patch by default). It takes the next
version after the last `v*` tag (the first is `v0.0.1`), runs the unit tests, builds the APK signed with the release
key (repository secrets) and publishes it with install steps and the changes since the previous release.
An app installed with `installDebug` has another signature: uninstall it once before installing a release.

## iOS

The iOS app is in [`ios/`](ios) (iOS 17 or newer). It has the same features. Notifications come from background checks, which iOS schedules, or at once through ntfy (Settings → Notifications).
Building requires Xcode and [XcodeGen](https://github.com/yonaskolb/XcodeGen) (`brew install xcodegen`):

```
cd ios && xcodegen && open Purpie.xcodeproj
```

Put your Apple team id (Xcode → Settings → Accounts) in `ios/Config/Local.xcconfig` as
`DEVELOPMENT_TEAM = <id>`, connect the iOS device and press **Run**. Details:
[testing](docs/chapters/testing.md#6-iphone-and-ipad).

## Mac

The Mac app is the iOS app built for the Mac (Mac Catalyst), so its code is in [`ios/`](ios); [`macos/`](macos) holds
the build script. Its window shows the agent (a menu), its profiles (one row each, in a section that folds) and the chat list on the left, and the open
chat on the right. It pairs with the pasted pairing text (no QR scanning) and has no camera button. Return sends a message
(Shift+Return starts a new line); one click on the mic starts a voice message, 🗑 deletes it and ↑ sends it. It needs the same
Apple team id in `ios/Config/Local.xcconfig` as above:

```
macos/scripts/build.sh --install     # builds macos/build/Purpie.app and copies it to /Applications
```

## License

MIT. See [LICENSE](LICENSE).
