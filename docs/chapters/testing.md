[← Docs index](../index.md)

# Testing

- [1. Emulator](#1-emulator)
- [2. Phone](#2-phone)
- [3. What to try](#3-what-to-try)
- [4. Troubleshooting](#4-troubleshooting)
- [5. Automated tests](#5-automated-tests)
- [6. iPhone and iPad](#6-iphone-and-ipad)
- [7. Post-quantum pairing](#7-post-quantum-pairing)

Purpie pairs with an agent: a server that speaks SSMP (the Sealwing Secure Messaging Protocol). It must be set up
first: Hermes with the Sealish plugin
([Sealish setup](https://github.com/serkanmulayim/sealish/blob/main/docs/chapters/setup.md)), or Sealwing
(`sealwing setup`, `sealwing run`, `sealwing pair`). The steps below use Hermes with Sealish; with Sealwing, use its
address and the text from `sealwing pair`.

## 1. Emulator

The emulator can't scan the terminal: in **Or enter it by hand**, paste the pairing text from `hermes sealish pair`
(and the address below it), e.g. with
`adb shell input text '<text>'`.

| Hermes runs | Do | Address, Port in Purpie |
|---|---|---|
| on this computer | `adb reverse tcp:8790 tcp:8790` (after each emulator start) | `localhost`, `8790` |
| on another machine | `ssh -N -L 8791:127.0.0.1:8790 <hermes-machine>`, then `adb reverse tcp:8791 tcp:8791` | `localhost`, `8791` |

## 2. Phone

The phone needs Android 12 or newer. Install with `cd android && ./gradlew installDebug` (USB or wireless debugging), or copy
`android/app/build/outputs/apk/debug/app-debug.apk` to the phone. Some phones (e.g. Samsung Auto Blocker) block installs
from outside an app store until that protection is turned off. The phone reaches Sealish by one of the
[routes](https://github.com/serkanmulayim/sealish/blob/main/docs/chapters/setup.md#2-routes).

## 3. What to try

- Pair by QR; Home shows the profiles.
- Post-quantum pairing, on each kind of device: [section 7](#7-post-quantum-pairing).
- Send text and a `/command`: Sending → Sent → Delivered, then the typing line.
- **ⓘ** under a reply for its statistics; attach a file with 📎 or take a photo with 📷 (left of the message box); 😊 opens emojis (Back closes them); tap a file to open it; long-press it for **Save to…** and **Share…**.
- Long-press a chat to rename or delete it. Long-press a profile to rename it or remove it from the app: both are
  saved on the Hermes machine, so every paired device follows (the last profile cannot be removed).
- Voice messages (when Hermes has them on: `hermes sealish voice on`, with a speech-to-text model): hold the mic (right) to record and release to send; slide left to cancel, or slide up to lock and then 🗑 or send. Hermes answers in text. Without them the mic is grayed out. Tap a voice message to play it. In the emulator, start it with `-allow-host-audio` to use the computer's microphone.
- Restart Hermes (`hermes gateway restart`): outside a chat a banner says it is restarting, then back online (it closes itself after 4 s, or with ×); inside a chat a thin line says the same, "Back online" for 5 s, and "wasn't answered" when your last message was cut off. No message lands in the chats.
- `/model`, `/reasoning` and `/reload-mcp` arrive as cards: tap a model or a setting.
- Unread badges: with Hermes's reply arriving while you are on the chat list (e.g. `hermes send --to sealish "hi"` with the [home chat](https://github.com/serkanmulayim/sealish/blob/main/docs/chapters/setup.md#4-home-chat) on), the chat and its profile show a count; opening the chat clears it.
- Close Purpie, stop Hermes, open Purpie: the chats still open (stored on the phone).
- In a long chat, scroll up: older messages load from Hermes.
- Settings → Chats on this phone: change the messages kept per chat, or clear them (they load again).
- Stop Hermes, send (stays Sending), start Hermes: it is delivered by itself.
- Turn on background notifications, leave the app before a reply: it arrives as a notification that opens the chat.
- Notifications through ntfy ([configure Hermes and the ntfy server](https://github.com/serkanmulayim/sealish/blob/main/docs/chapters/notifications.md)):
  Settings → Notify through ntfy (experimental) shows the server and this phone's topic. Android: **Open in ntfy**
  subscribes; iPhone: copy both into the ntfy app ("Use another server"). **Send a test notification** shows
  "You have messages in Purpie"; a tap on it opens Purpie. Turning the switch off and on gives a new topic.

## 4. Troubleshooting

| Symptom | Fix |
|---|---|
| "Can't reach …" in the emulator | `adb reverse` was lost after an emulator restart |
| "Unknown or expired code" | Codes last 5 minutes and work once: run `hermes sealish pair` again |
| "Could not read the pairing request" | The QR is from another Hermes or an old run: show a new one |
| "Wrong passphrase, or an old code" | Type the pairing passphrase again (section 3), or show a new QR: wrong tries use up the code |
| "This is not the Sealish you paired with" | The certificate at that address differs from the QR's: check the address, or pair again |
| "Pair again" on Home | The device was revoked |
| "This pairing code needs a newer app; update Purpie" | This Purpie build is older than post-quantum pairing: update it |
| "This Hermes accepts only phones with post-quantum cryptography (PQC)" | This Hermes refuses phones below Android 17 or iOS 26 (and older app versions): its setup setting [ECC-only phones](https://github.com/serkanmulayim/sealish/blob/main/docs/chapters/setup.md#ecc-only-phones) is "no" |
| "This Sealish's post-quantum keys do not match the pairing code" | Something else answers at that address: check the address and show a new QR. Nothing was sent |
| "This phone supports post-quantum pairing, but the pairing code it used had no post-quantum part" | The code lost its end on the way (e.g. cut off when pasted): show a new QR |
| "The answer was not signed by your Sealish" | Something else answers at that address, or the Sealish was reset: check the address, or pair again. A pairing made before request MACs gets it too: pair again |
| "The answer did not carry your agent's MAC" | The answer is signed but has no MAC under this pairing's request key: check the address, or pair again |
| "🔒 This message could not be decrypted" | Changed on the way, or an unknown key: pair again if it repeats |
| Grey dot | Hermes not reachable; the reason is shown on Home |

## 5. Automated tests

| Tests | Command | Needs |
|---|---|---|
| Unit tests | `cd android && ./gradlew testDebugUnitTest` | nothing else |
| The whole app against a real Sealish | `android/scripts/e2e.sh` | a running emulator |
| The app against a real Sealwing | `shared/scripts/sealwing_e2e.sh android` (or `ios`, `mac`) | a Sealwing checkout next to this repo (`../sealwing`, or `SEALWING_DIR`), Rust |

The unit tests run on GitHub for every push (the badge in the README); the end-to-end tests run on this computer only
(there is no GitHub workflow for them).

Gradle itself is checked against `distributionSha256Sum` in `android/gradle/wrapper/gradle-wrapper.properties`;
a download that differs stops the build. After a Gradle upgrade, put the new distribution's SHA-256 there.

`e2e.sh` works like the [iOS one](#6-iphone-and-ipad): it starts Sealish's echo gateway on port 8797, makes the pairing
codes and runs the UI tests (`android/app/src/androidTest`) on the running emulator (`ONLY=<test>` runs one test;
`TIMEOUT_SCALE=3 RETRIES=1` for slow machines). The tests are the same flows as the iOS table in section 6. Each test
runs in its own process on an app without data. The build removes Purpie (debug) from the emulator afterwards. A
failed test leaves a screenshot in `android/app/build/outputs/connected_android_test_additional_output`.

**The two kinds of server.** A server has one set of key-encryption keys (KEKs: they lock the key of each message) for all its profiles, or one set per
profile (keys per profile). The app learns the kind from the pairing answer only: with keys inside it is one key
set (Sealish), with the device id only it is keys per profile (Sealwing). It saves the kind with the pairing; a
pairing saved before this existed is one key set.

| | One key set | Keys per profile |
|---|---|---|
| Keys arrive | In the pairing answer, later from `GET /v1/keys` | From `GET /v1/p/{profile}/keys`, before the first message of that profile is opened or sealed |
| Fetched again | On an unknown key id, a `keys` event, a `kek` in `sync` that is not the current one, 409 `old_key` | The same, for that profile only |
| Kept | One set for the server | One set per profile; one profile's keys are never used for another |

`sealwing_e2e.sh` builds Sealwing, starts it on port 8798 in a new home with the profiles `home` and `work` and an
echo model (`shared/scripts/echo_model.py`), and runs one UI test (`SealwingFlowTest`, `SealwingFlowTests`): pairing,
both profiles listed, a message sent and answered in each, then a key rotation in `home` and a profile added on the
server while the app is open, and a message in every profile again. The unit tests cover both kinds with stand-in
servers and check their request logs (`KeysPerProfileApiTest.kt`, `KeysPerProfileApiTests.swift`): no `GET /v1/keys`
to a server with keys per profile, no `GET /v1/p/{profile}/keys` to a server with one key set.

What stands in for what cannot run in a test: the QR scanner gets its code, the app lock's unlock gets its result
without the system dialog, and the app can act as an older Android
version (`TestHooks.kt`, debug builds only); the file picker and the viewer app are replaced by the test. "A restart
of the app" starts the app's screen and logic again in the same process. The camera, microphone and key hardware are
checked on a real phone.

The unit tests cover the crypto against Sealish's shared test vectors (`shared/test-vectors/ssmp-vectors.json`) in both
[pairing modes](#7-post-quantum-pairing), signed requests and responses with their request MAC, the passphrase token of one request, certificate pinning, the certificate check of the HTTPS proxy route, addresses, sync
and statistics. No automated test pairs through a real HTTPS proxy: that needs a public host name (e.g. a
Cloudflare Tunnel) and is checked by hand. The vectors also list what must be refused (changed, cut or mixed-up blobs, envelopes, files and pairing
texts); Sealish and both apps run that same list. Key delivery, key rotation, pairing again and saving the keys are
tested per app in both pairing modes (`KeyringTest.kt`, `KeyringTests.swift`). The API tests of both apps check that
what a person wrote leaves the app sealed (message text, file content, file name, caption and key, chat title) and
opens only as the message or title it belongs to; ids, a profile's name and the value of a tapped card button are plain
by design.

The tests of the notifications through ntfy (experimental) have their own folders:
`android/app/src/test/java/app/purpie/notifications/` and `ios/PurpieKit/Tests/PurpieKitTests/Notifications/`. They
check that only an https address and a topic of Sealish's form are used, that only the exact link `purpie://open` is
the tap link, and the switch (on, off, test, every refusal) against a fake Sealish that checks signatures. End to end
(`ntfySettings`, `ntfyTapLinkOpensTheApp` and the iOS tests of the same names), the echo gateway has the
notifications on without an ntfy program, so nothing is posted anywhere. Sealish's own notification tests start a real
ntfy server.

After a protocol change in Sealish, copy
its `tests/vectors.json` over that file and over the iOS copy
(`ios/PurpieKit/Tests/PurpieKitTests/Resources/ssmp-vectors.json`, which GitHub checks is identical) first. Sealish's own tests: [Sealish testing](https://github.com/serkanmulayim/sealish/blob/main/docs/chapters/testing.md).

## 6. iPhone and iPad

Generate the Xcode project once (and after changing `ios/project.yml`): `cd ios && xcodegen`.

The packages the app uses are fixed to commits in `ios/Package.resolved`; `xcodegen` copies that file into the
generated project, and the GitHub check refuses any other commit. After changing a package version in
`ios/project.yml`: let Xcode resolve the packages, then copy
`ios/Purpie.xcodeproj/project.xcworkspace/xcshareddata/swiftpm/Package.resolved` over `ios/Package.resolved`.

| Where | Do | Address, Port in Purpie |
|---|---|---|
| Simulator | Run the `Purpie` scheme on an iPhone or iPad simulator; paste the pairing text (no camera) | `127.0.0.1`, `8790` for Hermes on this computer |
| iPhone or iPad | Put `DEVELOPMENT_TEAM = <your team id>` in `ios/Config/Local.xcconfig` (git-ignored), run `xcodegen`, connect the device, press **Run**, then on the device turn on **Settings → Privacy & Security → Developer Mode** | the Hermes machine's address |

With a free Apple account, the app on the device stops opening after 7 days: press **Run** again.

The Mac app is the same code built with Mac Catalyst: `macos/scripts/build.sh` builds `macos/build/Purpie.app`
(`--install` copies it to `/Applications`). Pairing there is by pasted text. Its tests: `MAC=1 ios/scripts/e2e.sh`
(`PurpieUITests/MacFlowTests.swift`, against the echo gateway like the tests below). They use this Mac's keyboard and
pointer while they run, about a minute, and macOS asks for your password or Touch ID before a run (Automation Mode). The tested build has the id `app.purpie.test` and its own settings, files and
keys, so an installed Purpie keeps its pairing and chats.

| Mac test | Checks |
|---|---|
| Pairing is by pasted text only | no QR scanning section; the pasted code alone pairs, with the address fields empty |
| Return sends | Return sends and empties the box; the message bar has no camera button |
| Shift+Return starts a new line | nothing is sent; Return then sends both lines as one message |
| Chat list stays next to the chat | a sent message makes a row on the left while the chat stays open; a click on a row opens it; search hides rows; Settings comes back to the chat |

Not covered by a test on the Mac: recording a voice message (it needs the microphone permission dialog).

Automated tests:

| Tests | Command | Needs |
|---|---|---|
| Crypto, protocol, cache, voice | `cd ios/PurpieKit && swift test` | nothing else |
| The whole app against a real Sealish | `ios/scripts/e2e.sh` | Xcode, XcodeGen |
| The Mac app's own behaviour | `MAC=1 ios/scripts/e2e.sh` | Xcode, XcodeGen, your Apple team |

`e2e.sh` finds `../sealish` and `../hermes-agent` (or downloads them, Hermes at Sealish's pinned commit), starts Sealish's
echo gateway (the real Sealish, with an echo instead of a model), makes one pairing code per test and runs the UI tests on
a fresh simulator install (`DEVICE="iPhone 17"` for another one; `SHOTS=<folder>` keeps screenshots; `ONLY=<test>` runs one test). Each test starts
the app from nothing, so tests do not depend on each other:

| Test | Checks |
|---|---|
| Pair by hand, pair by scanning | pairing text or QR → Home with the profile |
| Chat reply and statistics | Sending → Delivered, typing, Markdown reply, statistics sheet |
| Approval card, choice card | a tap answers Hermes |
| File round trip | upload encrypted, download and decrypt, open in Quick Look |
| Slash commands | `/` lists the commands; a tap completes one |
| Message bar | emoji panel, send replaces the mic, the grayed-out mic explains why |
| Restart | Sealish restarted by the test: "✓ Back online" in the chat, then chatting goes on |
| Rename and delete a chat | long-press menu on the chat list |
| Rename a profile | long-press on Home: the new name at once and after an app restart; a blank name is not saved |
| Chats survive a restart, light palette is kept | storage on the device |
| Forget the agent | back at Add an agent |
| Post-quantum pairing | on iOS 26 or newer every test pairs in post-quantum mode; this one also checks the chat and the Settings line after an app restart |
| Older system pairs with P-256 | the app acts as a system older than iOS 26: same kind of code, P-256 pairing, the notes on the pairing screen and in Settings |
| Pair-again notice | paired as an older system, then started as iOS 26 or newer: the notice on Home and in Settings, Close keeps it away after a restart, Pair again gives a pairing with PQC |

The Simulator has no camera: in debug builds, the UI tests give the scanner its code, the file button its file and the app
lock's unlock its result (no Face ID dialog), and can make the app act as an older system (`ios/Purpie/TestHooks.swift`). The camera, microphone and Secure Enclave are checked on a real device. GitHub runs
the unit tests for every change under `ios/` or `shared/` (`.github/workflows/ios.yml`). The end-to-end tests run on
this computer; on GitHub they run only when started by hand (Actions → iOS E2E, `.github/workflows/ios-e2e.yml`,
about 20 minutes; it keeps the screenshots).

## 7. Post-quantum pairing

Sealish offers two pairing modes from one QR ([the two modes](https://github.com/serkanmulayim/sealish/blob/main/docs/chapters/encryption-and-pairing-protocol.md#the-two-modes)),
with nothing to turn on. The app lists what it supports (from its system version) and gets the best mode.
Sealish refuses P-256 pairings unless its setup allows them: for the P-256 cases below (T1, T3, steps 2 to 4) run
`hermes sealish setup --ecc-only-phones` first. The end-to-end scripts start their gateway with that setting.

| # | Device | Expected |
|---|---|---|
| T1 | Android below 17 | pairs with P-256; the pairing screen says "Pairs without post-quantum cryptography (PQC)" and Settings "This pairing does not use post-quantum cryptography (PQC)" |
| T2 | Android 17 or newer | pairs in post-quantum mode; Settings says "This pairing uses post-quantum cryptography (PQC)" |
| T3 | iPhone or iPad below iOS 26 | as T1 |
| T4 | iPhone or iPad on iOS 26 or newer | as T2 |

What to try on each:

1. Paste or scan the code (the note under the pairing text says which mode will be used), pair, send and receive
   a message, send and open a file, restart Hermes and chat again. Settings → the agent shows the mode.
   `hermes sealish devices` shows `post-quantum` or `P-256` for the device.
2. Two devices of different modes on one Hermes: both read and write the same chat, and open each other's files.
3. A device paired with P-256 before (an older app version, an older system, or a Hermes that could not do
   post-quantum then): it keeps working. On Android 17 and iOS 26 or newer, a notice on Home and in Settings says
   "Your device now supports post-quantum cryptography (PQC). Pair again to use it." **Pair again** moves the
   device to post-quantum mode; **Close** keeps the notice away until the app or the system is updated. The
   app revokes its old entry itself: `hermes sealish devices` shows it as revoked (if Sealish could not be reached
   at that moment, `hermes sealish revoke <old id>` on the Hermes machine).
4. A Hermes whose Python lacks the algorithms (`hermes sealish status` says so): every device pairs with P-256,
   Settings says that this Hermes does not support PQC, and the pair-again notice never appears.
5. A Purpie build from before post-quantum pairing with a current Sealish: "This pairing code needs a newer app; update Purpie".
6. A Hermes that refuses ECC-only phones (the default; `hermes sealish setup --no-ecc-only-phones`): a device of T1 or T3 gets
   "This Hermes accepts only phones with post-quantum cryptography (PQC)…" when it pairs; T2 and T4 pair as before.

Where the keys are: an emulator and the Simulator have no key hardware, so hardware-held keys are checked on a
real phone. On Android 17 the ML-DSA key is in the Keystore only when the phone's key hardware supports ML-DSA;
Settings, under the agent, says where each key is (StrongBox chip, trusted environment or software). An emulator below Android 17:
`sdkmanager "system-images;android-36;google_apis;arm64-v8a"`, then an AVD from it.

Refusals are covered by the automated tests (Sealish's suite and both apps' unit tests): a request of a
post-quantum device with one signature, a response with one signature, a P-256 pairing from a phone that lists
the post-quantum capabilities, a request or a response without its MAC, a pairing request changed on the path, an answer made for another capability
list, and downloaded keys that do not match the code.

[← Docs index](../index.md)
