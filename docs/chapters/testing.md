[← Docs index](../index.md)

# Testing

- [1. Emulator](#1-emulator)
- [2. Phone](#2-phone)
- [3. What to try](#3-what-to-try)
- [4. Troubleshooting](#4-troubleshooting)
- [5. Automated tests](#5-automated-tests)

Izmir must be set up on the Hermes machine first ([Izmir setup](https://github.com/serkanmulayim/izmir/blob/main/docs/chapters/setup.md)).

## 1. Emulator

The emulator can't scan the terminal: in **Or enter it by hand**, paste the pairing text from `hermes izmir pair`
(and the address below it), e.g. with
`adb shell input text '<text>'`.

| Hermes runs | Do | Address, Port in Purpie |
|---|---|---|
| on this computer | `adb reverse tcp:8790 tcp:8790` (after each emulator start) | `localhost`, `8790` |
| on another machine | `ssh -N -L 8791:127.0.0.1:8790 <hermes-machine>`, then `adb reverse tcp:8791 tcp:8791` | `localhost`, `8791` |

## 2. Phone

The phone needs Android 12 or newer. Install with `./gradlew installDebug` (USB or wireless debugging), or copy
`app/build/outputs/apk/debug/app-debug.apk` to the phone. Some phones (e.g. Samsung Auto Blocker) block installs
from outside an app store until that protection is turned off. The phone reaches Izmir by one of the
[routes](https://github.com/serkanmulayim/izmir/blob/main/docs/chapters/setup.md#2-routes).

## 3. What to try

- Pair by QR; Home shows the profiles.
- Send text and a `/command`: Sending → Sent → Delivered, then the typing line.
- **ⓘ** under a reply for its statistics; attach a file with 📎 or take a photo with 📷 (left of the message box); 😊 opens emojis (Back closes them); tap a file to open it; long-press it for **Save to…** and **Share…**.
- Long-press a chat to rename or delete it.
- Voice messages (when Hermes has them on: `hermes izmir voice on`, with a speech-to-text model): hold the mic (right) to record and release to send; slide left to cancel, or slide up to lock and then 🗑 or send. Hermes answers in text. Without them the mic is grayed out. Tap a voice message to play it. In the emulator, start it with `-allow-host-audio` to use the computer's microphone.
- Restart Hermes (`hermes gateway restart`): outside a chat a banner says it is restarting, then back online (it closes itself after 4 s, or with ×); inside a chat a thin line says the same, "Back online" for 5 s, and "wasn't answered" when your last message was cut off. No message lands in the chats.
- `/model`, `/reasoning` and `/reload-mcp` arrive as cards: tap a model or a setting.
- Unread badges: with Hermes's reply arriving while you are on the chat list (e.g. `hermes send --to izmir "hi"` with the [home chat](https://github.com/serkanmulayim/izmir/blob/main/docs/chapters/setup.md#4-home-chat) on), the chat and its profile show a count; opening the chat clears it.
- Close Purpie, stop Hermes, open Purpie: the chats still open (stored on the phone).
- In a long chat, scroll up: older messages load from Hermes.
- Settings → Chats on this phone: change the messages kept per chat, or clear them (they load again).
- Stop Hermes, send (stays Sending), start Hermes: it is delivered by itself.
- Turn on background notifications, leave the app before a reply: it arrives as a notification that opens the chat.

## 4. Troubleshooting

| Symptom | Fix |
|---|---|
| "Can't reach …" in the emulator | `adb reverse` was lost after an emulator restart |
| "Unknown or expired code" | Codes last 5 minutes and work once: run `hermes izmir pair` again |
| "Could not read the pairing request" | The QR is from another Hermes or an old run: show a new one |
| "Wrong passphrase, or an old code" | Type the pairing passphrase again (section 3), or show a new QR: wrong tries use up the code |
| "This is not the Izmir you paired with" | The certificate at that address differs from the QR's: check the address, or pair again |
| "Pair again" on Home | The device was revoked |
| "The answer was not signed by your Izmir" | Something else answers at that address, or the Izmir was reset: check the address, or pair again |
| "🔒 This message could not be decrypted" | Changed on the way, or an unknown key: pair again if it repeats |
| Grey dot | Hermes not reachable; the reason is shown on Home |

## 5. Automated tests

From the repo root, with no emulator, phone or Hermes needed:

```bash
./gradlew testDebugUnitTest
```

The same tests run on GitHub for every push (the badge in the README).

They cover the crypto against Izmir's shared test vectors (`app/src/test/resources/izmir-vectors.json`), signed
requests and responses, certificate pinning, addresses, sync and statistics. After a protocol change in Izmir, copy
its `tests/vectors.json` over that file first. Izmir's own tests: [Izmir testing](https://github.com/serkanmulayim/izmir/blob/main/docs/chapters/testing.md).

[← Docs index](../index.md)
