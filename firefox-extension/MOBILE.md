# On Firefox for Android

The same add-on runs on Firefox for Android, with one tier fewer. This file is
what the phone actually does, what the platform refuses, and what is still open.

## What the browser has

Measured on a Xiaomi 2409BRN2CY (Helio G85, Mali-G52 MC2), Android 14,
Firefox for Android 160.0.1:

| tier | desktop | Firefox Android 160 |
|---|---|---|
| native host (`connectNative`) | yes | **no** - the API is missing on Android |
| WebGPU | yes | **no** - `navigator.gpu` is undefined |
| wasm in a Worker | yes | yes - the only engine there |

So the mobile engine is the wasm tier: `sha256_pow_batch.wasm` (~2.9 MH/s on
that phone), the HashX runtime compiler (~1.75 MH/s) and `argon2id_pow.wasm`
(~33 hashes/s). Anubis's own in-page wasm on the same phone runs at ~1.8 MH/s
for SHA-256, so on this class of device the extension is roughly at parity with
the page and its visible contribution is the takeover and the snake, not speed.
On a phone with a faster SoC or with WebGPU the ordering changes.

## Two platform refusals, both handled

1. **`nativeMessaging` is a privileged permission on Android.** With it in the
   manifest, install fails outright: *"Using the privileged permission
   'nativeMessaging' requires a privileged add-on."* There is no native host to
   reach anyway.
2. **`webRequestBlocking` is privileged too, and its listener registration
   throws.** That throw used to abort `background.js` at startup, which meant no
   native relay and no fallback tier - the page's own solver silently kept the
   job. The registration is now defensive: blocking when the permission exists,
   observe-only when it does not.

`build-mobile.sh` produces the variant that drops both permissions:
`build/anubis-solver-firefox-<version>-mobile.xpi` plus a source tree in
`build/mobile-src/`.

## Installing it

**Temporary add-on (Nightly, no signing):**

```sh
./firefox-extension/build-mobile.sh
npx web-ext run --target firefox-android --source-dir build/mobile-src \
    --firefox-apk org.mozilla.fenix --android-device <adb serial>
```

The phone needs *Settings -> Remote debugging via USB* switched on first.

**Permanent install on stable Firefox:** AMO signing, with a catch. An
*unlisted* (self-distributed) signed add-on is what you want privately, but AMO
serves unlisted downloads only to the uploader's API credentials, so opening
that URL on the phone 404s. A stable install therefore needs a **listed**
(public) add-on, which goes through AMO review. `./build-xpi.sh --sign` with
`AMO_API_KEY`/`AMO_API_SECRET` uploads and signs; the signed file lands in
`build/`.

## Verified on the phone

- The mobile build installs as a temporary add-on in Firefox Nightly 163.0a1.
- The takeover renders: `Hijacked Anubis`, the mascot, the swapped prose and the
  progress panel, all laid out correctly on a 720x1640 screen.
- The snake game appears after three seconds of solving, same as on desktop.
- Against a local Anubis gate (sha256, difficulty 20-24) the wall is passed in a
  few seconds.

## Still open

The panel on the phone reads **`page solver`**, i.e. the extension's own wasm
tier did not take visible control of the solve; the page's solver is what the
panel is showing. The wall is still passed, so the run does not fail, but which
engine solved it is unproven - the gate sees one browser and one user agent
either way. The next step is to surface `giveUp()`'s reason in the panel (a
patch along those lines was used during the phone session) and confirm whether
`startFallback()` is reached, or whether the wasm Worker is refused in a content
script on Android. Until that is answered, treat "the mobile engine works" as
unverified and "the mobile takeover works" as verified.
