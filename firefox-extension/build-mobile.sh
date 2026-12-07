#!/bin/sh
# build-mobile.sh - the Android build of this extension.
#
#     ./build-mobile.sh
#
# Firefox for Android refuses two things the desktop build asks for:
#
#   nativeMessaging      a privileged permission. The manifest is rejected at
#                        install time ("requires a privileged add-on"), so the
#                        add-on cannot even be side-loaded with it.
#   webRequestBlocking   also privileged on Android. Registering a listener with
#                        ["blocking"] throws, and in background.js that throw
#                        used to take the whole script down with it - no native
#                        relay, no fallback tier. The source now registers
#                        defensively, but the permission is still dropped here so
#                        the manifest matches what the platform allows.
#
# Everything else is the same extension: the takeover, the copy, the snake and
# the wasm tier. Android also has no native messaging API and (on Firefox 160)
# no WebGPU, so the wasm tier is the engine there; see README.md.
#
# The result is unsigned and loads as a temporary add-on:
#
#   npx web-ext run --target firefox-android \
#       --source-dir ../build/mobile-src --firefox-apk org.mozilla.fenix
#
# A permanent install on stable Firefox needs AMO to sign it, and unlisted AMO
# downloads are auth-gated, so a stable install means a listed (public) add-on.
set -eu

cd "$(dirname "$0")"
OUT_DIR=../build/mobile-src
VERSION=$(python3 -c 'import json;print(json.load(open("manifest.json"))["version"])')
XPI=../build/anubis-solver-firefox-${VERSION}-mobile.xpi

rm -rf "$OUT_DIR"
mkdir -p "$OUT_DIR"

# Only what the extension runs: the host, the installer and the tests stay out,
# exactly as build-xpi.sh packages the desktop build.
for entry in manifest.json background.js block.js stats-store.js content.js \
             copy.js look.js snake.js qrcode.js panic.js recover.js popup.html popup.js icons mascot webgpu wasm; do
    [ -e "$entry" ] && cp -r "$entry" "$OUT_DIR/"
done

python3 - "$OUT_DIR/manifest.json" <<'PY'
import json
import sys

path = sys.argv[1]
with open(path, encoding="utf-8") as f:
    manifest = json.load(f)

# Privileged on Firefox for Android; the runtime guards in background.js are
# what make their absence survivable.
drop = {"nativeMessaging", "webRequestBlocking"}
manifest["permissions"] = [p for p in manifest.get("permissions", []) if p not in drop]
# A separate version so the mobile build is identifiable in about:addons.
manifest["version"] = manifest["version"] + ".1"
manifest.setdefault("browser_specific_settings", {}).setdefault("gecko", {})
manifest["browser_specific_settings"]["gecko"]["id"] = "anubis-solver-mobile@celikfana-lab"

with open(path, "w", encoding="utf-8") as f:
    json.dump(manifest, f, indent=2)
    f.write("\n")
print("dropped:", ", ".join(sorted(drop)))
PY

rm -f "$XPI"
(cd "$OUT_DIR" && zip -q -r -X "$(cd ../.. && pwd)/build/anubis-solver-firefox-${VERSION}-mobile.xpi" .)
echo "built $XPI"
echo "  $(du -h "$XPI" | cut -f1)  sha256 $(sha256sum "$XPI" | cut -d' ' -f1)"
echo
echo "load it as a temporary add-on in Firefox for Android Nightly:"
echo "  npx web-ext run --target firefox-android --source-dir $OUT_DIR \\"
echo "      --firefox-apk org.mozilla.fenix --android-device <serial>"
echo "(the phone needs Settings -> Remote debugging via USB turned on)"
