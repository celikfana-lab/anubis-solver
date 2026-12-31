# DDLC Monika XSS assets

These files are taken from the local decompiled DDLC copy at
`/media/miku6/kubuntu_2404/home/miku/DOWN/chobore/ddlc-decompiled/`:

| file | source |
|---|---|
| `bg.webp` | `images.rpa/images/cg/monika/monika_bg.png` (WebP q62) |
| `glitch1.webp` | `images.rpa/images/cg/monika/monika_glitch1.png` (kept, not embedded) |
| `glitch2.webp` | `images.rpa/images/cg/monika/monika_glitch2.png` (kept, not embedded) |
| `music.ogg` | `audio.rpa/bgm/m1.ogg` (36s excerpt, Opus 40kbps mono) |
| `intro_music.ogg` | `audio.rpa/bgm/monika-start.ogg` (full 4s intro, Opus 48kbps mono) |
| `splash.webp` | `images.rpa/images/bg/splash-glitch2.png` (WebP q90) |
| `textbox.webp` | `images.rpa/gui/textbox_monika.png` (WebP q65) |
| `namebox.png` | `images.rpa/gui/namebox.png` (unchanged) |
| `ctc.png` | `images.rpa/gui/ctc.png` (unchanged) |
| `aller.woff2` | `fonts.rpa/gui/font/Aller_Rg.ttf` (ASCII subset) |
| `riffic.woff2` | `fonts.rpa/gui/font/RifficFree-Bold.ttf` (`Monika` subset) |
| `monika_xss_template.js` | payload template with asset placeholders |

`monika_payload.py` in the parent directory base64url-encodes the binary files
and substitutes them into the template.  The resulting payload is embedded in
the `javascript:` URI, so it runs without any extra requests.  The Monika scene
follows the real Act 3 opening: white screen with the glitched Team Salvato
splash (`splash-glitch2.png`) over `monika-start.ogg`, then black-screen
dialogue before the Monika CG and looped `m1` music begin.  After the longer
dialogue closes, the payload computes the real `preact` challenge answer from
the page's `preact_info` JSON and navigates to `pass-challenge` so Anubis sets
the auth cookie and redirects to the protected path.
