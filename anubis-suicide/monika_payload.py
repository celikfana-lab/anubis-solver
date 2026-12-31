"""Build the self-contained DDLC Monika XSS payload for xss_cli.py.

The payload, CSS, and encoded assets are embedded in the javascript: URI; it
does not fetch anything from the network.  Assets come from the decompiled
DDLC copy in ``../../chobore/ddlc-decompiled`` and are compressed/subset under
``monika_assets/`` so the request target stays manageable.
"""

from __future__ import annotations

import base64
from functools import lru_cache
from pathlib import Path

ASSET_DIR = Path(__file__).resolve().parent / "monika_assets"

_TOKENS = (
    ("__BG__", "bg.webp"),
    ("__TEXTBOX__", "textbox.webp"),
    ("__NAMEBOX__", "namebox.png"),
    ("__CTC__", "ctc.png"),
    ("__FONT_DIALOGUE__", "aller.woff2"),
    ("__FONT_NAME__", "riffic.woff2"),
    ("__MUSIC__", "music.ogg"),
    ("__INTRO_MUSIC__", "intro_music.ogg"),
    ("__SPLASH__", "splash.webp"),
)


def _asset_b64(name: str) -> str:
    data = (ASSET_DIR / name).read_bytes()
    return base64.urlsafe_b64encode(data).decode("ascii")


@lru_cache(maxsize=1)
def build_monika_payload() -> str:
    """Return the JavaScript payload that renders the Monika takeover."""
    template = (ASSET_DIR / "monika_xss_template.js").read_text(encoding="utf-8")
    for token, filename in _TOKENS:
        template = template.replace(token, _asset_b64(filename))
    if any(token in template for token, _ in _TOKENS):
        raise RuntimeError("unresolved Monika payload placeholder")
    return template
