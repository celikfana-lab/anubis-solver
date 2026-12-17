"""Live payload for the DDLC Anubis debugger.

This module is loaded *inside* a running Doki Doki Literature Club process by
``CartmanKidnapsAllNonGingerKidsBecuaseTheyPaintedMySkinPale.py``.  It does two
things and nothing else:

  * solves an Anubis ``sha256`` challenge (the WebAssembly tier) in pure Python
    using the same rule as ``anubis_solver``::

        sha256(raw_challenge || uint32_nonce[le|be])

    with ``difficulty`` leading zero bits, where the byte order follows the
    solver's rule (little-endian when the last challenge byte is >= 0x80), and
  * hooks the live Ren'Py game at Sayori's ``Haaahhh...haaahhh...`` line and
    replaces her with the anti-anti-ai mascot, which talks the player through
    entering the challenge hex code, picking a difficulty with the arrow keys,
    watching the progress bar and ETA, and finally receiving the combined
    challenge+nonce hex string.

The solver part has no Ren'Py dependencies, so it can be tested outside the
game with ``test_solver.py`` on Python 2.7 and Python 3.
"""

from __future__ import print_function

import binascii
import hashlib
import os
import struct
import time

TRIGGER_WHAT = "Haaahhh...haaahhh..."
# If the debugger is attached while that exact line is already on screen, the
# next Sayori line is intercepted instead.
TRIGGER_FALLBACK_WHAT = "I overslept again!"
PROGRAM_NAME = "CartmanKidnapsAllNonGingerKidsBecuaseTheyPaintedMySkinPale"

HEX_DIGITS = "0123456789abcdef"


# ---------------------------------------------------------------------------
# Pure-Python Anubis sha256 (wasm-sha256) solver
# ---------------------------------------------------------------------------

def parse_hex(text):
    """Return ``(normalized_hex, raw_bytes)`` or raise ValueError."""

    if isinstance(text, bytes) and not isinstance(text, str):
        text = text.decode("ascii")
    s = text.strip().lower()

    if not s or len(s) % 2:
        raise ValueError("sha256 challenge must be non-empty, even-length hex")

    for ch in s:
        if ch not in HEX_DIGITS:
            raise ValueError("not a hex digit: %r" % (ch,))

    raw = bytearray()
    for i in range(0, len(s), 2):
        raw.append(int(s[i:i + 2], 16))

    return s, raw


def is_valid_challenge(text):
    try:
        parse_hex(text)
        return True
    except (ValueError, TypeError, AttributeError):
        return False


def use_little_endian(raw):
    """The nonce byte-order rule from anubis-solver's sha256 tier."""

    return len(raw) > 0 and raw[-1] >= 0x80


def nonce_bytes(nonce, little_endian):
    fmt = "<I" if little_endian else ">I"
    return struct.pack(fmt, nonce & 0xFFFFFFFF)


def nonce_hex(nonce, little_endian):
    return binascii.hexlify(nonce_bytes(nonce, little_endian)).decode("ascii")


def leading_zero_bits(digest):
    for i, b in enumerate(bytearray(digest)):
        if b:
            n = 0
            mask = 0x80
            while not (b & mask):
                n += 1
                mask >>= 1
            return i * 8 + n
    return len(digest) * 8


def sha256_hash(raw, nonce, little_endian):
    return hashlib.sha256(raw + nonce_bytes(nonce, little_endian)).digest()


def format_nonce_response(challenge_hex, nonce, little_endian):
    """The final "HEX code": the challenge hex followed by the nonce bytes."""

    return challenge_hex.lower() + nonce_hex(nonce, little_endian)


class Sha256Search(object):
    """Resumable leading-zero-bits search, suitable for stepping from a UI."""

    def __init__(self, challenge_hex, difficulty):
        self.challenge_hex, self.raw = parse_hex(challenge_hex)
        self.little_endian = use_little_endian(self.raw)
        self.difficulty = int(difficulty)
        if self.difficulty < 0:
            raise ValueError("difficulty must be >= 0")

        self.nonce = 0
        self.tries = 0
        self.active_seconds = 0.0
        self.start_time = time.time()

        self.found = False
        self.digest = None
        self.digest_hex = ""
        self.nonce_hex = ""
        self.code = ""
        self.challenge_nonce = ""

        self.expected = float(1 << self.difficulty) if self.difficulty < 64 else 1e300
        self.rate = 0.0
        self.progress = 0.0
        self.eta = 0.0

    def _update_stats(self):
        self.rate = self.tries / self.active_seconds if self.active_seconds > 0 else 0.0
        if self.found:
            self.progress = 1.0
            self.eta = 0.0
        else:
            self.progress = min(float(self.tries) / self.expected, 0.999)
            remaining = max(0.0, self.expected - float(self.tries))
            self.eta = remaining / self.rate if self.rate > 0 else 0.0

    def step(self, budget=0.025):
        """Hash for at most ``budget`` seconds.  Return True once solved."""

        if self.found:
            return True

        raw = self.raw
        diff = self.difficulty
        little = self.little_endian
        fmt = "<I" if little else ">I"
        pack = struct.pack
        sha = hashlib.sha256
        lz = leading_zero_bits

        nonce = self.nonce
        started = time.time()
        end = started + budget
        batch = 256

        while time.time() < end:
            for _ in range(batch):
                h = sha(raw + pack(fmt, nonce & 0xFFFFFFFF)).digest()
                if lz(h) >= diff:
                    self.nonce = nonce & 0xFFFFFFFF
                    self.tries += 1
                    self.active_seconds += time.time() - started
                    self.found = True
                    self.digest = h
                    self.digest_hex = binascii.hexlify(h).decode("ascii")
                    self.nonce_hex = nonce_hex(self.nonce, little)
                    # The final "HEX code" shown in-game is the solved hash:
                    # sha256(raw_challenge || nonce_bytes), including its
                    # leading zero bits.  challenge_nonce keeps the other
                    # representation for callers that want to submit it.
                    self.code = self.digest_hex
                    self.challenge_nonce = self.challenge_hex + self.nonce_hex
                    self._update_stats()
                    return True
                nonce += 1
            self.tries += batch

        self.active_seconds += time.time() - started
        self.nonce = nonce & 0xFFFFFFFF
        self._update_stats()
        return False

    def solve(self, budget=0.025):
        while not self.found:
            self.step(budget)
        return self.nonce, self.digest_hex


def format_rate(rate):
    if rate >= 1000000.0:
        return "%.2f MH/s" % (rate / 1000000.0)
    if rate >= 1000.0:
        return "%.1f kH/s" % (rate / 1000.0)
    return "%.0f H/s" % rate


def format_duration(seconds):
    if seconds <= 0:
        return "0s"
    if seconds < 60:
        return "%.1fs" % seconds
    minutes, rest = divmod(int(seconds), 60)
    if minutes < 60:
        return "%dm %02ds" % (minutes, rest)
    hours, minutes = divmod(minutes, 60)
    return "%dh %02dm" % (hours, minutes)


# ---------------------------------------------------------------------------
# Live Ren'Py side.  Imported lazily so the solver can be tested without Ren'Py.
# ---------------------------------------------------------------------------

_installed = False
_state = {
    "difficulty": 12,
    "search": None,
    "takeover_running": False,
    "takeover_done": False,
    "piret": None,
}


def _difficulty_adjust(delta):
    import renpy

    d = _state.get("difficulty", 12) + delta
    if d < 1:
        d = 1
    if d > 32:
        d = 32
    _state["difficulty"] = d
    renpy.exports.restart_interaction()


def _difficulty_screen(**kwargs):
    import renpy

    ui = renpy.ui
    store = renpy.store

    ui.window(style="window", background="#000000", xalign=0.5, yalign=0.5,
              xpadding=50, ypadding=35, xsize=640)
    ui.vbox(spacing=14, xalign=0.5)
    ui.text("difficulty", size=30, color="#ffffff", xalign=0.5)
    ui.text("%d bits" % _state["difficulty"], size=64, color="#ffcc33", xalign=0.5)
    ui.text("LEFT = lower        RIGHT = higher", size=26, color="#dddddd", xalign=0.5)
    ui.text("ENTER = start", size=24, color="#888888", xalign=0.5)
    ui.close()

    ui.key("K_LEFT", action=store.Function(_difficulty_adjust, -1))
    ui.key("K_RIGHT", action=store.Function(_difficulty_adjust, 1))
    ui.key("K_RETURN", action=store.Return(_state["difficulty"]))


def _tick():
    s = _state.get("search")
    if s is None:
        return None
    if s.found:
        return "done"
    if s.step(0.025):
        return "done"
    return None


def _progress_screen(**kwargs):
    import renpy

    ui = renpy.ui
    store = renpy.store
    s = _state.get("search")

    if s is None:
        return

    filled = int(s.progress * 20)
    if filled < 0:
        filled = 0
    if filled > 20:
        filled = 20
    bar = "[" + ("#" * filled) + ("-" * (20 - filled)) + "]"

    text = (
        "solving sha256 (difficulty %d bits)\n"
        "%s  %5.1f%%  ETA %s\n"
        "%s  |  %d hashes  |  ESC = cancel"
    ) % (
        s.difficulty,
        bar,
        s.progress * 100.0,
        format_duration(s.eta),
        format_rate(s.rate),
        s.tries,
    )

    # Draw in the game's own dialogue box, not in a separate black window.
    ui.window(style="say_window")
    ui.vbox(style="say_vbox")
    ui.text("Piret", style="say_label")
    # substitute=False: the ASCII progress bar contains '[', which Ren'Py's
    # text interpolation would otherwise try to parse as a [field].
    ui.text(text, style="say_dialogue", substitute=False)
    ui.close()

    ui.key("K_ESCAPE", action=store.Return("cancel"))
    ui.timer(0.01, repeat=True, action=store.Function(_tick))


def _define_screens():
    import renpy

    define_screen = renpy.display.screen.define_screen
    define_screen("anubis_ddlc_difficulty", _difficulty_screen,
                  modal="True", zorder="200", predict=False)
    define_screen("anubis_ddlc_progress", _progress_screen,
                  modal="True", zorder="200", predict=False)


def _restore_sayori():
    import renpy

    exports = renpy.exports
    store = renpy.store

    try:
        exports.hide("anti_anti_ai")
    except Exception:
        pass

    t11 = getattr(store, "t11", None)
    try:
        if t11 is not None:
            exports.show("sayori 4p", at_list=[t11], zorder=2)
        else:
            exports.show("sayori 4p", zorder=2)
    except Exception:
        pass


def _run_takeover():
    import renpy

    exports = renpy.exports
    store = renpy.store
    piret = _state["piret"]

    # The Say AST leaves the speaking character's attributes in the context;
    # this takeover speaks for itself, so clear them for the duration.
    try:
        renpy.game.context().say_attributes = None
    except Exception:
        pass

    exports.hide("sayori")
    img = renpy.display.im.Image("anti-anti-ai.png")
    tr = renpy.display.motion.Transform(child=img, xalign=0.5, yalign=1.0)
    exports.show("anti_anti_ai", what=tr, zorder=2)

    try:
        exports.say(piret,
                    "hello, this is Piret, your helper for solving Sha256 from Anubis!")
        exports.say(piret,
                    'if you do not recall or not want me, please close this game and '
                    'check if the program "' + PROGRAM_NAME + '" is messing with your game ')
        exports.say(piret, "but lets continue, please enter your sha256 hex code here ")

        # DDLC's input screen anchors its box at gui.text_xpos (268, with
        # xanchor 0.5), so a long input slides off the left side of the
        # screen.  Center the input box for the duration of the prompt.
        gui = getattr(store, "gui", None)
        old_text_xpos = getattr(gui, "text_xpos", None)
        try:
            if gui is not None and old_text_xpos is not None:
                gui.text_xpos = 640
            while True:
                challenge = exports.input("sha256 hex code", default="",
                                          allow="0123456789abcdefABCDEF", length=128,
                                          pixel_width=640)
                challenge = (challenge or "").strip().lower()
                if is_valid_challenge(challenge):
                    break
                exports.say(piret, "that is not a valid sha256 hex code, please enter it again ")
        finally:
            if gui is not None and old_text_xpos is not None:
                gui.text_xpos = old_text_xpos

        _state["difficulty"] = 12
        exports.say(piret, "please say your diffculty left is lower right is higher!")
        difficulty = exports.call_screen("anubis_ddlc_difficulty")
        try:
            difficulty = int(difficulty)
        except (TypeError, ValueError):
            difficulty = 12

        search = Sha256Search(challenge, difficulty)
        _state["search"] = search
        result = exports.call_screen("anubis_ddlc_progress")

        if result == "done" and search.found:
            exports.say(piret, "done! your HEX code is " + search.code)
    finally:
        _restore_sayori()


def _install_hook():
    import renpy

    store = renpy.store
    cls = renpy.character.ADVCharacter
    previous = cls.__call__
    original = getattr(previous, "_anubis_original", previous)

    def hooked(self, what, interact=True, _call_done=True, **kwargs):
        try:
            target = (
                self is getattr(store, "s", None)
                and what in (TRIGGER_WHAT, TRIGGER_FALLBACK_WHAT)
            )
        except Exception:
            target = False

        if target and not _state["takeover_running"] and not _state["takeover_done"]:
            _state["takeover_running"] = True
            try:
                _run_takeover()
                _state["takeover_done"] = True
            finally:
                _state["takeover_running"] = False
            return None

        return original(self, what, interact=interact,
                        _call_done=_call_done, **kwargs)

    hooked._anubis_original = original
    cls.__call__ = hooked


def install():
    """Install the live takeover into the running Ren'Py process (idempotent)."""

    global _installed
    if _installed:
        return

    import renpy

    asset_dir = os.path.dirname(os.path.abspath(__file__))
    if asset_dir not in renpy.config.searchpath:
        renpy.config.searchpath.append(asset_dir)

    _state["piret"] = renpy.store.Character(
        "Piret",
        what_prefix='"',
        what_suffix='"',
        ctc="ctc",
        ctc_position="fixed",
        who_color="#ffcc66",
    )

    _define_screens()
    _install_hook()
    _installed = True
