#!/usr/bin/env python3
"""Write the starting corpus for the libFuzzer targets in this directory.

    python3 fuzz/gen_seeds.py

The seeds are the spellings a real Anubis gate emits plus the near-misses a
parser is likely to mishandle: the JSON payload on its own, the same payload
inside the <script> element, an entity-escaped copy, top-level and nested
`challenge` forms, a truncated page, and one empty file. Coverage comes from
the fuzzer; these just make it start inside the grammar instead of in a field
of random bytes.

The generated files are checked in. Re-run this when the gate's page format
changes, and delete a seed only when the format it describes is gone.
"""

from __future__ import annotations

import json
import uuid
from pathlib import Path

HERE = Path(__file__).resolve().parent
# A real page from anubis v1.28 behind the local test gate. Used unchanged as
# one seed and as the basis for the mutated ones.
PAGE = HERE / "corpus" / "parse" / "page.html"

RANDOM_HEX = (
    "5cab262b35c03d0e1887bc9486579dc9f8bf42ed5818bacffaaac61d1c87530c"
    "bed999f4bb42ebceced0e8a0da4a3f4084f0616f9e91d0b70d7312dd88e1e4da"
)


def nested(alg: str, difficulty: int, random_data: str = RANDOM_HEX, **kw) -> dict:
    """v1.22+ spelling: the payload lives under "challenge"."""
    body = {
        "issuedAt": "2026-11-28T15:44:17.768116211+01:00",
        "metadata": {
            "Referer": "",
            "User-Agent": "curl/8.14.1",
            "X-Real-IP": "127.0.0.1",
        },
        "id": "01a2229d-34e8-719e-84d0-76304a3db065",
        "method": alg,
        "randomData": random_data,
    }
    body.update(kw)
    return {
        "rules": {
            "algorithm": alg,
            "difficulty": difficulty,
            "report_as": 2,
            "slow": 0,
        },
        "challenge": body,
    }


def flat(alg: str, difficulty: int, random_data: str = RANDOM_HEX, **kw) -> dict:
    """Older spelling: randomData and id sit next to "rules"."""
    body = {
        "rules": {"algorithm": alg, "difficulty": difficulty},
        "randomData": random_data,
        "id": str(uuid.uuid5(uuid.NAMESPACE_DNS, alg)),
    }
    body.update(kw)
    return body


def payload(obj: dict) -> str:
    return json.dumps(obj, separators=(",", ":"))


ALGORITHMS = [
    "fast",
    "slow",
    "sha256",
    "wasm-sha256",
    "argon2id",
    "hashx",
    "meatrider",
    "tensor",
    "preact",
    "metarefresh",
]


def main() -> int:
    dirs = [HERE / "corpus" / d for d in ("parse", "solve", "bits")]
    for d in dirs:
        d.mkdir(parents=True, exist_ok=True)

    parse = dirs[0]
    solve = dirs[1]
    bits = dirs[2]

    assert PAGE.exists(), f"missing {PAGE}; paste a real challenge page there first"
    page = PAGE.read_text(encoding="utf-8", errors="surrogateescape")

    # The same spellings at two difficulty scales: `parse` is only parsed, so
    # its difficulty never runs; `solve` is solved, so it must stay tiny.
    for d, diff in ((parse, 32), (solve, 2)):
        for alg in ALGORITHMS:
            (d / f"json_{alg}.txt").write_text(payload(nested(alg, diff)))
            (d / f"flat_{alg}.txt").write_text(payload(flat(alg, diff)))

        # Inside the script element the gate actually ships.
        (d / "script.html").write_text(
            '<script id="anubis_challenge" type="application/json">'
            + payload(nested("sha256", diff))
            + "</script>"
        )
        # ... and an application/json block with no id on the element.
        (d / "script_json.html").write_text(
            '<html><body><script type="application/json">'
            + payload(nested("fast", diff))
            + "</script></body></html>"
        )
        # A gate that HTML-escaped its JSON.
        (d / "entities.html").write_text(
            payload(nested("sha256", diff)).replace('"', "&quot;")
        )

        # Near-misses that must be rejected, not crashed on.
        (d / "empty.txt").write_text("")
        (d / "html_only.html").write_text("<html><body><h1>nothing</h1></body></html>")
        (d / "rules_no_payload.txt").write_text(
            payload({"rules": {"algorithm": "sha256", "difficulty": diff}})
        )
        (d / "payload_no_rules.txt").write_text(
            payload({"challenge": {"randomData": RANDOM_HEX}})
        )
        (d / "bad_difficulty.txt").write_text(
            payload(nested("sha256", diff)).replace(
                f'"difficulty":{diff}', '"difficulty":-1'
            )
        )
        (d / "unknown_algorithm.txt").write_text(payload(nested("nonsense", diff)))
        (d / "truncated.txt").write_text(page[: len(page) // 2])

        # A page with two script elements, the first not a challenge.
        (d / "two_scripts.html").write_text(
            page.replace(
                '<script id="anubis_challenge"',
                '<script type="text/template">x</script>'
                '<script id="anubis_challenge"',
                1,
            )
        )
        # A NUL in the middle of the payload: the parser takes a length, so it
        # must not treat this as two strings.
        (d / "embedded_nul.txt").write_bytes(
            payload(nested("fast", diff))[:20].encode()
            + b"\x00"
            + payload(nested("fast", diff))[20:].encode()
        )

    # The parsed-but-page-shaped seed belongs to `parse`; `solve` gets a small
    # slice of the real page so its solve path sees realistic surroundings.
    (parse / "page.html").write_text(page)
    (solve / "page.html").write_text(
        page.replace('"difficulty":32', f'"difficulty":2', 1)
    )

    # `bits` feeds the hashing and verification entry points, which take
    # arbitrary bytes or hex, so the seeds are shapes rather than grammar.
    (bits / "empty.bin").write_bytes(b"")
    (bits / "bytes.bin").write_bytes(bytes(range(256)))
    (bits / "text.txt").write_text("the quick brown fox jumps over the lazy dog")
    (bits / "hex64.txt").write_text(RANDOM_HEX)
    (bits / "hex_odd.txt").write_text(RANDOM_HEX[:-1])
    (bits / "cookie.txt").write_text(
        "techaro.lol-anubis-auth=abcdef; anubis-auth=0123456789abcdef; x=y"
    )

    n = sum(1 for _ in HERE.rglob("*") if _.is_file() and "corpus" in _.parts)
    print(f"wrote {n} seeds under {HERE / 'corpus'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
