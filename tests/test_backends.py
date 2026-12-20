#!/usr/bin/env python3
"""Check per-algorithm backend preference, benchmarking and persistence."""

import json
import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
os.environ.setdefault("ANUBIS_NO_TPU", "1")
os.environ.setdefault("ANUBIS_CPU_AFFINITY", "off")

from anubis_solver import AnubisSolver  # noqa: E402


def main() -> int:
    failures = 0
    with tempfile.TemporaryDirectory() as tmp:
        os.environ["XDG_CONFIG_HOME"] = tmp
        solver = AnubisSolver(threads=2)

        def check(name: str, okay: bool, detail: str = "") -> None:
            nonlocal failures
            print(f"  {'ok  ' if okay else 'FAIL'} {name}{('  ' + detail) if detail else ''}")
            if not okay:
                failures += 1

        solver.set_backend("sha256", "cpu")
        check("pin sha256=cpu", solver.get_backend("sha256") == "cpu")
        nonce, _, _ = solver.solve_bits("cd" * 64, 12, 2, 0)
        check("CPU preference is used", solver.active_kernel() in
              ("cpu", "avx2", "avx512", "shani", "openssl"),
              solver.active_kernel())
        check("CPU solve found a nonce", nonce >= 0)

        saved = json.loads(solver._backend_config_path().read_text())
        check("choice persisted", saved.get("sha256") == "cpu")

        solver.set_backend("sha256", "auto")
        check("auto clears the pin", solver.get_backend("sha256") == "auto")

        bench = solver.benchmark_backends("sha256", budget_ms=500)
        check("benchmark names the algorithm", bench.get("algorithm") == "sha256")
        rows = bench.get("results", [])
        check("benchmark has rows", len(rows) >= 1)
        check("benchmark has a fastest", bench.get("fastest") not in (None, "none"))
        check("benchmark did not change the choice",
              solver.get_backend("sha256") == "auto")

        tune = solver.autotune_backends(budget_ms=300)
        chosen = {item["algorithm"]: item["fastest"]
                  for item in tune.get("backends", [])}
        check("autotune covers all five", len(chosen) == 5, str(sorted(chosen)))
        check("autotune saved its picks",
              all(solver.get_backend(a) == chosen[a] for a in chosen))

    print()
    print("all backend checks passed" if failures == 0 else f"{failures} failed")
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
