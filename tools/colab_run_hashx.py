#!/usr/bin/env python3
"""One-shot Colab TPU job: clone the repo and run the pxc/HashX runbook.

    colab run --tpu V5E1 --timeout 900 tools/colab_run_hashx.py

`colab run` provisions a fresh TPU VM, runs this file there, and tears the VM
down. Everything interesting is printed so the local log has the whole story.
"""
import os
import subprocess
import sys

BRANCH = os.environ.get("ANUBIS_BRANCH", "colab-tpu-test")
REPO = "https://github.com/celikfana-lab/anubis-solver.git"
DEST = "/content/anubis-solver"


def run(cmd, **kw):
    print("+ " + " ".join(cmd), flush=True)
    return subprocess.run(cmd, **kw)


def main():
    print("[job] colab_run_hashx starting", flush=True)
    run(["python3", "-V"])
    run(["git", "--version"])

    if not os.path.isdir(DEST):
        r = run(["git", "clone", "-q", "-b", BRANCH, REPO, DEST])
        if r.returncode != 0:
            return r.returncode
    else:
        run(["git", "-C", DEST, "fetch", "origin", BRANCH])
        run(["git", "-C", DEST, "reset", "--hard", "origin/" + BRANCH])

    run(["git", "-C", DEST, "log", "--oneline", "-1"])

    script = os.path.join(DEST, "src", "google", "tpu", "colab_tpu_hashx.sh")
    if not os.path.isfile(script):
        print("[job] missing %s" % script, flush=True)
        return 2
    # Capture the runbook's output in Python: the Colab kernel does not
    # reliably forward os-level fd 1 writes from child processes, so a plain
    # subprocess.run() would run the whole thing silently.
    print("[job] running %s" % script, flush=True)
    p = subprocess.Popen(["sh", script], stdout=subprocess.PIPE,
                         stderr=subprocess.STDOUT, text=True, bufsize=1)
    for line in p.stdout:
        print(line, end="", flush=True)
    rc = p.wait()
    print("[job] runbook exit %d" % rc, flush=True)
    return rc


if __name__ == "__main__":
    sys.exit(main())
