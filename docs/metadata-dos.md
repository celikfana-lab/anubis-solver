# Anubis challenge-metadata DoS: live validation

Companion validation for Finding 1 in
[anubis-additional-findings-3.md](anubis-additional-findings-3.md#finding-1-high-dos-challenge-metadata-is-attacker-sized-and-stored-verbatim).

## Target and environment

* Host: `airobots@192.168.1.15` (Ubuntu 24.04.4, Linux 6.8.0-90-generic, x86_64)
* Memory: 62 GiB visible RAM, 59 GiB available at test time; 8 GiB swap, unused
* Binary: `/home/airobots/anubis-dos/anubis`
* Reported version: `Anubis v1.28.3-0.20261106031446-f197f9a6235d`

The target was tested in temporary user-scope cgroups with explicit memory
limits so the host itself was never put at risk. Each scope also set
`MemorySwapMax=0` and `KillMode=control-group`.

## Method

For each run:

1. Start the local Anubis binary on loopback with a throwaway policy:
   `user_agent_regex: .*`, `action: CHALLENGE`, `algorithm: fast`,
   `difficulty: 4`.
2. Inside a memory-capped systemd user scope, send up to 3,000 sequential
   requests with a 900 KiB `User-Agent` (`Mozilla/5.0` + `A` padding) and
   `X-Real-IP: 127.0.0.1`.
3. Record the number of successful challenge responses, elapsed time, peak
   cgroup memory, process exit status, and whether the kernel OOM-killed it.

## Results

| Cgroup `MemoryMax` | Result | Challenges issued | Elapsed | Peak memory |
|---|---:|---:|---:|---:|
| 256M | OOM-killed (`SIGKILL`, exit status `-9`) | 143 | 5.65 s | 243.0 MB |
| 512M | OOM-killed (`SIGKILL`, exit status `-9`) | 302 | 11.66 s | ~507 MB |

Observed memory cost: roughly **1.7 MB of RSS per challenge** with the 900 KiB
header, including stored challenge JSON and transient Go allocations.

A single challenge reflected **921,600 bytes** of the `User-Agent` into
`challenge.metadata` (921,654 bytes of metadata JSON) and produced a
~928 KB challenge page.

## Interpretation for a 64 GiB host

With the default memory store, `maxEntries = 10000` bounds stored challenge
records. At the measured ~1.7 MB RSS per entry, the store alone extrapolates to
roughly **17 GB** before the entry cap replaces old challenges. That is a real
memory-exhaustion/DoS vector and enough to kill a constrained container or
process, as demonstrated above.

It is likely **not enough to OOM-kill a 64 GiB host by itself** under the
default memory backend and default policy, because the 10,000-entry cap sits
below the host's available memory. Deployments with a smaller memory limit,
memory-unbounded/custom stores, or concurrent traffic that amplifies transient
allocations remain at risk. The host was not intentionally driven to full
64 GiB exhaustion during this validation.

## Reproduction

The bounded test harness in this repository is:

```bash
python3 tests/test_metadata_dos.py
```

It runs `betterAnusbis` as a non-amplifying control and, when an Anubis binary
is available, runs the same bounded burst against upstream Anubis and reports
the RSS delta and metadata reflection. All temporary scopes, policies, and
scripts from the remote validation were removed after the test; host memory
returned to its baseline.
