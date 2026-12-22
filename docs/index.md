# Documentation

Start with [BEGINNER.md](../BEGINNER.md) if this is your first run.

| page | what it covers |
|---|---|
| [python.md](python.md) | the Python library: solver, challenges, client, sessions |
| [c-api.md](c-api.md) | the C ABI: solve/verify/utility functions, linking, dlopen |
| [goaway.md](goaway.md) | go-away `js-pow-sha256`: challenge/token, header-bound key, client |
| [anubis-browser-extensions.md](anubis-browser-extensions.md) | the draft Anubis PR 2156 browser extensions, and why they are a speed bump rather than a browser check |
| [anubis-challenge-policy-binding.md](anubis-challenge-policy-binding.md) | Anubis v1.29.x challenge method/extension confusion across policy rules (regression in #2165): full report and PoC |
| [anubis-additional-findings.md](anubis-additional-findings.md) | Additional Anubis v1.29.1 findings: subrequest `X-Original-Uri` policy bypass, CEL `userAgent` duplicate-header mismatch, CEL `query` ignoring `X-Forwarded-Uri`, `X-Real-IP` trust, OG tag prefetch |
| [metadata-dos.md](metadata-dos.md) | Live validation of the challenge-metadata memory-amplification DoS: cgroup OOM results, per-challenge RSS cost, and 64 GiB extrapolation |
| [crowdsec.md](crowdsec.md) | CrowdSec AppSec challenge: PoW, K_epoch via QuickJS, submit signing |
| [mikudom.md](mikudom.md) | MikuDOM: the fpscanner environment model (profiles, fsid, C/Python API) |
| [mcaptcha.md](mcaptcha.md) | mCaptcha: bincode String prefix, 128-bit score target, token flow |
| [altcha.md](altcha.md) | Altcha: iterated SHA-256/384/512 and PBKDF2 key prefix, v3 and v1 wire formats, PTX tier, payload |
| [bench-card.md](bench-card.md) | CrowdSec PoW: RTL cycles, 1 GHz/200 MHz rates, CPU and QEMU comparisons |
| [bindings.md](bindings.md) | Node (koffi FFI) and Go (cgo) bindings over the same .so |
| [mcp.md](mcp.md) | the C MCP server: tools, browser TLS impersonation, registering it with a client |
| [api-service.md](api-service.md) | the C HTTP API service: `/v1/solve`, `/v1/verify`, `/v1/fetch`, `/v1/fetch_raw`, `/v1/dump_headers`, `/v1/backends` |
| [cli.md](cli.md) | the command-line interface |
| [gpu.md](gpu.md) | CUDA, PTX, raw i915, Level Zero, Vulkan, OpenCL and TPU backends, env vars |
| [vpu.md](vpu.md) | the Intel VPU/NPU: why `sha256` is not ported, and the `make vpu-probe` first contact |
| [troubleshooting.md](troubleshooting.md) | common build and runtime errors |
| [development.md](development.md) | layout, building, regenerating kernels, tests |

See also: [README](../README.md), [SPEED](../SPEED.md), [SECURITY](../SECURITY.md),
[THIRD_PARTY_NOTICES](../THIRD_PARTY_NOTICES.md).
