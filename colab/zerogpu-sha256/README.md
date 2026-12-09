---
title: SHA256 PTX ZeroGPU A/B
emoji: ⚡
colorFrom: purple
colorTo: indigo
sdk: gradio
sdk_version: 5.0.0
app_file: app.py
pinned: false
---
SHA-256 hand-written PTX kernel A/B on ZeroGPU (RTX Pro 6000 Blackwell, sm_120).
Loads PTX via the CUDA driver API; verifies every digest against hashlib.

## Deploying

ZeroGPU hosting needs a plan that permits non-static Spaces: creating even a
public CPU-only Gradio Space on a free account returns `402 Payment Required`
(checked 2026-12-09), so this could not be pushed from the session that wrote it.
With PRO:

```bash
huggingface-cli repo create sha256-ptx-zerogpu --type space --space-sdk gradio
huggingface-cli upload sha256-ptx-zerogpu . --repo-type space
# then in the Space settings pick ZeroGPU hardware, or:
python -c "from huggingface_hub import HfApi; from huggingface_hub.hf_api import SpaceHardware; \
HfApi().request_space_hardware('YOU/sha256-ptx-zerogpu', SpaceHardware.ZERO_A10G)"
```

The app spends ~30 s of GPU quota per run (4 kernels x 4 reps at 2^28 nonces,
plus 5 driver JITs).
