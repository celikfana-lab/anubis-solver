#!/usr/bin/env bash
# Superseded: the Vulkan kernels are raw SPIR-V assembly now.
# The checked-in source is src/vulkan/spvasm/*.spvasm; this wrapper keeps old
# commands working and rebuilds all four blobs + headers.
set -euo pipefail
exec "$(dirname "$0")/build_vulkan_spvasm.sh" "$@"
