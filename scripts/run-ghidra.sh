#!/usr/bin/env bash
# Headless Ghidra runner for TEE/firmware reverse engineering.
#
# Usage:
#   scripts/run-ghidra.sh <image> <script.java> [more-args...]
#
# Examples:
#   scripts/run-ghidra.sh images/tz.mbn count_mnem.java
#   scripts/run-ghidra.sh images/tz.mbn sysreg_inventory.java
#
# Notes:
#  - Imports fresh each run into a throwaway project (-deleteProject), so no state leaks
#    between images. For repeated analysis of one big image, drop -deleteProject and reuse
#    the project to skip re-analysis (~70s for a ~4MB tz.mbn).
#  - Language is forced to AArch64 LE v8A. Change -processor if analysing another arch.
#  - Only Java GhidraScripts are reliable headless. PyGhidra python scripts FAIL here.
set -euo pipefail

BASE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

# Point this at your Ghidra install (override with GHIDRA_HOME env var).
GHIDRA_HOME="${GHIDRA_HOME:-/home/mhohsadze/Downloads/ghidra_12.0.4_PUBLIC_20260303/ghidra_12.0.4_PUBLIC}"
ANALYZE="$GHIDRA_HOME/support/analyzeHeadless"

IMAGE="${1:?usage: run-ghidra.sh <image> <script.java> [args...]}"
SCRIPT="${2:?usage: run-ghidra.sh <image> <script.java> [args...]}"
shift 2 || true

[ -x "$ANALYZE" ] || { echo "analyzeHeadless not found at $ANALYZE (set GHIDRA_HOME)"; exit 1; }
[ -f "$IMAGE" ]   || { echo "image not found: $IMAGE"; exit 1; }

IMAGE_ABS="$(cd "$(dirname "$IMAGE")" && pwd)/$(basename "$IMAGE")"
PROJ_DIR="$BASE/projects"
PROJ_NAME="re_$(basename "$IMAGE")_$$"

"$ANALYZE" "$PROJ_DIR" "$PROJ_NAME" \
    -import "$IMAGE_ABS" \
    -processor AARCH64:LE:64:v8A \
    -scriptPath "$BASE/scripts/ghidra" \
    -postScript "$SCRIPT" "$@" \
    -deleteProject
