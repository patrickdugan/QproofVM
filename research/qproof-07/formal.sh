#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
tmp=$(mktemp -d)
trap 'rm -r -- "$tmp"' EXIT
lean --version
lean -o "$tmp/QproofVM.olean" --root=../../Lean ../../Lean/QproofVM.lean
lean ../../Lean/Projection.lean
lean ../../Lean/BoundedEvidence.lean
lean FailClosed.lean
python3 check_trace.py "$1" > "$tmp/Trace.lean"
LEAN_PATH="$tmp" lean "$tmp/Trace.lean"
echo 'Lean accepted all four trace rows'
