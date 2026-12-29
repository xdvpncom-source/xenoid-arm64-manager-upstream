#!/usr/bin/env bash
# Local checkout alternative to the single-command GitHub release.
set -euo pipefail
cd "$(dirname "$0")"
if [[ $# == 1 && $1 == --check ]]; then
    exec python3 -IB panel/build.py
fi
[[ $# == 0 && $EUID == 0 ]] || { echo 'Usage: sudo bash install-panel.sh or bash install-panel.sh --check' >&2; exit 2; }
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
python3 -IB panel/build.py --output "$tmp/bundle"
bash "$tmp/bundle/install.sh" </dev/null
