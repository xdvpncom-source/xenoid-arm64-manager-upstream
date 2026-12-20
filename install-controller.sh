#!/usr/bin/env bash
set -euo pipefail
root=$(cd -- "$(dirname -- "$0")" && pwd)
exec python3 -IB "$root/control/install_upstream_panel.py" "$@"
