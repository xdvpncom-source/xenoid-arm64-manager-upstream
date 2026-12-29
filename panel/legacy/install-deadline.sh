#!/usr/bin/env bash
# Install beside an existing compatible recovery companion, with explicit scope.
set -euo pipefail
cd "$(dirname "$0")"
base=/opt/xenoid-fleet-panel
target="$base/loop-recovery"
settings="$target/deadline-targets.json"
[[ $EUID == 0 && -d "$target" && ! -L "$target" && -f "$settings" && ! -L "$settings" ]]
[[ -x "$base/current/venv/bin/python" ]]
sha256sum --check --status SHA256SUMS.deadline
cmp host.py "$target/host.py"
cmp controller.py "$target/controller.py"
for file in deadline.py deadline_host.py; do
    install -o root -g root -m 0644 "$file" "$target/$file.new"
    mv -fT "$target/$file.new" "$target/$file"
done
(
    cd "$base/current"
    runuser -u xenoid-fleetctl -- venv/bin/python -B "$target/deadline.py" --preview
)
for ext in service timer; do
    install -o root -g root -m 0644 "xenoid-qa-deadline.$ext" /etc/systemd/system/
done
systemctl daemon-reload
systemctl enable --now xenoid-qa-deadline.timer
systemctl is-active --quiet xenoid-qa-deadline.timer

