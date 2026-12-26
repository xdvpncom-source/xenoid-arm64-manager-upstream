#!/usr/bin/env bash
# Install the recovery companion on an existing compatible controller only.
set -euo pipefail
cd "$(dirname "$0")"
base=/opt/xenoid-fleet-panel
target=$base/loop-recovery
[[ $EUID == 0 && ! -L "$target" && -x "$base/current/venv/bin/python" ]]
sha256sum --check --status SHA256SUMS
"$base/current/venv/bin/python" -IB compatibility.py "$base/current"
case "$(systemctl show -p ActiveState --value xenoid-qa-recovery.service)" in
    inactive|failed) ;;
    *)
    echo 'Wait for the current recovery check to finish.' >&2
    exit 1
    ;;
esac
install -d -o root -g root -m 0755 "$target"
for file in play.py sleep_token.py host.py orphan_app.py compatibility.py debug_attempts.py debug_host.py debug_recovery.py controller.py; do
    install -o root -g root -m 0644 "$file" "$target/$file.new"
    mv -fT "$target/$file.new" "$target/$file"
done
for ext in service timer; do
    install -o root -g root -m 0644 "xenoid-qa-recovery.$ext" /etc/systemd/system/
done
systemctl daemon-reload
systemctl enable --now xenoid-qa-recovery.timer
systemctl is-active --quiet xenoid-qa-recovery.timer
