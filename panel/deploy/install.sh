#!/usr/bin/env bash
# Run only from a verified release bundle. No database or credentials come from it.
set -euo pipefail
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
unset PYTHONHOME PYTHONPATH
umask 022
cd "$(dirname "$0")"
sha256sum --strict --status -c SHA256SUMS || { echo 'Panel checksum failure' >&2; exit 1; }
if [[ $# == 1 && $1 == --check ]]; then
    echo 'Verified the complete panel payload. No system changes.'
    exit 0
fi
[[ $# == 0 && $EUID == 0 ]] || { echo 'Use sudo on a fresh Ubuntu 24.04 system.' >&2; exit 2; }
source /etc/os-release
[[ $ID == ubuntu && $VERSION_ID == 24.04 && -d /run/systemd/system ]] ||
    { echo 'An Ubuntu 24.04 server running systemd is required.' >&2; exit 2; }
base=/opt/xenoid-fleet-panel
network=/opt/xenoid-foxi-network
state=/var/lib/xenoid-fleet-control
cfg=/etc/xenoid-fleet-panel
ctl=xenoid-fleetctl
web=xenoid-fleetweb
group=xenoid-fleet-control
services=(xenoid-fleet-control.service xenoid-fleet-panel.service xenoid-fleet-https.service)
timers=(xenoid-qa-recovery.timer xenoid-vpn-health.timer xenoid-foxi-network.timer)
units=("${services[@]}" "${timers[@]}" xenoid-qa-recovery.service xenoid-vpn-health.service xenoid-foxi-network.service)
refuse() { echo 'Existing Fleet installation or reserved path. Refusing to overwrite.' >&2; exit 3; }
exec 9>/run/xenoid-fleet-install.lock
flock -n 9 || refuse
for path in "$base" "$cfg" "$state" "$network" /var/lib/xenoid-fleet-panel-web \
            /run/xenoid-fleet-control /run/xenoid-vpn-health /usr/local/bin/fleet-control \
            /etc/xenoid-foxi-network /var/lib/xenoid-foxi-network \
            /etc/systemd/system/xenoid-fleet-control.service.d \
            /etc/tmpfiles.d/xenoid-vpn-health.conf; do
    [[ ! -e $path && ! -L $path ]] || refuse
done
for unit in "${units[@]}"; do
    [[ $(systemctl show -p LoadState --value "$unit") == not-found ]] || refuse
done
for name in "$ctl" "$web" "$group"; do
    if getent passwd "$name" >/dev/null || getent group "$name" >/dev/null; then refuse; fi
done
/usr/bin/python3 -IB - <<'PY'
import socket
for port in (8789, 9449):
    with socket.socket() as sock:
        sock.bind(('0.0.0.0', port))
PY

export DEBIAN_FRONTEND=noninteractive
apt-get update -q
# Keep an existing nginx independent. A new nginx package must not open port 80.
masked=0
unmask_default() {
    if (( masked )); then
        systemctl unmask --runtime nginx.service
        systemctl disable nginx.service
        masked=0
    fi
}
trap unmask_default EXIT
if [[ $(systemctl show -p LoadState --value nginx.service) == not-found ]]; then
    systemctl mask --runtime nginx.service
    masked=1
fi
apt-get install -y --no-install-recommends python3-venv openssl ca-certificates nginx curl aapt
unmask_default
trap - EXIT
test -x /usr/bin/aapt
# Install only files listed in the verified release manifest.
mkdir -m 755 "$base"
trap 'echo "Installation incomplete. Inspect the error before retrying. No existing state was replaced." >&2' ERR
for tree in current loop-recovery network; do
    destination=$base/$tree
    if [[ $tree == network ]]; then destination=$network; fi
    mkdir -m 755 "$destination"
    while read -r digest file; do
        [[ $file == "$tree/"* ]] || continue
        install -D -m 0644 "$file" "$destination/${file#*/}"
    done < SHA256SUMS
done
install -m 644 requirements.txt SHA256SUMS "$base/"
current=$base/current
chmod 755 "$current/fleet-control" "$base/loop-recovery/install-deadline.sh"
/usr/bin/python3 -IB "$base/loop-recovery/compatibility.py" "$current" >/dev/null
/usr/bin/python3 -Im venv "$current/venv"
python="$current/venv/bin/python"
"$python" -Im pip install --disable-pip-version-check --only-binary=:all: -r requirements.txt
"$python" -Im pip check
groupadd --system "$group"
useradd --system --no-create-home --home-dir "$state" --gid "$group" --shell /usr/sbin/nologin "$ctl"
useradd --system --no-create-home --home-dir /var/lib/xenoid-fleet-panel-web --user-group \
    --groups "$group" --shell /usr/sbin/nologin "$web"
install -d -o "$ctl" -g "$group" -m 0700 "$state"
install -d -o root -g "$web" -m 0750 "$cfg"
install -m 0644 nginx.conf "$cfg/"
(
    umask 077
    openssl rand -hex 24 >"$cfg/admin-password"
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
        -keyout "$cfg/server.key" -out "$cfg/server.crt" -days 365 \
        -subj '/CN=xenoid-fleet' -addext 'subjectAltName=DNS:localhost,IP:127.0.0.1'
)
chgrp "$web" "$cfg/admin-password"
chmod 0640 "$cfg/admin-password"
install -d -o "$ctl" -g "$group" -m 0700 /var/lib/xenoid-foxi-network
install -D -m 0644 limits.conf /etc/systemd/system/xenoid-fleet-control.service.d/limits.conf
"$python" -IB "$current/bootstrap_config.py"
install -m 0755 fleet-control-launcher /usr/local/bin/fleet-control
install -m 0644 "${units[@]}" /etc/systemd/system/
install -m 0644 xenoid-vpn-health.conf /etc/tmpfiles.d/
systemd-tmpfiles --create /etc/tmpfiles.d/xenoid-vpn-health.conf
systemctl daemon-reload
systemctl enable --now "${services[@]}"
curl -fsS --noproxy '*' --cacert "$cfg/server.crt" --retry 15 --retry-all-errors --retry-delay 1 \
    --max-time 5 https://127.0.0.1:9449/api/session >/dev/null
systemctl start xenoid-qa-recovery.service xenoid-vpn-health.service xenoid-foxi-network.service
systemctl show -p Environment --value xenoid-fleet-control.service | grep -qw 'FLEET_CONTROL_WORKERS=22'
test -s /var/lib/xenoid-foxi-network/status.json
systemctl enable --now "${timers[@]}"
for unit in "${services[@]}" "${timers[@]}"; do systemctl is-active --quiet "$unit"; done
echo 'Fleet is ready at https://SERVER-IP:9449/ (admin).'
echo 'Read the generated password locally with sudo cat /etc/xenoid-fleet-panel/admin-password'
echo 'Compare the certificate fingerprint before signing in, or configure a trusted certificate.'
openssl x509 -in "$cfg/server.crt" -noout -fingerprint -sha256
