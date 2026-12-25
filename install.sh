#!/usr/bin/env bash
# Provision pinned Xenoid with the manager's verified compatibility additions.
set -euo pipefail
umask 022
readonly prefix=/opt/xenoid-fleet
readonly revision=0a76ed95c3555cce945873b9591fba7e3ea2eb36
readonly repository=https://github.com/Umiade/xenoid.git
readonly base_image=redroid/redroid@sha256:b51bde9cef80f7bd7581148192f2b2f4d41f23c6344cfe88eceeb8ddd67490ee
readonly base_tag=redroid/redroid:15.0.0_64only-latest
readonly panel_artifact_sha=ef6d0bbb47d2b7b35c03734025696705bce181eb548be61ea9f5e91c2e5c5b89
panel_prebuilt=0
install_only=0
accept_licenses=0
artifact_archive=
artifact_sha=
seed=()
fail() { printf 'xenoid upstream installer: %s\n' "$*" >&2; exit 1; }
usage() {
    cat <<'EOF'
Usage: sudo -H bash install.sh [--install-only] [--accept-android-licenses]
       [--panel-prebuilt | --artifact-archive FILE --artifact-sha256 SHA256]
       sudo -H bash install.sh --controller [--check | --rollback] [--controller-root PATH]

Install pinned official Xenoid on fresh Ubuntu 24.04 ARM64. Source builds use
normal root HOME, validated SDK/NDK/Rust/Gradle and original ArtifactBuilder.
  --install-only                  Prepare and build without creating devices.
  --accept-android-licenses        Accept Android SDK licenses unattended.
  --build-seed DIR SDK_SHA GRADLE_SHA  Restore pinned build dependencies before setup.
  --panel-prebuilt                Load this release's pinned ARM64 artifacts.
  --artifact-archive FILE          Import a matching genuine build archive.
  --artifact-sha256 SHA256         Required independently trusted archive digest.
Run from a clone or unpacked release containing the installer and helpers.
BPF LSM must already be active; the installer does not change boot arguments,
reboot, migrate legacy deployments, or alter existing Android data.
EOF
}
if [[ ${1:-} == --controller ]]; then
    shift
    exec bash "$(dirname -- "${BASH_SOURCE[0]}")/install-controller.sh" "$@"
fi
while (( $# )); do
    case "$1" in
        --install-only) install_only=1; shift ;;
        --panel-prebuilt) panel_prebuilt=1; shift ;;
        --accept-android-licenses|--accept-android-sdk-licenses) accept_licenses=1; shift ;;
        --build-seed) (( $# >= 4 )) || fail 'Expected build directory and two SHA-256 values.'
            seed=("$2" "$3" "$4"); shift 4 ;;
        --artifact-archive) (( $# >= 2 )) || fail 'Missing archive path.'; artifact_archive=$2; shift 2 ;;
        --artifact-sha256) (( $# >= 2 )) || fail 'Missing archive digest.'; artifact_sha=$2; shift 2 ;;
        --help|-h) usage; exit 0 ;;
        *) fail "Unknown option $1. See --help." ;;
    esac
done
source_tree=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
if (( panel_prebuilt )); then
    [[ -z $artifact_archive && -z $artifact_sha ]] || fail 'Do not override the panel build archive.'
    artifact_archive="$source_tree/prebuilt/xenoid-arm64.tar.xz"
    artifact_sha=$panel_artifact_sha
fi
[[ -z $artifact_archive && -z $artifact_sha || -n $artifact_archive && $artifact_sha =~ ^[0-9a-f]{64}$ ]] || fail 'Supply both archive and SHA-256.'
[[ -z $artifact_archive || ( $artifact_archive == /* && -f $artifact_archive && ! -L $artifact_archive ) ]] || fail 'Use an absolute regular archive file.'
[[ $(uname -s) == Linux && $(uname -m) == aarch64 ]] || fail 'Use native ARM64 Linux.'
. /etc/os-release
[[ $ID == ubuntu && $VERSION_ID == 24.04 ]] || fail 'Use Ubuntu 24.04 LTS.'
[[ $EUID == 0 && ${HOME:-} == /root ]] || fail 'Run with sudo -H under the normal root account.'
[[ $(ps -p 1 -o comm=) == systemd ]] || fail 'A systemd host is required.'
[[ -z ${DOCKER_HOST:-} && -z ${DOCKER_CONTEXT:-} ]] || fail 'Use the local default Docker engine.'
[[ -r /sys/kernel/security/lsm && ,$(cat /sys/kernel/security/lsm), == *,bpf,* ]] || fail 'BPF LSM is inactive. Enable bpf in the host LSM boot configuration and reboot, then rerun; no boot configuration was changed.'
[[ -r /sys/kernel/btf/vmlinux ]] || fail 'The running kernel must expose vmlinux BTF.'
[[ -f ${BASH_SOURCE[0]} ]] || fail 'Run install.sh from a clone or unpacked release.'
for file in xenoid-fleet install-toolchain.sh scripts/repair-merged-lib64.py scripts/upstream-run.py scripts/package-upstream-build.py scripts/upstream-compatibility.py patches/regeneration-compat.json patches/regeneration-compat.patch control/android_tun.py control/android_webview.py control/upstream_lifecycle.py; do
    [[ -f $source_tree/$file && ! -L $source_tree/$file ]] || fail "Missing release file: $file"
done
[[ ! -L $prefix ]] || fail 'The install prefix must be a real directory.'
if [[ -e $prefix ]]; then
    [[ -d $prefix && $(stat -c '%u:%g:%a' "$prefix") == 0:0:755 ]] || fail 'Unsafe existing install prefix.'
    [[ -f $prefix/.official-install-revision && ! -L $prefix/.official-install-revision && $(cat "$prefix/.official-install-revision") == "$revision" ]] || fail 'Existing nonofficial deployment retained. Use a clean host or a separately planned migration.'
else
    install -d -o root -g root -m 0755 "$prefix"
    printf '%s\n' "$revision" > "$prefix/.official-install-revision"
    chmod 0644 "$prefix/.official-install-revision"
fi
[[ ! -L $prefix/.install.lock ]] || fail 'Unsafe installer lock.'
exec 9>"$prefix/.install.lock"
flock -x 9
stage=$(mktemp -d "$prefix/.official-install.XXXXXXXX")
trap 'rm -rf -- "$stage"' EXIT
export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
apt_ready=0
package_installed() { [[ $(dpkg-query -W -f='${db:Status-Abbrev}' "$1" 2>/dev/null || true) == 'ii ' ]]; }
install_packages() {
    local name
    local missing=()
    for name in "$@"; do package_installed "$name" || missing+=("$name"); done
    if (( ${#missing[@]} )); then
        if (( ! apt_ready )); then apt-get update; apt_ready=1; fi
        apt-get install --no-remove -y --no-install-recommends "${missing[@]}"
    fi
}
install_packages ca-certificates curl git gnupg python3 sudo kmod adb e2fsprogs xz-utils \
    build-essential clang llvm libbpf-dev libelf-dev zlib1g-dev libssl-dev pkg-config \
    cmake ninja-build openjdk-17-jdk-headless unzip zip file rsync iptables
kernel=$(uname -r)
[[ -d /lib/modules/$kernel/build ]] || install_packages "linux-headers-$kernel"
if ! command -v bpftool >/dev/null || ! bpftool version >/dev/null 2>&1; then install_packages "linux-tools-$kernel"; fi
bpftool version >/dev/null || fail 'bpftool is unavailable for the running kernel.'
if ! modinfo binder_linux >/dev/null 2>&1 && [[ ! -d /sys/module/binder_linux ]]; then install_packages "linux-modules-extra-$kernel"; fi
for module in ip_tables ip6_tables; do
    if ! modinfo "$module" >/dev/null 2>&1 && [[ ! -d /sys/module/$module ]]; then install_packages "linux-modules-extra-$kernel"; fi
done
modprobe -a ip_tables ip6_tables

if ! command -v docker >/dev/null; then
    for name in docker.io podman-docker containerd runc; do
        package_installed "$name" && fail "Existing $name retained; prepare Docker CE with Buildx separately."
    done
    install -d -m 0755 /etc/apt/keyrings
    [[ ! -e /etc/apt/sources.list.d/docker.sources && ! -e /etc/apt/sources.list.d/docker.list ]] || fail 'Existing Docker package source retained.'
    curl --proto '=https' --tlsv1.2 -fsSL --retry 3 https://download.docker.com/linux/ubuntu/gpg -o "$stage/docker.asc"
    fingerprint=$(gpg --homedir "$stage" --batch --show-keys --with-colons "$stage/docker.asc" | awk -F: '$1=="pub" {primary=1} $1=="fpr" && primary {print $10; primary=0}')
    [[ $fingerprint == 9DC858229FC7DD38854AE2D88D81803C0EBFCD88 ]] || fail 'Docker signing key fingerprint mismatch.'
    install -m 0644 "$stage/docker.asc" /etc/apt/keyrings/xenoid-fleet-docker.asc
    cat > "$stage/docker.sources" <<'EOF'
Types: deb
URIs: https://download.docker.com/linux/ubuntu
Suites: noble
Components: stable
Architectures: arm64
Signed-By: /etc/apt/keyrings/xenoid-fleet-docker.asc
EOF
    install -m 0644 "$stage/docker.sources" /etc/apt/sources.list.d/docker.sources
    apt_ready=0
    install_packages docker-ce docker-ce-cli containerd.io docker-buildx-plugin
elif ! docker buildx version >/dev/null 2>&1 && package_installed docker-ce; then
    install_packages docker-buildx-plugin
fi
systemctl enable --now docker.service
docker buildx version >/dev/null || fail 'Docker Buildx is required.'
[[ $(docker context inspect default --format '{{.Endpoints.docker.Host}}') == unix:///var/run/docker.sock || $(docker context inspect default --format '{{.Endpoints.docker.Host}}') == unix:///run/docker.sock ]] || fail 'Use the local default Docker socket.'
[[ $(docker --context default info --format '{{.Architecture}}') == aarch64 ]] || fail 'Docker must report a native ARM64 engine.'
[[ $(docker --context default info --format '{{json .DriverStatus}}') == *io.containerd.snapshotter.v1* ]] || fail 'Docker containerd image store is required; existing engine configuration was retained.'

upstream=$prefix/upstream
if [[ -e $upstream || -L $upstream ]]; then
    [[ -d $upstream/.git && ! -L $upstream && $(git -C "$upstream" rev-parse HEAD) == "$revision" && $(git -C "$upstream" remote get-url origin) == "$repository" ]] || fail 'Existing upstream checkout differs from the official pin.'
else
    git init -q "$stage/upstream"
    git -C "$stage/upstream" remote add origin "$repository"
    git -C "$stage/upstream" fetch -q --depth=1 origin "$revision"
    [[ $(git -C "$stage/upstream" rev-parse FETCH_HEAD) == "$revision" ]] || fail 'Official source revision mismatch.'
    git -C "$stage/upstream" checkout -q --detach FETCH_HEAD
    mv "$stage/upstream" "$upstream"
fi
install -o root -g root -m 0755 "$source_tree/scripts/upstream-compatibility.py" "$prefix/upstream-compatibility.py"
install -o root -g root -m 0644 "$source_tree/patches/regeneration-compat.json" "$prefix/regeneration-compat.json"
install -o root -g root -m 0644 "$source_tree/patches/regeneration-compat.patch" "$prefix/regeneration-compat.patch"
python3 -IB "$prefix/upstream-compatibility.py" apply --upstream "$upstream"
if (( ${#seed[@]} )); then
    python3 -IB "$source_tree/control/build_seed.py" "${seed[@]}"
fi
XENOID_ACCEPT_ANDROID_SDK_LICENSES=$accept_licenses bash "$source_tree/install-toolchain.sh" "$prefix/toolchain"
install -o root -g root -m 0755 "$source_tree/scripts/upstream-run.py" "$prefix/upstream-run.py"
install -o root -g root -m 0755 "$source_tree/scripts/package-upstream-build.py" "$prefix/package-upstream-build.py"
runner=(/usr/bin/python3 -IB "$prefix/upstream-run.py")
# Linux setup is runtime-only; it does not fetch the selected Android base.
"${runner[@]}" run setup --runtime-only
docker --context default pull --platform linux/arm64 "$base_image"
docker --context default image inspect "$base_image" > "$stage/base.json"
python3 - "$stage/base.json" "$base_image" <<'PYBASE'
import json,sys
v=json.load(open(sys.argv[1]))
assert len(v)==1 and v[0]['Architecture']=='arm64' and v[0]['Os']=='linux'
assert sys.argv[2] in v[0].get('RepoDigests',[])
PYBASE
docker --context default tag "$base_image" "$base_tag"
[[ $(docker --context default image inspect "$base_tag" --format '{{.Id}}') == $(docker --context default image inspect "$base_image" --format '{{.Id}}') ]] || fail 'Android 15 local tag verification failed.'
if [[ -n $artifact_archive ]]; then
    # A release downloaded/extracted by the invoking user is not root-owned.
    # Stage its unchanged bytes privately; the helper still verifies the
    # independently supplied archive digest and every original artifact.
    install -o root -g root -m 0600 -- "$artifact_archive" "$stage/upstream-build.tar.xz"
    printf 'Checking ARM64 build archive against the installed source and tools.\n'
    import_options=()
    if (( panel_prebuilt )); then import_options+=(--panel-prebuilt); fi
    if "${runner[@]}" package-build install --archive "$stage/upstream-build.tar.xz" --sha256 "$artifact_sha" --upstream "$upstream" "${import_options[@]}"; then
        printf 'ARM64 build archive verified and imported.\n'
    else
        rc=$?
        # Matching records are already verified. Only the original builder
        # may materialize outputs or build the targets reported as mismatches.
        if (( ! panel_prebuilt || rc != 3 )); then exit "$rc"; fi
        printf 'ARM64 toolchain changed. Reusing verified targets and rebuilding unmatched targets from pinned source.\n'
        artifact_archive=
    fi
fi
# The link step uses three libraries from the upstream build image. The
# Android guest keeps the selected Android 15 digest.
if [[ -z $artifact_archive ]]; then
    build_image=redroid/redroid@sha256:5a42a569ee1d7c71796c0385e906cbaa4c3e0a162a56d9f26b29bdb1befac13b
    docker --context default image inspect "$build_image" >/dev/null 2>&1 ||
        docker --context default pull --platform linux/arm64 "$build_image"
    (cd "$upstream" && bash scripts/platform-libs.sh libbinder_ndk.so libcamera_metadata.so libcutils.so)
fi
# The original builder validates all current source/tool identities and objects.
"${runner[@]}" build | tee "$stage/build-result.json"
python3 - "$stage/build-result.json" <<'PYBUILD'
import json, sys
result = json.load(open(sys.argv[1]))
targets = result['targets']
reused = sum(row['status'] == 'reused' for row in targets.values())
print(f"ARM64 build complete. Reused {reused}/{len(targets)} targets in {result['durationMs']} ms.")
PYBUILD
install -d -o root -g root -m 0755 "$prefix/control"
install -o root -g root -m 0644 "$source_tree/control/upstream_lifecycle.py" "$prefix/control/upstream_lifecycle.py"
"${runner[@]}" profile > "$stage/official-upstream.json"
install -o root -g root -m 0644 "$stage/official-upstream.json" "$prefix/official-upstream.json"
install -o root -g root -m 0755 "$source_tree/xenoid-fleet" "$prefix/xenoid-fleet"
install -o root -g root -m 0644 "$source_tree/control/android_tun.py" "$prefix/control/android_tun.py"
install -o root -g root -m 0644 "$source_tree/control/android_webview.py" "$prefix/control/android_webview.py"
launcher=/usr/local/bin/xenoid-fleet
if [[ -e $launcher || -L $launcher ]]; then
    [[ -L $launcher && $(readlink "$launcher") == "$prefix/xenoid-fleet" ]] || fail 'Existing launcher was retained.'
else
    ln -s "$prefix/xenoid-fleet" "$launcher"
fi
if (( ! install_only )); then
    "$launcher" capacity --json > "$stage/capacity.json"
    selector=$(python3 - "$stage/capacity.json" <<'PYCAP'
import json,sys
v=json.load(open(sys.argv[1])); n=v.get('recommended_count')
assert v.get('ok') is True and type(n) is int and n>=0
assert v.get('swap_capacity_ok') is True or n==0
print(','.join(str(i)for i in range(1,n+1)))
PYCAP
)
    [[ -z $selector ]] || "$launcher" create "$selector" --if-missing
fi
printf 'Installed official Xenoid %s. List with sudo -H xenoid-fleet list.\n' "$revision"
