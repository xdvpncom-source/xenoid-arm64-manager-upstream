"""Publish an approved private Chrome bundle for panel-managed device creation."""

import hashlib
import json
import os
import re
import shlex
import stat
import tarfile
import threading
from pathlib import Path

from remote import RemoteError

SCHEMA = "dev.xenoid.fleet.chrome-baseline/v1"
ARCHIVE_LIMIT = 600 * 1024 * 1024
DIGEST = re.compile(r"[a-f0-9]{64}\Z")
APK_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,119}\.apk\Z")
STAGING = re.compile(r"/tmp/xenoid-fleet-chrome\.[A-Za-z0-9]{10}\Z")
REMOTE_CHECK = """set -eu
prefix=/opt/xenoid-fleet
baseline=$prefix/panel-chrome-baseline
if [ ! -e "$prefix" ] && [ ! -L "$prefix" ]; then exit 0; fi
[ -d "$prefix" ] && [ ! -L "$prefix" ] && [ "$(stat -c '%u:%g:%a' -- "$prefix")" = 0:0:755 ] || exit 1
if [ ! -e "$baseline" ] && [ ! -L "$baseline" ]; then exit 0; fi
[ -d "$baseline" ] && [ ! -L "$baseline" ] && [ "$(stat -c '%u:%g:%a' -- "$baseline")" = 0:0:700 ] || exit 1
stamp=$baseline/.archive-sha256
if [ ! -e "$stamp" ] && [ ! -L "$stamp" ]; then exit 0; fi
[ -f "$stamp" ] && [ ! -L "$stamp" ] && [ "$(stat -c '%u:%g:%a:%s' -- "$stamp")" = 0:0:600:65 ] || exit 1
cat -- "$stamp"
"""

REMOTE_PUBLISH = """set -eu
umask 077
source_archive=$1
expected=$2
prefix=/opt/xenoid-fleet
baseline=$prefix/panel-chrome-baseline
[ -d /opt ] && [ ! -L /opt ] && [ "$(stat -c '%u:%g:%a' -- /opt)" = 0:0:755 ] || exit 1
if [ ! -e "$prefix" ] && [ ! -L "$prefix" ]; then
  mkdir -m 0755 -- "$prefix" || [ -d "$prefix" ]
fi
[ -d "$prefix" ] && [ ! -L "$prefix" ] && [ "$(stat -c '%u:%g:%a' -- "$prefix")" = 0:0:755 ] || exit 1
exec 9>"$prefix/.panel-chrome-baseline.lock"
flock -w 90 9
if [ -e "$baseline" ] || [ -L "$baseline" ]; then
  [ -d "$baseline" ] && [ ! -L "$baseline" ] && [ "$(stat -c '%u:%g:%a' -- "$baseline")" = 0:0:700 ] || exit 1
fi
[ -f "$source_archive" ] && [ ! -L "$source_archive" ] || exit 1
stage=$(mktemp -d -- "$prefix/.chrome-incoming.XXXXXXXXXX")
trap 'rm -rf -- "$stage"' EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
mkdir -m 0700 -- "$stage/files"
install -o root -g root -m 0600 -- "$source_archive" "$stage/bundle.tar"
printf '%s  %s\\n' "$expected" "$stage/bundle.tar" | sha256sum --check --status
tar --extract --no-same-owner --no-same-permissions --file "$stage/bundle.tar" --directory "$stage/files"
chmod 0700 -- "$stage/files"
find "$stage/files" -mindepth 1 -maxdepth 1 -type f -exec chmod 0600 -- {} +
printf '%s\\n' "$expected" > "$stage/files/.archive-sha256"
if [ -e "$baseline" ]; then
  python3 - "$stage/files" "$baseline" <<'PY'
import ctypes
import os
import sys

libc = ctypes.CDLL(None, use_errno=True)
exchange = libc.renameat2
exchange.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint)
working_directory_fd, exchange_flag = -100, 2
if exchange(working_directory_fd, os.fsencode(sys.argv[1]), working_directory_fd,
            os.fsencode(sys.argv[2]), exchange_flag):
    code = ctypes.get_errno()
    raise OSError(code, os.strerror(code))
PY
else
  mv -T -- "$stage/files" "$baseline"
fi
"""


def file_fingerprint(info):
    return info.st_dev, info.st_ino, info.st_size, info.st_mode, info.st_uid, info.st_mtime_ns, info.st_ctime_ns


def validate_archive(stream, check):
    """Require the flat APK-only schema before uploading approved bytes."""
    with tarfile.open(fileobj=stream, mode="r|*") as archive:
        members = {}
        manifest = None
        total_size = 0
        for entry in archive:
            if entry.isdir() and entry.name in (".", "./"):
                continue
            name = entry.name.removeprefix("./")
            total_size += entry.size
            if (name in members or len(members) >= 32 or not entry.isreg() or entry.size <= 0
                    or total_size > ARCHIVE_LIMIT
                    or (name != "manifest.json" and not APK_NAME.fullmatch(name))):
                raise ValueError("invalid archive entry")
            with archive.extractfile(entry) as member:
                if name == "manifest.json":
                    if entry.size > 16_384:
                        raise ValueError("invalid archive manifest")
                    manifest = json.load(member)
                    members[name] = None
                else:
                    checksum = hashlib.sha256()
                    for block in iter(lambda: member.read(1_048_576), b""):
                        check()
                        checksum.update(block)
                    members[name] = checksum.hexdigest()
        if not isinstance(manifest, dict):
            raise ValueError("invalid archive manifest")
        manifest_keys = {"schema", "version_code", "chrome", "trichrome"}
        if (manifest.get("schema") != SCHEMA or set(manifest) != manifest_keys
                or type(manifest["version_code"]) is not int
                or manifest["version_code"] <= 0 or not isinstance(manifest["chrome"], list) or not manifest["chrome"]):
            raise ValueError("invalid archive manifest")
        chrome = manifest["chrome"]
        library = manifest["trichrome"]
        if library is None:
            raise ValueError("The panel Chrome baseline requires matching Trichrome")
        entries = [*chrome, library]
        names = set()
        for entry in entries:
            if not isinstance(entry, dict) or set(entry) != {"file", "sha256"}:
                raise ValueError("invalid APK manifest entry")
            name, expected = entry["file"], entry["sha256"]
            if (not isinstance(name, str) or not APK_NAME.fullmatch(name) or name in names or name not in members
                    or not isinstance(expected, str) or not DIGEST.fullmatch(expected)):
                raise ValueError("invalid APK manifest entry")
            names.add(name)
            if members[name] != expected:
                raise ValueError("manifest APK does not match its digest")
        if chrome[0]["file"] != "base.apk" or library["file"] != "trichrome.apk":
            raise ValueError("invalid archive APK order or library name")
        if names != set(members) - {"manifest.json"}:
            raise ValueError("manifest file set differs from archive")


class ChromeBaseline:
    @classmethod
    def configured(cls):
        path = os.environ.get("FLEET_CONTROL_CHROME_BASELINE")
        expected = os.environ.get("FLEET_CONTROL_CHROME_BASELINE_SHA256")
        return cls(path, expected) if path or expected else None

    def __init__(self, path, expected):
        self.path = Path(path) if path else None
        self.expected = expected
        self.validated = None
        self.lock = threading.Lock()

    def validate(self, check):
        if self.path is None or not self.path.is_absolute() or not self.expected or not DIGEST.fullmatch(self.expected):
            raise RemoteError("Configure an absolute private Chrome baseline archive path and its SHA-256")
        with self.lock:
            try:
                with os.fdopen(os.open(self.path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
                    info = os.fstat(stream.fileno())
                    fingerprint = file_fingerprint(info)
                    if (not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) not in (0o600, 0o640)
                            or info.st_uid not in (0, os.geteuid()) or not 0 < info.st_size <= ARCHIVE_LIMIT):
                        raise ValueError("invalid archive file")
                    if self.validated == fingerprint:
                        return
                    checksum = hashlib.sha256()
                    for block in iter(lambda: stream.read(1_048_576), b""):
                        check()
                        checksum.update(block)
                    if checksum.hexdigest() != self.expected:
                        raise ValueError("archive digest mismatch")
                    stream.seek(0)
                    validate_archive(stream, check)
                    if file_fingerprint(os.fstat(stream.fileno())) != fingerprint:
                        raise ValueError("archive changed during verification")
                    self.validated = fingerprint
            except (OSError, UnicodeError, ValueError, tarfile.TarError) as error:
                raise RemoteError("The private Chrome baseline archive failed validation") from error

    def stage(self, ssh, log):
        self.validate(log.check)
        log.check()
        remote = ssh.root(["bash", "-c", REMOTE_CHECK], timeout=15, capture=4096)
        if remote.code:
            raise RemoteError("The existing Chrome baseline path failed ownership validation")
        if remote.stdout == self.expected.encode() + b"\n":
            return
        prepared = ssh.exec("umask 077; mktemp -d -- /tmp/xenoid-fleet-chrome.XXXXXXXXXX", timeout=15, capture=2048)
        directory = prepared.stdout.decode(errors="replace").strip()
        if prepared.code or not STAGING.fullmatch(directory):
            raise RemoteError("Could not allocate a private staging directory for the Chrome baseline")
        target = directory + "/baseline.tar"
        try:
            log.write("Transferring the approved Chrome baseline.\n", force=True)
            ssh.upload(self.path, target, log.check)
            log.check()
            result = ssh.root(["bash", "-c", REMOTE_PUBLISH, "fleet-chrome-baseline", target, self.expected],
                              timeout=300, capture=4096)
            if result.code:
                raise RemoteError("The remote Chrome baseline failed verification or atomic publication")
            log.write("Verified and published the Chrome baseline.\n", force=True)
        finally:
            try:
                cleaned = ssh.exec(shlex.join(["rm", "-f", "--", target]) + " && " +
                                   shlex.join(["rmdir", "--", directory]), timeout=15, capture=2048)
                if cleaned.code:
                    raise RemoteError("Chrome baseline staging cleanup failed")
            except RemoteError:
                log.write("The temporary Chrome baseline staging directory could not be removed.\n", force=True)
