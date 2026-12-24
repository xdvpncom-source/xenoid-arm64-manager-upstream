"""Stage a trusted controller cache and restore missing build tools on a new host."""
from contextlib import ExitStack, contextmanager
import ctypes
import errno
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import sys
import tarfile
import tempfile


ROOT = Path("/")
OWNER = 0
SOURCE = Path("/var/lib/xenoid-build-seed")
SPOOL = Path("/tmp")
DESTINATIONS = {"sdk": Path("/opt/xenoid-fleet/toolchain/android-sdk"),
                "gradle": Path("/root/.gradle/caches/modules-2")}
COMPONENTS = {"sdk": ("platforms/android-35", "ndk/27.2.12479018", "cmake/3.22.1",
                      "build-tools/34.0.0", "build-tools/35.0.0", "platform-tools"),
              "gradle": ("files-2.1", "metadata-2.106")}
DIGEST = re.compile(r"[a-f0-9]{64}")
PRIVATE_NAME = re.compile(r"xenoid-seed\.[A-Za-z0-9]{10}")
MAX_ARCHIVE = 8 * 1024**3


class SeedError(OSError):
    pass


def _trusted(path, *, directory=False):
    info = path.lstat()
    kind = stat.S_ISDIR if directory else stat.S_ISREG
    if not kind(info.st_mode) or info.st_uid != OWNER or info.st_mode & 0o022:
        raise SeedError("Unsafe build seed owner, permissions or file type")
    return info


def _directory(path, *, create=False):
    current = ROOT
    _trusted(current, directory=True)
    for name in path.relative_to(ROOT).parts:
        current /= name
        if create:
            current.mkdir(mode=0o755, exist_ok=True)
        _trusted(current, directory=True)


def _verify(source, expected, *, copy=None, check=None):
    info = os.fstat(source.fileno())
    if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= MAX_ARCHIVE:
        raise SeedError("Invalid build seed archive")
    digest = hashlib.sha256()
    remaining = info.st_size
    while block := source.read(1024 * 1024):
        if check:
            check()
        remaining -= len(block)
        if remaining < 0:
            raise SeedError("Build seed changed during transfer")
        digest.update(block)
        if copy is not None:
            copy.write(block)
    if remaining or digest.hexdigest() != expected:
        raise SeedError("Build seed SHA-256 mismatch")


def _manifest(log):
    _directory(SOURCE)
    path = SOURCE / "sha256.json"
    if _trusted(path).st_size > 4096:
        raise SeedError("Invalid build seed manifest")
    try:
        hashes = json.loads(path.read_bytes())
    except ValueError as error:
        raise SeedError("Invalid build seed manifest") from error
    if (not isinstance(hashes, dict) or hashes.keys() != COMPONENTS.keys()
            or not all(isinstance(v, str) and DIGEST.fullmatch(v) for v in hashes.values())):
        raise SeedError("Expected SDK and Gradle SHA-256 digests")
    for kind in COMPONENTS:
        path = SOURCE / (kind + ".tar.gz")
        _trusted(path)
        with path.open("rb") as stream:
            _verify(stream, hashes[kind], check=log.check)
    return hashes


@contextmanager
def stage(ssh, log):
    """Controller only. Missing cache is optional; a broken one is an error."""
    try:
        SOURCE.lstat()
    except FileNotFoundError:
        yield []
        return
    hashes = _manifest(log)
    log.check()
    result = ssh.exec("umask 077; mktemp -d -- /tmp/xenoid-seed.XXXXXXXXXX", timeout=15, capture=1024)
    directory = result.stdout.decode("ascii", "replace").removesuffix("\n")
    if result.code or not re.fullmatch(r"/tmp/xenoid-seed\.[A-Za-z0-9]{10}", directory):
        raise SeedError("Invalid private directory for build seed")
    paths = [f"{directory}/{name}.tar.gz" for name in COMPONENTS]
    try:
        for path in paths:
            log.check()
            log.write(f"Uploading verified {Path(path).name} build seed.\n", force=True)
            ssh.upload(SOURCE / Path(path).name, path, log.check)
        log.check()
        yield [directory, hashes["sdk"], hashes["gradle"]]
    finally:
        # All paths above are fixed or matched against the complete mktemp pattern.
        try:
            result = ssh.exec(f"rm -f -- {' '.join(paths)} && rmdir -- {directory}", timeout=30, capture=1024)
            if result.code:
                raise SeedError("Remote build seed cleanup failed")
        except Exception:
            log.write("Could not remove the temporary build seed files.\n", force=True)


def _relative(value):
    name = PurePosixPath(value)
    if name.is_absolute() or ".." in name.parts or "\\" in value:
        raise SeedError("Unsafe build seed member path")
    return name


def _extract(snapshot, root, kind):
    """Write regular files first so no archive file is written through a link."""
    components = tuple(map(PurePosixPath, COMPONENTS[kind]))
    parents = {parent for component in components for parent in component.parents}
    seen, populated = set(), set()
    links, aliases = {}, {}
    remaining = 16 * 1024**3
    with tarfile.open(fileobj=snapshot, mode="r|gz") as archive:
        for item in archive:
            name = _relative(item.name)
            if name in seen or len(seen) >= 500_000 or item.size < 0:
                raise SeedError("Invalid or duplicate build seed member")
            seen.add(name)
            component = next((part for part in components if name.is_relative_to(part)), None)
            if item.isdir() and (component or name in parents):
                (root / name).mkdir(mode=0o755, parents=True, exist_ok=True)
                continue
            if component is None or name == component:
                raise SeedError("Unexpected build seed component")
            path = root / name
            path.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
            if item.type in (tarfile.REGTYPE, tarfile.AREGTYPE) and not item.issparse():
                remaining -= item.size
                if remaining < 0:
                    raise SeedError("Build seed is too large")
                with archive.extractfile(item) as source, path.open("xb") as target:
                    shutil.copyfileobj(source, target, 1024 * 1024)
                path.chmod(0o755 if item.mode & 0o111 else 0o644)
                if item.size:
                    populated.add(component)
            elif item.islnk():
                aliases[path] = root / _relative(item.linkname)
            elif item.issym() and item.linkname and not item.linkname.startswith("/"):
                links[path] = (item.linkname, root / component)
            else:
                raise SeedError("Unsupported build seed member")
    for path, target in aliases.items():
        chain = set()
        while target in aliases:
            if target in chain:
                raise SeedError("Build seed hard link cycle")
            chain.add(target)
            target = aliases[target]
        if not target.is_file():
            raise SeedError("Invalid build seed hard link")
        os.link(target, path)
    for path, (target, _) in links.items():
        path.symlink_to(target)
    for path, (_, component) in links.items():
        if not path.resolve(strict=True).is_relative_to(component):
            raise SeedError("Build seed symlink escapes its component")
    if populated != set(components):
        raise SeedError("Incomplete build seed")


def _publish(source, target):
    """Publish without replacing even an empty directory created concurrently."""
    libc = ctypes.CDLL(None, use_errno=True)
    if sys.platform == "darwin":
        result = libc.renamex_np(os.fsencode(source), os.fsencode(target), 4)  # RENAME_EXCL
    else:
        result = libc.renameat2(-100, os.fsencode(source), -100, os.fsencode(target), 1)  # RENAME_NOREPLACE
    if result:
        code = ctypes.get_errno()
        if code != errno.EEXIST:
            raise OSError(code, os.strerror(code))
        _trusted(target, directory=True)


def restore(directory, sdk, gradle):
    """Host only. Uploaded files may belong to a non-root SSH account."""
    directory = Path(directory)
    if (os.geteuid() != OWNER or directory.parent != SPOOL or not PRIVATE_NAME.fullmatch(directory.name)
            or not DIGEST.fullmatch(sdk) or not DIGEST.fullmatch(gradle)):
        raise SeedError("Invalid build seed arguments")
    with ExitStack() as stack:
        fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        stack.callback(os.close, fd)
        if os.fstat(fd).st_mode & 0o077:
            raise SeedError("Build seed upload directory must be private")
        snapshots, stages = {}, {}
        for kind, expected in (("sdk", sdk), ("gradle", gradle)):
            destination = DESTINATIONS[kind]
            _directory(destination, create=True)
            stages[kind] = Path(stack.enter_context(tempfile.TemporaryDirectory(
                dir=destination, prefix=".xenoid-seed-")))
            # Hash while copying to an anonymous root-private file. Never reopen
            # the supplied path after verification, even when SSH uses sudo.
            snapshot = stack.enter_context(tempfile.TemporaryFile(dir=stages[kind]))
            flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
            with os.fdopen(os.open(kind + ".tar.gz", flags, dir_fd=fd), "rb") as upload:
                _verify(upload, expected, copy=snapshot)
            snapshot.seek(0)
            snapshots[kind] = snapshot
        pending = []
        for kind, components in COMPONENTS.items():
            _extract(snapshots[kind], stages[kind], kind)
            snapshots[kind].close()
            for name in components:
                target = DESTINATIONS[kind] / name
                _directory(target.parent, create=True)
                try:
                    _trusted(target, directory=True)
                except FileNotFoundError:
                    pending.append((stages[kind] / name, target))
        for source, target in pending:
            _publish(source, target)
        return len(pending)


if __name__ == "__main__":
    if len(sys.argv) != 4:
        sys.exit("Usage: build_seed.py DIRECTORY SDK_SHA256 GRADLE_SHA256")
    try:
        count = restore(*sys.argv[1:])
    except (OSError, ValueError, RuntimeError, tarfile.TarError, EOFError) as error:
        sys.exit(f"Build seed rejected: {error}")
    print(f"Restored {count} missing build seed component(s).")
