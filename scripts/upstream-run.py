#!/usr/bin/env python3
"""Run the pinned official Xenoid with one clean, reproducible root toolchain."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import platform
import pwd
import runpy
import stat
import subprocess
import sys
import time

COMMIT = '0a76ed95c3555cce945873b9591fba7e3ea2eb36'
REPOSITORY = 'https://github.com/Umiade/xenoid.git'
PREFIX = Path('/opt/xenoid-fleet')
PROJECT = PREFIX/'upstream'
BASE_IMAGE = 'redroid/redroid@sha256:b51bde9cef80f7bd7581148192f2b2f4d41f23c6344cfe88eceeb8ddd67490ee'
BASE_TAG = 'redroid/redroid:15.0.0_64only-latest'
BASE_PATH = '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin'
OUTPUT = 'native/xenoid-proxy-sandbox/xenoid-proxy-sandbox'
TOOL_KEYS = ('HOME', 'PATH', 'TMPDIR', 'JAVA_HOME', 'CARGO_HOME', 'RUSTUP_HOME',
             'ANDROID_HOME', 'ANDROID_SDK_ROOT', 'ANDROID_NDK_HOME', 'ANDROID_NDK_ROOT',
             'XENOID_NDK_VERSION', 'ANDROID_API', 'ANDROID_BUILD_TOOLS', 'XENOID_ANDROID_API')


def official_descriptor(source=None, *, memory_mb=2048):
    value = {'schema': 'dev.xenoid.fleet.official-upstream/v1',
            'source_commit': COMMIT, 'source_repository': REPOSITORY,
            'archetype': 'pixel-6-pro-a15', 'gpu_mode': 'guest',
            'display_refresh_hz': 60, 'cpus': 2, 'memory_mb': memory_mb,
            'base_image': BASE_IMAGE}
    if source and source.get('state') == 'compat':
        value['regen_compatibility'] = source['compatibility_sha256']
    return value


def need(condition, reason):
    if not condition:
        raise RuntimeError(reason)


def canonical_environment(toolchain=PREFIX/'toolchain'):
    """Source only our root-owned tool exports from a fixed minimal environment."""
    path = toolchain/'env.sh'
    info = path.lstat()
    need(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022
         and path.resolve() == path, 'untrusted_toolchain_environment')
    baseline = {'HOME': '/root', 'PATH': BASE_PATH, 'LANG': 'C', 'LC_ALL': 'C'}
    code = ('import json,os; print(json.dumps({k:os.environ[k] for k in '
            + repr(TOOL_KEYS) + ' if k in os.environ}))')
    p = subprocess.run(['/bin/bash', '--noprofile', '--norc', '-c',
                        'set -eu; . "$1"; exec /usr/bin/python3 -IB -c "$2"',
                        'upstream-tools', str(path), code], env=baseline,
                       stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30)
    need(p.returncode == 0, 'toolchain_environment_failed')
    env = json.loads(p.stdout)
    need(isinstance(env, dict) and set(env) <= set(TOOL_KEYS)
         and all(isinstance(v, str) and '\0' not in v for v in env.values())
         and env.get('HOME') == '/root' and env.get('PATH'), 'invalid_toolchain_environment')
    env.update(LANG='C', LC_ALL='C', DOCKER_CONTEXT='default',
               XENOID_PROJECT=str(PROJECT), PYTHONDONTWRITEBYTECODE='1')
    return env


def _git(*args):
    p = subprocess.run(['/usr/bin/git', '--no-optional-locks', '-C', str(PROJECT),
                        '-c', 'core.fsmonitor=false', *args],
                       stdin=subprocess.DEVNULL, capture_output=True, timeout=20)
    need(p.returncode == 0, 'official_git_check_failed')
    return p.stdout


def source_guard():
    need(PROJECT.resolve() == PROJECT, 'official_source_path_changed')
    need(_git('rev-parse', 'HEAD').decode().strip() == COMMIT, 'official_source_commit_changed')
    need(_git('remote', 'get-url', 'origin').decode().strip() == REPOSITORY,
         'official_source_repository_changed')
    path = Path(__file__).absolute().with_name('upstream-compatibility.py')
    info = path.lstat()
    need(path.resolve() == path and stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
         and not info.st_mode & 0o022, 'official_compatibility_helper_unsafe')
    spec = importlib.util.spec_from_file_location('upstream_compatibility', path)
    helper = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(helper)
    source = helper.verify_source(PROJECT, generated_output=OUTPUT)
    if not source['generated_changed']:
        return source
    # This one tracked binary is an official declared output, never a source input.
    sys.path.insert(0, str(PROJECT/'src'))
    from xenoid.artifacts import ArtifactBuilder
    builder = ArtifactBuilder(PROJECT, environment=dict(os.environ), read_only=True)
    builder._deadline = time.monotonic() + 55
    target = builder.catalog['proxySandbox']
    record = builder._load_record('proxySandbox', validate_objects=True)
    need(record is not None and builder._identity(target) ==
         (record.input_sha256, record.tool_sha256), 'official_generated_record_invalid')
    need(len(record.outputs) == 1 and record.outputs[0].path == OUTPUT
         and record.outputs[0].mode == 0o555, 'official_generated_output_invalid')
    output = record.outputs[0]
    path = PROJECT/OUTPUT
    need(path.resolve() == path, 'official_generated_output_unsafe')
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW), 'rb') as f:
        before = os.fstat(f.fileno())
        need(stat.S_ISREG(before.st_mode) and before.st_uid == 0 and before.st_nlink == 1
             and stat.S_IMODE(before.st_mode) == output.mode and before.st_size == output.size,
             'official_generated_output_unsafe')
        digest = hashlib.sha256()
        for chunk in iter(lambda: f.read(1024 * 1024), b''):
            digest.update(chunk)
        after = os.fstat(f.fileno())
    fields = ('st_dev', 'st_ino', 'st_mode', 'st_uid', 'st_nlink', 'st_size',
              'st_mtime_ns', 'st_ctime_ns')
    need(digest.hexdigest() == output.sha256
         and all(getattr(before, k) == getattr(after, k) == getattr(path.lstat(), k)
                 for k in fields), 'official_generated_output_changed')
    need(builder._load_record('proxySandbox', validate_objects=True) == record,
         'official_generated_record_changed')
    need(helper.verify_source(PROJECT, generated_output=OUTPUT) == source,
         'official_source_changed')
    return source


def build_artifacts(cpu_slots=2, deadline_seconds=7200):
    from xenoid.artifacts import ALL_TARGETS, ArtifactBuilder
    available = len(os.sched_getaffinity(0)) if hasattr(os, 'sched_getaffinity') else os.cpu_count() or 1
    need(1 <= cpu_slots <= available and 60 <= deadline_seconds <= 14400, 'invalid_build_budget')
    builder = ArtifactBuilder(PROJECT, environment=dict(os.environ), max_workers=2,
                              cpu_slots=cpu_slots)
    result = builder.ensure(ALL_TARGETS, deadline=time.monotonic() + deadline_seconds)
    source_guard()
    print(json.dumps(result, sort_keys=True), flush=True)
    return 0 if (result.get('ok') is True and result.get('status') == 'passed'
                 and set(result.get('targets', {})) == set(ALL_TARGETS)) else 1


def needs_base_image(arguments):
    args = list(arguments)
    while args and args[0].startswith('--'):
        value = args.pop(0)
        if value in ('--instance', '--format'):
            need(args, 'missing_original_cli_global_value')
            args.pop(0)
        elif value not in ('--json',) and not value.startswith(('--instance=', '--format=')):
            return False  # The original parser owns unknown flag errors.
    return bool(args and (args[0] in ('init', 'up') or args[:2] == ['instance', 'create']))


def verify_base_image():
    p = subprocess.run(['/usr/bin/docker', '--context', 'default', 'image', 'inspect', BASE_TAG],
                       stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30)
    need(p.returncode == 0, 'pinned_android15_base_missing')
    rows = json.loads(p.stdout)
    need(isinstance(rows, list) and len(rows) == 1 and rows[0].get('Architecture') == 'arm64'
         and rows[0].get('Os') == 'linux' and BASE_IMAGE in rows[0].get('RepoDigests', []),
         'pinned_android15_base_mismatch')


def main(argv=None):
    args = list(sys.argv[1:] if argv is None else argv)
    need(os.getuid() == os.geteuid() == 0 and pwd.getpwuid(0).pw_dir == '/root',
         'normal_root_account_required')
    need(platform.system() == 'Linux' and platform.machine() in ('aarch64', 'arm64'),
         'native_linux_arm64_required')
    env = canonical_environment()
    if dict(os.environ) != env:
        os.execve(sys.executable, [sys.executable, '-IB', str(Path(__file__).resolve()), *args], env)
    os.umask(0o022)
    source = source_guard()
    need(args, 'expected_upstream_runner_command')
    command, rest = args[0], args[1:]
    if command == 'profile':
        need(not rest, 'profile_takes_no_arguments')
        lifecycle = runpy.run_path(str(PREFIX/'control/upstream_lifecycle.py'))
        memory_mb = lifecycle['installation_memory_mb'](PREFIX/'official-upstream.json')
        print(json.dumps(official_descriptor(source, memory_mb=memory_mb), sort_keys=True), flush=True)
        return 0
    if command == 'environment':
        need(not rest, 'environment_takes_no_arguments')
        print(json.dumps(env, sort_keys=True), flush=True)
        return 0
    if command == 'run':
        need(rest and '--project-root' not in rest, 'expected_original_cli_arguments')
        if needs_base_image(rest):
            verify_base_image()
        os.chdir(PROJECT)
        os.execve(str(PROJECT/'xenoid'), [str(PROJECT/'xenoid'), *rest], env)
    if command == 'package-build':
        helper = PREFIX/'package-upstream-build.py'
        need(helper.is_file() and not helper.is_symlink(), 'official_archive_helper_missing')
        os.execve(sys.executable, [sys.executable, '-IB', str(helper), *rest], env)
    need(command == 'build', 'unsupported_upstream_runner_command')
    parser = argparse.ArgumentParser(description='Build all official targets with original validation')
    parser.add_argument('--cpu-slots', type=int, default=min(2, os.cpu_count() or 1))
    parser.add_argument('--deadline-seconds', type=int, default=7200)
    budget = parser.parse_args(rest)
    sys.path.insert(0, str(PROJECT/'src'))
    return build_artifacts(budget.cpu_slots, budget.deadline_seconds)


if __name__ == '__main__':
    try:
        sys.exit(main())
    except Exception as error:
        # Upstream reports its own structured build/runtime failures. Keep launcher
        # failures bounded without exposing inherited environment or tool stderr.
        print(json.dumps({'ok': False, 'error': str(error) if type(error) is RuntimeError
                          else type(error).__name__}), file=sys.stderr, flush=True)
        sys.exit(1)
