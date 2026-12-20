"""Offline installer/clean-runner contracts; never provision a real host."""
import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from types import ModuleType, SimpleNamespace
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('upstream_runner', ROOT/'scripts/upstream-run.py')
runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)


class UpstreamProvisioning(unittest.TestCase):
    def test_installer_help_needs_no_privileged_host_actions(self):
        p = subprocess.run(['bash', str(ROOT/'install.sh'), '--help'],
                           capture_output=True, text=True, timeout=5)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn('--install-only', p.stdout)
        self.assertIn('--accept-android-licenses', p.stdout)
        self.assertIn('--artifact-sha256', p.stdout)

    def test_official_profile_is_a15_guest_60hz_and_digest_pinned(self):
        value = runner.official_descriptor()
        self.assertEqual(value, {
            'schema': 'dev.xenoid.fleet.official-upstream/v1',
            'source_commit': runner.COMMIT, 'source_repository': 'https://github.com/Umiade/xenoid.git',
            'archetype': 'pixel-6-pro-a15', 'gpu_mode': 'guest',
            'display_refresh_hz': 60, 'cpus': 2, 'memory_mb': 2048,
            'base_image': 'redroid/redroid@sha256:b51bde9cef80f7bd7581148192f2b2f4d41f23c6344cfe88eceeb8ddd67490ee'})

    def test_tool_environment_drops_ambient_build_overrides(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name).resolve()
            path = root/'env.sh'
            path.write_text("export CARGO_HOME='/root/.cache/rust-build/round2/cargo'\n"
                            "export RUSTUP_HOME='/root/.cache/rust-build/round2/rustup'\n"
                            "export JAVA_HOME='/usr/lib/jvm/java-17-openjdk-arm64'\n"
                            "export TMPDIR='/root/.cache/build-tmp'\n"
                            "export PATH='/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/snap/bin'\n")
            original = Path.lstat

            def fixture_root_info(value):
                result = original(value)
                if value == path:
                    return SimpleNamespace(st_mode=result.st_mode, st_uid=0)
                return result

            with mock.patch.object(Path, 'lstat', autospec=True, side_effect=fixture_root_info), \
                 mock.patch.dict(os.environ, {'CFLAGS': 'caller-override', 'XENOID_BUILD_JOBS': '999',
                                              'HOME': '/caller', 'PRIVATE_TOKEN': 'not-forwarded'}):
                env = runner.canonical_environment(root)
            self.assertEqual(env['HOME'], '/root')
            self.assertEqual(env['TMPDIR'], '/root/.cache/build-tmp')
            self.assertEqual(env['LANG'], 'C')
            self.assertEqual(env['LC_ALL'], 'C')
            for key in ('CFLAGS', 'XENOID_BUILD_JOBS', 'PRIVATE_TOKEN', 'LC_CTYPE'):
                self.assertNotIn(key, env)
            # A real isolated Python startup preserves this exact map; the
            # runner therefore reaches a fixed point after its clean exec.
            p = subprocess.run([sys.executable, '-IB', '-c',
                                'import json,os; print(json.dumps(dict(os.environ)))'],
                               env=env, text=True, capture_output=True, timeout=10)
            self.assertEqual(p.returncode, 0, p.stderr)
            actual = json.loads(p.stdout)
            if sys.platform == 'darwin':
                # macOS's Python injects this Apple-only variable. The runner
                # rejects macOS before exec; target Linux does not inject it.
                actual.pop('__CF_USER_TEXT_ENCODING', None)
            self.assertEqual(actual, env)

    def test_build_uses_original_full_api_and_actual_cpu_budget(self):
        calls = []
        module = ModuleType('xenoid.artifacts')
        module.ALL_TARGETS = ('daemon', 'proxySandbox')

        class Builder:
            def __init__(self, project, **kwargs):
                calls.append(('constructor', project, kwargs))

            def ensure(self, targets, **kwargs):
                calls.append(('ensure', targets, kwargs))
                return {'ok': True, 'status': 'passed',
                        'targets': {name: {'status': 'reused'} for name in targets}}

        module.ArtifactBuilder = Builder
        with mock.patch.dict(sys.modules, {'xenoid.artifacts': module}), \
             mock.patch.object(runner.os, 'sched_getaffinity', return_value={0, 1}, create=True), \
             mock.patch.object(runner, 'source_guard') as guard, \
             contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(runner.build_artifacts(2, 7200), 0)
        self.assertEqual(calls[0][2], {'environment': dict(os.environ), 'max_workers': 2, 'cpu_slots': 2})
        self.assertEqual(calls[1][1], module.ALL_TARGETS)
        self.assertEqual(set(calls[1][2]), {'deadline'})
        guard.assert_called_once_with()

    def test_partial_original_result_stays_failure(self):
        module = ModuleType('xenoid.artifacts')
        module.ALL_TARGETS = ('daemon', 'proxySandbox')
        module.ArtifactBuilder = lambda *a, **k: SimpleNamespace(ensure=lambda *a, **k:
            {'ok': True, 'status': 'passed', 'targets': {'daemon': {'status': 'built'}}})
        with mock.patch.dict(sys.modules, {'xenoid.artifacts': module}), \
             mock.patch.object(runner.os, 'sched_getaffinity', return_value={0, 1}, create=True), \
             mock.patch.object(runner, 'source_guard'), \
             contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(runner.build_artifacts(2, 7200), 1)

    def test_installer_applies_only_pinned_compatibility_before_build(self):
        text = (ROOT/'install.sh').read_text()
        for forbidden in ('nativebundle/', 'install-qa-addon',
                          'upgrade-proxy-control', 'docker rm', 'docker volume rm',
                          'device regenerate', 'update-grub', 'passwd '):
            self.assertNotIn(forbidden, text)
        self.assertIn('run setup --runtime-only', text)
        self.assertIn('pull --platform linux/arm64 "$base_image"', text)
        for name in ('scripts/upstream-compatibility.py', 'patches/regeneration-compat.json',
                     'patches/regeneration-compat.patch'):
            self.assertIn(name, text)
        apply = 'python3 -IB "$prefix/upstream-compatibility.py" apply --upstream "$upstream"'
        self.assertIn(apply, text)
        self.assertLess(text.index(apply), text.index('"${runner[@]}" run setup --runtime-only'))
        self.assertLess(text.index('"${runner[@]}" build'),
                        text.index('"$launcher" create "$selector" --if-missing'))

    def test_user_downloaded_archive_is_staged_with_unchanged_digest_check(self):
        text = (ROOT/'install.sh').read_text()
        stage = 'install -o root -g root -m 0600 -- "$artifact_archive" "$stage/upstream-build.tar.xz"'
        consume = 'package-build install --archive "$stage/upstream-build.tar.xz" --sha256 "$artifact_sha"'
        self.assertIn(stage, text)
        self.assertIn(consume, text)
        self.assertLess(text.index(stage), text.index(consume))

    def test_original_cli_argv_is_preserved(self):
        env = {'HOME': '/root', 'PATH': '/usr/bin', 'LANG': 'C', 'LC_ALL': 'C'}
        with mock.patch.object(runner, 'canonical_environment', return_value=env), \
             mock.patch.dict(os.environ, env, clear=True), \
             mock.patch.object(runner.os, 'getuid', return_value=0), \
             mock.patch.object(runner.os, 'geteuid', return_value=0), \
             mock.patch.object(runner.pwd, 'getpwuid', return_value=SimpleNamespace(pw_dir='/root')), \
             mock.patch.object(runner.platform, 'system', return_value='Linux'), \
             mock.patch.object(runner.platform, 'machine', return_value='aarch64'), \
             mock.patch.object(runner, 'source_guard'), \
             mock.patch.object(runner, 'verify_base_image') as image_guard, \
             mock.patch.object(runner.os, 'umask'), \
             mock.patch.object(runner.os, 'chdir'), \
             mock.patch.object(runner.os, 'execve', side_effect=SystemExit) as execute:
            with self.assertRaises(SystemExit):
                runner.main(['run', '--instance', 'phone-1', '--json', 'up'])
        self.assertEqual(execute.call_args.args,
                         (str(runner.PROJECT/'xenoid'),
                          [str(runner.PROJECT/'xenoid'), '--instance', 'phone-1', '--json', 'up'], env))
        image_guard.assert_called_once_with()

    def test_base_guard_only_for_original_create_and_up(self):
        for args in (['--instance', 'phone-1', '--json', 'up'], ['init'],
                     ['--format=json', 'instance', 'create', 'phone-1']):
            self.assertTrue(runner.needs_base_image(args))
        for args in (['setup', '--runtime-only'], ['--instance', 'phone-1', 'status'], ['stop']):
            self.assertFalse(runner.needs_base_image(args))

    def test_base_guard_requires_actual_arm64_pinned_repo_digest(self):
        row = {'Architecture': 'arm64', 'Os': 'linux', 'RepoDigests': [runner.BASE_IMAGE]}
        with mock.patch.object(runner.subprocess, 'run',
                               return_value=SimpleNamespace(returncode=0, stdout=json.dumps([row]))):
            runner.verify_base_image()
        row['RepoDigests'] = ['redroid/redroid@sha256:' + '0'*64]
        with mock.patch.object(runner.subprocess, 'run',
                               return_value=SimpleNamespace(returncode=0, stdout=json.dumps([row]))):
            with self.assertRaisesRegex(RuntimeError, 'pinned_android15_base_mismatch'):
                runner.verify_base_image()


if __name__ == '__main__':
    unittest.main()
