#!/usr/bin/env python3
"""Verify or apply the exact manager compatibility patch to the pinned core."""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import sys
import tempfile

BASE_COMMIT = '0a76ed95c3555cce945873b9591fba7e3ea2eb36'
MANIFEST_SHA256 = 'd762d2e03cb3ea8f1bcf3b18bcc42672f3706cfb65e813f026d3c9afbdb949a4'
RECOVERY_PARENT_SHA256 = '582782f213a16299cf3ef2329b93784044ab68c45569607427b6e0c210442a1a'
RECOVERY_PARENT_PATCH = '5f18f3717c48020a42c21d0877f55675a0fa962cab8c6f981a31dee65f1aca4a'
RECOVERY_ADDITIONS = frozenset(('runtime/engine/xenoid-proxy-agent.py', 'src/xenoid/cli/features.py', 'src/xenoid/cli/parser.py'))
RECOVERY_PARENT_FILES = {
    'runtime/engine/xenoid-proxy-engine.py': 'b5887b40fbb3ecd2d16777743b6eaa795b2e3752ef6f109d08ba9c5c33839231',
    'src/xenoid/backend/proxy.py': '5aa2479f67ad1536f2c27d37f4c8ef692a7198d06944be9a1e7e7c23c2a1f977',
    'src/xenoid/daemon_client.py': '3ac8632bf459b186b697b5f95a1e42a2d7470ada1ad71f4161a2374f81778147',
}
SCHEMA = 'dev.xenoid.regeneration-compat/v1'
GENERATED = 'native/xenoid-proxy-sandbox/xenoid-proxy-sandbox'
SHA = re.compile(r'[0-9a-f]{64}')
INSTALLER_PREVIOUS_MANIFEST_SHA256 = '77200aa681d5954e56bd6302a92b0393f99d1fb3dfecb2b311b0134299eccf33'
INSTALLER_PREVIOUS_MANIFEST_RAW = b'{"base_commit":"0a76ed95c3555cce945873b9591fba7e3ea2eb36","files":[{"after":"97c8f56a392f52ab715a996390d912a3ae67437d88e8fac6876f1ac7c29d6d02","before":"0842cdf4bf75b3dca3d4237750ece14628f30cc7f2acf5471fc642015fdc815e","mode":"0644","path":"daemon/app/src/main/java/dev/xenoid/daemon/LocationIdentityManager.java"},{"after":"a4641afb83bbd5bd987c4a18429950c764c7f68ed86a04c3831dc13d7263d7fd","before":null,"mode":"0644","path":"daemon/app/src/main/java/dev/xenoid/daemon/UserUiPreferences.java"},{"after":"90aa78c1b8df6649debb1efd5d2a5a8d5a116ac1f217d132e0d38bdcb959ba2f","before":"2dc0a2681ada17e8240a77c5476b33d3837a73e73d8b96b22eac52caea2ccd9c","mode":"0644","path":"data/cellular/carriers.json"},{"after":"a8a7dc58d06ed10762e365d66cba61e290418a90485ac6d93f662e109b74e7c0","before":"2b62e0e73077ee34fa2b3f20fff4b9e01837d1b30d1e42fc0fa63f55874488fc","mode":"0644","path":"data/cellular/provenance.json"},{"after":"d60aba438a79c5739c47e1ca608c369b94622d99d4a5a501d5bc961f4d6e09f5","before":"dd2acb9f2beeafd7113b3cab40f6a273c56f5390cc9c4af6eb3f96beb988589e","mode":"0644","path":"native/xenoid-zygote/xenoid_gles_vk.c"},{"after":"e91d5b967763e081dd17c396a42aca6a27f40b284e7007ca8d6f3b3e139ea3bd","before":"f43fbf94f36030c759016a96a731c53d03f4dc16ce7e8b6aa3d93543b1ce8629","mode":"0755","path":"scripts/make-runtime-context.sh"},{"after":"2ffb195f75d1af7f8a8428ff43c2d68f3420610858978119b60048e0d63c9833","before":"475dc800f4b4480d01f86d5a24a33f7975b76d52aa3d4d099a589028d3ca1c91","mode":"0644","path":"src/xenoid/cellular.py"},{"after":"7f469dadd86edb3f243f0e7ca713993a091d60e89705b086264a41be4f205407","before":"83eb4bb0eaea5ed6d491aaeb1cc34d244c5de2956dfe2d8572e0cd9f5d96b705","mode":"0644","path":"src/xenoid/cli/device.py"},{"after":"70374d92ded257eb614e5845a95ccba378d96be0f0749ac11b6d7b6d3fc427f3","before":"e22d3d9b11fc1f53bb1e4da243384bcac5da58a996bf3ba1a5ea73b92eef8c17","mode":"0644","path":"src/xenoid/device_identity.py"},{"after":"875b0bc4d425fb34dd3e559c89eff8f1e24cd33cfc05427f7d296cd21f44df9f","before":"9c1d0eb4cc6f74849ebc17ce15e03984bbeee4325b1b4ddbf0405884ec1e73fe","mode":"0644","path":"src/xenoid/location.py"},{"after":"0d3053bbbfddc10b9991e08e683339c88ea1b43f48cc2470dda1b36b3650edcc","before":"f988669769e3873f6d3d789e2414ad6e4437e25639ac82cf2e44035a0f253c05","mode":"0644","path":"src/xenoid/protection.py"},{"after":"ed04b0a1a11a64086f1ef230c4bc61e11ad40c3176b0fd36dd3ae1c44658b31c","before":"5ef25cf0bd0e6b5d8d1ad713f189824cb37b036d65497ff85f680ad81d1be787","mode":"0644","path":"src/xenoid/runtime_image.py"}],"patch_sha256":"c60d4fd7eef89ed406cbbc43529a77032b15fc17c749abfdab594dc27e6a40e4","schema":"dev.xenoid.regeneration-compat/v1"}\n'
INSTALLER_ADDITIONS = frozenset(('daemon/app/src/main/java/dev/xenoid/daemon/RootHelper.java',))
PREVIOUS_MANIFEST_SHA256 = '748301ce2fbf9715bb93676b624f28eb25c1e9cc2ca08b7888601f6329208488'
# This exact release is an apply-only migration input. Runtime verification
# continues to require every file from the current approved manifest.
PREVIOUS_MANIFEST_RAW = b'{"base_commit":"0a76ed95c3555cce945873b9591fba7e3ea2eb36","files":[{"after":"97c8f56a392f52ab715a996390d912a3ae67437d88e8fac6876f1ac7c29d6d02","before":"0842cdf4bf75b3dca3d4237750ece14628f30cc7f2acf5471fc642015fdc815e","mode":"0644","path":"daemon/app/src/main/java/dev/xenoid/daemon/LocationIdentityManager.java"},{"after":"a4641afb83bbd5bd987c4a18429950c764c7f68ed86a04c3831dc13d7263d7fd","before":null,"mode":"0644","path":"daemon/app/src/main/java/dev/xenoid/daemon/UserUiPreferences.java"},{"after":"90aa78c1b8df6649debb1efd5d2a5a8d5a116ac1f217d132e0d38bdcb959ba2f","before":"2dc0a2681ada17e8240a77c5476b33d3837a73e73d8b96b22eac52caea2ccd9c","mode":"0644","path":"data/cellular/carriers.json"},{"after":"a8a7dc58d06ed10762e365d66cba61e290418a90485ac6d93f662e109b74e7c0","before":"2b62e0e73077ee34fa2b3f20fff4b9e01837d1b30d1e42fc0fa63f55874488fc","mode":"0644","path":"data/cellular/provenance.json"},{"after":"2ffb195f75d1af7f8a8428ff43c2d68f3420610858978119b60048e0d63c9833","before":"475dc800f4b4480d01f86d5a24a33f7975b76d52aa3d4d099a589028d3ca1c91","mode":"0644","path":"src/xenoid/cellular.py"},{"after":"7f469dadd86edb3f243f0e7ca713993a091d60e89705b086264a41be4f205407","before":"83eb4bb0eaea5ed6d491aaeb1cc34d244c5de2956dfe2d8572e0cd9f5d96b705","mode":"0644","path":"src/xenoid/cli/device.py"},{"after":"70374d92ded257eb614e5845a95ccba378d96be0f0749ac11b6d7b6d3fc427f3","before":"e22d3d9b11fc1f53bb1e4da243384bcac5da58a996bf3ba1a5ea73b92eef8c17","mode":"0644","path":"src/xenoid/device_identity.py"},{"after":"875b0bc4d425fb34dd3e559c89eff8f1e24cd33cfc05427f7d296cd21f44df9f","before":"9c1d0eb4cc6f74849ebc17ce15e03984bbeee4325b1b4ddbf0405884ec1e73fe","mode":"0644","path":"src/xenoid/location.py"}],"patch_sha256":"385bc9c70defb15d4f50e1c2b382ead3b3495c9e8ac26b8aad23da73469373b1","schema":"dev.xenoid.regeneration-compat/v1"}\n'
PREVIOUS_ADDITIONS = frozenset(('native/xenoid-zygote/xenoid_gles_vk.c',
                                'scripts/make-runtime-context.sh', 'src/xenoid/runtime_image.py',
                                'src/xenoid/protection.py'))
INTERIM_MANIFEST_SHA256 = '1049ab59fd6d3822db16e9cf53e021ccb25c8f08224158f2072a2f61cf284730'
INTERIM_MANIFEST_RAW = b"{\"base_commit\":\"0a76ed95c3555cce945873b9591fba7e3ea2eb36\",\"files\":[{\"after\":\"97c8f56a392f52ab715a996390d912a3ae67437d88e8fac6876f1ac7c29d6d02\",\"before\":\"0842cdf4bf75b3dca3d4237750ece14628f30cc7f2acf5471fc642015fdc815e\",\"mode\":\"0644\",\"path\":\"daemon/app/src/main/java/dev/xenoid/daemon/LocationIdentityManager.java\"},{\"after\":\"a4641afb83bbd5bd987c4a18429950c764c7f68ed86a04c3831dc13d7263d7fd\",\"before\":null,\"mode\":\"0644\",\"path\":\"daemon/app/src/main/java/dev/xenoid/daemon/UserUiPreferences.java\"},{\"after\":\"90aa78c1b8df6649debb1efd5d2a5a8d5a116ac1f217d132e0d38bdcb959ba2f\",\"before\":\"2dc0a2681ada17e8240a77c5476b33d3837a73e73d8b96b22eac52caea2ccd9c\",\"mode\":\"0644\",\"path\":\"data/cellular/carriers.json\"},{\"after\":\"a8a7dc58d06ed10762e365d66cba61e290418a90485ac6d93f662e109b74e7c0\",\"before\":\"2b62e0e73077ee34fa2b3f20fff4b9e01837d1b30d1e42fc0fa63f55874488fc\",\"mode\":\"0644\",\"path\":\"data/cellular/provenance.json\"},{\"after\":\"d60aba438a79c5739c47e1ca608c369b94622d99d4a5a501d5bc961f4d6e09f5\",\"before\":\"dd2acb9f2beeafd7113b3cab40f6a273c56f5390cc9c4af6eb3f96beb988589e\",\"mode\":\"0644\",\"path\":\"native/xenoid-zygote/xenoid_gles_vk.c\"},{\"after\":\"e91d5b967763e081dd17c396a42aca6a27f40b284e7007ca8d6f3b3e139ea3bd\",\"before\":\"f43fbf94f36030c759016a96a731c53d03f4dc16ce7e8b6aa3d93543b1ce8629\",\"mode\":\"0755\",\"path\":\"scripts/make-runtime-context.sh\"},{\"after\":\"2ffb195f75d1af7f8a8428ff43c2d68f3420610858978119b60048e0d63c9833\",\"before\":\"475dc800f4b4480d01f86d5a24a33f7975b76d52aa3d4d099a589028d3ca1c91\",\"mode\":\"0644\",\"path\":\"src/xenoid/cellular.py\"},{\"after\":\"7f469dadd86edb3f243f0e7ca713993a091d60e89705b086264a41be4f205407\",\"before\":\"83eb4bb0eaea5ed6d491aaeb1cc34d244c5de2956dfe2d8572e0cd9f5d96b705\",\"mode\":\"0644\",\"path\":\"src/xenoid/cli/device.py\"},{\"after\":\"70374d92ded257eb614e5845a95ccba378d96be0f0749ac11b6d7b6d3fc427f3\",\"before\":\"e22d3d9b11fc1f53bb1e4da243384bcac5da58a996bf3ba1a5ea73b92eef8c17\",\"mode\":\"0644\",\"path\":\"src/xenoid/device_identity.py\"},{\"after\":\"875b0bc4d425fb34dd3e559c89eff8f1e24cd33cfc05427f7d296cd21f44df9f\",\"before\":\"9c1d0eb4cc6f74849ebc17ce15e03984bbeee4325b1b4ddbf0405884ec1e73fe\",\"mode\":\"0644\",\"path\":\"src/xenoid/location.py\"}],\"patch_sha256\":\"148a6ed6d4e5f62d783e083682610d3a3cbeece96c0e6df2c2dc26abdbe4acd5\",\"schema\":\"dev.xenoid.regeneration-compat/v1\"}\n"
INTERIM_ADDITIONS = frozenset(('src/xenoid/runtime_image.py', 'src/xenoid/protection.py'))
PREBOOT_MANIFEST_SHA256 = 'b69a21becae305a4618ab7775648d608fa2a8b8a474049c2a0461afada021ded'
PREBOOT_MANIFEST_RAW = b"{\"base_commit\":\"0a76ed95c3555cce945873b9591fba7e3ea2eb36\",\"files\":[{\"after\":\"97c8f56a392f52ab715a996390d912a3ae67437d88e8fac6876f1ac7c29d6d02\",\"before\":\"0842cdf4bf75b3dca3d4237750ece14628f30cc7f2acf5471fc642015fdc815e\",\"mode\":\"0644\",\"path\":\"daemon/app/src/main/java/dev/xenoid/daemon/LocationIdentityManager.java\"},{\"after\":\"a4641afb83bbd5bd987c4a18429950c764c7f68ed86a04c3831dc13d7263d7fd\",\"before\":null,\"mode\":\"0644\",\"path\":\"daemon/app/src/main/java/dev/xenoid/daemon/UserUiPreferences.java\"},{\"after\":\"90aa78c1b8df6649debb1efd5d2a5a8d5a116ac1f217d132e0d38bdcb959ba2f\",\"before\":\"2dc0a2681ada17e8240a77c5476b33d3837a73e73d8b96b22eac52caea2ccd9c\",\"mode\":\"0644\",\"path\":\"data/cellular/carriers.json\"},{\"after\":\"a8a7dc58d06ed10762e365d66cba61e290418a90485ac6d93f662e109b74e7c0\",\"before\":\"2b62e0e73077ee34fa2b3f20fff4b9e01837d1b30d1e42fc0fa63f55874488fc\",\"mode\":\"0644\",\"path\":\"data/cellular/provenance.json\"},{\"after\":\"d60aba438a79c5739c47e1ca608c369b94622d99d4a5a501d5bc961f4d6e09f5\",\"before\":\"dd2acb9f2beeafd7113b3cab40f6a273c56f5390cc9c4af6eb3f96beb988589e\",\"mode\":\"0644\",\"path\":\"native/xenoid-zygote/xenoid_gles_vk.c\"},{\"after\":\"e91d5b967763e081dd17c396a42aca6a27f40b284e7007ca8d6f3b3e139ea3bd\",\"before\":\"f43fbf94f36030c759016a96a731c53d03f4dc16ce7e8b6aa3d93543b1ce8629\",\"mode\":\"0755\",\"path\":\"scripts/make-runtime-context.sh\"},{\"after\":\"2ffb195f75d1af7f8a8428ff43c2d68f3420610858978119b60048e0d63c9833\",\"before\":\"475dc800f4b4480d01f86d5a24a33f7975b76d52aa3d4d099a589028d3ca1c91\",\"mode\":\"0644\",\"path\":\"src/xenoid/cellular.py\"},{\"after\":\"7f469dadd86edb3f243f0e7ca713993a091d60e89705b086264a41be4f205407\",\"before\":\"83eb4bb0eaea5ed6d491aaeb1cc34d244c5de2956dfe2d8572e0cd9f5d96b705\",\"mode\":\"0644\",\"path\":\"src/xenoid/cli/device.py\"},{\"after\":\"70374d92ded257eb614e5845a95ccba378d96be0f0749ac11b6d7b6d3fc427f3\",\"before\":\"e22d3d9b11fc1f53bb1e4da243384bcac5da58a996bf3ba1a5ea73b92eef8c17\",\"mode\":\"0644\",\"path\":\"src/xenoid/device_identity.py\"},{\"after\":\"875b0bc4d425fb34dd3e559c89eff8f1e24cd33cfc05427f7d296cd21f44df9f\",\"before\":\"9c1d0eb4cc6f74849ebc17ce15e03984bbeee4325b1b4ddbf0405884ec1e73fe\",\"mode\":\"0644\",\"path\":\"src/xenoid/location.py\"},{\"after\":\"ed04b0a1a11a64086f1ef230c4bc61e11ad40c3176b0fd36dd3ae1c44658b31c\",\"before\":\"5ef25cf0bd0e6b5d8d1ad713f189824cb37b036d65497ff85f680ad81d1be787\",\"mode\":\"0644\",\"path\":\"src/xenoid/runtime_image.py\"}],\"patch_sha256\":\"f9115b321c71fd5d406542ce6f74f662a8b2e2c891871c9307648e0aabbfc0fe\",\"schema\":\"dev.xenoid.regeneration-compat/v1\"}\n"
PREBOOT_ADDITIONS = frozenset(('src/xenoid/protection.py',))


def need(condition, reason):
    if not condition:
        raise RuntimeError('regeneration_compat_' + reason)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def canonical(value):
    return (json.dumps(value, sort_keys=True, separators=(',', ':')) + '\n').encode()


def regular(path, *, mode=None, limit=8 * 1024 * 1024):
    path = Path(path).absolute()
    need(path.resolve(strict=True) == path, 'file_symlink')
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW), 'rb') as stream:
        before = os.fstat(stream.fileno())
        need(stat.S_ISREG(before.st_mode) and before.st_uid == os.geteuid()
             and before.st_nlink == 1 and not before.st_mode & 0o022
             and 0 <= before.st_size <= limit, 'unsafe_file')
        if mode is not None:
            need(stat.S_IMODE(before.st_mode) == mode, 'file_mode')
        raw = stream.read(limit + 1)
        after = os.fstat(stream.fileno())
    fields = ('st_dev', 'st_ino', 'st_size', 'st_mode', 'st_uid', 'st_nlink',
              'st_mtime_ns', 'st_ctime_ns')
    current = path.lstat()
    need(len(raw) == before.st_size and all(
        getattr(before, name) == getattr(after, name) == getattr(current, name)
        for name in fields), 'file_changed')
    return raw


def release_paths():
    here = Path(__file__).absolute().parent
    if here.name == 'scripts':
        here = here.parent / 'patches'
    return here / 'regeneration-compat.json', here / 'regeneration-compat.patch'


def load_manifest(manifest_path=None, patch_path=None):
    default_manifest, default_patch = release_paths()
    raw = regular(manifest_path or default_manifest, limit=256 * 1024)
    need(digest(raw) == MANIFEST_SHA256, 'manifest_digest')
    value = json.loads(raw)
    need(isinstance(value, dict) and set(value) ==
         {'schema', 'base_commit', 'patch_sha256', 'files'}
         and value['schema'] == SCHEMA and value['base_commit'] == BASE_COMMIT
         and raw == canonical(value), 'manifest_invalid')
    patch = regular(patch_path or default_patch)
    need(isinstance(value['patch_sha256'], str) and SHA.fullmatch(value['patch_sha256'])
         and digest(patch) == value['patch_sha256'], 'patch_digest')
    need(isinstance(value['files'], list) and 1 <= len(value['files']) <= 64,
         'manifest_files')
    paths = []
    for row in value['files']:
        need(isinstance(row, dict) and set(row) == {'path', 'before', 'after', 'mode'},
             'manifest_file')
        name = row['path']
        need(isinstance(name, str) and re.fullmatch(r'[A-Za-z0-9_./-]+', name)
             and not name.startswith('/') and PurePosixPath(name).as_posix() == name
             and not any(part in ('', '.', '..', '.git') for part in name.split('/'))
             and name != GENERATED, 'manifest_path')
        need(row['before'] is None or isinstance(row['before'], str)
             and SHA.fullmatch(row['before']), 'manifest_before')
        need(isinstance(row['after'], str) and SHA.fullmatch(row['after'])
             and row['after'] != row['before'] and row['mode'] in ('0644', '0755'),
             'manifest_after')
        paths.append(name)
    need(paths == sorted(set(paths)), 'manifest_order')
    return value, patch


def git(root, *args, check=True):
    env = {key: value for key, value in os.environ.items() if not key.startswith('GIT_')}
    # A native checkout can itself live inside a manager Git checkout in CI.
    # Its sibling patch stage must remain a standalone directory. The trusted
    # ceiling preserves discovery at root while excluding any parent worktree.
    env.update(GIT_CONFIG_NOSYSTEM='1', GIT_CONFIG_GLOBAL='/dev/null',
               GIT_CEILING_DIRECTORIES=str(Path(root).absolute().parent))
    result = subprocess.run(['/usr/bin/git', '--no-optional-locks', '-C', str(root),
                             '-c', 'core.fsmonitor=false', *args], env=env,
                            stdin=subprocess.DEVNULL, capture_output=True, timeout=30,
                            umask=0o022)
    if check:
        need(result.returncode == 0, 'git_failed')
    return result


def recovery_parent(manifest):
    """Reconstruct the last pinned source set before the proxy retry changes."""
    parent = json.loads(canonical(manifest))
    parent['patch_sha256'] = RECOVERY_PARENT_PATCH
    parent['files'] = [r for r in parent['files'] if r['path'] not in RECOVERY_ADDITIONS]
    for row in parent['files']:
        if row['path'] in RECOVERY_PARENT_FILES:
            row['after'] = RECOVERY_PARENT_FILES[row['path']]
    return parent


def previous_files(manifest, actual_files):
    """Match one complete pinned predecessor and return its rows and digest."""
    current = {row['path']: row for row in manifest['files']}
    if RECOVERY_ADDITIONS & set(current):
        if not RECOVERY_ADDITIONS <= set(current) or any(
                actual_files[p] != current[p]['before'] for p in RECOVERY_ADDITIONS):
            return None
        parent = recovery_parent(manifest)
        if digest(canonical(parent)) != RECOVERY_PARENT_SHA256:
            return None
        rows = {row['path']: row for row in parent['files']}
        if all(actual_files[p] == row['after'] for p, row in rows.items()):
            return rows, RECOVERY_PARENT_SHA256
        # Older migrations must still match a complete release, including
        # stock copies of every file newly introduced by this migration.
        return previous_files(parent, {p: actual_files[p] for p in rows})
    # Reconstruct the exact previous release. Only the two proxy files
    # differ, and both the manifest digest and every installed byte must match.
    if 'src/xenoid/daemon_client.py' in current and 'src/xenoid/proxy_controller.py' in current:
        old = json.loads(canonical(manifest))
        old['patch_sha256'] = 'ae6c18b5a520b9ff007d2c5daeca99bae726b6ed94c6c11d584a2faba0123ea3'
        old['files'] = [row for row in old['files'] if row['path'] != 'src/xenoid/daemon_client.py']
        rows = {row['path']: row for row in old['files']}
        rows['src/xenoid/proxy_controller.py']['after'] = '572b6fc27399bf4559b411d2c7a350b96c4d800087e641c840cc800f7855dd43'
        if (digest(canonical(old)) == '1a62265e3f6706d6135cf6f1d9e72522eaf87689cb2fe08545a220ea8073183e'
                and all(actual_files[name] == (rows[name]['after'] if name in rows else row['before'])
                        for name, row in current.items())):
            return rows, '1a62265e3f6706d6135cf6f1d9e72522eaf87689cb2fe08545a220ea8073183e'
    candidates = ((INSTALLER_PREVIOUS_MANIFEST_RAW, INSTALLER_PREVIOUS_MANIFEST_SHA256, INSTALLER_ADDITIONS),
                  (PREVIOUS_MANIFEST_RAW, PREVIOUS_MANIFEST_SHA256, PREVIOUS_ADDITIONS | INSTALLER_ADDITIONS),
                  (INTERIM_MANIFEST_RAW, INTERIM_MANIFEST_SHA256, INTERIM_ADDITIONS | INSTALLER_ADDITIONS),
                  (PREBOOT_MANIFEST_RAW, PREBOOT_MANIFEST_SHA256, PREBOOT_ADDITIONS | INSTALLER_ADDITIONS))
    additions = frozenset(('runtime/engine/xenoid-proxy-engine.py', 'src/xenoid/backend/proxy.py'))
    candidates = tuple((raw, digest_value, extra | additions)
                       for raw, digest_value, extra in candidates)
    candidates += ((b'{"base_commit":"0a76ed95c3555cce945873b9591fba7e3ea2eb36","files":[{"after":"97c8f56a392f52ab715a996390d912a3ae67437d88e8fac6876f1ac7c29d6d02","before":"0842cdf4bf75b3dca3d4237750ece14628f30cc7f2acf5471fc642015fdc815e","mode":"0644","path":"daemon/app/src/main/java/dev/xenoid/daemon/LocationIdentityManager.java"},{"after":"030628cf1ec9dd00574395384840ec1a35edc8481fd4bf6d4460c01688c81399","before":"c97695c1dd08b47539cbb1885c55530167fa48853508e2db6b1bacd75b8b91c6","mode":"0644","path":"daemon/app/src/main/java/dev/xenoid/daemon/RootHelper.java"},{"after":"a4641afb83bbd5bd987c4a18429950c764c7f68ed86a04c3831dc13d7263d7fd","before":null,"mode":"0644","path":"daemon/app/src/main/java/dev/xenoid/daemon/UserUiPreferences.java"},{"after":"90aa78c1b8df6649debb1efd5d2a5a8d5a116ac1f217d132e0d38bdcb959ba2f","before":"2dc0a2681ada17e8240a77c5476b33d3837a73e73d8b96b22eac52caea2ccd9c","mode":"0644","path":"data/cellular/carriers.json"},{"after":"a8a7dc58d06ed10762e365d66cba61e290418a90485ac6d93f662e109b74e7c0","before":"2b62e0e73077ee34fa2b3f20fff4b9e01837d1b30d1e42fc0fa63f55874488fc","mode":"0644","path":"data/cellular/provenance.json"},{"after":"d60aba438a79c5739c47e1ca608c369b94622d99d4a5a501d5bc961f4d6e09f5","before":"dd2acb9f2beeafd7113b3cab40f6a273c56f5390cc9c4af6eb3f96beb988589e","mode":"0644","path":"native/xenoid-zygote/xenoid_gles_vk.c"},{"after":"e91d5b967763e081dd17c396a42aca6a27f40b284e7007ca8d6f3b3e139ea3bd","before":"f43fbf94f36030c759016a96a731c53d03f4dc16ce7e8b6aa3d93543b1ce8629","mode":"0755","path":"scripts/make-runtime-context.sh"},{"after":"2ffb195f75d1af7f8a8428ff43c2d68f3420610858978119b60048e0d63c9833","before":"475dc800f4b4480d01f86d5a24a33f7975b76d52aa3d4d099a589028d3ca1c91","mode":"0644","path":"src/xenoid/cellular.py"},{"after":"7f469dadd86edb3f243f0e7ca713993a091d60e89705b086264a41be4f205407","before":"83eb4bb0eaea5ed6d491aaeb1cc34d244c5de2956dfe2d8572e0cd9f5d96b705","mode":"0644","path":"src/xenoid/cli/device.py"},{"after":"70374d92ded257eb614e5845a95ccba378d96be0f0749ac11b6d7b6d3fc427f3","before":"e22d3d9b11fc1f53bb1e4da243384bcac5da58a996bf3ba1a5ea73b92eef8c17","mode":"0644","path":"src/xenoid/device_identity.py"},{"after":"875b0bc4d425fb34dd3e559c89eff8f1e24cd33cfc05427f7d296cd21f44df9f","before":"9c1d0eb4cc6f74849ebc17ce15e03984bbeee4325b1b4ddbf0405884ec1e73fe","mode":"0644","path":"src/xenoid/location.py"},{"after":"0d3053bbbfddc10b9991e08e683339c88ea1b43f48cc2470dda1b36b3650edcc","before":"f988669769e3873f6d3d789e2414ad6e4437e25639ac82cf2e44035a0f253c05","mode":"0644","path":"src/xenoid/protection.py"},{"after":"ed04b0a1a11a64086f1ef230c4bc61e11ad40c3176b0fd36dd3ae1c44658b31c","before":"5ef25cf0bd0e6b5d8d1ad713f189824cb37b036d65497ff85f680ad81d1be787","mode":"0644","path":"src/xenoid/runtime_image.py"}],"patch_sha256":"904ed47303c3ae97de4373c74371bf028db4e87483dcf943720bd2f0ffd227c7","schema":"dev.xenoid.regeneration-compat/v1"}\n', 'd708979ff41ad779099dfb5b85a2351ddb9d01ae0c8f754ba9137775ed3a089d', additions),)
    additions = frozenset(('src/xenoid/backend/observe.py', 'src/xenoid/proxy_controller.py'))
    candidates = tuple((raw, digest_value, extra | additions)
                       for raw, digest_value, extra in candidates)
    candidates += ((b'{"base_commit":"0a76ed95c3555cce945873b9591fba7e3ea2eb36","files":[{"after":"97c8f56a392f52ab715a996390d912a3ae67437d88e8fac6876f1ac7c29d6d02","before":"0842cdf4bf75b3dca3d4237750ece14628f30cc7f2acf5471fc642015fdc815e","mode":"0644","path":"daemon/app/src/main/java/dev/xenoid/daemon/LocationIdentityManager.java"},{"after":"030628cf1ec9dd00574395384840ec1a35edc8481fd4bf6d4460c01688c81399","before":"c97695c1dd08b47539cbb1885c55530167fa48853508e2db6b1bacd75b8b91c6","mode":"0644","path":"daemon/app/src/main/java/dev/xenoid/daemon/RootHelper.java"},{"after":"a4641afb83bbd5bd987c4a18429950c764c7f68ed86a04c3831dc13d7263d7fd","before":null,"mode":"0644","path":"daemon/app/src/main/java/dev/xenoid/daemon/UserUiPreferences.java"},{"after":"90aa78c1b8df6649debb1efd5d2a5a8d5a116ac1f217d132e0d38bdcb959ba2f","before":"2dc0a2681ada17e8240a77c5476b33d3837a73e73d8b96b22eac52caea2ccd9c","mode":"0644","path":"data/cellular/carriers.json"},{"after":"a8a7dc58d06ed10762e365d66cba61e290418a90485ac6d93f662e109b74e7c0","before":"2b62e0e73077ee34fa2b3f20fff4b9e01837d1b30d1e42fc0fa63f55874488fc","mode":"0644","path":"data/cellular/provenance.json"},{"after":"d60aba438a79c5739c47e1ca608c369b94622d99d4a5a501d5bc961f4d6e09f5","before":"dd2acb9f2beeafd7113b3cab40f6a273c56f5390cc9c4af6eb3f96beb988589e","mode":"0644","path":"native/xenoid-zygote/xenoid_gles_vk.c"},{"after":"b5887b40fbb3ecd2d16777743b6eaa795b2e3752ef6f109d08ba9c5c33839231","before":"d2fb7208e58ac12348ff73713f712f3fcc0dff74ae3cb22a2d94e9102ee7a6fa","mode":"0755","path":"runtime/engine/xenoid-proxy-engine.py"},{"after":"e91d5b967763e081dd17c396a42aca6a27f40b284e7007ca8d6f3b3e139ea3bd","before":"f43fbf94f36030c759016a96a731c53d03f4dc16ce7e8b6aa3d93543b1ce8629","mode":"0755","path":"scripts/make-runtime-context.sh"},{"after":"5aa2479f67ad1536f2c27d37f4c8ef692a7198d06944be9a1e7e7c23c2a1f977","before":"cd9f05c706f21e11553c79a8d47c52721667498f74e04890941c30bc2e3b746f","mode":"0644","path":"src/xenoid/backend/proxy.py"},{"after":"2ffb195f75d1af7f8a8428ff43c2d68f3420610858978119b60048e0d63c9833","before":"475dc800f4b4480d01f86d5a24a33f7975b76d52aa3d4d099a589028d3ca1c91","mode":"0644","path":"src/xenoid/cellular.py"},{"after":"7f469dadd86edb3f243f0e7ca713993a091d60e89705b086264a41be4f205407","before":"83eb4bb0eaea5ed6d491aaeb1cc34d244c5de2956dfe2d8572e0cd9f5d96b705","mode":"0644","path":"src/xenoid/cli/device.py"},{"after":"70374d92ded257eb614e5845a95ccba378d96be0f0749ac11b6d7b6d3fc427f3","before":"e22d3d9b11fc1f53bb1e4da243384bcac5da58a996bf3ba1a5ea73b92eef8c17","mode":"0644","path":"src/xenoid/device_identity.py"},{"after":"875b0bc4d425fb34dd3e559c89eff8f1e24cd33cfc05427f7d296cd21f44df9f","before":"9c1d0eb4cc6f74849ebc17ce15e03984bbeee4325b1b4ddbf0405884ec1e73fe","mode":"0644","path":"src/xenoid/location.py"},{"after":"0d3053bbbfddc10b9991e08e683339c88ea1b43f48cc2470dda1b36b3650edcc","before":"f988669769e3873f6d3d789e2414ad6e4437e25639ac82cf2e44035a0f253c05","mode":"0644","path":"src/xenoid/protection.py"},{"after":"ed04b0a1a11a64086f1ef230c4bc61e11ad40c3176b0fd36dd3ae1c44658b31c","before":"5ef25cf0bd0e6b5d8d1ad713f189824cb37b036d65497ff85f680ad81d1be787","mode":"0644","path":"src/xenoid/runtime_image.py"}],"patch_sha256":"799e34d5f1a0ef5fdf6cc2b5975ed8d0e43d928142d4f1e34ac6963965634521","schema":"dev.xenoid.regeneration-compat/v1"}\n', '0f94637456da12f38c08b5bc894eb7aa7d938d544f613ae7a33539b215f44535', additions),)
    candidates = tuple((raw, pin, extra | {'src/xenoid/daemon_client.py'})
                       for raw, pin, extra in candidates)
    for raw, approved_sha256, additions in candidates:
        need(digest(raw) == approved_sha256, 'previous_manifest_digest')
        previous = json.loads(raw)
        need(raw == canonical(previous) and previous.get('schema') == SCHEMA,
             'previous_manifest_invalid')
        rows = {row['path']: row for row in previous['files']}
        if (previous['base_commit'] != manifest['base_commit']
                or set(current) != set(rows) | additions or set(rows) & additions
                or any(current.get(name) != row for name, row in rows.items())):
            continue
        if all(actual_files[row['path']] == (rows[row['path']]['after']
               if row['path'] in rows else row['before']) for row in manifest['files']):
            return rows, approved_sha256
    return None


def source_state(root, manifest, generated_output, *, allow_previous=False):
    root = Path(root).absolute()
    need(root.resolve(strict=True) == root and root.is_dir(), 'source_symlink')
    info = root.lstat()
    need(info.st_uid == os.geteuid() and not info.st_mode & 0o022, 'source_owner')
    need(git(root, 'rev-parse', 'HEAD').stdout.decode().strip() == BASE_COMMIT, 'source_commit')
    need(not git(root, 'diff', '--cached', '--name-only', '-z', 'HEAD').stdout, 'source_index')
    flags = git(root, 'ls-files', '-v', '-z').stdout.split(b'\0')
    need(all(entry.startswith(b'H ') for entry in flags if entry), 'source_index_flags')
    status = git(root, 'status', '--porcelain=v1', '-z', '--untracked-files=all',
                 '--ignore-submodules=none').stdout
    changes = {}
    for item in status.split(b'\0'):
        if not item:
            continue
        need(item[:3] in (b' M ', b'?? '), 'source_status')
        name = item[3:].decode('utf-8')
        need(name not in changes, 'source_status_duplicate')
        changes[name] = item[:3]
    before_matches, after_matches, actual_files = [], [], {}
    expected_changes = {}
    for row in manifest['files']:
        name, mode = row['path'], int(row['mode'], 8)
        tracked = git(root, 'ls-tree', '-z', 'HEAD', '--', name).stdout
        if row['before'] is None:
            need(not tracked, 'added_file_tracked')
            expected_changes[name] = b'?? '
        else:
            need(tracked.startswith((b'100644 blob ', b'100755 blob ')), 'source_entry')
            need(tracked.split(b' ', 1)[0].decode() == '100' + row['mode'][-3:], 'source_mode')
            original = git(root, 'show', 'HEAD:' + name).stdout
            need(digest(original) == row['before'], 'source_preimage')
            expected_changes[name] = b' M '
        path = root / name
        exists = os.path.lexists(path)
        actual = digest(regular(path, mode=mode)) if exists else None
        actual_files[name] = actual
        before_matches.append(actual == row['before'])
        after_matches.append(actual == row['after'])
    generated_changed = generated_output in changes if generated_output else False
    if generated_changed:
        need(changes.pop(generated_output) == b' M ', 'generated_status')
    compatibility_sha256 = None
    if all(before_matches):
        need(not changes, 'source_changed')
        state = 'stock'
    elif all(after_matches):
        need(changes == expected_changes, 'source_changed')
        state = 'compat'
        compatibility_sha256 = MANIFEST_SHA256
    else:
        previous = previous_files(manifest, actual_files) if allow_previous else None
        need(previous is not None, 'partial_patch')
        rows, compatibility_sha256 = previous
        need(changes == {name: expected_changes[name] for name in rows}, 'source_changed')
        state = 'previous'
    return {'state': state,
            'compatibility_sha256': compatibility_sha256,
            'generated_changed': generated_changed}


def verify_source(root, *, generated_output=None, manifest_path=None, patch_path=None):
    manifest, _ = load_manifest(manifest_path, patch_path)
    return source_state(root, manifest, generated_output)


def replace_file(path, data, mode):
    path.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    need(path.parent.resolve() == path.parent, 'target_parent_symlink')
    fd, temporary = tempfile.mkstemp(prefix='.regeneration-', dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as stream:
            stream.write(data)
            os.fchmod(stream.fileno(), mode)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        Path(temporary).unlink(missing_ok=True)


def apply(root):
    root = Path(root).absolute()
    manifest, patch = load_manifest()
    source_state(root, manifest, GENERATED, allow_previous=True)
    git_dir = Path(git(root, 'rev-parse', '--absolute-git-dir').stdout.decode().strip())
    need(git_dir.resolve(strict=True) == git_dir, 'git_directory_symlink')
    lock = git_dir / 'regeneration-compat.lock'
    with os.fdopen(os.open(lock, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600), 'r+b') as guard:
        info = os.fstat(guard.fileno())
        need(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
             and info.st_nlink == 1 and stat.S_IMODE(info.st_mode) == 0o600, 'unsafe_lock')
        fcntl.flock(guard, fcntl.LOCK_EX)
        initial = source_state(root, manifest, GENERATED, allow_previous=True)
        if initial['state'] == 'compat':
            return initial
        with tempfile.TemporaryDirectory(prefix='regeneration-compat-', dir=root.parent) as name:
            stage = Path(name)
            previous = {}
            for row in manifest['files']:
                path = root / row['path']
                previous[row['path']] = (regular(path, mode=int(row['mode'], 8))
                                         if os.path.lexists(path) else None)
                if row['before'] is not None:
                    # The complete patch is based on pinned Git HEAD, including
                    # when the actual tree already contains the old eight files.
                    original = git(root, 'show', 'HEAD:' + row['path']).stdout
                    need(digest(original) == row['before'], 'source_preimage')
                    replace_file(stage / row['path'], original, int(row['mode'], 8))
            patch_file = stage / 'approved.patch'
            try:
                patch_file.write_bytes(patch)
                git(stage, 'apply', '--no-index', '--whitespace=error-all', str(patch_file))
            finally:
                patch_file.unlink(missing_ok=True)
            expected_paths = {row['path'] for row in manifest['files']}
            need({str(path.relative_to(stage)) for path in stage.rglob('*') if path.is_file()}
                 == expected_paths, 'patch_paths')
            updates = {}
            for row in manifest['files']:
                data = regular(stage / row['path'], mode=int(row['mode'], 8))
                need(digest(data) == row['after'], 'patch_result')
                updates[row['path']] = data
            need(source_state(root, manifest, GENERATED, allow_previous=True) == initial,
                 'changed_before_apply')
            written = []
            try:
                for row in manifest['files']:
                    path = root / row['path']
                    actual = regular(path, mode=int(row['mode'], 8)) if os.path.lexists(path) else None
                    need(actual == previous[row['path']], 'changed_during_apply')
                    replace_file(path, updates[row['path']], int(row['mode'], 8))
                    written.append(row)
                result = source_state(root, manifest, GENERATED)
                need(result['state'] == 'compat', 'apply_incomplete')
                return result
            except BaseException:
                for row in reversed(written):
                    path = root / row['path']
                    need(regular(path, mode=int(row['mode'], 8)) == updates[row['path']],
                         'changed_during_rollback')
                    data = previous[row['path']]
                    if data is None:
                        path.unlink()
                    else:
                        replace_file(path, data, int(row['mode'], 8))
                raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('check', 'apply'))
    parser.add_argument('--upstream', type=Path, required=True)
    args = parser.parse_args()
    value = apply(args.upstream) if args.action == 'apply' else verify_source(
        args.upstream, generated_output=GENERATED)
    print(json.dumps(value, sort_keys=True))


if __name__ == '__main__':
    try:
        main()
    except Exception as error:
        print(json.dumps({'ok': False, 'error': str(error) if type(error) is RuntimeError
                          else type(error).__name__}), file=sys.stderr)
        raise SystemExit(1)
