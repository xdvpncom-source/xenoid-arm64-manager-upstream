"""Generate deterministic, standalone GitHub Release assets from the pinned build."""
import argparse
import gzip
import io
from pathlib import Path
import runpy
import tarfile

HERE = Path(__file__).resolve().parent
VERSION = 'v1.1.0'
ASSET = f'xenoid-panel-{VERSION}.tar.gz'
URL = f'https://github.com/xdvpncom-source/xenoid-arm64-manager-upstream/releases/download/{VERSION}'
BOOTSTRAP = '''#!/usr/bin/env bash
# Xenoid Fleet @VERSION@. Only a verified archive may run as root.
set -euo pipefail
main() {
    if [[ $# != 0 && ! ( $# == 1 && $1 == --check ) ]]; then
        echo 'Usage: install-panel.sh [--check]' >&2
        exit 2
    fi
    if [[ $# == 0 && $EUID != 0 ]]; then
        echo 'Run on a fresh Ubuntu 24.04 system with sudo.' >&2
        exit 2
    fi
    umask 077
    dir=$(mktemp -d)
    trap 'rm -rf -- "$dir"' EXIT
    curl -q --proto '=https' --proto-redir '=https' --fail --show-error --silent --location --retry 3 \\
        '@URL@/@ASSET@' -o "$dir/panel.tar.gz"
    (
        cd "$dir"
        echo '@DIGEST@  panel.tar.gz' | sha256sum -c -
        tar -xzf panel.tar.gz --no-same-owner
        bash ./install.sh "$@"
    )
}
main "$@" </dev/null
'''


def release(out):
    builder = runpy.run_path(str(HERE / 'build.py'))
    files = builder['build']()
    sha = builder['sha']
    out.mkdir(mode=0o755)
    with (out / ASSET).open('xb') as raw:
        with gzip.GzipFile(fileobj=raw, filename='', mode='wb', mtime=0, compresslevel=9) as gz:
            with tarfile.open(fileobj=gz, mode='w', format=tarfile.USTAR_FORMAT) as tar:
                for name, data in sorted(files.items()):
                    entry = tarfile.TarInfo(name)
                    entry.size = len(data)
                    entry.mode = 0o755 if name in ('install.sh', 'current/fleet-control', 'fleet-control-launcher') else 0o644
                    tar.addfile(entry, io.BytesIO(data))
    pin = sha((out / ASSET).read_bytes())
    installer = (BOOTSTRAP.replace('@VERSION@', VERSION).replace('@URL@', URL)
                 .replace('@ASSET@', ASSET).replace('@DIGEST@', pin)).encode()
    (out / 'install-panel.sh').write_bytes(installer)
    (out / 'install-panel.sh').chmod(0o755)
    (out / 'SHA256SUMS').write_text(f'{pin}  {ASSET}\n{sha(installer)}  install-panel.sh\n')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('destination', type=Path)
    release(parser.parse_args().destination)
