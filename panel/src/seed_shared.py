"""Initialize a new, empty panel before starting either daemon."""
import hashlib
import os
from pathlib import Path

from device_scripts import DeviceScripts, source_settings
from storage import Storage

SHA = '27b08361c098a227d6abe2339aade5c9121dd2456869c35b5103c62e66a137cd'


def initialize(directory):
    source = (Path(__file__).parent / 'static/shared-app-script.py').read_bytes()
    if hashlib.sha256(source).hexdigest() != SHA:
        raise ValueError('Unrecognized assigned scenario')
    # Never use the normal save path on a populated controller. A save there
    # can replace a user revision and schedule work on existing hosts.
    directory = Path(directory)
    if directory.is_symlink() or any(directory.iterdir()):
        raise ValueError('The controller state directory must be empty')
    storage = Storage(directory)
    scripts = DeviceScripts(storage, None, background=False)
    scripts.save_shared({'source': source.decode(), 'base_version': 0, 'settings': source_settings(source)})
    current = scripts.get_shared({})['shared']
    settings = current['effective_settings']
    if (not current['enabled'] or current['source'].encode() != source
            or settings['verify_apk'] is not True or settings['package'] is not None
            or (settings['repeat_count'], settings['interval'], settings['timeout']) != (0, 10, 400)):
        raise ValueError('Initial shared scenario did not match the reviewed release')
    with storage.connection() as db:
        for table in ('hosts', 'device_script_runs', 'apks'):
            if db.execute('SELECT 1 FROM ' + table + ' LIMIT 1').fetchone():
                raise RuntimeError('Expected empty initial inventory')


if __name__ == '__main__':
    initialize(os.environ['FLEET_CONTROL_DATA'])
