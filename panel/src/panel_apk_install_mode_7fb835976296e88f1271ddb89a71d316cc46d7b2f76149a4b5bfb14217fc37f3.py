"""Route both recovery modes through the same fresh native installation."""
from remote import RemoteError
from panel_apk_native_recovery_835b097b433eb84657201301345f07ec5475df7446041c01f71aa7c155f3f799 import install as install_with_recovery


def install(jobs, ssh, host_id, device_id, identity, previous, old_apk, new_apk,
            parameters, target, log):
    allow_recovery = parameters.get('allow_recovery', True)
    if type(allow_recovery) is not bool:
        raise RemoteError('allow_recovery must be a boolean')
    if not allow_recovery:
        log.write(f'phone-{device_id}: native installer only; APK recovery disabled for this deployment\n',
                  force=True)
    return install_with_recovery(jobs, ssh, host_id, device_id, identity, previous,
                                 old_apk, new_apk, parameters, target, log)
