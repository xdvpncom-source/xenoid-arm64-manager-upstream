"""Native touch compatibility for the pinned official Android 15 fleet only."""
import hashlib

_BASE_READER = '087f52c06119196b54e5c685dc7b0f1e25ae56d28e3d6b96b85926332c370c0d'

# Same executable gets two uinput handles at startup in this driver build.
# The kernel publishes a separate gpio-keys device. Never target it for touch.
_DRIVER = 'ffff4a68fec0602617a1d9f9da04764c717a9f488376e67cb73474e999f6ce66'
_DUAL = r'''pair(){
[ "$u" = 3 ]&&[ "$k" != 4 ]||f
[ "$(readlink /proc/$p/fd/3)" = /dev/uinput ]&&[ "$(readlink /proc/$p/fd/4)" = /dev/uinput ]||f
j=0
for e in /dev/input/event*; do
 [ -c "$e" ]&&[ ! -L "$e" ]&&[ "$e" != "$n" ]||continue
 [ "$(cat /sys/class/input/${e##*/}/device/name)" = gpio-keys ]||continue
 j=$((j+1))
done
[ "$j" = 1 ]||f
}'''

# Android 15 reports a rectangle and explicit transforms. Accept the measured
# 1:1, unrotated direct-touch geometry only when all independent frames agree.
# The original dispatcher, calibration, crop and pixel checks still run.
_GEOMETRY = r'''    def one_geometry(label, pattern):
        entries = re.findall(r"^ +" + label + r": (.*)$", body, re.M)
        value = re.fullmatch(pattern, entries[0]) if len(entries) == 1 else None
        if value is None:
            missing("unsupported or ambiguous Android 15 " + label)
        return value

    width, height = map(int, one_geometry("DisplayBounds", r"(\d+)x(\d+)").groups())
    orientation = int(one_geometry("InputDeviceOrientation", r"Rotation(0)")[1])
    one_geometry("RawToDisplay Transform", r"\(ROT_0\) \(IDENTITY\)")
    one_geometry("RawRotation Transform", r"\(ROT_0\) \(IDENTITY\)")
    rect = tuple(map(int, one_geometry("PhysicalFrameInRotatedDisplay",
                 r"Rect\{(-?\d+), (-?\d+), (-?\d+), (-?\d+)\}").groups()))
    live = one_geometry("Viewport INTERNAL",
        r"displayId=(-?\d+), uniqueId=[^,]+, port=[^,]+, orientation=0, "
        r"logicalFrame=\[0, 0, (\d+), (\d+)\], physicalFrame=\[0, 0, (\d+), (\d+)\], "
        r"deviceSize=\[(\d+), (\d+)\], isActive=\[1\]")
    if (live[1] != display_id or tuple(map(int, live.groups()[1:])) != (width, height) * 3
            or rect != (0, 0, width, height) or (xmin, ymin, xmax + 1, ymax + 1) != rect):
        missing("Android 15 native input and viewport geometry disagree")
    physical = dict(PhysicalLeft=rect[0], PhysicalTop=rect[1],
                    PhysicalWidth=rect[2]-rect[0], PhysicalHeight=rect[3]-rect[1])
'''


def adapt_native_input(worker, helper):
    if hashlib.sha256(helper.encode()).hexdigest() != _BASE_READER:
        raise ValueError('Unexpected native input helper version')
    def replace(src, old, new, count=1):
        if src.count(old) != count:
            raise ValueError('Unexpected native input code structure')
        return src.replace(old, new)

    start = worker.index('    width = int(match(r"^      DisplayWidth:')
    stop = worker.index('    if width <= 0 or height <= 0 or orientation', start)
    worker = worker[:start] + _GEOMETRY + worker[stop:]
    start = worker.index('    physical = {}\n    for label in ("PhysicalLeft",')
    stop = worker.index('    # A letterboxed viewport', start)
    worker = worker[:start] + worker[stop:]
    marker = '    logical_width, logical_height = map(int, logical.groups())\n'
    worker = replace(worker, marker, marker + '''    if len(re.findall(r"^[ \\t]*logicalSize=", section, re.M)) != 1:
        missing("ambiguous Android 15 dispatcher logical size")
    if (logical_width, logical_height) != (width, height):
        missing("Android 15 dispatcher and reader bounds disagree")
''')
    helper = replace(helper, 'init.svc.xenoid-input)', 'init.svc.vendor.inputflinger-hal)', 2)
    helper = replace(helper, 'init.svc_debug_pid.xenoid-input)', 'init.svc_debug_pid.vendor.inputflinger-hal)', 2)
    helper = replace(helper, 'server=$(h /proc/$p/exe);', _DUAL+'\nserver=$(h /proc/$p/exe);')
    helper = replace(helper, 's=$(/system/bin/xenoid-input status)||f\n',
                     '[ "$server" = '+_DRIVER+' ]||f\ns=$(/system/bin/xenoid-input status)||f\n')
    helper = replace(helper, '/dev/uinput) [ -z "$u" ]||f; u=${fd##*/};;',
                     '/dev/uinput) case ${fd##*/} in 3) u=3;; 4) :;; *) f;; esac;;')
    helper = replace(helper, '[ -n "$u" ]&&[ -n "$k" ]||f\n', '[ -n "$u" ]&&[ -n "$k" ]||f\npair\n')
    helper = replace(helper, '\nck(){\n', '\n'+_DUAL+'\nck(){\n[ "$bh" = '+_DRIVER+' ]||f\npair\n')
    compile(helper, 'qa_input_ready.py', 'exec')
    return worker, helper
