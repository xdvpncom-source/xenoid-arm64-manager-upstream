"""Encode an Android 13 raw screencap as a small host-side PNG.

This program only reads stdin. Its caller owns capture timeout and runtime
identity checks. It changes no guest setting or Android render buffer.
Source format: frameworks/base/cmds/screencap/screencap.cpp, android-13.0.0_r74.
"""
import json
import struct
import sys
import time
import zlib

MAX_RAW_BYTES = 64 * 1024 * 1024
BYTES_PER_PIXEL = {1: 4, 2: 4, 3: 3, 4: 2, 5: 4}


def header(raw):
    if len(raw) != 16:
        raise ValueError('preview_header_incomplete')
    width, height, pixel_format, colourspace = struct.unpack('<IIII', raw)
    bpp = BYTES_PER_PIXEL.get(pixel_format)
    if not bpp or not width or not height or width * height * bpp > MAX_RAW_BYTES:
        raise ValueError('preview_raw_shape_or_format_unsupported')
    if colourspace not in (0, 1):
        raise ValueError('preview_colourspace_unsupported')
    return width, height, pixel_format, colourspace, bpp


def read_raw(stream):
    # Never allocate using an unvalidated frame header. The caller's host and
    # guest timeouts also bound a stalled producer while this pipe is read.
    first = stream.read(16)
    width, height, pixel_format, colourspace, bpp = header(first)
    expected = width * height * bpp
    body = stream.read(expected + 1)
    if len(body) != expected:
        raise ValueError('preview_raw_payload_incomplete_or_extra')
    return first + body


def chunk(kind, body):
    return struct.pack('>I', len(body)) + kind + body + struct.pack('>I', zlib.crc32(kind + body))


def thumbnail(raw, max_edge=320):
    started = time.monotonic()
    if type(max_edge) is not int or not 64 <= max_edge <= 640:
        raise ValueError('preview_edge_invalid')
    width, height, pixel_format, colourspace, bpp = header(raw[:16])
    if len(raw) != 16 + width * height * bpp:
        raise ValueError('preview_raw_payload_incomplete_or_extra')
    longest = max(width, height)
    out_w = max(1, (width * min(longest, max_edge) + longest // 2) // longest)
    out_h = max(1, (height * min(longest, max_edge) + longest // 2) // longest)
    rgba = pixel_format in (1, 2, 5)
    channels = 4 if rgba else 3
    source = memoryview(raw)
    columns = [min(width - 1, ((2 * x + 1) * width) // (2 * out_w)) for x in range(out_w)]
    rows = bytearray()
    for y in range(out_h):
        sy = min(height - 1, ((2 * y + 1) * height) // (2 * out_h))
        base = 16 + sy * width * bpp
        row = bytearray(out_w * channels)
        for x, sx in enumerate(columns):
            offset, dest = base + sx * bpp, x * channels
            if pixel_format == 1:
                row[dest:dest + 4] = source[offset:offset + 4]
            elif pixel_format == 2:
                row[dest:dest + 3] = source[offset:offset + 3]
                row[dest + 3] = 255
            elif pixel_format == 3:
                row[dest:dest + 3] = source[offset:offset + 3]
            elif pixel_format == 4:
                packed = source[offset] | source[offset + 1] << 8
                row[dest:dest + 3] = bytes((((packed >> 11) & 31) * 255 // 31,
                                          ((packed >> 5) & 63) * 255 // 63,
                                          (packed & 31) * 255 // 31))
            else:
                row[dest:dest + 4] = bytes((source[offset + 2], source[offset + 1],
                                           source[offset], source[offset + 3]))
        rows.append(0)  # PNG scanline filter: None.
        rows.extend(row)
    result = b'\x89PNG\r\n\x1a\n' + chunk(b'IHDR', struct.pack('>IIBBBBB', out_w, out_h, 8,
                                                               6 if rgba else 2, 0, 0, 0))
    if colourspace == 1:
        result += chunk(b'sRGB', b'\0')
    result += chunk(b'IDAT', zlib.compress(rows, 1)) + chunk(b'IEND', b'')
    return result, {'source_width': width, 'source_height': height, 'pixel_format': pixel_format,
                    'colourspace': colourspace, 'width': out_w, 'height': out_h,
                    'raw_bytes': len(raw), 'png_bytes': len(result),
                    'host_encode_seconds': time.monotonic() - started}


def edge_argument(arguments):
    if not arguments:
        return 320
    if len(arguments) != 1 or not arguments[0].isascii() or not arguments[0].isdecimal():
        raise ValueError('preview_edge_invalid')
    edge = int(arguments[0])
    if not 64 <= edge <= 640:
        raise ValueError('preview_edge_invalid')
    return edge


def main():
    try:
        edge = edge_argument(sys.argv[1:])
        raw = read_raw(sys.stdin.buffer)
        png, evidence = thumbnail(raw, edge)
        sys.stdout.buffer.write(png)
        sys.stdout.buffer.flush()
        print(json.dumps({'schema': 'xenoid.preview-host-encode/v1', **evidence}), file=sys.stderr)
        return 0
    except (ValueError, BrokenPipeError) as error:
        print(json.dumps({'error': str(error) if isinstance(error, ValueError) else 'preview_pipe_closed'}),
              file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
