"""The time, camera and location stored inside a JPEG photo (Exif)."""
import struct
from datetime import datetime

from ..event import Event

SIZES = {1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 7: 1, 9: 4, 10: 8}


def find_exif(data):
    """Return the Exif block, or None if the photo has none."""
    position = 2
    while position + 4 <= len(data) and data[position] == 0xFF and data[position + 1] != 0xDA:
        length = int.from_bytes(data[position + 2:position + 4], "big")
        body = data[position + 4:position + 2 + length]
        if data[position + 1] == 0xE1 and body.startswith(b"Exif\0\0"):
            return body[6:]
        position += 2 + length
    return None


def read_tags(exif, order, offset):
    """Read one table of tags as {number: value}."""
    tags = {}
    count = struct.unpack_from(order + "H", exif, offset)[0]
    for index in range(count):
        entry = offset + 2 + index * 12
        tag, kind, number = struct.unpack_from(order + "HHI", exif, entry)
        size = SIZES.get(kind, 0) * number
        if not size:
            continue
        start = entry + 8 if size <= 4 else struct.unpack_from(order + "I", exif, entry + 8)[0]
        raw = exif[start:start + size]
        if len(raw) < size:
            continue
        if kind == 2:
            tags[tag] = raw.split(b"\0")[0].decode("ascii", "replace").strip()
        elif kind in (3, 4):
            tags[tag] = struct.unpack(order + ("H" if kind == 3 else "I") * number, raw)[0]
        elif kind == 5:
            parts = struct.unpack(order + "II" * number, raw)
            tags[tag] = [top / bottom if bottom else 0.0
                         for top, bottom in zip(parts[::2], parts[1::2])]
    return tags


def coordinate(tags, direction_tag, value_tag):
    value = tags.get(value_tag)
    if not isinstance(value, list) or len(value) != 3 or not tags.get(direction_tag):
        return None
    degrees = value[0] + value[1] / 60 + value[2] / 3600
    return -degrees if tags[direction_tag] in ("S", "W") else degrees


def jpeg(path, context):
    with open(path, "rb") as handle:
        exif = find_exif(handle.read())
    if not exif:
        context.notes.append("no Exif data")
        return
    order = "<" if exif[:2] == b"II" else ">"
    main = read_tags(exif, order, struct.unpack_from(order + "I", exif, 4)[0])
    extra = read_tags(exif, order, main[0x8769]) if 0x8769 in main else {}
    gps = read_tags(exif, order, main[0x8825]) if 0x8825 in main else {}

    taken = extra.get(0x9003)
    if not taken:
        context.notes.append("the photo does not say when it was taken")
        return
    when = datetime.strptime(taken, "%Y:%m:%d %H:%M:%S")
    try:
        when = when.replace(tzinfo=datetime.strptime(extra.get(0x9011, ""), "%z").tzinfo)
    except ValueError:                                     # the camera stored no time zone
        when = when.replace(tzinfo=context.zone)

    camera = " ".join(part for part in (main.get(0x010F), main.get(0x0110)) if part)
    detail = camera or "unknown camera"
    latitude, longitude = coordinate(gps, 1, 2), coordinate(gps, 3, 4)
    if latitude is not None and longitude is not None:
        detail += f", location {latitude:.5f}, {longitude:.5f}"
    yield Event(when, "photo", "taken", "", detail, "Exif DateTimeOriginal")
