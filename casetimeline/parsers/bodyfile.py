"""File system times exported by The Sleuth Kit.

Create one from a disk image with:  fls -r -m / disk.img > disk.body
"""
from ..event import Event, from_unix

NAMES = ["accessed", "modified", "changed", "created"]     # order used in the file


def bodyfile(path, context):
    skipped = 0
    with open(path, encoding="utf-8", errors="replace") as handle:
        for number, line in enumerate(handle, start=1):
            if not line.strip() or line.startswith("#"):
                continue
            # Split from the right, because a file name can contain "|".
            parts = line.rstrip("\n").rsplit("|", 9)
            try:
                times = [int(float(value)) for value in parts[-4:]]
                name = parts[0].split("|", 1)[1]
                size = int(parts[-5])
            except (IndexError, ValueError):
                skipped += 1
                continue
            for when in sorted(set(times)):
                if when > 0:                               # 0 means the time is not known
                    actions = [NAMES[i] for i in range(4) if times[i] == when]
                    yield Event(from_unix(when), "file", ", ".join(actions), "",
                                f"{name}, {size} bytes", f"line {number}")
    if skipped:
        context.notes.append(f"{skipped} lines could not be read")
