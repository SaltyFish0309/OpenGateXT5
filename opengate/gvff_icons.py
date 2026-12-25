"""Compose the two 4K 3:2 menu icons from outlines of the stock icons.

The camera draws its icons from vector files named GVFF. Such a file has a header with the drawing
box, a list of paints and a list of OpenVG paths, and each path is made of contours. The new icons
need no new outline: the film frame and "4K" come from the stock 4K icons and "3:2" from the
stock icons of 6.2K 3:2. Contours are only moved, by whole units.

The outlines belong to Fujifilm. This module therefore holds the recipe alone and reads the
outlines from Segment 1 of the user's own unpacked firmware. The caller checks the digest of
Segment 1 before and those of both icons after the composition.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, replace

from opengate.stage2_lifecycle_patch import SEGMENT1

ICON_TABLE = 0x0058C930
ICON_RECORD_SIZE = 16
MENU_4K_16_9, MENU_6K2_3_2 = 0x58D, 0xC4E
QUICK_4K_16_9, QUICK_4K_HQ, QUICK_6K2_3_2 = 0xAC8, 0xAC7, 0xAC5

HEADER_SIZE = 0x38
BOX_OFFSET = 0x28
PAINT_SIZE = 0x24
PATH_STYLE_SIZE = 0x2C
FILE_ALIGNMENT = 8
MOVE_TO = 2
COORDINATE_COUNTS = {0: 0, MOVE_TO: 2, 4: 2, 12: 6}


@dataclass(frozen=True)
class Contour:
    """One outline: its drawing commands and their absolute coordinates, x and y in turn."""

    commands: bytes
    coordinates: tuple[float, ...]

    def moved(self, right: float, up: float) -> Contour:
        """Return the same outline at another place."""
        shifted = (
            value + (up if index % 2 else right) for index, value in enumerate(self.coordinates)
        )
        return replace(self, coordinates=tuple(shifted))


@dataclass(frozen=True)
class VectorPath:
    """Contours that are painted together. The style holds the paints, line width and limits."""

    style: bytes
    contours: tuple[Contour, ...]

    def to_bytes(self) -> bytes:
        """Return the path as stored: style, two sizes, commands with padding, coordinates."""
        commands = b"".join(contour.commands for contour in self.contours)
        values = [value for contour in self.contours for value in contour.coordinates]
        padding = bytes(4 - len(commands) % 4)
        sizes = struct.pack("<2I", len(commands), 4 * len(values))
        return self.style + sizes + commands + padding + struct.pack(f"<{len(values)}f", *values)


@dataclass(frozen=True)
class VectorIcon:
    """An icon file. The prologue holds the header and the paints, which are never changed."""

    prologue: bytes
    paths: tuple[VectorPath, ...]

    @property
    def origin(self) -> tuple[float, float]:
        """Return the left upper corner of the drawing box."""
        left, top = struct.unpack_from("<2f", self.prologue, BOX_OFFSET)
        return left, top

    def offset_from(self, other: VectorIcon) -> tuple[float, float]:
        """Return the move that puts contours of another icon at the same place in this one."""
        (left, top), (other_left, other_top) = self.origin, other.origin
        return left - other_left, top - other_top

    def with_foreground(self, contours: tuple[Contour, ...]) -> VectorIcon:
        """Return this icon with its background and other contours in the last path."""
        *background, foreground = self.paths
        return replace(self, paths=(*background, replace(foreground, contours=contours)))

    def to_bytes(self) -> bytes:
        """Return the icon file, filled with zeros to a multiple of eight bytes."""
        data = self.prologue + b"".join(path.to_bytes() for path in self.paths)
        return data + bytes(-len(data) % FILE_ALIGNMENT)


def _split_contours(commands: bytes, coordinates: tuple[float, ...]) -> tuple[Contour, ...]:
    """Cut the commands of a path before each move and give every part its coordinates."""
    starts = [index for index, command in enumerate(commands) if command == MOVE_TO]
    contours: list[Contour] = []
    used = 0
    for start, end in zip(starts, [*starts[1:], len(commands)], strict=True):
        part = commands[start:end]
        count = sum(COORDINATE_COUNTS[command] for command in part)
        contours.append(Contour(part, coordinates[used : used + count]))
        used += count
    return tuple(contours)


def _read_path(data: bytes, start: int) -> tuple[VectorPath, int]:
    """Return the path at an offset and the offset behind it."""
    sizes = start + PATH_STYLE_SIZE
    command_count, coordinate_size = struct.unpack_from("<2I", data, sizes)
    commands = data[sizes + 8 : sizes + 8 + command_count]
    values = sizes + 8 + command_count + 4 - command_count % 4
    coordinates = struct.unpack_from(f"<{coordinate_size // 4}f", data, values)
    path = VectorPath(data[start:sizes], _split_contours(commands, coordinates))
    return path, values + coordinate_size


def read_icon(segment1: bytes, icon_id: int) -> VectorIcon:
    """Return a stock icon by its number in the icon table of Segment 1."""
    record = ICON_TABLE + ICON_RECORD_SIZE * icon_id - SEGMENT1.start
    (address,) = struct.unpack_from("<Q", segment1, record + 8)
    start = address - SEGMENT1.start
    path_count, paint_count = struct.unpack_from("<2I", segment1, start + 0x14)
    position = start + HEADER_SIZE + PAINT_SIZE * paint_count
    prologue = segment1[start:position]
    paths: list[VectorPath] = []
    for _ in range(path_count):
        path, position = _read_path(segment1, position)
        paths.append(path)
    return VectorIcon(prologue, tuple(paths))


def compose_menu_icon(segment1: bytes) -> bytes:
    """Return the 66x32 icon: 4K 16:9 with the aspect digits of 6.2K 3:2."""
    base, digits = read_icon(segment1, MENU_4K_16_9), read_icon(segment1, MENU_6K2_3_2)
    right, up = base.offset_from(digits)
    aspect = (contour.moved(right, up) for contour in digits.paths[1].contours[1:5])
    frame_and_4k = base.paths[1].contours[7:19]
    return base.with_foreground((*aspect, *frame_and_4k)).to_bytes()


def compose_quick_menu_icon(segment1: bytes) -> bytes:
    """Return the 80x48 icon: 6.2K 3:2 with the film frame and the 4K of 4K 16:9.

    The stock 4K 16:9 icon paints the hole of its 4 as an object of its own. The hole therefore
    comes from the 4K HQ icon, where it is a contour, 15 units further left.
    """
    base = read_icon(segment1, QUICK_6K2_3_2)
    size, hole = read_icon(segment1, QUICK_4K_16_9), read_icon(segment1, QUICK_4K_HQ)
    right, up = base.offset_from(size)
    own = base.paths[1].contours
    frame_and_4k = (contour.moved(right, up) for contour in size.paths[7].contours)
    hole_of_4 = hole.paths[1].contours[11].moved(right + 15, up)
    return base.with_foreground((*own[:2], *frame_and_4k, hole_of_4, *own[16:18])).to_bytes()
