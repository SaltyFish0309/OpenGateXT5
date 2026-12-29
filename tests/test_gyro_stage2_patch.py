"""Tests for Gyro Stage 2: the long gyro log of preset 3.4, its guards and its memory lease.

Bytes, bounds, partitions and hooks are tested without firmware. The whole logger runs in Unicorn
with modelled stock functions and a modelled card; these tests are skipped where Unicorn is not
installed. The lease, the composition and the card need the firmware.
"""

from __future__ import annotations

import contextlib
import functools
import importlib.util
import io
import itertools
import json
import struct
import tempfile
import unittest
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from typing import Any, NamedTuple
from unittest import mock

from capstone import CS_ARCH_ARM64, CS_MODE_ARM, Cs, CsInsn

from opengate import gyro_stage2_patch as gyro
from opengate import phase2_patch as phase2
from opengate import stage2_lifecycle_patch as stage2
from opengate import stage3_patch as stage3
from opengate.firmware_image import FirmwareImage
from opengate.memory_verifier import (
    GYRO_SAMPLE_LEASE,
    RESIDENT_LOADER,
    ListId,
    MemoryVerifier,
    MovieLease,
)
from opengate.phase2_patch import encode_aarch64_b
from opengate.stage2_lifecycle_patch import AddOn, PartitionState, Subsystem, SubsystemPlan
from opengate.stage3_patch import Stage3Preset
from tests.firmware_guard import skip_without_firmware
from tests.test_gyro_stage1_patch import branch_target, sha256_hex, stock_ram, word_at

HAS_UNICORN = importlib.util.find_spec("unicorn") is not None
if HAS_UNICORN:
    from unicorn import UC_ARCH_ARM64, UC_HOOK_CODE, UC_HOOK_MEM_WRITE, UC_MODE_ARM, Uc
    from unicorn.arm64_const import (
        UC_ARM64_REG_PC,
        UC_ARM64_REG_SP,
        UC_ARM64_REG_X0,
        UC_ARM64_REG_X29,
        UC_ARM64_REG_X30,
    )

GYRO = AddOn.GYRO_LOGGER
FEATURES = stage3.preset_features(Stage3Preset.STAGE_3_4)
IMAGE_SHA256 = "85555a3ffde04138599adaf8f257715c0ab4fb31a92bed08b8daa8687ebf7e4c"
LOADER_SHA256 = "94a3bc3d0628bb3e642323d7f4a707c882f4a2e9ddbed998bba378b0bb5703a4"
EARLIER_IMAGES = {
    Stage3Preset.STAGE_3_1: "2a5f6cadd676d2164376d244984e50230660da66d6ea3122c655f9630c7b3902",
    Stage3Preset.STAGE_3_2: "992b85575261529f0e56b0143d2ef2f5b8268568508bef9a716d723164cd83e9",
    Stage3Preset.STAGE_3_3: "53b38f9c056752fead1e116149d0890ac11c7f49c23c8c623c3589fb0e07b550",
}
BLOB_SHA256 = "43d186826f369b279ad6ae418bcf8cf4160b42224fc06250ed3e3b658696a3bc"
BLOB_START, BLOB_SIZE, CODE_SIZE = 0x00C99600, 3248, 2784
CLIP_START, TICK, CLIP_END = 0x00C99600, 0x00C997D8, 0x00C99958
STATE, SEGMENTS, SEGMENT_SIZE, SEGMENT_LIMIT = 0x00CA0000, 0x00CA0400, 0x80, 32
FILE_INFO, TEXT, WINDOW_END = 0x00CA2000, 0x00CA8000, 0x00CD0000
CHUNK, OVERRUN_ROOM = 0x20000, 0x40
LEASE, LEASE_END, SAMPLE_SIZE = 0xB8000000, 0xBB000000, 16
CAPACITY = (LEASE_END - LEASE) // SAMPLE_SIZE
MAGIC = 0x32535947
STATE_OFFSETS = {
    "MAGIC": 0x00,
    "ACTIVE": 0x04,
    "COUNT": 0x08,
    "START": 0x10,
    "FULL": 0x38,
    "STEP": 0x3C,
    "CLIPS": 0x58,
    "READOUT": 0x5C,
    "SEGMENTS": 0x60,
    "SAVED": 0x70,
    "LOST": 0x74,
    "HOLD": 0x7C,
    "IS_SEEN": 0x90,
    "IS_END": 0x94,
}

STOCK_CLIP_START, STOCK_CLIP_END = 0x02DB85BC, 0x02DB9028
IS_CLIP_END, FRAMES_PER_SECOND = 0x02DAE748, 0x02DB7AF4
CREATE_TIMER, DELETE_TIMER, REQUEST_DRAM = 0x0148FEC8, 0x014900EC, 0x013ADB58
FILE_OPEN, FILE_REMOVE, FILE_STAT = 0x0110299C, 0x01102C10, 0x011026D8
FILE_WRITE, FILE_CLOSE = 0x01102A3C, 0x01102AEC
STOCK_FUNCTIONS = {
    STOCK_CLIP_START: "start",
    STOCK_CLIP_END: "end",
    IS_CLIP_END: "is_clip_end",
    FRAMES_PER_SECOND: "frames_per_second",
    CREATE_TIMER: "create_timer",
    DELETE_TIMER: "delete_timer",
    REQUEST_DRAM: "request_dram",
    FILE_OPEN: "open",
    FILE_REMOVE: "remove",
    FILE_STAT: "stat",
    FILE_WRITE: "write",
    FILE_CLOSE: "close",
}
UNMODELLED_IN_STOCK_RUN = {IS_CLIP_END: 0x68, FRAMES_PER_SECOND: 0xA0}
CARD_CALLS = {"open", "remove", "stat", "write", "close"}
HOOK_ROWS = (
    (0x02DB4020, 0x94001167, STOCK_CLIP_START, CLIP_START),
    (0x02DB48F8, 0x940011CC, STOCK_CLIP_END, CLIP_END),
)
BRANCHES = {"b", "bl", "cbz", "cbnz", "tbz", "tbnz"}

POOL_MODE, MOVIE_POOL, LIVE_STABILIZATION = 0x04431E60, 2, 0x023C2450
SENSOR_MODE, MODE_ROWS = 0x04B8AAF8, 0x036DCDE0
CONTEXT, SETTINGS, NAMES, STACK_TOP = 0x68000000, 0x68010000, 0x68020000, 0x68100000
RETURN_ADDRESS = 0x68180000
CLIP_STABILIZATION, RATE_CODE = CONTEXT + 0x3A88, CONTEXT + 0x3A08
LAST_FRAME, FILE_FRAMES = CONTEXT + 0x8228, CONTEXT + 0x8234
CLIP_LIMIT, NO_LIMIT = SETTINGS + 0x4E4, 0xFFFFFFF0
FILE_INDEX, SLOT_MODE, PATHS = NAMES + 0x12520, NAMES + 0x12550, NAMES + 0x12560
IMU_TICK, IMU_GYRO, IMU_STAGE = 0xFA2F516C, 0xFA2F53D0, 0xFA2F6B18
STABILIZATION_WORD = 0xFA239AC8
STOCK_RAM, STOCK_RAM_SIZE = 0x01000000, 0x04000000
SAVED_REGISTERS = {number: 0x5A5A0000 + number for number in range(19, 30)}
NOT_FOUND, IO_ERROR = 0x0B, 0x28

START_TICK, SAMPLE_TICKS, FIRST_OFFSET = 1_000_000, 40, 5
SAMPLES_PER_SECOND = 400
FRAMES_BY_CODE = {1: 24, 2: 24, 3: 25, 4: 30}
OPEN_GATE_ROWS = {0x5C: "36.49", 0x5E: "30.91", 0x63: "36.49"}
STOCK_ROWS = (0x3F, 0x40, 0x41, 0x43, 0x44)
MOVIE_A, MOVIE_B = "A:\\DCIM\\823_FUJI\\DSCF1100.MOV", "B:\\DCIM\\101_FUJI\\DSCF1100.MOV"
LOG_A, LOG_B = MOVIE_A.replace(".MOV", ".GCSV"), MOVIE_B.replace(".MOV", ".GCSV")
OLD_LOG = b"motion of another clip"
HOLD, RELEASE = ("request_dram", 4, 5), ("request_dram", 4, 3)
DONE, NO_SAMPLES, BAD_PATH, OPEN_FAILED, WRITE_FAILED, CLOSE_FAILED = 0, 1, 3, 4, 5, 6
NO_POOL, POOL_LOST, NO_CHANNEL, STABILIZED, OTHER_ROW = 7, 8, 9, 10, 11


class Sample(NamedTuple):
    """One stored sample: tick since clip start and three signed gyro values."""

    tick: int
    x: int
    y: int
    z: int


def expected_log(name: str, readout: str, rows: list[Sample], origin: int = 0) -> bytes:
    """Return a whole log file for the clip name, with the times counted from origin."""
    header = (
        "GYROFLOW IMU LOG\nversion,1.3\nid,fujifilm_x-t5_opengate\norientation,yxZ\n"
        f"fwversion,4.32\nvendor,fujifilm\nvideofilename,{name}\nframe_readout_time,{readout}\n"
        "frame_readout_direction,0\ntscale,0.0000625\ngscale,0.0000763582\nis_mode,0\n"
        "t,gx,gy,gz\n"
    )
    body = "".join(f"{row.tick - origin},{row.x},{row.y},{row.z}\n" for row in rows)
    return (header + body).encode("ascii")


class LoggerRig:
    """The logger in Unicorn with modelled stock functions, sensor and card.

    Every call of a stock function is noted. The model loses the registers that a call may change,
    and unmapped memory stops the run. With stock_code the frame-rate function and the test for the
    end of the clip are those of the firmware.
    """

    def __init__(self, stock_code: bool = False) -> None:
        """Map the memory that the logger uses and set up a clip in 6.2K 3:2 at 23.98p."""
        self.cpu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        for base, size in (
            (0x00C90000, WINDOW_END - 0x00C90000),
            (STOCK_RAM, STOCK_RAM_SIZE),
            (CONTEXT, 0x200000),
            (LEASE, LEASE_END - LEASE),
            (0xFA200000, 0x100000),
        ):
            self.cpu.mem_map(base, size)
        self.cpu.mem_write(BLOB_START, gyro.gyro_logger_bytes())
        real = UNMODELLED_IN_STOCK_RUN if stock_code else {}
        for address, size in real.items():
            self.cpu.mem_write(address, FirmwareImage().read_bytes(address, size))
        for address in STOCK_FUNCTIONS.keys() - real.keys():
            self.cpu.hook_add(UC_HOOK_CODE, self._stock_call, begin=address, end=address)
        self.calls: list[tuple[Any, ...]] = []
        self.files: dict[str, bytes] = {}
        self.failures: dict[str, int] = {}
        self.after_write: Callable[[int], None] | None = None
        self.samples: list[Sample] = []
        self.timers = 0
        self.held = False
        self.last_file = True
        self.open_path = ""
        self._writes: list[tuple[int, int]] = []
        self.cpu.hook_add(UC_HOOK_MEM_WRITE, self._note_write)
        self.cpu.mem_write(CONTEXT + 0x7CD0, struct.pack("<2Q", SETTINGS, NAMES))
        self.set_word(POOL_MODE, MOVIE_POOL)
        self.set_word(IMU_TICK, START_TICK)
        self.set_row(0x63)
        self.set_paths(0, MOVIE_A)
        self.set_rate(1)

    def set_word(self, address: int, value: int) -> None:
        """Write one word from outside."""
        self.cpu.mem_write(address, struct.pack("<I", value))

    def word(self, address: int) -> int:
        """Return one word."""
        return int(struct.unpack("<I", self.cpu.mem_read(address, 4))[0])

    def state(self, name: str) -> int:
        """Return one field of the state."""
        return self.word(STATE + STATE_OFFSETS[name])

    def segment(self, index: int) -> tuple[int, ...]:
        """Return origin, result, bytes and rows of one file of the clip."""
        data = self.cpu.mem_read(SEGMENTS + SEGMENT_SIZE * index, 16)
        return struct.unpack("<4I", data)

    def set_row(self, row: int) -> None:
        """Let the sensor run in a mode with this timing row."""
        self.set_word(SENSOR_MODE, 0xD2)
        self.set_word(MODE_ROWS + 8 * 0xD2, row)

    def set_paths(self, slot_mode: int, first: str, second: str = "") -> None:
        """Set the card setting and the paths of the current file on slot 1 and slot 2."""
        self.set_word(SLOT_MODE, slot_mode)
        for index, path in enumerate((first, second)):
            self.cpu.mem_write(PATHS + 0x30 * index, path.encode("ascii").ljust(0x30, b"\x00"))

    def set_rate(self, code: int) -> None:
        """Set the frame-rate code of the clip."""
        self.rate = code
        self.set_word(RATE_CODE, code)

    def _note_write(self, _cpu: Any, _kind: int, address: int, size: int, *_rest: Any) -> None:
        """Note a store of the logger."""
        self._writes.append((address, size))

    def take_writes(self) -> list[tuple[int, int]]:
        """Return all stores outside the stack since the last call."""
        writes, self._writes = self._writes, []
        return [item for item in writes if not STACK_TOP - 0x1000 <= item[0] < STACK_TOP]

    def text(self, address: int) -> str:
        """Return the zero-terminated text at an address."""
        return bytes(self.cpu.mem_read(address, 0x30)).split(b"\x00")[0].decode("ascii")

    def _stock_call(self, _cpu: Any, address: int, _size: int, _data: Any) -> None:
        """Model one stock function, note the call and return to the caller."""
        name = STOCK_FUNCTIONS[address]
        arguments = tuple(self.cpu.reg_read(UC_ARM64_REG_X0 + index) for index in range(5))
        result = getattr(self, f"_model_{name}")(*arguments)
        for index in range(1, 18):
            self.cpu.reg_write(UC_ARM64_REG_X0 + index, 0xBAD00000 + index)
        self.cpu.reg_write(UC_ARM64_REG_X0, result)
        self.cpu.reg_write(UC_ARM64_REG_PC, self.cpu.reg_read(UC_ARM64_REG_X30))

    def _model_start(self, context: int, *_rest: int) -> int:
        """Note the stock clip start and whether the logger is ready."""
        self.calls.append(("start", context, self.state("ACTIVE")))
        return self.failures.get("start", 0)

    def _model_end(self, context: int, *_rest: int) -> int:
        """Note the stock clip end and whether samples are still stored."""
        self.calls.append(("end", context, self.state("ACTIVE")))
        return self.failures.get("end", 0)

    def _model_is_clip_end(self, *_rest: int) -> int:
        """Return whether the file is the last one of its clip."""
        return int(self.last_file)

    def _model_frames_per_second(self, code: int, *_rest: int) -> int:
        """Return the whole frame rate of a rate code."""
        return FRAMES_BY_CODE[code]

    def _model_create_timer(self, *arguments: int) -> int:
        """Create a timer and store its handle where the fourth argument points."""
        self.calls.append(("create_timer", *arguments[:3]))
        if "create_timer" in self.failures:
            return self.failures["create_timer"]
        self.set_word(arguments[3], 0x77)
        self.timers += 1
        return 0

    def _model_delete_timer(self, handle: int, *_rest: int) -> int:
        """Delete the timer."""
        self.calls.append(("delete_timer", handle))
        self.timers -= 1
        return 0

    def _model_request_dram(self, client: int, wish: int, *_rest: int) -> int:
        """Hold or release the DRAM channel for a client."""
        self.calls.append(("request_dram", client, wish))
        if "request_dram" in self.failures:
            return self.failures["request_dram"]
        self.held = wish == 5
        return 0

    def _model_stat(self, path: int, _zero: int, info: int, *_rest: int) -> int:
        """Return whether a file exists and fill the scratch page as stock does."""
        self.calls.append(("stat", self.text(path)))
        self.cpu.mem_write(info, b"\xff" * 0x1000)
        return 0 if self.text(path) in self.files else NOT_FOUND

    def _model_remove(self, path: int, *_rest: int) -> int:
        """Delete a file."""
        self.calls.append(("remove", self.text(path)))
        return NOT_FOUND if self.files.pop(self.text(path), None) is None else 0

    def _model_open(self, path: int, _mode: int, _zero: int, handle: int, *_rest: int) -> int:
        """Create an empty file."""
        self.open_path = self.text(path)
        self.calls.append(("open", self.open_path))
        if "open" in self.failures:
            return self.failures["open"]
        self.files[self.open_path] = b""
        self.set_word(handle, 5)
        return 0

    def _model_write(self, data: int, size: int, _handle: int, _zero: int, done: int) -> int:
        """Append to the open file."""
        self.calls.append(("write", size))
        if "write" in self.failures:
            return self.failures["write"]
        self.files[self.open_path] += bytes(self.cpu.mem_read(data, size))
        self.set_word(done, size)
        if self.after_write is not None:
            self.after_write(self.names().count("write"))
        return 0

    def _model_close(self, *_rest: int) -> int:
        """Close the open file."""
        self.calls.append(("close",))
        return self.failures.get("close", 0)

    def names(self) -> list[str]:
        """Return the names of all noted calls."""
        return [call[0] for call in self.calls]

    def card_calls(self) -> list[tuple[Any, ...]]:
        """Return the noted calls that reach the card."""
        return [call for call in self.calls if call[0] in CARD_CALLS]

    def run(self, entry: int) -> int:
        """Run a routine for the context and require the saved registers and the stack back."""
        for number, value in SAVED_REGISTERS.items():
            register = UC_ARM64_REG_X29 if number == 29 else UC_ARM64_REG_X0 + number
            self.cpu.reg_write(register, value)
        self.cpu.reg_write(UC_ARM64_REG_SP, STACK_TOP)
        self.cpu.reg_write(UC_ARM64_REG_X0, CONTEXT)
        self.cpu.reg_write(UC_ARM64_REG_X30, RETURN_ADDRESS)
        self.cpu.emu_start(entry, RETURN_ADDRESS)
        kept = {
            number: self.cpu.reg_read(
                UC_ARM64_REG_X29 if number == 29 else UC_ARM64_REG_X0 + number
            )
            for number in SAVED_REGISTERS
        }
        if (kept, self.cpu.reg_read(UC_ARM64_REG_SP)) != (SAVED_REGISTERS, STACK_TOP):
            raise AssertionError(f"routine {entry:#x} changes a register that it must keep")
        return int(self.cpu.reg_read(UC_ARM64_REG_X0)) & 0xFFFFFFFF

    def begin(self, index: int = 0, first_frame: int = 0) -> int:
        """Start file number index of the clip, whose first frame has the given number."""
        frames = FRAMES_BY_CODE[self.rate]
        self.set_word(FILE_INDEX, index)
        self.set_word(LAST_FRAME, first_frame + frames - 1)
        self.set_word(FILE_FRAMES, frames - 1)
        return self.run(CLIP_START)

    def record(self, count: int) -> None:
        """Let the timer fire count times, with a new sample each time."""
        for number in range(len(self.samples), len(self.samples) + count):
            sample = Sample(
                FIRST_OFFSET + SAMPLE_TICKS * number,
                (number * 7919) % 65536 - 32768,
                -number % 1000 - 500,
                number % 11,
            )
            self.samples.append(sample)
            self.set_word(IMU_TICK, START_TICK + sample.tick)
            gyro_words = (value + 0x8000 for value in sample[1:])
            self.cpu.mem_write(IMU_GYRO, struct.pack("<3I", *gyro_words))
            self.cpu.mem_write(IMU_STAGE, struct.pack("<3H", 1, 2, 3))
            if self.timers:
                self.run(TICK)

    def end(self, last: bool = True, frames: int = 0) -> int:
        """End the current file after that many frames of the clip."""
        self.last_file = last
        total = frames or FRAMES_BY_CODE[self.rate] * 60
        self.set_word(LAST_FRAME, total - 1)
        self.set_word(CLIP_LIMIT, total if last else NO_LIMIT)
        return self.run(CLIP_END)

    def clip(self, count: int = 50) -> None:
        """Record a clip that consists of a single file."""
        if (self.begin(), self.record(count), self.end()) != (0, None, 0):
            raise AssertionError("the clip did not return the result of stock")


needs_unicorn = unittest.skipUnless(HAS_UNICORN, "Unicorn is not installed")
needs_stock_card = unittest.skipUnless(
    phase2.DEFAULT_STOCK_FFBOOT.is_file(), "the stock card is missing"
)


def logger_code() -> list[CsInsn]:
    """Return the disassembly of the code part of the blob."""
    decoder = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    return list(decoder.disasm(gyro.gyro_logger_bytes()[:CODE_SIZE], BLOB_START))


def stage3_4_partitions() -> tuple[stage2.ResidentPartition, ...]:
    """Return the partition table of Stage 3.4, made without the firmware."""
    return stage2.reserve_partitions(stage3.STAGE3_3_PARTITIONS, stage2.GYRO_STAGE2_PARTITIONS)


@functools.cache
def verifier() -> MemoryVerifier:
    """Return the verifier of the stock firmware."""
    return MemoryVerifier()


class LoggerTests(unittest.TestCase):
    """The blob is the audited one, and its hooks lead to it."""

    def test_identity(self) -> None:
        """Address, size and digest are fixed, and the blob replaces zeros only."""
        blob = gyro.gyro_logger_blob()
        self.assertEqual((blob.address, len(blob.data)), (BLOB_START, BLOB_SIZE))
        self.assertEqual(sha256_hex(blob.data), BLOB_SHA256)
        self.assertEqual(blob.replaces_sha256, sha256_hex(bytes(BLOB_SIZE)))

    def test_changed_bytes(self) -> None:
        """A change in the code, the readout table or the header text is refused."""
        changes = (
            ("GYRO_LOGGER_CODE", b"\x00" + gyro.GYRO_LOGGER_CODE[1:]),
            ("READOUT_US_BY_TIMING_ROW", gyro.READOUT_US_BY_TIMING_ROW[::-1]),
            ("GCSV_HEADER_PARTS", gyro.GCSV_HEADER_PARTS[::-1]),
        )
        for name, changed in changes:
            with (
                self.subTest(name=name),
                mock.patch.object(gyro, name, changed),
                self.assertRaisesRegex(ValueError, "0xc99600 has SHA-256 .* expected"),
            ):
                gyro.build_gyro_logger_plan()

    def test_code(self) -> None:
        """The code holds instructions only, and every branch leads to known code."""
        self.assertEqual(len(gyro.GYRO_LOGGER_CODE), CODE_SIZE)
        instructions = logger_code()
        self.assertEqual(len(instructions), CODE_SIZE // 4)
        targets = {
            int(item.op_str.rpartition("#")[2], 16)
            for item in instructions
            if item.mnemonic.partition(".")[0] in BRANCHES
        }
        outside = targets - {item.address for item in instructions}
        self.assertEqual(outside, set(STOCK_FUNCTIONS))

    def test_barriers(self) -> None:
        """All barriers act on the inner shareable domain, as in the logger of Stage 1."""
        barriers = [item.op_str for item in logger_code() if item.mnemonic in {"dmb", "dsb"}]
        self.assertEqual(sorted(barriers), ["ish", "ish", "ishld", "ishst"])

    def test_hooks(self) -> None:
        """Each hook is a call of its routine in place of the stock call that the routine makes."""
        plan = gyro.build_gyro_logger_plan()
        for edit, (address, old, stock, entry) in zip(plan.words, HOOK_ROWS, strict=True):
            self.assertEqual((edit.address, edit.old), (address, old))
            self.assertEqual(edit.new, encode_aarch64_b(address, entry, link=True))
            self.assertEqual(branch_target(address, old), stock)

    def test_bounds(self) -> None:
        """The blob ends below its state, and the state, the table and the text do not meet."""
        self.assertLess(BLOB_START + BLOB_SIZE, STATE)
        self.assertLess(STATE + max(STATE_OFFSETS.values()), SEGMENTS)
        self.assertEqual(SEGMENTS + SEGMENT_SIZE * SEGMENT_LIMIT, 0x00CA1400)
        self.assertLessEqual(SEGMENTS + SEGMENT_SIZE * SEGMENT_LIMIT, FILE_INFO)
        self.assertLessEqual(FILE_INFO + 0x1000, TEXT)
        self.assertLessEqual(TEXT + CHUNK + OVERRUN_ROOM, WINDOW_END)
        lease = (GYRO_SAMPLE_LEASE.start, GYRO_SAMPLE_LEASE.end)
        self.assertEqual(lease, (LEASE, LEASE_END))


class PartitionTests(unittest.TestCase):
    """The logger has a named partition, and nothing in the image may touch its buffers."""

    profile = replace(stage2.STAGE2, partitions=stage3_4_partitions())

    def errors(self, address: int, size: int, owner: stage2.Feature = GYRO) -> list[str]:
        """Return the problems of a table with a single blob."""
        blob = stage2.zero_fill_blob(address, b"\x11" * size, "test blob")
        part = SubsystemPlan(owner, stage2.edit_table("test", blobs=(blob,)))
        return stage2.partition_errors(part, FEATURES, self.profile)

    def test_table(self) -> None:
        """The two partitions follow those of Stage 3.3 without a gap up to the window end."""
        table = stage3_4_partitions()
        logger, buffers = stage2.GYRO_STAGE2_PARTITIONS
        self.assertEqual(table[-2:], (logger, buffers))
        self.assertEqual(logger.label, "gyro_stage2_logger")
        self.assertEqual(buffers.label, "gyro_stage2_buffers")
        self.assertEqual((logger.start, logger.end), (BLOB_START, STATE))
        self.assertEqual((buffers.start, buffers.end), (STATE, RESIDENT_LOADER.end))
        for lower, upper in itertools.pairwise(table):
            self.assertEqual(lower.end, upper.start)

    def test_states(self) -> None:
        """Both partitions are in use with the logger and disabled without it."""
        logger, buffers = stage2.GYRO_STAGE2_PARTITIONS
        self.assertIs(logger.state(FEATURES), PartitionState.ACTIVE)
        self.assertIs(buffers.state(FEATURES), PartitionState.RUNTIME_RAM)
        for item in (logger, buffers):
            self.assertIs(item.state(stage3.ALL_SUBSYSTEMS), PartitionState.DISABLED)

    def test_blob_bounds(self) -> None:
        """A blob fits up to 0x00CA0000, not one word further, and only for the logger."""
        self.assertEqual(self.errors(BLOB_START, STATE - BLOB_START), [])
        for address, size in ((BLOB_START - 4, 8), (STATE - 4, 8), (STATE, 4), (WINDOW_END - 4, 4)):
            self.assertEqual(len(self.errors(address, size)), 1, hex(address))
        for owner in Subsystem:
            self.assertEqual(len(self.errors(BLOB_START, 4, owner)), 1, owner)


class PresetTests(unittest.TestCase):
    """Only preset 3.4 has the logger, and the default stays 3.1."""

    def test_features(self) -> None:
        """The other presets keep their four subsystems."""
        self.assertEqual(FEATURES, stage3.ALL_SUBSYSTEMS | {GYRO})
        for preset in EARLIER_IMAGES:
            self.assertEqual(stage3.preset_features(preset), stage3.ALL_SUBSYSTEMS)
        self.assertEqual({*EARLIER_IMAGES, Stage3Preset.STAGE_3_4}, set(Stage3Preset))

    def test_missing_firmware(self) -> None:
        """Without the source of the icons the command fails with the reason, and writes nothing."""
        output = io.StringIO()
        reason = ValueError("Segment 1 of the firmware is not unpacked")
        with (
            tempfile.TemporaryDirectory() as scratch,
            mock.patch.object(stage3, "stage3_profile", side_effect=reason),
            contextlib.redirect_stderr(output),
        ):
            out_dir = Path(scratch) / "out"
            self.assertEqual(gyro.main(["build", "--out-dir", str(out_dir)]), 1)
            self.assertFalse(out_dir.exists())
        self.assertIn("BUILD FAILED: Segment 1 of the firmware is not unpacked", output.getvalue())


@needs_unicorn
class OpenGateClipTests(unittest.TestCase):
    """An open-gate clip with stabilization off gets a complete log."""

    def test_long_clip(self) -> None:
        """More than 10,000 samples come out exact in chunks of 128 KiB, for each row."""
        for row, readout in OPEN_GATE_ROWS.items():
            with self.subTest(row=hex(row)):
                rig = LoggerRig()
                rig.set_row(row)
                rig.clip(11_000)
                log = expected_log("DSCF1100.MOV", readout, rig.samples)
                self.assertTrue(rig.files == {LOG_A: log})
                sizes = [call[1] for call in rig.calls if call[0] == "write"]
                self.assertGreater(len(sizes), 1)
                self.assertEqual(set(sizes[:-1]), {CHUNK})
                result = (rig.state("STEP"), rig.state("SAVED"), rig.segment(0)[3])
                self.assertEqual(result, (DONE, 1, 11_000))

    def test_order_of_calls(self) -> None:
        """The channel is held from before the timer until after the last card call."""
        rig = LoggerRig()
        rig.clip()
        expected = [
            HOLD,
            ("create_timer", 2, 1, TICK),
            ("start", CONTEXT, 1),
            ("delete_timer", 0x77),
            ("end", CONTEXT, 0),
            ("stat", LOG_A),
            ("open", LOG_A),
            ("write", len(rig.files[LOG_A])),
            ("close",),
            RELEASE,
        ]
        self.assertEqual(rig.calls, expected)
        self.assertEqual((rig.timers, rig.held, rig.state("HOLD")), (0, False, 0))
        self.assertEqual((rig.state("MAGIC"), rig.state("CLIPS")), (MAGIC, 1))

    def test_stores(self) -> None:
        """The logger writes to its buffers and the lease only, and a sample has 16 bytes."""
        rig = LoggerRig()
        rig.clip(200)
        for address, size in rig.take_writes():
            own = STATE <= address and address + size <= TEXT + CHUNK + OVERRUN_ROOM
            leased = LEASE <= address and address + size <= LEASE + 200 * SAMPLE_SIZE
            self.assertTrue(own or leased, hex(address))
        tick, *values = struct.unpack("<I3h3H", rig.cpu.mem_read(LEASE + 7 * SAMPLE_SIZE, 16))
        self.assertEqual(tick, START_TICK + rig.samples[7].tick)
        self.assertEqual(values, [*rig.samples[7][1:], 1, 2, 3])

    def test_full_lease(self) -> None:
        """The last sample ends at the end of the lease, and the next one only counts."""
        rig = LoggerRig()
        rig.begin()
        rig.set_word(STATE + STATE_OFFSETS["COUNT"], CAPACITY - 1)
        rig.take_writes()
        rig.record(2)
        leased = [address + size for address, size in rig.take_writes() if address >= LEASE]
        self.assertEqual(max(leased), LEASE_END)
        self.assertEqual((rig.state("COUNT"), rig.state("FULL")), (CAPACITY, 1))

    def test_second_clip(self) -> None:
        """The next clip starts with an empty state and its own timer."""
        rig = LoggerRig()
        rig.set_word(LIVE_STABILIZATION, 5)
        rig.clip()
        rig.set_word(LIVE_STABILIZATION, 0)
        rig.set_word(IMU_TICK, START_TICK)
        rig.samples.clear()
        rig.clip()
        self.assertEqual(rig.files, {LOG_A: expected_log("DSCF1100.MOV", "36.49", rig.samples)})
        self.assertEqual((rig.state("STEP"), rig.state("CLIPS")), (DONE, 2))

    def test_old_log_replaced(self) -> None:
        """An old log is deleted before the new one is opened."""
        rig = LoggerRig()
        rig.files[LOG_A] = OLD_LOG
        rig.clip()
        names = [call[0] for call in rig.card_calls()]
        self.assertEqual(names, ["stat", "remove", "open", "write", "close"])
        self.assertEqual(rig.files[LOG_A], expected_log("DSCF1100.MOV", "36.49", rig.samples))


@needs_unicorn
class GateTests(unittest.TestCase):
    """A clip that must not have a log also loses the old log of the same name."""

    def check_refused(self, rig: LoggerRig, step: int) -> None:
        """Require the result code, no file, the old one deleted and the channel released."""
        self.assertEqual((rig.state("STEP"), rig.files), (step, {}))
        self.assertEqual(rig.card_calls(), [("stat", LOG_A), ("remove", LOG_A)])
        self.assertEqual((rig.timers, rig.held), (0, False))

    def rig_with_old_log(self) -> LoggerRig:
        """Return a machine with an old log on card A."""
        rig = LoggerRig()
        rig.files[LOG_A] = OLD_LOG
        return rig

    def test_stabilization_at_start(self) -> None:
        """No channel is held, no timer runs, and the file is still known at the clip end."""
        for mode in (5, 6):
            rig = self.rig_with_old_log()
            rig.set_word(CLIP_STABILIZATION, mode)
            self.assertEqual(rig.begin(), 0)
            self.assertEqual(rig.names(), ["start"])
            self.assertEqual((rig.state("IS_SEEN"), rig.state("STEP")), (mode, STABILIZED))
            rig.end()
            self.assertEqual((rig.state("SEGMENTS"), rig.state("COUNT")), (1, 0))
            self.assertNotIn("request_dram", rig.names())
            self.check_refused(rig, STABILIZED)

    def test_stabilization_during_the_clip(self) -> None:
        """One tick with stabilization on is remembered after it is off again."""
        for mode in (1, 5, 6):
            rig = self.rig_with_old_log()
            rig.begin()
            rig.record(20)
            rig.set_word(LIVE_STABILIZATION, mode)
            rig.record(1)
            rig.set_word(LIVE_STABILIZATION, 0)
            rig.record(20)
            rig.end()
            self.assertEqual((rig.state("IS_SEEN"), rig.state("IS_END")), (mode, 0))
            self.check_refused(rig, STABILIZED)

    def test_stabilization_at_the_end(self) -> None:
        """The value that the recorder holds at the end of a file counts too."""
        rig = self.rig_with_old_log()
        rig.begin()
        rig.record(20)
        rig.set_word(CLIP_STABILIZATION, 5)
        rig.end()
        self.assertEqual((rig.state("IS_SEEN"), rig.state("IS_END")), (0, 5))
        self.check_refused(rig, STABILIZED)

    def test_stabilization_at_a_split(self) -> None:
        """A value seen at the end of the first file blocks the logs of both files."""
        rig = LoggerRig()
        second = MOVIE_A.replace("1100", "1101")
        rig.files = {LOG_A: OLD_LOG, second.replace(".MOV", ".GCSV"): OLD_LOG}
        rig.begin()
        rig.record(400)
        rig.set_word(CLIP_STABILIZATION, 6)
        rig.end(last=False, frames=24)
        rig.set_word(CLIP_STABILIZATION, 0)
        rig.set_paths(0, second)
        rig.begin(1, 24)
        rig.record(400)
        rig.end(frames=48)
        self.assertEqual((rig.state("STEP"), rig.files), (STABILIZED, {}))

    def test_stock_rows(self) -> None:
        """A row that is not open gate gets no log, whatever its readout time in the firmware."""
        for row in (*STOCK_ROWS, 0, 0x5D, 0xFFFFFFFF):
            rig = self.rig_with_old_log()
            rig.set_row(row)
            rig.clip(200)
            self.check_refused(rig, OTHER_ROW)

    def test_row_known_after_start(self) -> None:
        """The row counts that the sensor has while it records, not the one of standby."""
        rig = LoggerRig()
        rig.set_row(0x40)
        rig.begin()
        rig.set_row(0x5E)
        rig.record(30)
        rig.end()
        self.assertEqual(rig.files, {LOG_A: expected_log("DSCF1100.MOV", "30.91", rig.samples)})

    def test_no_samples(self) -> None:
        """Without a timer or without a sample there is no log, and the clip is not affected."""
        for failures in ({}, {"create_timer": 1}):
            rig = self.rig_with_old_log()
            rig.failures = failures
            rig.clip(0)
            self.check_refused(rig, NO_SAMPLES)

    def test_no_channel(self) -> None:
        """If the DRAM channel cannot be held, no timer is created."""
        rig = self.rig_with_old_log()
        rig.failures = {"request_dram": 1}
        rig.clip()
        self.assertNotIn("create_timer", rig.names())
        self.check_refused(rig, NO_CHANNEL)


@needs_unicorn
class SplitTests(unittest.TestCase):
    """A clip in several files gets one log per file, all written after the last one."""

    CUTS = (0, 4, 7)
    SECONDS = 9

    def movie(self, index: int) -> str:
        """Return the path of one file of the clip."""
        return MOVIE_A.replace("1100", f"110{index}")

    def check_split(self, code: int, ticks_per_second: int, stock_code: bool) -> None:
        """Record three files and compare origins, overlap and every row."""
        rig = LoggerRig(stock_code)
        rig.set_rate(code)
        frames = FRAMES_BY_CODE[code]
        ends = (*self.CUTS[1:], self.SECONDS)
        for index, (first, last) in enumerate(zip(self.CUTS, ends, strict=True)):
            rig.set_paths(0, self.movie(index))
            self.assertEqual(rig.begin(index, first * frames), 0)
            rig.record((last - first) * SAMPLES_PER_SECOND + 20)
            final = index == len(self.CUTS) - 1
            self.assertEqual(rig.card_calls(), [])
            self.assertEqual(rig.end(last=final, frames=last * frames), 0)
            self.assertEqual((rig.timers, rig.held), (0, False) if final else (1, True))
        self.assertEqual(rig.names().count("request_dram"), 2)
        origins = [second * ticks_per_second for second in self.CUTS]
        self.assertEqual([rig.segment(index)[0] for index in range(3)], origins)
        limits = [origin + 16_000 for origin in origins[1:]] + [1 << 32]
        for index, (origin, limit) in enumerate(zip(origins, limits, strict=True)):
            movie = self.movie(index)
            rows = [row for row in rig.samples if origin <= row.tick < limit]
            log = expected_log(movie.rpartition("\\")[2], "36.49", rows, origin)
            self.assertTrue(rig.files[movie.replace(".MOV", ".GCSV")] == log, movie)
        self.assertEqual((len(rig.files), rig.state("SAVED"), rig.state("STEP")), (3, 3, DONE))

    def test_ntsc(self) -> None:
        """At 23.98p a second of video lasts 16,016 ticks."""
        self.check_split(1, 16_016, stock_code=False)

    def test_pal(self) -> None:
        """At 25p it lasts 16,000 ticks."""
        self.check_split(3, 16_000, stock_code=False)

    @skip_without_firmware
    def test_stock_functions(self) -> None:
        """The frame rate and the end of the clip are the same with the code of the firmware."""
        for code, ticks in ((1, 16_016), (3, 16_000)):
            self.check_split(code, ticks, stock_code=True)

    def test_table_limit(self) -> None:
        """The first 32 files get a log, and the others are counted without a store beyond."""
        rig = LoggerRig()
        for index in range(SEGMENT_LIMIT + 2):
            rig.set_paths(0, MOVIE_A.replace("1100", f"{2000 + index}"))
            rig.begin(index, 24 * index)
            rig.record(SAMPLES_PER_SECOND + 1)
            rig.end(last=index == SEGMENT_LIMIT + 1, frames=24 * (index + 1))
        result = (len(rig.files), rig.state("SAVED"), rig.state("LOST"))
        self.assertEqual(result, (SEGMENT_LIMIT, SEGMENT_LIMIT, 2))
        table_end = SEGMENTS + SEGMENT_SIZE * SEGMENT_LIMIT
        self.assertFalse(any(rig.cpu.mem_read(table_end, FILE_INFO - table_end)))


@needs_unicorn
class CardSlotTests(unittest.TestCase):
    """Each card that gets the movie gets its log too."""

    def test_single_slots(self) -> None:
        """With one card in use the path of the other one is not touched."""
        for slot_mode, log, other in ((0, LOG_A, LOG_B), (1, LOG_B, LOG_A)):
            rig = LoggerRig()
            rig.set_paths(slot_mode, MOVIE_A, MOVIE_B)
            rig.files = {log: OLD_LOG, other: OLD_LOG}
            rig.clip()
            data = expected_log("DSCF1100.MOV", "36.49", rig.samples)
            self.assertEqual(rig.files, {log: data, other: OLD_LOG})

    def test_both_cards(self) -> None:
        """Both logs are complete, over several chunks and with their own folders and names."""
        rig = LoggerRig()
        rig.set_paths(3, MOVIE_A, MOVIE_B.replace("1100.MOV", "0007.mp4"))
        second = LOG_B.replace("1100", "0007")
        rig.files = {LOG_A: OLD_LOG, second: OLD_LOG}
        rig.clip(11_000)
        first_log = expected_log("DSCF1100.MOV", "36.49", rig.samples)
        second_log = expected_log("DSCF0007.mp4", "36.49", rig.samples)
        self.assertTrue(rig.files == {LOG_A: first_log, second: second_log})
        self.assertEqual((rig.state("SAVED"), rig.state("STEP")), (2, DONE))

    def test_both_cards_with_a_split(self) -> None:
        """The table keeps the time window of the next file when a file has two paths."""
        rig = LoggerRig()
        for index in range(2):
            name = f"110{index}"
            rig.set_paths(3, MOVIE_A.replace("1100", name), MOVIE_B.replace("1100", name))
            rig.begin(index, 48 * index)
            rig.record(2 * SAMPLES_PER_SECOND + 20)
            rig.end(last=index == 1, frames=48 * (index + 1))
        origin = 2 * 16_016
        first = [row for row in rig.samples if row.tick < origin + 16_000]
        second = [row for row in rig.samples if row.tick >= origin]
        for log in (LOG_A, LOG_B):
            self.assertTrue(rig.files[log] == expected_log("DSCF1100.MOV", "36.49", first))
            later = expected_log("DSCF1101.MOV", "36.49", second, origin)
            self.assertTrue(rig.files[log.replace("1100", "1101")] == later)

    def test_both_cards_refused(self) -> None:
        """The old logs of both cards are deleted when no new one follows."""
        for row, mode, step in ((0x63, 5, STABILIZED), (0x3F, 0, OTHER_ROW)):
            rig = LoggerRig()
            rig.set_row(row)
            rig.set_word(CLIP_STABILIZATION, mode)
            rig.set_paths(3, MOVIE_A, MOVIE_B)
            rig.files = {LOG_A: OLD_LOG, LOG_B: OLD_LOG}
            rig.clip()
            self.assertEqual((rig.state("STEP"), rig.files), (step, {}))

    def test_one_unusable_path(self) -> None:
        """A bad path on one card is reported and does not stop the log on the other."""
        for first, second, log in ((MOVIE_A, "", LOG_A), ("A" * 47, MOVIE_B, LOG_B)):
            rig = LoggerRig()
            rig.set_paths(3, first, second)
            rig.clip()
            self.assertEqual((list(rig.files), rig.state("STEP")), ([log], BAD_PATH))

    def test_path_of_an_earlier_clip(self) -> None:
        """After a clip on both cards, a clip on one card leaves the log on the other alone."""
        rig = LoggerRig()
        rig.set_paths(3, MOVIE_A, MOVIE_B)
        rig.clip()
        kept = rig.files[LOG_B]
        rig.set_paths(0, MOVIE_A.replace("1100", "1101"), MOVIE_B)
        rig.calls.clear()
        rig.clip()
        self.assertEqual(rig.files[LOG_B], kept)
        self.assertNotIn(LOG_B, {call[-1] for call in rig.card_calls()})


@needs_unicorn
class FailureTests(unittest.TestCase):
    """An error never reaches the recorder, and no partial log stays on a card."""

    def test_no_movie_pool_at_start(self) -> None:
        """Without the movie pool the lease and the channel are not touched."""
        rig = LoggerRig()
        rig.set_word(POOL_MODE, 0)
        rig.files[LOG_A] = OLD_LOG
        rig.clip()
        self.assertEqual((rig.state("STEP"), rig.files), (NO_POOL, {}))
        self.assertNotIn("request_dram", rig.names())
        self.assertFalse([item for item in rig.take_writes() if item[0] >= LEASE])

    def test_pool_lost_during_the_clip(self) -> None:
        """The timer routine then stores nothing at all, and no file is opened."""
        rig = LoggerRig()
        rig.begin()
        rig.record(10)
        rig.set_word(POOL_MODE, 0)
        rig.set_word(LIVE_STABILIZATION, 5)
        rig.take_writes()
        rig.record(50)
        self.assertEqual(rig.take_writes(), [])
        rig.end()
        self.assertEqual((rig.state("STEP"), rig.files), (POOL_LOST, {}))
        self.assertNotIn("open", rig.names())
        self.assertEqual(rig.calls[-1], RELEASE)

    def test_pool_lost_during_the_save(self) -> None:
        """The partial log is closed and removed, and the second card is not started."""
        for lost_after, slot_mode in itertools.product((1, 2), (0, 3)):
            rig = LoggerRig()
            rig.set_paths(slot_mode, MOVIE_A, MOVIE_B)

            def lose_pool(writes: int, rig: LoggerRig = rig, limit: int = lost_after) -> None:
                """Give the pool away after the chosen write."""
                if writes == limit:
                    rig.set_word(POOL_MODE, 0)

            rig.after_write = lose_pool
            rig.clip(16_000)
            self.assertEqual((rig.state("STEP"), rig.files), (POOL_LOST, {}))
            self.assertEqual(rig.calls[-3:], [("close",), ("remove", LOG_A), RELEASE])
            self.assertEqual(rig.names().count("write"), lost_after)
            self.assertEqual((rig.held, rig.names().count("open")), (False, 1))

    def test_card_errors(self) -> None:
        """A failed open, write or close leaves no file and names the failed step."""
        for name, step in (("open", OPEN_FAILED), ("write", WRITE_FAILED), ("close", CLOSE_FAILED)):
            rig = LoggerRig()
            rig.failures = {name: IO_ERROR}
            rig.clip()
            self.assertEqual((rig.state("STEP"), rig.files), (step, {}), name)
            self.assertEqual(rig.calls[-1], RELEASE)

    def test_stock_errors(self) -> None:
        """Errors of the stock functions pass through, and the timer and the channel are freed."""
        for name in ("start", "end"):
            for error in (0x10, 0x20, 2, 4, 0x400):
                rig = LoggerRig()
                rig.failures = {name: error}
                results = (rig.begin(), rig.end() if name == "end" else error)
                self.assertEqual(results, (error if name == "start" else 0, error))
                self.assertEqual((rig.timers, rig.held, rig.card_calls()), (0, False, []))


@skip_without_firmware
class MovieLeaseTests(unittest.TestCase):
    """The lease is free in movie mode, and the check finds every way to choose a wrong one."""

    def errors(self, start: int, end: int) -> tuple[str, ...]:
        """Return the broken rules of a lease."""
        return verifier().verify_movie_lease(MovieLease("test lease", start, end))[1]

    def test_sample_lease(self) -> None:
        """The sample log overlaps none of the 3,040 movie buffers and fixed areas."""
        self.assertEqual(verifier().verify_movie_lease(GYRO_SAMPLE_LEASE), (3040, ()))

    def test_movie_buffers(self) -> None:
        """RAW and reference buffers of the open-gate profiles are refused, and so is the heap."""
        raw = verifier().profile_a().list_records(ListId.ARAW)[0].planes()[0]
        reference = verifier().profile_b().list_records(ListId.A265REF)[0].planes()[0]
        for start, end, text in (
            (raw.start, raw.end, "aRAW"),
            (reference.start, reference.end, "a265Ref"),
            (0x82000000, 0x83000000, "RECR mode 2 heap"),
        ):
            found = [item for item in self.errors(start, end) if f"overlaps {text}" in item]
            self.assertTrue(found, text)

    def test_across_channels(self) -> None:
        """A lease must lie inside one DRAM channel."""
        text = "test lease 0xbf000000..0xc1000000 is not inside a single DRAM channel"
        self.assertIn(text, self.errors(0xBF000000, 0xC1000000))

    def test_partial_still_heap(self) -> None:
        """A lease must not reach over the end of a heap that still capture uses."""
        errors = self.errors(0xBA000000, 0xBC000000)
        self.assertTrue(errors)
        for error in errors:
            self.assertRegex(error, "lies only partly inside RECR mode [013] heap")

    def test_highest_movie_buffer(self) -> None:
        """One page of the highest movie buffer is enough to refuse a lease, the next is free."""
        self.assertTrue(self.errors(0xB2C7F000, 0xB2C81000))
        self.assertEqual(self.errors(0xB2C80000, 0xB2C81000), ())

    def test_pages(self) -> None:
        """Only whole pages can be leased."""
        for start, end in ((LEASE + 0x10, LEASE_END), (LEASE, LEASE_END - 0x10), (LEASE, LEASE)):
            (error,) = self.errors(start, end)
            self.assertIn("does not cover whole 4 KiB pages", error)


@skip_without_firmware
class CompositionTests(unittest.TestCase):
    """Stage 3.3 and the logger join into one plan, and nothing of Stage 3.3 changes."""

    def compose(self, profile: stage2.StageProfile) -> phase2.RamPatchPlan:
        """Compose a profile with all features."""
        return stage2.compose_stage_plan(profile, FEATURES, stock_ram())

    def test_plan(self) -> None:
        """The plan is that of Stage 3.3 with two more words and one more blob."""
        plan = stage3.compose_stage3_plan(stock_ram(), Stage3Preset.STAGE_3_4)
        base = stage3.compose_stage3_plan(stock_ram(), Stage3Preset.STAGE_3_3)
        logger = gyro.build_gyro_logger_plan()
        self.assertEqual(plan.words, (*base.words, *logger.words))
        self.assertEqual(plan.blobs, (*base.blobs, *logger.blobs))
        self.assertEqual((len(plan.words), len(plan.blobs)), (220, 26))
        features = "core_recording + menu + liveview + playback + gyro_logger"
        self.assertEqual(plan.name, f"Stage 3.4: {features}")

    def test_called_functions_are_stock(self) -> None:
        """No stage changes the first instruction of a function that the logger calls."""
        plan = stage3.compose_stage3_plan(stock_ram(), Stage3Preset.STAGE_3_4)
        image = phase2.apply_plan_to_ram_image(plan, stock_ram())
        for address in STOCK_FUNCTIONS:
            self.assertNotEqual(word_at(stock_ram(), address), 0)
            self.assertEqual(word_at(image, address), word_at(stock_ram(), address))
        report = phase2.verify_patched_dram_tables(image, FirmwareImage())
        self.assertEqual((report.passed, len(report.checks)), (True, 13))

    def test_leases_of_the_presets(self) -> None:
        """Only Stage 3.4 has a lease, and its manifest entry describes it."""
        for preset in EARLIER_IMAGES:
            profile = stage3.stage3_profile(preset)
            self.assertEqual(profile.runtime_leases, ())
            self.assertEqual(stage2.describe_runtime_leases(profile), {})
        profile = stage3.stage3_profile(Stage3Preset.STAGE_3_4)
        self.assertEqual(profile.runtime_leases, (GYRO_SAMPLE_LEASE,))

    def test_refused_leases(self) -> None:
        """Two leases with common memory and a lease on a movie buffer stop the composition."""
        profile = stage3.stage3_profile(Stage3Preset.STAGE_3_4)
        second = MovieLease("second log", LEASE_END - 0x1000, LEASE_END)
        for lease, text in (
            (second, "lease gyro sample log .* overlaps lease second log"),
            (MovieLease("bad", 0x82000000, 0x83000000), "bad .* overlaps RECR mode 2 heap"),
        ):
            leases = (*profile.runtime_leases, lease)
            with self.assertRaisesRegex(ValueError, text):
                self.compose(replace(profile, runtime_leases=leases))

    def test_edits_in_a_lease(self) -> None:
        """Neither a word nor a blob of the image may lie in a lease."""
        leases = (GYRO_SAMPLE_LEASE,)
        blob = stage2.zero_fill_blob(LEASE_END - 4, bytes(8), "test blob")
        for table in (
            stage2.edit_table("test", data=((LEASE, 0, 1, "test word"),)),
            stage2.edit_table("test", blobs=(blob,)),
        ):
            (error,) = stage2.lease_errors((SubsystemPlan(GYRO, table),), leases)
            self.assertIn("lies in the run-time lease gyro sample log", error)
        logger = SubsystemPlan(GYRO, gyro.build_gyro_logger_plan())
        self.assertEqual(stage2.lease_errors((logger,), leases), [])

    @needs_stock_card
    def test_published_digests(self) -> None:
        """Stages 3.1 to 3.3 keep their published images, and Stage 3.4 has its own."""
        stock = phase2.DEFAULT_STOCK_FFBOOT.read_bytes()
        for preset, digest in {**EARLIER_IMAGES, Stage3Preset.STAGE_3_4: IMAGE_SHA256}.items():
            plan = stage3.compose_stage3_plan(stock, preset)
            image = phase2.apply_plan_to_ram_image(plan, stock)
            self.assertEqual(sha256_hex(image), digest, preset)


@skip_without_firmware
@needs_stock_card
@unittest.skipUnless(phase2.DEFAULT_SD_CARD_TOOL.is_file(), "the sd-card tool is missing")
class CardTests(unittest.TestCase):
    """Both commands build the same verified card."""

    def test_build(self) -> None:
        """The card has the known digests, and its manifest names the lease."""
        commands = (
            (stage3.main, ["build", "--preset", "3.4"]),
            (gyro.main, ["build"]),
        )
        for command, arguments in commands:
            with tempfile.TemporaryDirectory() as scratch:
                out_dir = Path(scratch) / "out"
                output = io.StringIO()
                with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
                    code = command([*arguments, "--out-dir", str(out_dir)])
                self.assertEqual(code, 0, output.getvalue())
                manifest = json.loads((out_dir / gyro.MANIFEST_NAME).read_text("ascii"))
                built = (out_dir / "sd_card" / "ffboot.bin").read_bytes()
                loader = (out_dir / "sd_card" / "marble_init.bin").read_bytes()
            self.assertEqual((sha256_hex(built), sha256_hex(loader)), (IMAGE_SHA256, LOADER_SHA256))
            self.check_manifest(manifest)

    def check_manifest(self, manifest: dict[str, Any]) -> None:
        """Require counts, features, partitions and the lease."""
        self.assertEqual((manifest["word_edits"], manifest["blob_edits"]), (220, 26))
        self.assertEqual(manifest["subsystems"], [item.value for item in (*Subsystem, GYRO)])
        lease = {
            "name": "gyro sample log",
            "start": "0xb8000000",
            "end": "0xbb000000",
            "size": LEASE_END - LEASE,
            "comparisons": 3040,
            "violations": [],
        }
        self.assertEqual(manifest["runtime_leases"], [lease])
        states = {item["name"]: item["state"] for item in manifest["resident_partitions"]}
        self.assertEqual(states["gyro_stage2_logger"], "active")
        self.assertEqual(states["gyro_stage2_buffers"], "runtime_ram")
        digests = (manifest["card_sha256"][name] for name in ("ffboot.bin", "marble_init.bin"))
        self.assertEqual(tuple(digests), (IMAGE_SHA256, LOADER_SHA256))


if __name__ == "__main__":
    unittest.main()
