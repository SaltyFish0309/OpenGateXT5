"""Tests for Gyro Stage 1 v2: the 400 Hz gyro logger on top of Stage 3.3.

Bytes, bounds, partitions and hooks are tested without firmware, and so are the routines that run
while a clip is recorded, in the project's small AArch64 emulator. The composition with Stage 3.3
and the DRAM proof need the firmware. The card test also needs fujimod-sd-card and the stock card,
and the comparison with the report needs the report, which is not published.
"""

from __future__ import annotations

import contextlib
import functools
import hashlib
import io
import itertools
import json
import re
import struct
import tempfile
import unittest
import zlib
from collections.abc import Iterable
from dataclasses import replace
from pathlib import Path
from typing import Any, NamedTuple
from unittest import mock

from capstone import CS_ARCH_ARM64, CS_MODE_ARM, Cs, CsInsn
from capstone.arm64 import ARM64_CC_EQ, ARM64_OP_MEM

from opengate import gyro_stage1_patch as gyro
from opengate import phase2_patch as phase2
from opengate import stage2_lifecycle_patch as stage2
from opengate import stage3_patch as stage3
from opengate.firmware_image import FirmwareImage
from opengate.memory_verifier import RESIDENT_LOADER, MiniAArch64
from opengate.phase2_patch import RamPatchPlan, encode_aarch64_b
from opengate.stage2_lifecycle_patch import AddOn, PartitionState, Subsystem, SubsystemPlan
from tests.firmware_guard import skip_without_firmware

SPEC = Path(__file__).resolve().parent.parent / "analysis/s4_s1_gyro_logger_spec.md"
GYRO = AddOn.GYRO_LOGGER
STAGE3_3_SHA256 = "53b38f9c056752fead1e116149d0890ac11c7f49c23c8c623c3589fb0e07b550"
STAGE3_3_LOADER_SHA256 = "1bac663a94bcca12c6b18ca417bb0df4a6369ede0842d516e18163913a3a1dc8"
IMAGE_SHA256 = "1081517cd442699136a7daa2bf25a628b38c29d57fc4f5ec223283270a1a8467"
BLOB_SHA256 = "ff5bf2cec288ae2a0cf56121425c0762c0c26aaf360b27002dced3fec1fcf4a6"
BLOB_START, BLOB_SIZE, CODE_SIZE = 0x00C99600, 1840, 1464
STOP_CODE_START, STOP_CODE_SIZE = 0x00C99CC0, 112
BUFFERS_START, WINDOW_END = 0x00CA0000, 0x00CD0000
CLIP_START, TICK, CLIP_END, SAVE = 0x00C99600, 0x00C996B8, 0x00C997FC, 0x00C9983C
HOOK_ROWS = (
    (0x02DB4020, 0x94001167, 0x977B9578, CLIP_START),
    (0x02DB48F8, 0x940011CC, 0x977B93C1, CLIP_END),
)
STOCK_CLIP_START, STOCK_CLIP_END, CREATE_TIMER = 0x02DB85BC, 0x02DB9028, 0x0148FEC8
DELETE_TIMER = 0x014900EC
FILE_API = {0x011026D8, 0x01102C10, 0x0110299C, 0x01102A3C, 0x01102AEC}
PARTITION_ROWS = (
    ("debug_gate", 0x00C90000, 0x00C9007F),
    ("legacy_phase2_hook", 0x00C90080, 0x00C900D7),
    ("pool_mode_stub", 0x00C900D8, 0x00C900FF),
    ("variant9_araw", 0x00C90100, 0x00C902FF),
    ("menu_reloc", 0x00C90300, 0x00C91FFF),
    ("liveview_stubs", 0x00C92000, 0x00C92FFF),
    ("playback_stubs", 0x00C93000, 0x00C93FFF),
    ("multi_rate_stubs", 0x00C94000, 0x00C95FFF),
    ("stage3_3_menu", 0x00C96000, 0x00C977FF),
    ("stage3_3_playback", 0x00C97800, 0x00C979FF),
    ("stage3_3_tables", 0x00C97A00, 0x00C995FF),
    ("gyro_stage1_logger", 0x00C99600, 0x00C9FFFF),
    ("gyro_stage1_buffers", 0x00CA0000, 0x00CCFFFF),
)
HEADER_READ_BY_GYROFLOW = 500
LOADER_BLOCK = 0x10000
LOADER_ZERO_RUNS = ((0x00C80000, 0x10000), (0x00CA0000, 0x200000))
LOADER_CRC_OFFSET = 0x207F8
BRANCHES = {"b", "bl", "cbz", "cbnz", "tbz", "tbnz"}
READOUT_ROWS = ((0x5E, 30912), (0x5C, 36493), (0x63, 36493), (0, 29500))
READOUT_ROWS_V1 = ((0x5E, 31850), (0x5C, 37600), (0x63, 37600), (0, 29500))
PICTURE_LINES = 5152
LINE_CLOCKS = {0x5E: 432, 0x5C: 510, 0x63: 510}
SENSOR_CLOCK_MHZ = 72

STATE, SAMPLES, SAMPLE_SIZE, CAPACITY = 0x00CA0000, 0x00CA4000, 16, 0x2C00
STATE_SIZE = 0x100
ACTIVE, COUNT, LAST_TICK, TIMER_EXISTS = STATE + 4, STATE + 8, STATE + 0xC, STATE + 0x14
TIMER_HANDLE, ROW, RETRIES = STATE + 0x18, STATE + 0x24, STATE + 0x2C
GIVEN_UP, SAME_SAMPLE, TICKS_WHEN_FULL = STATE + 0x30, STATE + 0x34, STATE + 0x38
CLIPS = STATE + 0x58
FILE_RESULT, SPLIT_SKIPPED, PATH_NOT_USABLE = STATE + 0x3C, 2, 3
M4_TICK, M4_GYRO, M4_IBIS = 0xFA2F516C, 0xFA2F53D0, 0xFA2F6B18
STABILIZATION, SENSOR_MODE, MODE_ROWS = 0xFA239AC8, 0x04B8AAF8, 0x036DCDE0
CONTEXT = 0x1000_0000_0000
RECORDER, CLIP_POINTER = 0x03B41B08, 0x03B41B10
CLIP, FILE_NAMES = CONTEXT + 0x100000, CONTEXT + 0x200000
STOP_FRAME, STOP_REQUESTED = CLIP + 0x4F4, CLIP + 0xA38
LINK_CLIP, SET_STOP_REQUESTED = (0x02DA9824, 0x02DA9830), (0x02DAE72C, 0x02DAE73C)
FRAME_LIMIT, NO_FRAME_LIMIT = 0x3840, 0xFFFFFFFF
SAVED_REGISTERS = {number: 0x5A00 + number for number in range(19, 30)}
STOCK_ERRORS = (0x10, 0x20, 2, 4, 0x400)
FIRST_TIMER, SECOND_TIMER, DELETE_ERROR = 0x77, 0x78, 0xFFFFFF01


def sha256_hex(data: bytes) -> str:
    """Return the lower-case SHA-256 of data."""
    return hashlib.sha256(data).hexdigest()


def word_at(image: bytes, address: int) -> int:
    """Return one little-endian word of a flat image."""
    return struct.unpack_from("<I", image, address)[0]


def words(*values: int) -> bytes:
    """Return little-endian words."""
    return struct.pack(f"<{len(values)}I", *values)


class Version(NamedTuple):
    """An earlier logger: what its successor changed as address, old and new bytes, and digests."""

    name: str
    changes: tuple[tuple[int, bytes, bytes], ...]
    blob_size: int
    blob_sha256: str
    image_sha256: str


EARLIER_VERSIONS = (
    Version(
        "timer stop, header of version 1",
        (
            (
                BLOB_START + CODE_SIZE,
                words(*itertools.chain(*READOUT_ROWS_V1)),
                words(*itertools.chain(*READOUT_ROWS)),
            ),
            (0x00C99C1B, b"XYZ", b"yxZ"),
        ),
        BLOB_SIZE,
        "21354a7eff7edfc7a3d446c693c3e80588a2c9e1d2662a4b1f609ca2813527f9",
        "bfd30a562cbb1299e911e64bdc7c7ab959a72c0742923639f2f6dc8d7227bbce",
    ),
    Version(
        "version 1 with the repaired split rule",
        (
            (0x00C996A4, words(0xD2A01949), words(0x14000191)),
            (0x00C99818, words(0x94847E04), words(0x9400012A)),
            (STOP_CODE_START, bytes(STOP_CODE_SIZE), gyro.GYRO_LOGGER_STOP_CODE),
        ),
        BLOB_SIZE - STOP_CODE_SIZE,
        "c263e9347822553692c71bf0adcdd830a846dd141518e92bc1bafc8403cc37f2",
        "9be17dc8de4c0311979c1a60b3acea872ed6f05433ed5ff29f0ff795eac5a92f",
    ),
    Version(
        "version 1 of the report",
        (
            (0x00C9988C, words(0xB944E421), words(0xB94A2821)),
            (0x00C99890, words(0x3100043F), words(0x7100003F)),
        ),
        BLOB_SIZE - STOP_CODE_SIZE,
        "3ef11d8bdbd9bf2c2c3d51fcb50f0a516276a6cb208330c43da7a983425bf1b9",
        "08b5a0abcfee65a8b52b5ed17f7b4f947b4ddd4cb05a6c41ce6bc500aa943337",
    ),
)


def as_version(image: bytes, start: int, version: Version) -> bytes:
    """Return an image of the next version, which begins at start, with its changes undone."""
    earlier = bytearray(image)
    for address, old, new in version.changes:
        place = slice(address - start, address - start + len(new))
        if len(old) != len(new) or image[place] != new:
            raise AssertionError(f"{address:#x} does not hold the change after {version.name}")
        earlier[place] = old
    return bytes(earlier)


def as_v1_spec_image(image: bytes, start: int) -> bytes:
    """Return an image of version 2, which begins at start, as the report describes version 1.

    The size stays, so the place of the stop code holds zeros.
    """
    return functools.reduce(
        lambda later, version: as_version(later, start, version), EARLIER_VERSIONS, image
    )


def logger_code() -> list[CsInsn]:
    """Return the disassembly of both code parts of the blob."""
    decoder = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    data = gyro.gyro_logger_bytes()
    stop_code = data[STOP_CODE_START - BLOB_START :]
    return [
        *decoder.disasm(data[:CODE_SIZE], BLOB_START),
        *decoder.disasm(stop_code, STOP_CODE_START),
    ]


def branch_target(address: int, word: int) -> int:
    """Return the target of a BL instruction word."""
    (instruction,) = Cs(CS_ARCH_ARM64, CS_MODE_ARM).disasm(struct.pack("<I", word), address)
    if instruction.mnemonic != "bl":
        raise AssertionError(f"{instruction.mnemonic} at {address:#x} is not a call")
    return int(instruction.op_str.removeprefix("#"), 16)


def hooks_only_image() -> bytearray:
    """Return zeros with the two stock hook words, which is all that the logger checks."""
    image = bytearray(HOOK_ROWS[-1][0] + 4)
    for address, old, _, _ in HOOK_ROWS:
        struct.pack_into("<I", image, address, old)
    return image


def gyro_partitions() -> tuple[stage2.ResidentPartition, ...]:
    """Return the partition table of Stage 3.3 with the logger, made without the firmware."""
    return stage2.reserve_partitions(stage3.STAGE3_3_PARTITIONS, stage2.GYRO_STAGE1_PARTITIONS)


@functools.cache
def stock_ram() -> bytes:
    """Return the stock RAM image; the import waits until a test needs the firmware."""
    from tests.test_phase2_patch import stock_ram as rebuilt_stock_ram

    return rebuilt_stock_ram()


@functools.cache
def stage3_3_image() -> bytes:
    """Return the image of Stage 3.3 without the logger."""
    plan = stage3.compose_stage3_plan(stock_ram(), stage3.Stage3Preset.STAGE_3_3)
    return phase2.apply_plan_to_ram_image(plan, stock_ram())


@functools.cache
def packaged_images() -> tuple[bytes, bytes]:
    """Return the images of Stage 3.3 and of the logger, made from the packaged stock ffboot.bin.

    The rebuilt stock image lacks what lies outside the two ARM64 segments, so the published
    digests and the blocks that the card loader clears can only be checked on these.
    """
    stock = phase2.DEFAULT_STOCK_FFBOOT.read_bytes()
    base = stage3.compose_stage3_plan(stock, stage3.Stage3Preset.STAGE_3_3)
    plans = (base, gyro.compose_gyro_stage1_plan(stock))
    with_base, with_logger = (phase2.apply_plan_to_ram_image(plan, stock) for plan in plans)
    return with_base, with_logger


needs_stock_card = unittest.skipUnless(
    phase2.DEFAULT_STOCK_FFBOOT.is_file(), "the stock card is missing"
)


@functools.cache
def gyro_plan() -> RamPatchPlan:
    """Return the composed plan of Stage 3.3 and the logger."""
    return gyro.compose_gyro_stage1_plan(stock_ram())


@functools.cache
def gyro_image() -> bytes:
    """Return the stock image with Stage 3.3 and the logger."""
    return phase2.apply_plan_to_ram_image(gyro_plan(), stock_ram())


class LoggerTests(unittest.TestCase):
    """The blob is the audited one, and its hooks lead to it."""

    def test_identity(self) -> None:
        """Address, size and digest are fixed, and the blob replaces zeros only.

        The stop code is its last part, directly behind the end of version 1.
        """
        blob = gyro.gyro_logger_blob()
        self.assertEqual((blob.address, len(blob.data)), (BLOB_START, BLOB_SIZE))
        self.assertEqual(sha256_hex(blob.data), BLOB_SHA256)
        self.assertEqual(blob.replaces_sha256, sha256_hex(bytes(BLOB_SIZE)))
        self.assertEqual(blob.data[STOP_CODE_START - BLOB_START :], gyro.GYRO_LOGGER_STOP_CODE)
        self.assertEqual(len(gyro.GYRO_LOGGER_STOP_CODE), STOP_CODE_SIZE)

    def test_earlier_versions(self) -> None:
        """Undoing the changes step by step gives the published digest of every earlier blob."""
        data = gyro.gyro_logger_bytes()
        for version in EARLIER_VERSIONS:
            data = as_version(data, BLOB_START, version)
            self.assertEqual(
                sha256_hex(data[: version.blob_size]), version.blob_sha256, version.name
            )
            self.assertFalse(any(data[version.blob_size :]), version.name)
        self.assertEqual(data, as_v1_spec_image(gyro.gyro_logger_bytes(), BLOB_START))

    def test_ends_below_the_buffers(self) -> None:
        """No byte of the blob lies in the range that the card loader fills with zeros."""
        self.assertLess(BLOB_START + BLOB_SIZE, BUFFERS_START)
        self.assertEqual(SAMPLES + CAPACITY * SAMPLE_SIZE, WINDOW_END)

    def test_changed_bytes(self) -> None:
        """A change in either code part, the readout table or the header text is refused."""
        changes = (
            ("GYRO_LOGGER_CODE", b"\x00" + gyro.GYRO_LOGGER_CODE[1:]),
            ("GYRO_LOGGER_STOP_CODE", gyro.GYRO_LOGGER_STOP_CODE[:-1] + b"\x00"),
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
        """Both code parts hold instructions only, and every branch leads to known code."""
        self.assertEqual(len(gyro.GYRO_LOGGER_CODE), CODE_SIZE)
        instructions = logger_code()
        self.assertEqual(len(instructions), (CODE_SIZE + STOP_CODE_SIZE) // 4)
        targets = {
            int(item.op_str.rpartition("#")[2], 16)
            for item in instructions
            if item.mnemonic.partition(".")[0] in BRANCHES
        }
        outside = targets - {item.address for item in instructions}
        stock = {STOCK_CLIP_START, STOCK_CLIP_END, CREATE_TIMER, DELETE_TIMER, *FILE_API}
        self.assertEqual(outside, stock)

    def test_hooks(self) -> None:
        """Each hook is a call of its routine in place of the stock call that the routine makes."""
        plan = gyro.build_gyro_logger_plan()
        rows = [(edit.address, edit.old, edit.new) for edit in plan.words]
        self.assertEqual(rows, [row[:3] for row in HOOK_ROWS])
        for address, _, new, entry in HOOK_ROWS:
            self.assertEqual(new, encode_aarch64_b(address, entry, link=True))
        replaced = [branch_target(address, old) for address, old, _, _ in HOOK_ROWS]
        self.assertEqual(replaced, [STOCK_CLIP_START, STOCK_CLIP_END])

    def test_readout_times(self) -> None:
        """The times cover the lines of the picture, at the line length of each timing row."""
        self.assertEqual(gyro.READOUT_US_BY_TIMING_ROW, READOUT_ROWS)
        times = dict(READOUT_ROWS)
        for row, clocks in LINE_CLOCKS.items():
            self.assertEqual(times[row], round(PICTURE_LINES * clocks / SENSOR_CLOCK_MHZ), hex(row))

    def test_header_text(self) -> None:
        """With a clip name and values the header is a GCSV 1.3 header that Gyroflow can read."""
        values = ("DSCF1100.MOV", "30.91", "2", "")
        parts = gyro.GCSV_HEADER_PARTS
        header = "".join(itertools.chain(*zip(parts, values, strict=True)))
        lines = header.splitlines()
        self.assertEqual((lines[0], lines[-1]), ("GYROFLOW IMU LOG", "t,gx,gy,gz"))
        fields = dict(line.split(",") for line in lines[1:-1])
        self.assertEqual(fields["version"], "1.3")
        self.assertEqual(fields["videofilename"], "DSCF1100.MOV")
        self.assertEqual(fields["orientation"], "yxZ")
        self.assertEqual(fields["frame_readout_time"], "30.91")
        self.assertEqual(fields["frame_readout_direction"], "0")
        self.assertEqual(float(fields["tscale"]), 1 / 16000)
        self.assertLess(len(header), HEADER_READ_BY_GYROFLOW)

    def test_old_words(self) -> None:
        """The stock words are required, and so are zeros below the whole blob."""
        part = SubsystemPlan(GYRO, gyro.build_gyro_logger_plan())
        image = hooks_only_image()
        self.assertEqual(stage2.precondition_errors(part, image), [])
        for address, old, new, _ in HOOK_ROWS:
            struct.pack_into("<I", image, address, new)
            (error,) = stage2.precondition_errors(part, image)
            self.assertIn(f"{address:#x} holds {new:#010x}, expected {old:#010x}", error)
            struct.pack_into("<I", image, address, old)
        for address in (BLOB_START, BLOB_START + BLOB_SIZE - 1):
            image[address] = 1
            errors = stage2.precondition_errors(part, image)
            self.assertIn("blob 0xc99600 covers 1 non-zero firmware bytes", errors[-1])
            image[address] = 0


class PartitionTests(unittest.TestCase):
    """The logger has a named partition, and nothing in the image may touch its buffers."""

    profile = replace(stage2.STAGE2, partitions=gyro_partitions())

    def errors(self, owner: stage2.Feature, address: int, size: int) -> list[str]:
        """Return the problems of a table with a single blob."""
        blob = stage2.zero_fill_blob(address, b"\x11" * size, "test blob")
        part = SubsystemPlan(owner, stage2.edit_table("test", blobs=(blob,)))
        return stage2.partition_errors(part, gyro.ALL_FEATURES, self.profile)

    def test_named_ranges(self) -> None:
        """Names and inclusive ends are fixed, and the table fills the window without a gap."""
        partitions = gyro_partitions()
        rows = tuple((item.label, item.start, item.end - 1) for item in partitions)
        self.assertEqual(rows, PARTITION_ROWS)
        ends = (partitions[0].start, partitions[-1].end)
        self.assertEqual(ends, (RESIDENT_LOADER.start, RESIDENT_LOADER.end))
        for lower, upper in itertools.pairwise(partitions):
            self.assertEqual(lower.end, upper.start)

    def test_stage_3_3_keeps_its_partitions(self) -> None:
        """Only the free end of the last Stage 3.3 partition is given away."""
        before, after = stage3.STAGE3_3_PARTITIONS, gyro_partitions()
        self.assertEqual(after[:10], before[:10])
        self.assertEqual(after[10], replace(before[10], end=BLOB_START))
        self.assertEqual(after[11:], stage2.GYRO_STAGE1_PARTITIONS)

    def test_states(self) -> None:
        """Both partitions are in use with the logger and disabled without it."""
        logger, buffers = stage2.GYRO_STAGE1_PARTITIONS
        self.assertIs(logger.state(gyro.ALL_FEATURES), PartitionState.ACTIVE)
        self.assertIs(buffers.state(gyro.ALL_FEATURES), PartitionState.RUNTIME_RAM)
        for item in (logger, buffers):
            self.assertIs(item.state(stage3.ALL_SUBSYSTEMS), PartitionState.DISABLED)

    def test_blob_bounds(self) -> None:
        """A blob of the logger fits up to 0x00CA0000 and not one word further."""
        self.assertEqual(self.errors(GYRO, BLOB_START, BUFFERS_START - BLOB_START), [])
        for address, size, touched in (
            (BLOB_START - 4, 8, "stage3_3_tables (active), gyro_stage1_logger (active)"),
            (BUFFERS_START - 4, 8, "gyro_stage1_logger (active), gyro_stage1_buffers"),
            (BUFFERS_START, 4, "gyro_stage1_buffers (runtime_ram)"),
            (WINDOW_END - 4, 4, "gyro_stage1_buffers (runtime_ram)"),
        ):
            (error,) = self.errors(GYRO, address, size)
            self.assertIn(f"it touches {touched}", error)

    def test_other_features_stay_out(self) -> None:
        """No subsystem of Stage 3.3 may use the partition of the logger or its buffers."""
        for owner in Subsystem:
            for address in (BLOB_START, BLOB_START + BLOB_SIZE, BUFFERS_START):
                self.assertEqual(len(self.errors(owner, address, 4)), 1, (owner, hex(address)))

    def test_word_in_the_buffers(self) -> None:
        """A word edit in the buffers is refused like a blob."""
        table = stage2.edit_table("test", data=((BUFFERS_START, 0, 1, "state"),))
        part = SubsystemPlan(GYRO, table)
        (error,) = stage2.partition_errors(part, gyro.ALL_FEATURES, self.profile)
        self.assertIn("gyro_stage1_buffers (runtime_ram)", error)

    def test_stock_bytes_in_the_buffers(self) -> None:
        """The buffers must be zero in the stock image, up to their last byte."""
        image = bytearray(WINDOW_END)
        self.assertEqual(stage2.window_errors(gyro.ALL_FEATURES, image, self.profile), [])
        image[WINDOW_END - 1] = 1
        (error,) = stage2.window_errors(gyro.ALL_FEATURES, image, self.profile)
        self.assertEqual(error, "partition gyro_stage1_buffers holds 1 non-zero firmware bytes")


class SelectionTests(unittest.TestCase):
    """The logger is an add-on of its own card and not a part of the earlier stages."""

    def test_earlier_stages_have_no_logger(self) -> None:
        """Neither the subsystems nor the presets of Stage 3 name it."""
        self.assertNotIn(GYRO, stage3.ALL_SUBSYSTEMS)
        self.assertNotIn(GYRO, stage2.LIFECYCLE_PLANS)
        self.assertNotIn(GYRO, stage3.STAGE3_PLANS)
        self.assertEqual([item.value for item in stage3.Stage3Preset], ["3.1", "3.2", "3.3", "3.4"])

    def test_missing_table(self) -> None:
        """A stage without the table of the logger refuses to select it."""
        with self.assertRaisesRegex(ValueError, "No verified edit table .* gyro_logger"):
            stage2.select_subsystem_plans(gyro.ALL_FEATURES)

    def test_needs_the_recording_core(self) -> None:
        """Its hooks lie in Section 5, which only the core keeps from being reloaded."""
        plans = {GYRO: gyro.build_gyro_logger_plan()}
        with self.assertRaisesRegex(ValueError, "core_recording is required by gyro_logger"):
            stage2.select_subsystem_plans(frozenset({GYRO}), plans)
        part = SubsystemPlan(GYRO, plans[GYRO])
        self.assertEqual(len(stage2.section5_errors((part,))), 1)

    def test_missing_firmware(self) -> None:
        """Without the source of the icons the command fails with the reason, and writes nothing."""
        output = io.StringIO()
        reason = ValueError("Segment 1 of the firmware is not unpacked")
        gyro.gyro_stage1_profile.cache_clear()
        self.addCleanup(gyro.gyro_stage1_profile.cache_clear)
        with (
            tempfile.TemporaryDirectory() as scratch,
            mock.patch.object(gyro, "stage3_profile", side_effect=reason),
            contextlib.redirect_stderr(output),
        ):
            out_dir = Path(scratch) / "out"
            self.assertEqual(gyro.main(["build", "--out-dir", str(out_dir)]), 1)
            self.assertFalse(out_dir.exists())
        self.assertIn("BUILD FAILED: Segment 1 of the firmware is not unpacked", output.getvalue())


class LoggerView(FirmwareImage):
    """An image that holds the blob and nothing else, so the emulator needs no firmware."""

    def __init__(self) -> None:
        """Keep the bytes of the blob."""
        self._blob = gyro.gyro_logger_bytes()

    def read_bytes(self, address: int, size: int) -> bytes:
        """Read from the blob, or raise ValueError as for any unmapped address."""
        offset = address - BLOB_START
        if not 0 <= offset <= len(self._blob) - size:
            raise ValueError(f"{address:#x} lies outside the logger.")
        return self._blob[offset : offset + size]


class LoggerMachine(MiniAArch64):
    """Emulator of the logger that notes its stores and can change the tick at every read."""

    def __init__(self) -> None:
        """Add the missing instructions and fill the memory that the routines read."""
        super().__init__(LoggerView(), {})
        self.stored: set[int] = set()
        self.calls: list[tuple[int, int, int]] = []
        self.tick_step = 0
        self._handlers["adr"] = self._move
        self._handlers["dmb"] = self._barrier
        self._handlers["ccmp"] = self._conditional_compare
        self._handlers["subs"] = self._subtract
        for mnemonic in ("b.hs", "b.lo"):
            self._handlers[mnemonic] = self._branch_on_carry
        for address in range(STATE, STATE + STATE_SIZE, 4):
            self.store(address, 0, 4)
        for address, value, size in (
            (M4_TICK, 0x20000, 4),
            (M4_GYRO, 0x8000 + 100, 4),
            (M4_GYRO + 4, 0x8000 - 550, 4),
            (M4_GYRO + 8, 0x8000, 4),
            (M4_IBIS, 0x7001, 2),
            (M4_IBIS + 2, 0x7002, 2),
            (M4_IBIS + 4, 0x7003, 2),
            (STABILIZATION, 2, 1),
            (SENSOR_MODE, 0xD2, 4),
            (MODE_ROWS + 8 * 0xD2, 0x63, 4),
        ):
            self.store(address, value, size)
        self.replace_call(DELETE_TIMER, 0)
        self.stored.clear()

    def store(self, address: int, value: int, size: int) -> None:
        """Write to memory and note the address."""
        self.stored.add(address)
        super().store(address, value, size)

    def load(self, address: int, size: int) -> int:
        """Read memory; the tick then advances by the chosen step."""
        value = super().load(address, size)
        if address == M4_TICK and self.tick_step:
            super().store(M4_TICK, value + self.tick_step, 4)
        return value

    def word(self, address: int) -> int:
        """Return one word of the state."""
        return super().load(address, 4)

    def replace_call(self, address: int, result: int, handles: Iterable[int] = ()) -> None:
        """Let a stock function note its first argument and the active flag, and return result.

        Each call stores the next handle, if one is left, where its fourth argument points.
        """
        unused = iter(handles)

        def answer(machine: MiniAArch64) -> None:
            """Return and lose the registers that a call may change."""
            self.calls.append((address, machine.registers[0], self.word(ACTIVE)))
            for handle in itertools.islice(unused, 1):
                self.store(machine.registers[3], handle, 4)
            machine.registers[0:19] = [result, *range(0x101, 0x113)]

        self.stubs[address] = answer

    def call(self, entry: int) -> int:
        """Run a routine for the context and require the saved registers and the stack back."""
        result = self.run(entry, {0: CONTEXT, **SAVED_REGISTERS})
        kept = {number: self.registers[number] for number in SAVED_REGISTERS}
        if (kept, self.registers[31]) != (SAVED_REGISTERS, self.STACK_TOP):
            raise AssertionError(f"routine {entry:#x} changes a register that it must keep")
        return result

    def timer(self) -> tuple[int, int]:
        """Return the flag and the handle of the timer in the state."""
        return self.word(TIMER_EXISTS), self.word(TIMER_HANDLE)

    def stores_outside(self, *allowed: range) -> set[int]:
        """Return the address of every store outside the stack and the allowed ranges."""
        below_stack = {address for address in self.stored if address < self.STACK_TOP - 0x100}
        return {item for item in below_stack if not any(item in area for area in allowed)}

    def _barrier(self, instruction: CsInsn) -> None:
        """Accept DMB, which has no effect in a model with one core."""

    def _branch_on_carry(self, instruction: CsInsn) -> None:
        """Execute B.HS and B.LO."""
        if self.carry_flag == (instruction.mnemonic == "b.hs"):
            self.next_pc = instruction.operands[0].imm

    def _subtract(self, instruction: CsInsn) -> None:
        """Execute SUBS with an immediate, tracking the zero and carry flags."""
        target, left, right = instruction.operands
        first, second = self._value(instruction, left), self._value(instruction, right)
        self.zero_flag, self.carry_flag = first == second, first >= second
        self._assign(instruction, target, first - second)

    def _conditional_compare(self, instruction: CsInsn) -> None:
        """Execute CCMP for EQ with the flags 0 otherwise."""
        left, right, flags = instruction.operands
        if instruction.cc != ARM64_CC_EQ or flags.imm:
            raise self._unsupported(instruction)
        first, second = self._value(instruction, left), self._value(instruction, right)
        compared = self.zero_flag
        self.zero_flag = compared and first == second
        self.carry_flag = compared and first >= second

    def _transfer(self, instruction: CsInsn) -> None:
        """Execute word and byte transfers with a register index, and others as the base class."""
        value, *_, place = instruction.operands
        if place.type != ARM64_OP_MEM or not place.mem.index:
            super()._transfer(instruction)
            return
        base, index = (
            self._register(instruction, item)[0] for item in (place.mem.base, place.mem.index)
        )
        address = self.registers[base or 0] + self.registers[index or 0]
        size = 1 if instruction.mnemonic.endswith("b") else 4
        if instruction.mnemonic.startswith("st"):
            self.store(address, self._value(instruction, value), size)
        else:
            self._assign(instruction, value, self.load(address, size))


STATE_BLOCK = range(STATE, STATE + STATE_SIZE)


class ClipHookTests(unittest.TestCase):
    """Whatever the logger does, the recorder gets the result of the stock function."""

    def test_start(self) -> None:
        """The stock function gets its context while the logger is ready, and its result counts.

        If it fails, the new timer is deleted, and an error of the deletion does not get out.
        """
        for result in (0, *STOCK_ERRORS):
            for timer_result in (0, 1):
                with self.subTest(result=result, timer_result=timer_result):
                    machine = LoggerMachine()
                    handles = () if timer_result else (FIRST_TIMER,)
                    machine.replace_call(CREATE_TIMER, timer_result, handles)
                    machine.replace_call(DELETE_TIMER, DELETE_ERROR)
                    machine.replace_call(STOCK_CLIP_START, result)
                    self.assertEqual(machine.call(CLIP_START), result)
                    expected = [(CREATE_TIMER, 2, 0), (STOCK_CLIP_START, CONTEXT, 1)]
                    if result and handles:
                        expected.append((DELETE_TIMER, FIRST_TIMER, 0))
                    self.assertEqual(machine.calls, expected)
                    self.assertEqual(machine.word(ACTIVE), int(result == 0))
                    left = (1, FIRST_TIMER) if handles and not result else (0, 0)
                    self.assertEqual(machine.timer(), left)
                    self.assertEqual(machine.word(ROW), 0x63)
                    self.assertEqual(machine.stores_outside(STATE_BLOCK), set())

    def test_timer_arguments(self) -> None:
        """The timer repeats every 2 ms, rounded up to 2.5 ms, and calls the sample routine."""
        machine = LoggerMachine()
        machine.replace_call(STOCK_CLIP_START, 0)
        arguments: list[int] = []

        def create(emulator: MiniAArch64) -> None:
            """Note the four arguments."""
            arguments.extend(emulator.registers[:4])
            emulator.registers[0] = 0

        machine.stubs[CREATE_TIMER] = create
        machine.call(CLIP_START)
        self.assertEqual(arguments, [2, 1, TICK, TIMER_HANDLE])

    def test_timer_stopped_and_recreated(self) -> None:
        """The timer ends before the stock clip end, and the second clip gets a new one."""
        machine = LoggerMachine()
        machine.replace_call(CREATE_TIMER, 0, (FIRST_TIMER, SECOND_TIMER))
        for address in (STOCK_CLIP_START, STOCK_CLIP_END, SAVE):
            machine.replace_call(address, 0)
        start = [(CREATE_TIMER, 2, 0), (STOCK_CLIP_START, CONTEXT, 1)]
        end = [
            (DELETE_TIMER, FIRST_TIMER, 0),
            (STOCK_CLIP_END, CONTEXT, 0),
            (SAVE, CONTEXT, 0),
        ]
        machine.call(CLIP_START)
        self.assertEqual((machine.calls, machine.timer()), (start, (1, FIRST_TIMER)))
        machine.store(COUNT, 500, 4)
        machine.call(CLIP_END)
        self.assertEqual((machine.calls, machine.timer()), ([*start, *end], (0, 0)))
        machine.call(CLIP_START)
        self.assertEqual(machine.calls, [*start, *end, *start])
        self.assertEqual(machine.timer(), (1, SECOND_TIMER))
        self.assertEqual((machine.word(COUNT), machine.word(CLIPS)), (0, 2))

    def test_end(self) -> None:
        """Sampling stops before the stock function runs, and only its success saves a file.

        A timer is deleted only if there is one. The results of the deletion and of the file
        routine are replaced by errors that must not reach the recorder.
        """
        for result, exists in itertools.product((0, *STOCK_ERRORS), (0, 1)):
            with self.subTest(result=result, exists=exists):
                machine = LoggerMachine()
                machine.store(ACTIVE, 1, 4)
                machine.store(TIMER_EXISTS, exists, 4)
                machine.store(TIMER_HANDLE, FIRST_TIMER * exists, 4)
                machine.replace_call(DELETE_TIMER, DELETE_ERROR)
                machine.replace_call(STOCK_CLIP_END, result)
                machine.replace_call(SAVE, 0x13)
                self.assertEqual(machine.call(CLIP_END), result)
                expected = [(DELETE_TIMER, FIRST_TIMER, 0)] if exists else []
                expected.append((STOCK_CLIP_END, CONTEXT, 0))
                if result == 0:
                    expected.append((SAVE, CONTEXT, 0))
                self.assertEqual(machine.calls, expected)
                self.assertEqual(machine.timer(), (0, 0))


class SplitGuardTests(unittest.TestCase):
    """A recording that goes on after a 4 GB split is not disturbed by writing the log.

    The clip has an empty path, so the file routine ends with one of two results before it calls
    the file system: the split rule skipped the file, or the rule let it pass and the path failed.
    """

    def finished_clip(self, count: int, stop_frame: int = FRAME_LIMIT) -> LoggerMachine:
        """Return a machine with count samples of a clip that nobody has stopped."""
        machine = LoggerMachine()
        for address, value, size in (
            (COUNT, count, 4),
            (CONTEXT + 0x7CD0, CLIP + 0x10, 8),
            (CONTEXT + 0x7CD8, FILE_NAMES, 8),
            (CLIP_POINTER, CLIP, 8),
            (STOP_FRAME, stop_frame, 4),
            (STOP_REQUESTED, 0, 4),
            (FILE_NAMES + 0x12550, 0, 4),
            (FILE_NAMES + 0x12560, 0, 1),
        ):
            machine.store(address, value, size)
        return machine

    def file_result(self, machine: LoggerMachine) -> int:
        """Run the file routine and return the result that it leaves in the state."""
        machine.call(SAVE)
        return machine.word(FILE_RESULT)

    def test_split(self) -> None:
        """With a full buffer and no stop request nothing is written, whatever the stop frame."""
        for stop_frame in (FRAME_LIMIT, NO_FRAME_LIMIT):
            machine = self.finished_clip(CAPACITY, stop_frame)
            self.assertEqual(self.file_result(machine), SPLIT_SKIPPED, hex(stop_frame))

    def test_stop_request(self) -> None:
        """A stopped clip gets its file with a full buffer too, whatever the stop frame."""
        for stop_frame in (FRAME_LIMIT, NO_FRAME_LIMIT):
            machine = self.finished_clip(CAPACITY, stop_frame)
            machine.store(STOP_REQUESTED, 1, 4)
            self.assertEqual(self.file_result(machine), PATH_NOT_USABLE, hex(stop_frame))

    def test_short_clip(self) -> None:
        """A clip that does not fill the buffer gets its file without a stop request."""
        for count in (1, CAPACITY - 1):
            self.assertEqual(self.file_result(self.finished_clip(count)), PATH_NOT_USABLE, count)

    @skip_without_firmware
    def test_flag_of_the_stock_code(self) -> None:
        """The rule reads the word that the stop code of the firmware sets in the same clip."""
        machine = self.finished_clip(CAPACITY)
        machine.store(CONTEXT + 0x7CD0, 0, 8)
        stock = MiniAArch64(FirmwareImage(), {})
        stock.memory = machine.memory
        stock.run(LINK_CLIP[0], {1: RECORDER, 2: CONTEXT}, stop=LINK_CLIP[1])
        self.assertEqual(self.file_result(machine), SPLIT_SKIPPED)
        stock.run(SET_STOP_REQUESTED[0], {}, stop=SET_STOP_REQUESTED[1])
        self.assertEqual(self.file_result(machine), PATH_NOT_USABLE)


class SampleTests(unittest.TestCase):
    """The timer routine stores whole samples only and never leaves its buffer."""

    def recording(self, count: int = 0) -> LoggerMachine:
        """Return a machine that has stored count samples of the running clip."""
        machine = LoggerMachine()
        for address, value in ((ACTIVE, 1), (COUNT, count), (LAST_TICK, 0x10000)):
            machine.store(address, value, 4)
        machine.stored.clear()
        return machine

    def test_sample(self) -> None:
        """A sample holds the tick, three signed gyro values and three stage positions."""
        for count in (0, 1, 500, CAPACITY - 1):
            machine = self.recording(count)
            machine.call(TICK)
            place = SAMPLES + SAMPLE_SIZE * count
            data = bytes(machine.memory[place + offset] for offset in range(SAMPLE_SIZE))
            values = (0x20000, 100, -550, 0, 0x7001, 0x7002, 0x7003)
            self.assertEqual(struct.unpack("<I3h3H", data), values)
            self.assertEqual(machine.word(COUNT), count + 1)
            area = range(place, place + SAMPLE_SIZE)
            self.assertEqual(machine.stores_outside(STATE_BLOCK, area), set())
            self.assertLessEqual(place + SAMPLE_SIZE, WINDOW_END)

    def test_no_clip(self) -> None:
        """Outside a clip the routine stores nothing at all."""
        machine = self.recording()
        machine.store(ACTIVE, 0, 4)
        machine.stored.clear()
        machine.call(TICK)
        self.assertEqual(machine.stored, set())

    def test_full_buffer(self) -> None:
        """After 11,264 samples only a counter changes, also if the count were ever too high."""
        for count in (CAPACITY, CAPACITY + 1, 0xFFFFFFFF):
            machine = self.recording(count)
            machine.call(TICK)
            self.assertEqual(machine.stored, {TICKS_WHEN_FULL})
            self.assertEqual(machine.word(TICKS_WHEN_FULL), 1)

    def test_torn_sample(self) -> None:
        """If the tick changes during every try, the routine gives up after three."""
        machine = self.recording()
        machine.tick_step = 1
        machine.call(TICK)
        self.assertEqual((machine.word(RETRIES), machine.word(GIVEN_UP)), (3, 1))
        self.assertEqual((machine.word(COUNT), machine.stores_outside(STATE_BLOCK)), (0, set()))

    def test_same_sample(self) -> None:
        """A callback less than four ticks after the last sample stores nothing."""
        for step, stored in ((0, 0), (3, 0), (4, 1), (40, 1)):
            machine = self.recording()
            machine.store(LAST_TICK, 0x20000 - step, 4)
            machine.call(TICK)
            counters = (machine.word(COUNT), machine.word(SAME_SAMPLE))
            self.assertEqual(counters, (stored, 1 - stored), step)


@skip_without_firmware
class CompositionTests(unittest.TestCase):
    """Stage 3.3 and the logger join into one plan, and nothing of Stage 3.3 changes."""

    def test_counts(self) -> None:
        """The plan has 220 words and 26 blobs: 218 and 25 of Stage 3.3, and 2 and 1 more."""
        plan = gyro_plan()
        self.assertEqual((len(plan.words), len(plan.blobs)), (220, 26))
        features = "core_recording + menu + liveview + playback + gyro_logger"
        self.assertEqual(plan.name, f"Stage 3.3 + Gyro Stage 1: {features}")
        base = stage3.compose_stage3_plan(stock_ram(), stage3.Stage3Preset.STAGE_3_3)
        self.assertEqual((len(base.words), len(base.blobs)), (218, 25))
        logger = gyro.build_gyro_logger_plan()
        self.assertEqual(plan.words, (*base.words, *logger.words))
        self.assertEqual(plan.blobs, (*base.blobs, *logger.blobs))

    def test_no_shared_byte(self) -> None:
        """No two of the 246 edits touch the same byte, nor a word that the menu switches."""
        plan = gyro_plan()
        spans = [range(edit.address, edit.address + 4) for edit in plan.words]
        spans += [range(blob.address, blob.address + len(blob.data)) for blob in plan.blobs]
        covered = {address for span in spans for address in span}
        self.assertEqual(len(covered), sum(len(span) for span in spans))
        self.assertTrue(covered.isdisjoint(gyro.gyro_stage1_profile().switched_addresses))

    def test_every_blob_below_the_buffers(self) -> None:
        """All 26 blobs end at or below 0x00CA0000, and so does every word in resident RAM."""
        plan = gyro_plan()
        ends = [blob.address + len(blob.data) for blob in plan.blobs]
        self.assertEqual(max(ends), BLOB_START + BLOB_SIZE)
        resident = [edit for edit in plan.words if BUFFERS_START <= edit.address < WINDOW_END]
        self.assertEqual(resident, [])

    def test_image(self) -> None:
        """The image differs from that of Stage 3.3 in the two hooks and the blob only."""
        base, image = stage3_3_image(), bytearray(gyro_image())
        for address, old, new, _ in HOOK_ROWS:
            self.assertEqual((word_at(base, address), word_at(image, address)), (old, new))
            struct.pack_into("<I", image, address, old)
        image[BLOB_START : BLOB_START + BLOB_SIZE] = bytes(BLOB_SIZE)
        self.assertTrue(bytes(image) == base)

    def test_called_functions_are_stock(self) -> None:
        """No stage changes the first instruction of a stock function that the logger calls."""
        stock = (STOCK_CLIP_START, STOCK_CLIP_END, CREATE_TIMER, DELETE_TIMER, *FILE_API)
        for address in stock:
            self.assertNotEqual(word_at(stock_ram(), address), 0)
            self.assertEqual(word_at(gyro_image(), address), word_at(stock_ram(), address))

    @needs_stock_card
    def test_published_digests(self) -> None:
        """The digests of the image, of Stage 3.3 and of all earlier loggers are the known ones."""
        base, image = packaged_images()
        self.assertEqual((sha256_hex(base), sha256_hex(image)), (STAGE3_3_SHA256, IMAGE_SHA256))
        for version in EARLIER_VERSIONS:
            image = as_version(image, 0, version)
            self.assertEqual(sha256_hex(image), version.image_sha256, version.name)

    @needs_stock_card
    def test_loader_blocks(self) -> None:
        """The loader clears the same 64 KiB blocks as for Stage 3.3, among them the buffers."""
        zeros = bytes(LOADER_BLOCK)
        base, image = (
            {
                start
                for start in range(0, len(data), LOADER_BLOCK)
                if data[start : start + LOADER_BLOCK] == zeros
            }
            for data in packaged_images()
        )
        self.assertEqual(image, base)
        self.assertNotIn(RESIDENT_LOADER.start, image)
        self.assertLessEqual({*range(BUFFERS_START, WINDOW_END, LOADER_BLOCK)}, image)

    def test_stage_3_3_blob_in_the_partition(self) -> None:
        """If Stage 3.3 ever grows into the partition of the logger, the plan is refused."""
        profile = gyro.gyro_stage1_profile()
        menu = profile.lifecycle_plans[Subsystem.MENU]
        blob = stage2.zero_fill_blob(BLOB_START + BLOB_SIZE, b"\x11" * 4, "grown table")
        plans = {**profile.lifecycle_plans}
        plans[Subsystem.MENU] = replace(menu, blobs=(*menu.blobs, blob))
        with self.assertRaisesRegex(ValueError, "0xc99d30.*touches gyro_stage1_logger"):
            stage2.compose_stage_plan(
                replace(profile, lifecycle_plans=plans), gyro.ALL_FEATURES, stock_ram()
            )

    def test_dram(self) -> None:
        """The movie buffers of the emitted image pass all 13 checks."""
        report = phase2.verify_patched_dram_tables(gyro_image(), FirmwareImage())
        self.assertEqual((report.passed, len(report.checks), report.violations), (True, 13, ()))


@skip_without_firmware
class CardTests(unittest.TestCase):
    """The command builds a verified card or none at all."""

    def setUp(self) -> None:
        """Create an output path."""
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.out_dir = Path(scratch.name) / "out"

    def run_command(self, *arguments: str) -> tuple[int, str]:
        """Run the build command and return its exit code and output."""
        output = io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
            code = gyro.main(["build", "--out-dir", str(self.out_dir), *arguments])
        return code, output.getvalue()

    def test_wrong_stock_image(self) -> None:
        """The image of Stage 3.3 is not accepted as stock, and nothing is written."""
        patched = self.out_dir.with_name("patched.bin")
        patched.write_bytes(stage3_3_image())
        code, output = self.run_command("--stock-ffboot", str(patched))
        self.assertEqual(code, 1)
        self.assertIn("BUILD FAILED: RAM patch plan 'Stage 3.3 + Gyro Stage 1", output)
        self.assertFalse(self.out_dir.exists())

    @unittest.skipUnless(
        phase2.DEFAULT_SD_CARD_TOOL.is_file(), "the sd-card tool is missing"
    )
    @needs_stock_card
    def test_build(self) -> None:
        """The tool packages exactly the verified image, and the manifest describes it."""
        code, output = self.run_command()
        self.assertEqual(code, 0, output)
        self.assertIn("Edits: 220 words, 26 blobs verified.", output)
        self.assertIn("DRAM: 13 checks, 0 violations.", output)
        built = (self.out_dir / "sd_card" / "ffboot.bin").read_bytes()
        self.assertEqual(sha256_hex(built), IMAGE_SHA256)
        manifest = json.loads((self.out_dir / gyro.MANIFEST_NAME).read_text("ascii"))
        self.assertEqual((manifest["word_edits"], manifest["blob_edits"]), (220, 26))
        self.assertEqual(manifest["subsystems"], [item.value for item in (*Subsystem, GYRO)])
        self.assertEqual(manifest["card_sha256"]["ffboot.bin"], IMAGE_SHA256)
        states = {item["name"]: item["state"] for item in manifest["resident_partitions"]}
        self.assertEqual(states["gyro_stage1_logger"], "active")
        self.assertEqual(states["gyro_stage1_buffers"], "runtime_ram")
        probes = {
            int(item["address"], 16): int(item["value"], 16)
            for item in manifest["expected_live_words"]
        }
        for address in (*(row[0] for row in HOOK_ROWS), BLOB_START):
            self.assertEqual(probes[address], word_at(built, address))
        self.check_loader((self.out_dir / "sd_card" / "marble_init.bin").read_bytes(), built)

    def check_loader(self, loader: bytes, built: bytes) -> None:
        """The loader is that of Stage 3.3 with another checksum, so it clears the same RAM."""
        self.assertEqual(word_at(loader, LOADER_CRC_OFFSET), zlib.crc32(built))
        runs = b"".join(struct.pack("<2Q", *run) for run in LOADER_ZERO_RUNS)
        self.assertEqual(loader.count(runs), 1)
        same = bytearray(loader)
        struct.pack_into("<I", same, LOADER_CRC_OFFSET, zlib.crc32(packaged_images()[0]))
        self.assertEqual(sha256_hex(same), STAGE3_3_LOADER_SHA256)


@unittest.skipUnless(SPEC.is_file(), "the gyro logger report is missing")
class SpecTests(unittest.TestCase):
    """Without the documented changes after version 1 the plan is what the report publishes."""

    text: str
    table: dict[str, Any]

    @classmethod
    def setUpClass(cls) -> None:
        """Read the report and its machine-readable table."""
        cls.text = SPEC.read_text("utf-8")
        (block,) = re.findall(r"```json\n(.*?)```", cls.text, re.DOTALL)
        cls.table = json.loads(block)

    def test_edits(self) -> None:
        """Words, blob and digests are those of the table."""
        plan = gyro.build_gyro_logger_plan()
        words = [
            tuple(int(row[key], 16) for key in ("address", "old", "new"))
            for row in self.table["word_edits"]
        ]
        self.assertEqual([(edit.address, edit.old, edit.new) for edit in plan.words], words)
        (row,), (blob,) = self.table["blobs"], plan.blobs
        self.assertEqual(int(row["address"], 16), blob.address)
        self.assertEqual(row["size"], len(blob.data) - STOP_CODE_SIZE)
        reported = as_v1_spec_image(blob.data, BLOB_START)
        self.assertTrue(reported == bytes.fromhex(row["hex"]) + bytes(STOP_CODE_SIZE))
        self.assertEqual(row["sha256"], sha256_hex(reported[: row["size"]]))
        self.assertEqual(self.table["base_image_sha256"], STAGE3_3_SHA256)

    @skip_without_firmware
    @needs_stock_card
    def test_result_image(self) -> None:
        """Without the later changes the image to package is the one of the report."""
        reported = as_v1_spec_image(packaged_images()[1], 0)
        self.assertEqual(self.table["result_image_sha256"], sha256_hex(reported))

    def test_run_time_ram(self) -> None:
        """All three buffers lie inside the partition that the image leaves zero."""
        _, buffers = stage2.GYRO_STAGE1_PARTITIONS
        for row in self.table["runtime_ram"]:
            start = int(row["address"], 16)
            self.assertTrue(buffers.start <= start < start + row["size"] <= buffers.end)
        self.assertEqual(self.table["runtime_ram"][-1]["records"], CAPACITY)

    def test_labels(self) -> None:
        """The entries that the tests run are the published ones."""
        labels = {name: int(value, 16) for name, value in self.table["labels"].items()}
        names = ("gyro_clip_start", "gyro_tick", "gyro_clip_finalize", "gyro_save")
        entries = tuple(labels[name] for name in names)
        self.assertEqual(entries, (CLIP_START, TICK, CLIP_END, SAVE))
        self.assertEqual(labels["readout_rows"], BLOB_START + CODE_SIZE)
        self.assertEqual(labels["gyro_end"], STOP_CODE_START)

    def test_listing(self) -> None:
        """The published disassembly covers the code of version 1 word for word."""
        listing = re.findall(r"^  ([0-9A-F]{8})  ([0-9A-F]{8})  ", self.text, re.MULTILINE)
        reported = as_v1_spec_image(gyro.gyro_logger_bytes(), BLOB_START)
        code = struct.unpack(f"<{CODE_SIZE // 4}I", reported[:CODE_SIZE])
        expected = [(BLOB_START + 4 * index, word) for index, word in enumerate(code)]
        self.assertEqual([(int(row[0], 16), int(row[1], 16)) for row in listing], expected)


if __name__ == "__main__":
    unittest.main()
