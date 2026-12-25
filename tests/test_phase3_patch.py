"""Tests for the Phase 3 plans: exact edits, their effect in the emulator, DRAM proof and build.

The expected words are written out from the p3 reports instead of being taken from the
module. Tests that build a card are skipped when fujimod-sd-card or the stock card is missing.
"""

from __future__ import annotations

import contextlib
import functools
import io
import itertools
import json
import struct
import sys
import tempfile
import unittest
from collections.abc import Callable
from dataclasses import replace
from fractions import Fraction
from pathlib import Path
from typing import Any
from unittest import mock

from capstone import CsInsn
from capstone.arm64 import ARM64_CC_GT, ARM64_CC_NE

from opengate import phase2_patch as phase2
from opengate import phase3_patch as patch
from opengate.memory_verifier import (
    ARAW_SLOT,
    MASK32,
    RAW_LINES,
    RAW_PITCH,
    RAW_WIDTH,
    InvariantCode,
    MiniAArch64,
)
from opengate.phase2_patch import RamPatchPlan, WordEdit
from tests.test_phase2_patch import (
    LIVE_WORDS,
    REPO_ROOT,
    SD_CARD_TOOL,
    STOCK_FFBOOT,
    VERIFIER,
    disassemble,
    sha256_hex,
    stock_ram,
    word_text,
)

TIMING_VALUES = (0x1700, 0x1700, 0x1FE, 0x200, 0x16C4, 0x5DA8, 0x244)
TIMING_WORDS = tuple(
    (first + 4 * index, 0, value)
    for first in (0x036DAC18, 0x036DB898)
    for index, value in enumerate(TIMING_VALUES)
)
READOUT_ADDRESSES = (0x036DAC34, 0x036DB8B4)
READOUT_VALUES = {True: 0x0000A028, False: 0x000092DF}
READOUT_PROBES = (("row99_t1_readout_us", 0x036DAC34), ("row99_t2_readout_us", 0x036DB8B4))
SLEEP_MARGIN_US = 20
WAKE_LEADS_US = (3500, 1500)
VARIANTS = tuple(itertools.product((False, True), (True, False)))
FIRST_CARD_SHA256 = "a66d3c95d25c7e826b9a0c0fe0901206f2f303bab026a4afef45836eda9e8f54"
FULL_SPEED_CARD_SHA256 = "86d6b68ac8404c83638bb58551f61a5c74e5c82fe598aa5a7c64646067bd9cc4"
ROW_WORDS = (
    (0x036DCCD4, 0x00003A44, 0x00000710),
    (0x036DCCE4, 0x00000000, 0x003C004C),
    (0x036DCCE8, 0x00000000, 0x00001E60),
    (0x036DCCEC, 0x00000000, 0x00000024),
    (0x036DCCF0, 0x00000000, 0x0001487C),
    (0x036DCCFC, 0x00000000, 0x00000001),
    (0x036DCD00, 0x00000000, 0x00000001),
    (0x036DCD04, 0x00000000, 0x00000009),
    (0x036D9CBC, 0x00000000, 0x0000170B),
    (0x036D9E4C, 0x00000000, 0x00014BC4),
)
MODE_WORDS = (
    (0x036DD470, 0x0000003F, 0x00000063),
    (0x036DD490, 0x0000003F, 0x00000063),
    (0x03790294, 0x00000014, 0x00000008),
    (0x037902F4, 0x00000014, 0x00000008),
)
KIND_WORDS = ((0x032F7FCC, 0x22222222, 0x22220E22), (0x032F7FD0, 0x26262222, 0x26260E22))
SYNC_WORDS = ((0x037902A4, 0x00000003, 0x00000004), (0x03790304, 0x00000002, 0x00000004))
CODE_WORDS = (
    (0x02FFF9DC, 0x52831800, 0x295303E1, "mov w0, #0x18c0", "ldp w1, w0, [sp, #0x98]"),
    (0x02FFF9E0, 0xB9008FE0, 0x11016000, "str w0, [sp, #0x8c]", "add w0, w0, #0x58"),
    (0x02FFF9E4, 0xB9409BE0, 0x121A6400, "ldr w0, [sp, #0x98]", "and w0, w0, #0xffffffc0"),
    (0x02FFF9E8, 0xB9008BE0, 0x291103E1, "str w0, [sp, #0x88]", "stp w1, w0, [sp, #0x88]"),
    (0x02DA76F8, 0x528019E1, 0x977BA278, "mov w1, #0xcf", "bl #0xc900d8"),
    (0x02D0FB10, 0x721E7A9F, 0x71000A9F, "tst w20, #0xfffffffd", "cmp w20, #2"),
    (0x02D0FB14, 0x1A9F07E1, 0x1A9FD7E1, "cset w1, ne", "cset w1, gt"),
)
STUB_ADDRESS = 0x00C900D8
STUB_END = 0x00C900F0
STUB_WORDS = (0x51000661, 0x35000061, 0x52801A41, 0xD65F03C0, 0x528019E1, 0xD65F03C0)
STUB_LISTING = (
    "sub w1, w19, #1",
    "cbnz w1, #0xc900e8",
    "mov w1, #0xd2",
    "ret",
    "mov w1, #0xcf",
    "ret",
)
PHASE3_LIVE_WORDS = {
    0x036DAC18: 0x00001700,
    0x036DB898: 0x00001700,
    0x036DCCD4: 0x00000710,
    0x036DD470: 0x00000063,
    0x036DD490: 0x00000063,
    0x03790294: 0x00000008,
    0x037902F4: 0x00000008,
    0x02FFF9DC: 0x295303E1,
    0x02DA76F8: 0x977BA278,
    0x00C900D8: 0x51000661,
    0x02D0FB10: 0x71000A9F,
    0x02D0FB14: 0x1A9FD7E1,
    0x032F7FCC: 0x22220E22,
    0x032F7FD0: 0x26260E22,
}
MODE_D6_WORDS = {
    0x036DD490: 0x0000003F,
    0x037902F4: 0x00000014,
    0x032F7FD0: 0x26262222,
    0x03790304: 0x00000002,
}
ISOLATED_STUB_END = 0x00C900F8
ISOLATED_STUB_WORDS = (
    0x51000661, 0x350000A1, 0x510026C1, 0x34000061,
    0x52801A41, 0xD65F03C0, 0x528019E1, 0xD65F03C0,
)
ISOLATED_STUB_LISTING = (
    "sub w1, w19, #1",
    "cbnz w1, #0xc900f0",
    "sub w1, w22, #9",
    "cbz w1, #0xc900f0",
    "mov w1, #0xd2",
    "ret",
    "mov w1, #0xcf",
    "ret",
)
SYNC_LIVE_WORDS = {address: new for address, _, new in SYNC_WORDS}

RECORDING_MODES = (0xD2, 0xD6)
MODE_CHOOSER = 0x03393200
RECORD_ID_6K2 = 0x98
RECORD_ID_4K_HQ = 0xE6
SIZE_CLASS_4K_HQ = 9
MODE_COUNT = 282
MODE_MAP = 0x036DCDE0
MODE_RECORDS = 0x0378EEE0
WINDOW_TABLE = 0x033819A0
ROW_RECORDS = 0x036DB8B8
TIMING_TABLES = (0x036D9FB8, 0x036DAC38)
KIND_TABLE = 0x032F7EFC
KIND_BRANCH_BASE = 0x02C3B518
KIND_MODE_COUNT = 0xE7
STOCK_MOVIE_KINDS = (0x1E, 0x20, 0x22, 0x24, 0x26, 0x28)
FULL_AREA_KIND = 0x0E
FULL_AREA_ORIGIN = 47_340


@functools.cache
def patched_ram(
    sync_group_4: bool = False, disable_sleep: bool = True, include_mode_d6: bool = True
) -> bytes:
    """Return the stock image with the whole Phase 3 plan applied."""
    return phase2.apply_plan_to_ram_image(
        patch.build_phase3_opengate_plan(sync_group_4, disable_sleep, include_mode_d6), stock_ram()
    )


def variant_live_words(sync_group_4: bool, disable_sleep: bool) -> dict[int, int]:
    """Return address and value of every word that a camera with this variant must show."""
    return {
        **LIVE_WORDS,
        **PHASE3_LIVE_WORDS,
        **dict.fromkeys(READOUT_ADDRESSES, READOUT_VALUES[disable_sleep]),
        **(SYNC_LIVE_WORDS if sync_group_4 else {}),
    }


def triples(words: tuple[WordEdit, ...], is_code: bool) -> set[tuple[int, int, int]]:
    """Return address, old and new of the code words or of the data words."""
    return {(edit.address, edit.old, edit.new) for edit in words if edit.is_code == is_code}


def words_at(ram_image: bytes, address: int, count: int) -> tuple[int, ...]:
    """Read consecutive 32-bit words."""
    return struct.unpack_from(f"<{count}I", ram_image, address)


def different_rows(address: int, words_per_row: int, count: int) -> set[int]:
    """Return the index of every table row that differs between the stock and patched image."""
    return {
        index
        for index in range(count)
        if words_at(stock_ram(), address + 4 * words_per_row * index, words_per_row)
        != words_at(patched_ram(), address + 4 * words_per_row * index, words_per_row)
    }


class SignedFlagMachine(MiniAArch64):
    """Emulator with CSET for NE and GT, which the strip flag code needs."""

    def __init__(
        self, ram_image: bytes, stubs: dict[int, Callable[[MiniAArch64], None]] | None = None
    ) -> None:
        """Run on a flat RAM image."""
        super().__init__(phase2.PatchedRamView(ram_image, VERIFIER.image), stubs or {})
        self.signed_greater = False
        self._handlers["cset"] = self._conditional_set

    def _compare(self, instruction: CsInsn) -> None:
        """Track the signed order of CMP and the sign of TST besides the modelled flags."""
        super()._compare(instruction)
        left_operand, right_operand = instruction.operands
        left = self._value(instruction, left_operand) & MASK32
        right = self._value(instruction, right_operand) & MASK32
        if instruction.mnemonic == "tst":
            left, right = left & right, 0
        self.signed_greater = (left ^ 1 << 31) > (right ^ 1 << 31)

    def _conditional_set(self, instruction: CsInsn) -> None:
        """Execute CSET for the two conditions of the stock and the patched code."""
        results = {ARM64_CC_NE: not self.zero_flag, ARM64_CC_GT: self.signed_greater}
        if instruction.cc not in results:
            raise self._unsupported(instruction)
        self._assign(instruction, instruction.operands[0], int(results[instruction.cc]))


class SensorTimingPlanTests(unittest.TestCase):
    """Row 99 becomes a movie copy of row 28 and only two modes use it."""

    def test_exact_words(self) -> None:
        """Both variants hold 30 data words and differ in the readout field of the two tables."""
        for disable_sleep, readout in READOUT_VALUES.items():
            with self.subTest(disable_sleep=disable_sleep):
                plan = patch.build_row99_sensor_timing_plan(disable_sleep)
                readout_words = {(address, 0, readout) for address in READOUT_ADDRESSES}
                self.assertEqual((len(plan.words), plan.blobs), (30, ()))
                self.assertEqual(triples(plan.words, True), set())
                self.assertEqual(
                    triples(plan.words, False),
                    {*TIMING_WORDS, *readout_words, *ROW_WORDS, *MODE_WORDS},
                )
                report = phase2.verify_plan_against_ram_image(plan, stock_ram())
                self.assertEqual(report.errors, ())
        self.assertEqual(
            patch.build_row99_sensor_timing_plan(), patch.build_row99_sensor_timing_plan(True)
        )

    def test_frame_period_is_exact(self) -> None:
        """5828 lines of 510 clocks and 60 of 512 at 72 MHz are 24000/1001 frames per second."""
        for table in TIMING_TABLES:
            with self.subTest(table=hex(table)):
                row = words_at(patched_ram(), table + 32 * 99, 8)
                lines, base_lines, clock1, clock2, split, rate, blanking, _ = row
                clocks = split * clock1 + (lines - split) * clock2
                self.assertEqual((lines, base_lines, lines - split), (5888, 5888, 60))
                self.assertEqual(clocks, 3_003_000)
                self.assertEqual(Fraction(72_000_000, clocks), Fraction(24000, 1001))
                self.assertEqual((rate, blanking), (23976, 5888 - 5308))
                self.assertEqual(different_rows(table, 8, 100), {99})

    def test_readout_field_decides_about_sleep(self) -> None:
        """41,000 us ends after both wake-up times, and the 37,599 us of row 28 before them."""
        period = 3_003_000 // 72
        for disable_sleep, table in itertools.product((True, False), TIMING_TABLES):
            with self.subTest(disable_sleep=disable_sleep, table=hex(table)):
                (readout,) = words_at(patched_ram(False, disable_sleep), table + 32 * 99 + 28, 1)
                self.assertEqual(readout, 41_000 if disable_sleep else 37_599)
                gaps = [period - lead - (readout + SLEEP_MARGIN_US) for lead in WAKE_LEADS_US]
                self.assertEqual(gaps, [-2812, -812] if disable_sleep else [589, 2589])
                self.assertLess(readout, period)
                still_readout = words_at(stock_ram(), table + 32 * 28 + 28, 1)
                self.assertEqual(still_readout, (READOUT_VALUES[False],))

    def test_row_record_combines_rows_28_and_63(self) -> None:
        """Register block from row 28, everything else from the stock movie row 63."""
        still = words_at(stock_ram(), ROW_RECORDS + 0x34 * 28, 13)
        movie = words_at(stock_ram(), ROW_RECORDS + 0x34 * 63, 13)
        new = words_at(patched_ram(), ROW_RECORDS + 0x34 * 99, 13)
        self.assertEqual(new, (still[0], *movie[1:]))
        for address in (0x036D9CBC, 0x036D9E4C):
            movie_word = words_at(stock_ram(), address - 4 * (99 - 63), 1)
            self.assertEqual(words_at(patched_ram(), address, 1), movie_word)

    def test_only_the_recording_modes_change(self) -> None:
        """Of all 282 modes only 0xD2 and 0xD6 get another row or another window."""
        for table, size in ((MODE_MAP, 2), (MODE_RECORDS, 6)):
            self.assertEqual(different_rows(table, size, MODE_COUNT), set(RECORDING_MODES))
        for mode in RECORDING_MODES:
            with self.subTest(mode=hex(mode)):
                row, _ = words_at(patched_ram(), MODE_MAP + 8 * mode, 2)
                stock = words_at(stock_ram(), MODE_RECORDS + 24 * mode, 6)
                record = words_at(patched_ram(), MODE_RECORDS + 24 * mode, 6)
                self.assertEqual(row, 99)
                self.assertEqual(record, (stock[0], 8, *stock[2:]))
                window = struct.unpack_from("<4I", patched_ram(), WINDOW_TABLE + 16 * record[1])
                self.assertEqual(window, (0, 0, 5250, 7784))


class RawDmaPlanTests(unittest.TestCase):
    """The DMA width follows the window and the pool origin follows the frame rate."""

    def test_exact_edits(self) -> None:
        """Five code words and one 24-byte blob over zero bytes are fixed."""
        plan = patch.build_raw_dma_pitch_plan()
        self.assertEqual(triples(plan.words, True), {row[:3] for row in CODE_WORDS[:5]})
        self.assertEqual(len(plan.words), 5)
        (blob,) = plan.blobs
        self.assertEqual((blob.address, len(blob.data)), (STUB_ADDRESS, 24))
        self.assertEqual(blob.address + len(blob.data), STUB_END)
        self.assertEqual(blob.data, struct.pack("<6I", *STUB_WORDS))
        self.assertEqual(blob.replaces_sha256, sha256_hex(bytes(24)))
        self.assertEqual(stock_ram()[STUB_ADDRESS:STUB_END], bytes(24))
        self.assertEqual(phase2.encode_aarch64_b(0x02DA76F8, STUB_ADDRESS, link=True), 0x977BA278)
        self.assertEqual(plan, patch.build_raw_dma_pitch_plan())

    def test_stub_disassembly(self) -> None:
        """All six instructions decode as audited, and the build check accepts them."""
        plan = patch.build_raw_dma_pitch_plan()
        self.assertEqual(disassemble(plan.blobs[0].data, STUB_ADDRESS), list(STUB_LISTING))
        self.assertEqual(patch.pool_mode_stub_errors(plan), ())

    def test_stub_check_rejects_other_code(self) -> None:
        """A changed, cut, extended or missing stub is an error."""
        plan = patch.build_raw_dma_pitch_plan()
        (blob,) = plan.blobs
        changed = blob.data[:8] + struct.pack("<I", 0x528019E1) + blob.data[12:]
        for data in (changed, blob.data[:-4], blob.data + b"\xff" * 4):
            with self.subTest(size=len(data)):
                bad = replace(plan, blobs=(replace(blob, data=data),))
                self.assertIn("expected", "".join(patch.pool_mode_stub_errors(bad)))
        self.assertEqual(len(patch.pool_mode_stub_errors(replace(plan, blobs=()))), 1)

    def test_stub_selects_the_mode_by_frame_rate(self) -> None:
        """Only rate index 1 gives 0xD2, and only W1 and the link register change."""
        for rate in range(16):
            with self.subTest(rate=rate):
                machine = SignedFlagMachine(patched_ram())
                machine.zero_flag, machine.carry_flag = True, True
                entry = {0: 0xE4, 19: rate, 20: 0x1234}
                machine.run(0x02DA76F8, entry, stop=0x02DA76FC)
                expected = [0] * 32
                for number, value in entry.items():
                    expected[number] = value
                expected[1] = 0xD2 if rate == 1 else 0xCF
                expected[30], expected[31] = 0x02DA76FC, machine.STACK_TOP
                self.assertEqual(machine.registers, expected)
                self.assertEqual(machine.memory, {})
                self.assertTrue(machine.zero_flag and machine.carry_flag)

    def test_caller_saves_the_link_register(self) -> None:
        """The hooked function stores x30 on entry and reloads it before it returns."""
        self.assertEqual(word_text(words_at(stock_ram(), 0x02DA7634, 1)[0], 0x02DA7634),
                         "stp x29, x30, [sp, #-0x30]!")
        self.assertEqual(disassemble(stock_ram()[0x02DA7690:0x02DA7698], 0x02DA7690),
                         ["ldp x29, x30, [sp], #0x30", "ret"])

    @staticmethod
    def dma_size(ram_image: bytes, lines: int, width: int) -> tuple[int, int]:
        """Run the width code on a sensor window and return the stored lines and DMA width."""
        machine = SignedFlagMachine(ram_image)
        machine.store(machine.STACK_TOP + 0x98, lines, 4)
        machine.store(machine.STACK_TOP + 0x9C, width, 4)
        machine.run(0x02FFF9DC, {}, stop=0x02FFF9EC)
        stored = tuple(machine.load(machine.STACK_TOP + offset, 4) for offset in (0x88, 0x8C))
        return stored[0], stored[1]

    def test_dma_width(self) -> None:
        """The stock window keeps 6336 px and the full area gets 7872 px, or 11,808 bytes."""
        self.assertEqual(self.dma_size(stock_ram(), 3614, 6308), (3614, 6336))
        self.assertEqual(self.dma_size(patched_ram(), 3614, 6308), (3614, 6336))
        self.assertEqual(self.dma_size(patched_ram(), 5250, 7784), (5250, RAW_WIDTH))
        self.assertEqual(self.dma_size(stock_ram(), 5250, 7784), (5250, 6336))
        self.assertEqual((RAW_WIDTH * 3 // 2, RAW_PITCH), (11_808, 11_808))

    def test_frame_fits_the_enlarged_slot(self) -> None:
        """Base round-up, crop origin and full container end before the aRAW slot does."""
        self.assertEqual(FULL_AREA_ORIGIN, 4 * RAW_PITCH + 72 * 3 // 2)
        self.assertLessEqual(32 + FULL_AREA_ORIGIN + RAW_PITCH * 5250, ARAW_SLOT)
        self.assertLessEqual(32 + RAW_PITCH * RAW_LINES, ARAW_SLOT)


class FullAreaIspPlanTests(unittest.TestCase):
    """The recorder ISP drops strips for the full area and keeps them for stock movie kinds."""

    def test_exact_words(self) -> None:
        """Two code words and two data words are fixed."""
        plan = patch.build_fullarea_isp_plan()
        self.assertEqual((len(plan.words), plan.blobs), (4, ()))
        self.assertEqual(triples(plan.words, True), {row[:3] for row in CODE_WORDS[5:]})
        self.assertEqual(triples(plan.words, False), set(KIND_WORDS))

    @staticmethod
    def strip_flag(ram_image: bytes, kind: int) -> int:
        """Run the strip decision for a sensor kind and return the stored flag."""
        machine = SignedFlagMachine(ram_image)
        block = 1 << 36
        machine.run(0x02D0FB0C, {19: block, 20: kind}, stop=0x02D0FB1C)
        return machine.load(block + 0x30, 4)

    def test_strip_flag(self) -> None:
        """Full area changes from 1 to 0 and all six stock movie kinds keep their flag."""
        self.assertEqual(self.strip_flag(stock_ram(), FULL_AREA_KIND), 1)
        self.assertEqual(self.strip_flag(patched_ram(), FULL_AREA_KIND), 0)
        for kind in STOCK_MOVIE_KINDS:
            with self.subTest(kind=hex(kind)):
                flag = self.strip_flag(stock_ram(), kind)
                self.assertEqual(flag, int(kind not in (0x1E, 0x20)))
                self.assertEqual(self.strip_flag(patched_ram(), kind), flag)

    @staticmethod
    def sensor_kind(ram_image: bytes, mode: int) -> str:
        """Follow the byte table of 0x2C3B4F4 and return the instruction that it jumps to."""
        (entry,) = struct.unpack_from("<b", ram_image, KIND_TABLE + mode - 1)
        target = KIND_BRANCH_BASE + 4 * entry
        return word_text(words_at(ram_image, target, 1)[0], target)

    def test_sensor_kind_of_every_mode(self) -> None:
        """Only 0xD2 and 0xD6 change, from kind 0x1E to the kind of still mode 0x51."""
        for mode in range(1, KIND_MODE_COUNT + 1):
            before = self.sensor_kind(stock_ram(), mode)
            after = self.sensor_kind(patched_ram(), mode)
            with self.subTest(mode=hex(mode)):
                if mode in RECORDING_MODES:
                    self.assertEqual((before, after), ("mov w0, #0x1e", "mov w0, #0xe"))
                else:
                    self.assertEqual(before, after)
        self.assertEqual(self.sensor_kind(stock_ram(), 0x51), "mov w0, #0xe")


class SyncGroupFallbackTests(unittest.TestCase):
    """The optional fallback adds two words and changes nothing else."""

    def test_exact_words(self) -> None:
        """Modes 0xD2 and 0xD6 move from groups 3 and 2 to group 4."""
        plan = patch.build_sync_group4_fallback_plan()
        self.assertEqual((len(plan.words), plan.blobs), (2, ()))
        self.assertEqual(triples(plan.words, False), set(SYNC_WORDS))
        for mode in RECORDING_MODES:
            record = words_at(patched_ram(True), MODE_RECORDS + 24 * mode, 6)
            self.assertEqual(record[5], 4)

    def test_difference_between_the_variants(self) -> None:
        """The two images differ in the two sync words only."""
        image = bytearray(patched_ram(True))
        for address, old, _ in SYNC_WORDS:
            struct.pack_into("<I", image, address, old)
        self.assertTrue(image == patched_ram())


class SensorSleepTests(unittest.TestCase):
    """Sensor sleep is off by default, and keeping it changes two words only."""

    def test_difference_between_the_variants(self) -> None:
        """With either sync group the two images differ in the two readout words only."""
        for sync in (False, True):
            with self.subTest(sync_group_4=sync):
                image = bytearray(patched_ram(sync, True))
                for address in READOUT_ADDRESSES:
                    self.assertEqual(words_at(image, address, 1), (READOUT_VALUES[True],))
                    struct.pack_into("<I", image, address, READOUT_VALUES[False])
                self.assertTrue(image == patched_ram(sync, False))

    def test_plan_names_tell_the_variants_apart(self) -> None:
        """Each variant has its own name, which the manifest records."""
        names = [patch.build_phase3_opengate_plan(*variant).name for variant in VARIANTS]
        self.assertEqual(
            names,
            [
                "Phase 3 open gate, sensor sleep off",
                "Phase 3 open gate",
                "Phase 3 open gate, sensor sleep off, sync group 4",
                "Phase 3 open gate, sync group 4",
            ],
        )


class ModeD6IsolationTests(unittest.TestCase):
    """Without mode 0xD6 the 6.2K edits stay complete and 4K HQ at 23.98p is as in stock."""

    def test_the_two_formats_use_different_modes(self) -> None:
        """The stock chooser leads from the record ids read on the camera to 0xD2 and 0xD6."""
        entries = words_at(stock_ram(), MODE_CHOOSER, 2 * 0x100)
        self.assertEqual(entries[2 * RECORD_ID_6K2 : 2 * RECORD_ID_6K2 + 2], (0xD2, 0xD2))
        users = {index // 2 for index, mode in enumerate(entries) if mode == 0xD6}
        self.assertEqual(users, {RECORD_ID_4K_HQ})

    def test_default_keeps_both_modes(self) -> None:
        """Isolation is only on when asked for, so the first builds stay reproducible."""
        self.assertEqual(
            patch.build_phase3_opengate_plan(),
            patch.build_phase3_opengate_plan(include_mode_d6=True),
        )

    def test_only_the_mode_d6_words_are_dropped(self) -> None:
        """All other words keep their order and value, including row 99 and the readout."""
        for sync, disable_sleep in VARIANTS:
            with self.subTest(sync_group_4=sync, disable_sleep=disable_sleep):
                full = patch.build_phase3_opengate_plan(sync, disable_sleep)
                isolated = patch.build_phase3_opengate_plan(sync, disable_sleep, False)
                kept = tuple(edit for edit in full.words if edit.address not in MODE_D6_WORDS)
                self.assertEqual(isolated.words, kept)
                self.assertEqual(len(full.words) - len(kept), 4 if sync else 3)
                self.assertEqual(isolated.name, f"{full.name}, mode 0xD6 isolated")
                words = triples(isolated.words, False)
                readout = {(item, 0, READOUT_VALUES[disable_sleep]) for item in READOUT_ADDRESSES}
                mode_d2 = {MODE_WORDS[0], MODE_WORDS[2], KIND_WORDS[0]}
                sync_d2 = {SYNC_WORDS[0]} if sync else set()
                expected = {*TIMING_WORDS, *ROW_WORDS, *readout, *mode_d2, *sync_d2}
                self.assertLessEqual(expected, words)

    def test_no_edit_touches_mode_d6(self) -> None:
        """The words of mode 0xD6 keep their stock value, even with the sync fallback."""
        for sync in (False, True):
            plan = patch.build_phase3_opengate_plan(sync, include_mode_d6=False)
            spans = [range(edit.address, edit.address + 4) for edit in plan.words]
            spans += [range(blob.address, blob.address + len(blob.data)) for blob in plan.blobs]
            for address, stock in MODE_D6_WORDS.items():
                with self.subTest(sync_group_4=sync, address=hex(address)):
                    self.assertFalse(any(address in span for span in spans))
                    self.assertEqual(words_at(patched_ram(sync, True, False), address, 1), (stock,))

    def test_only_mode_d2_changes_in_every_table(self) -> None:
        """Row, window and sensor kind differ from stock for mode 0xD2 alone."""
        image = patched_ram(include_mode_d6=False)
        for table, size in ((MODE_MAP, 2), (MODE_RECORDS, 6)):
            changed = {
                mode
                for mode in range(MODE_COUNT)
                if words_at(stock_ram(), table + 4 * size * mode, size)
                != words_at(image, table + 4 * size * mode, size)
            }
            self.assertEqual(changed, {0xD2})
        kinds = FullAreaIspPlanTests.sensor_kind
        changed = {
            mode
            for mode in range(1, KIND_MODE_COUNT + 1)
            if kinds(stock_ram(), mode) != kinds(image, mode)
        }
        self.assertEqual(changed, {0xD2})

    def test_isolated_stub(self) -> None:
        """The longer stub has the audited words, still over zeros and before the aRAW records."""
        plan = patch.build_raw_dma_pitch_plan(include_mode_d6=False)
        (blob,) = plan.blobs
        self.assertEqual(blob.data, struct.pack("<8I", *ISOLATED_STUB_WORDS))
        self.assertEqual(disassemble(blob.data, STUB_ADDRESS), list(ISOLATED_STUB_LISTING))
        self.assertEqual(blob.address + len(blob.data), ISOLATED_STUB_END)
        self.assertEqual(blob.replaces_sha256, sha256_hex(bytes(32)))
        self.assertEqual(plan.words, patch.build_raw_dma_pitch_plan().words)
        self.assertEqual(patch.pool_mode_stub_errors(plan, include_mode_d6=False), ())
        self.assertEqual(len(patch.pool_mode_stub_errors(plan)), 1)

    @staticmethod
    def pool_mode(ram_image: bytes, size_class: int, rate: int) -> tuple[int, list[int]]:
        """Run the hooked call and return the mode and all registers but W1 and the link."""
        machine = SignedFlagMachine(ram_image)
        machine.zero_flag, machine.carry_flag = True, True
        machine.run(0x02DA76F8, {0: 0xE4, 19: rate, 22: size_class}, stop=0x02DA76FC)
        if not (machine.zero_flag and machine.carry_flag) or machine.memory:
            raise AssertionError("the stub changed a flag or memory")
        others = [value for index, value in enumerate(machine.registers) if index not in (1, 30)]
        return machine.registers[1], others

    def test_pool_origin_of_4k_hq_is_stock(self) -> None:
        """Only 23.98p outside size class 9 gets the mode of the full-area origin."""
        image = patched_ram(include_mode_d6=False)
        for size_class, rate in itertools.product(range(12), range(16)):
            with self.subTest(size_class=size_class, rate=rate):
                mode, others = self.pool_mode(image, size_class, rate)
                full_area = rate == 1 and size_class != SIZE_CLASS_4K_HQ
                self.assertEqual(mode, 0xD2 if full_area else 0xCF)
                self.assertEqual(others, self.pool_mode(stock_ram(), size_class, rate)[1])
        self.assertEqual(self.pool_mode(patched_ram(), SIZE_CLASS_4K_HQ, 1)[0], 0xD2)

    def test_verifies_with_zero_dram_violations(self) -> None:
        """The isolated plan passes the same 13 DRAM checks as the hardware-tested one."""
        plan = patch.build_phase3_opengate_plan(include_mode_d6=False)
        self.assertEqual((len(plan.words), len(plan.blobs)), (106, 4))
        image = patched_ram(include_mode_d6=False)
        dram = phase2.verify_patched_dram_tables(image, VERIFIER.image)
        self.assertEqual((dram.violations, len(dram.checks)), ((), 13))

    def test_live_words_show_the_isolation(self) -> None:
        """The probes of mode 0xD6 expect stock values and all others stay the same."""
        probes = patch.expected_phase3_live_words(patched_ram(include_mode_d6=False))
        expected = {
            address: MODE_D6_WORDS.get(address, value)
            for address, value in variant_live_words(False, True).items()
        }
        self.assertEqual({address: value for _, address, value in probes}, expected)


class OpengatePlanTests(unittest.TestCase):
    """The merged plan fits the stock image together with Phase 2 and keeps the DRAM proof."""

    def test_contains_every_part_in_order(self) -> None:
        """109 words and 4 blobs, or 111 words with the fallback."""
        for sync, disable_sleep in VARIANTS:
            with self.subTest(sync_group_4=sync, disable_sleep=disable_sleep):
                parts = [
                    phase2.build_phase2_smoke_test_plan(),
                    patch.build_row99_sensor_timing_plan(disable_sleep),
                    patch.build_raw_dma_pitch_plan(),
                    patch.build_fullarea_isp_plan(),
                ]
                if sync:
                    parts.append(patch.build_sync_group4_fallback_plan())
                plan = patch.build_phase3_opengate_plan(sync, disable_sleep)
                self.assertEqual(plan.words, tuple(edit for part in parts for edit in part.words))
                self.assertEqual(plan.blobs, tuple(blob for part in parts for blob in part.blobs))
                self.assertEqual((len(plan.words), len(plan.blobs)), (111 if sync else 109, 4))
                self.assertEqual(plan, patch.build_phase3_opengate_plan(sync, disable_sleep))
        default = patch.build_phase3_opengate_plan()
        self.assertEqual(default, patch.build_phase3_opengate_plan(False, True))

    def test_no_two_edits_share_a_byte(self) -> None:
        """Counting every edited byte once gives the sum of all edit sizes."""
        for sync, disable_sleep in VARIANTS:
            with self.subTest(sync_group_4=sync, disable_sleep=disable_sleep):
                plan = patch.build_phase3_opengate_plan(sync, disable_sleep)
                spans = [range(edit.address, edit.address + 4) for edit in plan.words]
                spans += [
                    range(blob.address, blob.address + len(blob.data)) for blob in plan.blobs
                ]
                edited = {address for span in spans for address in span}
                self.assertEqual(len(edited), sum(len(span) for span in spans))

    def test_stub_fits_between_the_phase_2_blobs(self) -> None:
        """The stub starts after the Option B hook and ends before the aRAW records."""
        blobs = sorted(patch.build_phase3_opengate_plan().blobs, key=lambda blob: blob.address)
        spans = [(blob.address, blob.address + len(blob.data)) for blob in blobs]
        self.assertEqual(
            spans,
            [
                (0x00C90000, 0x00C90058),
                (0x00C90080, 0x00C900D0),
                (0x00C900D8, 0x00C900F0),
                (0x00C90100, 0x00C90220),
            ],
        )

    def test_every_phase_3_code_word(self) -> None:
        """All seven code words match the reports as numbers and as instructions."""
        plan = patch.build_phase3_opengate_plan()
        phase2_count = len(phase2.build_phase2_smoke_test_plan().words)
        self.assertEqual(
            triples(plan.words[phase2_count:], True), {row[:3] for row in CODE_WORDS}
        )
        report = phase2.verify_plan_against_ram_image(plan, stock_ram())
        listing = "\n".join(report.disassemblies)
        for address, old, new, before, after in CODE_WORDS:
            with self.subTest(address=hex(address)):
                self.assertEqual(words_at(stock_ram(), address, 1), (old,))
                self.assertEqual(word_text(old, address), before)
                self.assertEqual(word_text(new, address), after)
                self.assertIn(f"{address:#010x}: {before} -> {after} [", listing)

    def test_verifies_with_zero_dram_violations(self) -> None:
        """Old bytes match, new code decodes and all 13 DRAM checks pass in every variant."""
        for sync, disable_sleep in VARIANTS:
            with self.subTest(sync_group_4=sync, disable_sleep=disable_sleep):
                plan = patch.build_phase3_opengate_plan(sync, disable_sleep)
                report = phase2.verify_plan_against_ram_image(plan, stock_ram())
                self.assertEqual(report.errors, ())
                self.assertEqual(
                    len(report.disassemblies), sum(edit.is_code for edit in plan.words)
                )
                image = patched_ram(sync, disable_sleep)
                dram = phase2.verify_patched_dram_tables(image, VERIFIER.image)
                self.assertEqual(dram.violations, ())
                self.assertEqual(len(dram.checks), 13)

    def test_changes_nothing_else(self) -> None:
        """Undoing the named edits gives back the stock image."""
        plan = patch.build_phase3_opengate_plan(True)
        image = bytearray(patched_ram(True))
        for edit in plan.words:
            struct.pack_into("<I", image, edit.address, edit.old)
        for blob in plan.blobs:
            image[blob.address : blob.address + len(blob.data)] = bytes(len(blob.data))
        self.assertTrue(image == stock_ram())

    def test_applies_only_once(self) -> None:
        """A patched image matches neither the old words nor the old blob bytes."""
        plan = patch.build_phase3_opengate_plan()
        report = phase2.verify_plan_against_ram_image(plan, patched_ram())
        self.assertEqual(len(report.errors), len(plan.words) + len(plan.blobs))

    def test_expected_live_words(self) -> None:
        """28 probe words include both readout fields by name, and the fallback adds two."""
        for sync, disable_sleep in VARIANTS:
            with self.subTest(sync_group_4=sync, disable_sleep=disable_sleep):
                words = variant_live_words(sync, disable_sleep)
                probes = patch.expected_phase3_live_words(patched_ram(sync, disable_sleep), sync)
                self.assertEqual({address: value for _, address, value in probes}, words)
                self.assertEqual(len({name for name, _, _ in probes}), len(words))
                self.assertEqual(len(probes), 30 if sync else 28)
                for name, address in READOUT_PROBES:
                    self.assertIn((name, address, READOUT_VALUES[disable_sleep]), probes)


def run_build(*arguments: str | Path) -> tuple[int, str]:
    """Run the build command and return its exit code and everything it printed."""
    output = io.StringIO()
    with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
        code = patch.main(["build", *(str(item) for item in arguments)])
    return code, output.getvalue()


class BuildRefusalTests(unittest.TestCase):
    """A build that cannot be verified fails and leaves no unverified card."""

    def setUp(self) -> None:
        """Create an output directory and a stock image rebuilt from the segments."""
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.out_dir = Path(scratch.name) / "out"
        self.card_dir = self.out_dir / "sd_card"
        self.manifest = self.out_dir / "phase3_build_manifest.json"
        self.stock = Path(scratch.name) / "stock.bin"
        self.stock.write_bytes(stock_ram())

    def build(self, *arguments: str | Path) -> str:
        """Run a build that must fail and return its message."""
        code, output = run_build(
            "--out-dir", self.out_dir, "--stock-ffboot", self.stock, *arguments
        )
        self.assertEqual(code, 1, output)
        self.assertIn("BUILD FAILED", output)
        return output

    def add_earlier_build(self) -> None:
        """Create a card and a manifest as an earlier build would have left them."""
        self.card_dir.mkdir(parents=True)
        (self.card_dir / "ffboot.bin").write_bytes(b"earlier")
        self.manifest.write_bytes(b"{}")

    def build_with_plan(self, plan: RamPatchPlan) -> str:
        """Run a build that must reject a replaced plan before it writes anything."""
        with mock.patch.object(patch, "build_phase3_opengate_plan", return_value=plan):
            output = self.build()
        self.assertFalse(self.out_dir.exists())
        return output

    def test_changed_stock_image(self) -> None:
        """A different old word and a used stub area stop the build before any write."""
        with self.stock.open("r+b") as stream:
            for address in (0x02FFF9DC, STUB_ADDRESS):
                stream.seek(address)
                stream.write(b"\x01\x02\x03\x04")
        output = self.build()
        self.assertIn("word 0x2fff9dc holds 0x04030201", output)
        self.assertIn("blob 0xc900d8 replaces", output)
        self.assertFalse(self.out_dir.exists())

    def test_changed_stub(self) -> None:
        """A stub that decodes but differs from the audited listing is refused."""
        plan = patch.build_phase3_opengate_plan()
        blobs = tuple(
            replace(blob, data=struct.pack("<6I", *STUB_WORDS[::-1]))
            if blob.address == STUB_ADDRESS
            else blob
            for blob in plan.blobs
        )
        self.assertIn("stub 0xc900d8 decodes as", self.build_with_plan(replace(plan, blobs=blobs)))

    def test_dram_violation(self) -> None:
        """Phase 3 without the enlarged Phase 2 buffers fails the DRAM proof."""
        plan = patch.build_raw_dma_pitch_plan()
        self.assertIn(InvariantCode.CAPACITY_AENCYC.value, self.build_with_plan(plan))

    def test_firmware_directory(self) -> None:
        """The read-only firmware directory is refused as output."""
        self.out_dir = REPO_ROOT / "firmware" / "blocked_out"
        self.assertIn("Refusing to write", self.build())
        self.assertFalse(self.out_dir.exists())

    def test_failing_tool(self) -> None:
        """A tool error is reported, and the earlier card and manifest are gone."""
        self.add_earlier_build()
        self.assertIn("fujimod-sd-card failed", self.build("--sd-card-exe", sys.executable))
        self.assertFalse(self.card_dir.exists())
        self.assertFalse(self.manifest.exists())

    def test_different_packaged_image(self) -> None:
        """A card whose ffboot.bin differs in one byte is deleted."""
        def write_card(_: phase2.CardBuildInputs, __: Path, card_dir: Path) -> None:
            """Write the patched image with its last byte changed."""
            image = bytearray(patched_ram())
            image[-1] ^= 1
            card_dir.mkdir()
            (card_dir / "ffboot.bin").write_bytes(image)

        with mock.patch.object(patch, "_run_sd_card_tool", side_effect=write_card):
            self.assertIn("ffboot.bin has SHA-256", self.build())
        self.assertFalse(self.card_dir.exists())
        self.assertFalse(self.manifest.exists())


@unittest.skipUnless(
    SD_CARD_TOOL.is_file() and STOCK_FFBOOT.is_file(), "the sd-card tool or stock card is missing"
)
class CardBuildTests(unittest.TestCase):
    """The build command packages exactly the image that was verified, in every variant."""

    def test_build_parity_and_manifest(self) -> None:
        """Each variant is built over the one before it and matches its own plan."""
        with tempfile.TemporaryDirectory() as scratch:
            for sync, disable_sleep in VARIANTS:
                with self.subTest(sync_group_4=sync, disable_sleep=disable_sleep):
                    self.check_build(Path(scratch) / "out", sync, disable_sleep)

    def test_isolated_build(self) -> None:
        """The --isolate-d6 card holds the isolated image and says so in its manifest."""
        with tempfile.TemporaryDirectory() as scratch:
            out_dir = Path(scratch) / "out"
            code, output = run_build("--out-dir", out_dir, "--isolate-d6")
            self.assertEqual(code, 0, output)
            plan = patch.build_phase3_opengate_plan(include_mode_d6=False)
            expected = phase2.apply_plan_to_ram_image(plan, STOCK_FFBOOT.read_bytes())
            self.assertTrue((out_dir / "sd_card" / "ffboot.bin").read_bytes() == expected)
            manifest: dict[str, Any] = json.loads(
                (out_dir / "phase3_build_manifest.json").read_text(encoding="ascii")
            )
        self.assertEqual((manifest["plan"], manifest["word_edits"]), (plan.name, 106))
        self.assertIs(manifest["include_mode_d6"], False)

    def test_keeping_sleep_gives_the_first_card(self) -> None:
        """Without the fix the plan still gives the ffboot.bin of the first Phase 3 card."""
        plan = patch.build_phase3_opengate_plan(disable_sleep=False)
        image = phase2.apply_plan_to_ram_image(plan, STOCK_FFBOOT.read_bytes())
        self.assertEqual(sha256_hex(image), FIRST_CARD_SHA256)

    def test_default_gives_the_full_speed_card(self) -> None:
        """The default plan still gives the ffboot.bin that recorded at the full frame rate."""
        plan = patch.build_phase3_opengate_plan()
        image = phase2.apply_plan_to_ram_image(plan, STOCK_FFBOOT.read_bytes())
        self.assertEqual(sha256_hex(image), FULL_SPEED_CARD_SHA256)

    def check_build(self, out_dir: Path, sync: bool, disable_sleep: bool) -> None:
        """Build one variant and compare the card and the manifest with the plan."""
        flags = ["--sync-group-4"] * sync + ["--keep-sleep"] * (not disable_sleep)
        code, output = run_build("--out-dir", out_dir, *flags)
        self.assertEqual(code, 0, output)
        plan = patch.build_phase3_opengate_plan(sync, disable_sleep)
        expected = phase2.apply_plan_to_ram_image(plan, STOCK_FFBOOT.read_bytes())
        built = (out_dir / "sd_card" / "ffboot.bin").read_bytes()
        self.assertTrue(built == expected)
        loader = sha256_hex((out_dir / "sd_card" / "marble_init.bin").read_bytes())
        manifest: dict[str, Any] = json.loads(
            (out_dir / "phase3_build_manifest.json").read_text(encoding="ascii")
        )
        self.assertEqual(
            manifest["card_sha256"],
            {"marble_init.bin": loader, "ffboot.bin": sha256_hex(expected)},
        )
        self.assertEqual((manifest["plan"], manifest["sync_group_4"]), (plan.name, sync))
        self.assertIs(manifest["disable_sleep"], disable_sleep)
        self.assertIs(manifest["include_mode_d6"], True)
        self.assertEqual(
            (manifest["word_edits"], manifest["blob_edits"]), (len(plan.words), 4)
        )
        dram = manifest["dram_verification"]
        self.assertEqual(
            (dram["passed"], dram["check_count"], dram["violation_count"]), (True, 13, 0)
        )
        words = {
            int(item["address"], 16): int(item["value"], 16)
            for item in manifest["expected_live_words"]
        }
        self.assertEqual(words, variant_live_words(sync, disable_sleep))


if __name__ == "__main__":
    unittest.main()
