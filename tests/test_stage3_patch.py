"""Tests for the Stage 3 composition: codecs, bitrates, frame rates and 4K 3:2.

A StageCase holds what is expected of one preset. The tests are written against Stage 3.1, and
each class that depends on the preset has a subclass that repeats all of its tests for Stage 3.2.
What Stage 3.3 shares with them is repeated in the same way, and the classes that start with
TwoSize or are named after Segment 1, icons or playback test what is new in it.

The tables are compared with their reports, with the stock image and with the Stage 2 image.
The new stubs run in the project's small AArch64 emulator. Tests that build a card are skipped
when fujimod-sd-card or the stock card is missing, and the module when the firmware is.
"""

from __future__ import annotations

import contextlib
import functools
import io
import itertools
import json
import re
import struct
import tempfile
import unittest
import zlib
from dataclasses import dataclass, replace
from fractions import Fraction
from pathlib import Path
from typing import Any
from unittest import mock

from capstone import CsInsn
from capstone.arm64 import (
    ARM64_CC_EQ,
    ARM64_CC_HI,
    ARM64_CC_HS,
    ARM64_CC_LO,
    ARM64_CC_LS,
    ARM64_CC_NE,
    ARM64_OP_MEM,
)

from opengate import gvff_icons as icons
from opengate import phase2_patch as phase2
from opengate import stage2_lifecycle_patch as stage2
from opengate import stage3_patch as stage3
from opengate.memory_verifier import MiniAArch64
from opengate.phase2_patch import RamPatchPlan, encode_aarch64_b
from opengate.stage2_lifecycle_patch import PartitionState, Subsystem, SubsystemPlan
from opengate.stage3_patch import Stage3Preset
from opengate.timing_spec import (
    LINK_BUDGET_GBPS,
    MODE_GEOMETRY,
    MODE_MAP,
    RATE_2997,
    TIMING_CLOCK_HZ,
    link_load_gbps,
    read_register_block,
    read_row_record,
    read_timing_row,
    solve_frame,
)
from tests.test_phase2_patch import (
    REPO_ROOT,
    SD_CARD_TOOL,
    STOCK_FFBOOT,
    VERIFIER,
    disassemble,
    sha256_hex,
    stock_ram,
)
from tests.test_stage2_lifecycle_patch import (
    EVERYTHING,
    MODE_D2_STOCK,
    MODE_D6_ADDRESSES,
    RETURN,
    SCREEN_ITEMS,
    SECTION5_MAPPER,
    SIZE_ID_BLOB,
    SIZE_ID_BYTES,
    SIZE_ID_LOOKUP,
    SIZE_ID_TABLE,
    SIZE_ID_WORD,
    STOCK_SIZE_IDS,
    StubMachine,
    stock_word,
    word_at,
)
from tests.test_stage2_lifecycle_patch import full_image as stage2_image

CORE, MENU, LIVEVIEW, PLAYBACK = Subsystem
CODEC_REPORT = REPO_ROOT / "analysis/s3_codecs_bitrates.md"
FRAME_RATE_REPORT = REPO_ROOT / "analysis/s3_fps_row49.md"
MERGED_SPEC = REPO_ROOT / "analysis/s3_3_merged_spec.md"
STAGE2_SHA256 = "d4f15df86c2f558bd25b772087ec03bb22c2583b2d6c6fd5cbf62dfc248eea7b"
STAGE3A_SHA256 = "1fa4665876bb17e676e2b1bb4f96c30e2b7ef4ba19f16e2ac9d0457822504708"
STUBS_BASE, STUBS_SIZE = 0x00C94000, 464
BACK_TO_STOCK = (
    0x0113C9C4, 0x016007F0, 0x016007F4, 0x016007FC, 0x016004F4, 0x016004F8, 0x01600500
)
PARTITION_ROWS = (
    ("debug_gate", 0x00C90000, 0x00C9007F),
    ("legacy_phase2_hook", 0x00C90080, 0x00C900D7),
    ("pool_mode_stub", 0x00C900D8, 0x00C900FF),
    ("variant9_araw", 0x00C90100, 0x00C902FF),
    ("menu_reloc", 0x00C90300, 0x00C91FFF),
    ("liveview_stubs", 0x00C92000, 0x00C92FFF),
    ("playback_stubs", 0x00C93000, 0x00C93FFF),
    ("multi_rate_stubs", 0x00C94000, 0x00C95FFF),
    ("unassigned", 0x00C96000, 0x00CCFFFF),
)
HOOK_ROWS = (
    (0x014E9838, 0x00C94068),
    (0x02CFA984, 0x00C94120),
    (0x02CFAA68, 0x00C94120),
    (0x02F8A9A0, 0x00C94154),
)
DISPLACED_CALLS = ((0x02CFA984, 0x00C94124), (0x02CFAA68, 0x00C94124), (0x02F8A9A0, 0x00C94158))
MODE_COUNT = 4
FIRST_MODE = 0xCF
SENSOR_KINDS = 0x032F7EFB
ROW92, ROW99 = (0x036DAB38, 0x036DB7B8, 0x036DCB68), (0x036DAC18, 0x036DB898, 0x036DCCD4)
ROW49, ROW94 = (0x036DA5D8, 0x036DB258, 0x036DC2AC), (0x036DAB78, 0x036DB7F8, 0x036DCBD0)
ROW_PARAMETERS = ((0x036D9CA0, 0x036D9CBC), (0x036D9E30, 0x036D9E4C))
ROW94_PARAMETERS = ((0x036D9CA8, 0x036D9BF4), (0x036D9E38, 0x036D9D84))
RECORD_SIZE = 52
MOVIE_RECORD_FIELDS = (0x1C, 0x30)
FULL_AREA_LINES = 5250
WAKE_LEAD_US, SLEEP_MARGIN_US = 1500, 20
RATE_WORDS_OF_2997 = (0x016004FC, 0x01600504)
STUB_WORDS_OF_2997 = (0x00C94040, 0x00C9408C, 0x00C941A0)
ROW94_RANGES = (
    (0x036DAB78, 32), (0x036DB7F8, 32), (0x036DCBD0, 52), (0x036D9CA8, 4), (0x036D9E38, 4)
)
KEEP = 0x7FFFFFFE
FRAME_RATE_RULE = 0x016004F0
CODEC_RULE = 0x016007F0
SECTION5_ENTRY, SECTION5_MAPPED = 0x0292FFA4, 0x0293009C
WRITE_ACCESS = 2
RAW_POOL_TEST, STANDBY_MODE_TEST = 0x02D40020, 0x02FBFB64
LIVE_SETTINGS = 0x038A8718
SETTINGS, RECORDER = 0x1000_0000_0000, 0x2000_0000_0000
MOVIE = {0x000: 0x2D, 0x114: 10, 0x11C: 1, 0x650: 1, 0x654: 0x77, 0x674: 1, 0x680: 3, 0x6A4: 0}
THREE_BY_TWO, SIXTEEN_BY_NINE = 1, 2
ALL_RATES = (1, 2, 3, 4, 5, 6)
CRC_OFFSET = 0x207F8


@functools.cache
def full_image(preset: Stage3Preset) -> bytes:
    """Return the stock image with one preset of Stage 3 applied."""
    plan = stage3.compose_stage3_plan(stock_ram(), preset)
    return phase2.apply_plan_to_ram_image(plan, stock_ram())


@functools.cache
def full_view(preset: Stage3Preset) -> phase2.PatchedRamView:
    """Return the image of one preset in the form that the emulator reads."""
    return phase2.PatchedRamView(full_image(preset), VERIFIER.image)


@dataclass(frozen=True)
class StageCase:
    """What the tests expect of one preset.

    The rates are values of the frame-rate setting, which counts from 1 for 23.98p. The rate rule
    holds one entry for each of them. The mode rows belong to the modes 0xCF to 0xD2. Stage 3.3
    keeps what Stage 3.2 has for 6.2K 3:2, so its case only names what differs.
    """

    preset: Stage3Preset
    build_arguments: tuple[str, ...]
    manifest_name: str
    report_step: int
    published_count: int
    back_to_stock: tuple[int, ...]
    word_counts: tuple[int, int, int, int]
    blob_counts: tuple[int, int, int, int]
    added_blobs: frozenset[tuple[int, int, str]]
    image_sha256: str
    stubs_sha256: str
    rates: tuple[int, ...]
    mode_rows: tuple[int, int, int, int]
    rate_rule: tuple[int, ...]
    changed_rule_words: int

    @property
    def name(self) -> str:
        """Return the name of the stage."""
        return f"Stage {self.preset.value}"

    @property
    def profile(self) -> stage2.StageProfile:
        """Return the profile under test."""
        return stage3.stage3_profile(self.preset)

    @property
    def plans(self) -> dict[Subsystem, RamPatchPlan]:
        """Return the tables of the three subsystems outside the recording core."""
        return dict(self.profile.lifecycle_plans)

    @property
    def plan(self) -> RamPatchPlan:
        """Return the composed plan."""
        return stage3.compose_stage3_plan(stock_ram(), self.preset)

    @property
    def image(self) -> bytes:
        """Return the patched image."""
        return full_image(self.preset)

    @property
    def open_gate_modes(self) -> dict[int, int]:
        """Return the switched words with the values that they have in 6.2K 3:2."""
        return {row[0]: row[2] for row in self.profile.switched_fields}

    @property
    def stock_modes(self) -> dict[int, int]:
        """Return the switched words with their stock values."""
        return {row[0]: row[1] for row in self.profile.switched_fields}


THREE_RATE_STUBS_SHA256 = "2169e0e8dafd0865f6e452a361de01623c17812e27766bd28b80922d56c14a6d"
FOUR_RATE_STUBS_SHA256 = "ee7d4ee5450ce65bf3644bede5c5756f768ecc733e4954eaf2819fac2bcc0292"
THREE_RATES = StageCase(
    preset=Stage3Preset.STAGE_3_1,
    build_arguments=(),
    manifest_name="stage3_1_build_manifest.json",
    report_step=0,
    published_count=43,
    back_to_stock=BACK_TO_STOCK,
    word_counts=(102, 52, 5, 1),
    blob_counts=(3, 10, 1, 1),
    added_blobs=frozenset({(STUBS_BASE, STUBS_SIZE, THREE_RATE_STUBS_SHA256)}),
    image_sha256="2a5f6cadd676d2164376d244984e50230660da66d6ea3122c655f9630c7b3902",
    stubs_sha256=THREE_RATE_STUBS_SHA256,
    rates=(1, 2, 3),
    mode_rows=(99, 92, 99, 99),
    rate_rule=(KEEP, KEEP, KEEP, 2, 2, 2),
    changed_rule_words=8,
)
FOUR_RATES = StageCase(
    preset=Stage3Preset.STAGE_3_2,
    build_arguments=("--preset", "3.2"),
    manifest_name="stage3_2_build_manifest.json",
    report_step=1,
    published_count=64,
    back_to_stock=(*BACK_TO_STOCK, *RATE_WORDS_OF_2997),
    word_counts=(102, 71, 5, 1),
    blob_counts=(3, 10, 1, 1),
    added_blobs=frozenset({(STUBS_BASE, STUBS_SIZE, FOUR_RATE_STUBS_SHA256)}),
    image_sha256="992b85575261529f0e56b0143d2ef2f5b8268568508bef9a716d723164cd83e9",
    stubs_sha256=FOUR_RATE_STUBS_SHA256,
    rates=(1, 2, 3, 4),
    mode_rows=(94, 92, 99, 99),
    rate_rule=(KEEP, KEEP, KEEP, KEEP, 2, 3),
    changed_rule_words=6,
)
TWO_SIZE_BLOBS = (
    (0x00C96000, 1144, "7846175f68049666b484654b7638a5d1a9326d806923f9bd32ee4a732b2fc53f"),
    (0x00C96500, 308, "6ab7badeb417f9b4d81e4e0efbd7cf382a9060f49ac01ac5a44476b16215a445"),
    (0x00C96680, 96, "88a9b87bab15b79af93e10f3a54913fde9f01a55f80ae0a2b49d0b8645e50843"),
    (0x00C96700, 768, "8f4b47f61959a5620019f0434d0c475bbdd2ef09db9b309e2d68d852bfffdf35"),
    (0x00C96A00, 3360, "80ed4cd3062c68b02e4e91e2da87fbb0dabdc14a0c4840a7a6aefe9bbb3e6ef9"),
    (0x00C97800, 340, "d14d1aac9ab21cd369372685d356d81ef9144dc1a0ac69ecf4d3d334e63ac88a"),
    (0x00C97A00, 364, "98a901a232849bb31b887307100fca82a71f0c2828ad97a3abcd41e8774760f3"),
    (0x00C97B80, 248, "7b80a0201a688c04171c8f0558e32712f041eb38609277fd38684b186e83984b"),
    (0x00C98000, 2448, "48a150290c557e103c3693935850be2ca7865257202467876348c025b99645af"),
    (0x00C98A00, 1600, "a826cd1dd7342f4577c7840a3410d2a7bf7877d967196076a8acf644f0fff7b1"),
)
TWO_SIZES = replace(
    FOUR_RATES,
    preset=Stage3Preset.STAGE_3_3,
    build_arguments=("--preset", "3.3"),
    manifest_name="stage3_3_build_manifest.json",
    word_counts=(102, 109, 6, 1),
    blob_counts=(3, 19, 1, 2),
    added_blobs=FOUR_RATES.added_blobs | frozenset(TWO_SIZE_BLOBS),
    image_sha256="53b38f9c056752fead1e116149d0890ac11c7f49c23c8c623c3589fb0e07b550",
)
ALL_STAGES = (THREE_RATES, FOUR_RATES, TWO_SIZES)
STOCK_MODES = {row[0]: row[1] for row in stage3.SWITCHED_FIELDS}


class Stage3Machine(StubMachine):
    """Emulator of a Stage 3 image that also notes the address of every store."""

    def __init__(self, stage: StageCase, stub_results: dict[int, int] | None = None) -> None:
        """Replace each function in stub_results by its result and add the missing instructions."""
        super().__init__({})
        self.image = full_view(stage.preset)
        self.stored: set[int] = set()
        self._handlers["cset"] = self._set_on_condition
        self._handlers["csel"] = self._select_on_condition
        self._handlers["b.hs"] = self._branch_if_not_lower
        for mnemonic in ("lsl", "lsr", "ubfx", "uxth"):
            self._handlers[mnemonic] = self._extract
        for address, result in (stub_results or {}).items():
            self.stubs[address] = functools.partial(self._return_result, result)

    def store(self, address: int, value: int, size: int) -> None:
        """Write to the overlay memory and note the address."""
        self.stored.add(address)
        super().store(address, value, size)

    def _condition(self, instruction: CsInsn) -> bool:
        """Evaluate a condition on the zero and carry flags."""
        higher = self.carry_flag and not self.zero_flag
        results = {
            ARM64_CC_EQ: self.zero_flag,
            ARM64_CC_NE: not self.zero_flag,
            ARM64_CC_HS: self.carry_flag,
            ARM64_CC_LO: not self.carry_flag,
            ARM64_CC_HI: higher,
            ARM64_CC_LS: not higher,
        }
        if instruction.cc not in results:
            raise self._unsupported(instruction)
        return results[instruction.cc]

    def _set_on_condition(self, instruction: CsInsn) -> None:
        """Execute CSET."""
        self._assign(instruction, instruction.operands[0], int(self._condition(instruction)))

    def _select_on_condition(self, instruction: CsInsn) -> None:
        """Execute CSEL."""
        target, chosen, other = instruction.operands
        source = chosen if self._condition(instruction) else other
        self._assign(instruction, target, self._value(instruction, source))

    def _branch_if_not_lower(self, instruction: CsInsn) -> None:
        """Execute B.HS."""
        if self.carry_flag:
            self.next_pc = instruction.operands[0].imm

    def _extract(self, instruction: CsInsn) -> None:
        """Execute UBFX, UXTH and the shifts by a constant."""
        target, source, *numbers = instruction.operands
        value = self._value(instruction, source)
        constants = [item.imm for item in numbers]
        if instruction.mnemonic == "uxth":
            value &= 0xFFFF
        elif instruction.mnemonic == "lsl":
            value <<= constants[0]
        else:
            value >>= constants[0]
        if instruction.mnemonic == "ubfx":
            value &= (1 << constants[1]) - 1
        self._assign(instruction, target, value)

    def _transfer(self, instruction: CsInsn) -> None:
        """Execute single transfers with a register index, and all others as the base class."""
        value, *_, place = instruction.operands
        if place.type != ARM64_OP_MEM or not place.mem.index:
            super()._transfer(instruction)
            return
        numbers = [
            self._register(instruction, item)[0] for item in (place.mem.base, place.mem.index)
        ]
        address = sum(self.registers[number] for number in numbers if number is not None)
        width = self._register(instruction, value.reg)[1]
        size = 1 if instruction.mnemonic.endswith("b") else width
        if instruction.mnemonic.startswith("st"):
            self.store(address, self._value(instruction, value), size)
        else:
            self._assign(instruction, value, self.load(address, size))

    @staticmethod
    def _return_result(result: int, machine: MiniAArch64) -> None:
        """Return from a replaced function and lose the registers that a call may change."""
        machine.registers[0:19] = [result, *range(0x101, 0x113)]

    def put_settings(self, base: int, changes: dict[int, int]) -> None:
        """Store the settings of 6.2K 3:2 H.265 4:2:2 at 23.98p with some of them changed."""
        for offset, value in {**MOVIE, **changes}.items():
            self.store(base + offset, value, 4)


def convert(
    stage: StageCase,
    changes: dict[int, int],
    before: dict[int, int],
    tile_size: int | None = None,
) -> tuple[int, dict[int, int], set[int]]:
    """Run the hooked settings conversion.

    Return the recorder aspect, the switched words and every address that the code stored to
    outside the stack and the recorder copy.
    """
    machine = Stage3Machine(stage)
    machine.put_settings(SETTINGS, changes)
    for address, value in before.items():
        machine.store(address, value, 4)
    if tile_size is not None:
        machine.store(0x0331B280, tile_size, 4)
    machine.stored.clear()
    machine.run(0x014E9828, {19: SETTINGS, 20: RECORDER}, stop=0x014E9840)
    if machine.load(RECORDER + 0x5C, 4) != 0x77:
        raise AssertionError("the stub loses the field that the displaced load copies")
    if machine.registers[31] != MiniAArch64.STACK_TOP:
        raise AssertionError("the stub does not restore the stack pointer")
    stored = {address for address in machine.stored if address < 1 << 32}
    words = {address: machine.load(address, 4) for address in stage.stock_modes}
    return machine.load(RECORDER + 0x38, 4), words, stored


def published(path: Path) -> list[dict[str, Any]]:
    """Return the machine-readable tables of a report."""
    blocks = re.findall(r"```json\n(.*?)```", path.read_text("utf-8"), re.DOTALL)
    return [json.loads(block) for block in blocks]


@unittest.skipUnless(
    CODEC_REPORT.is_file() and FRAME_RATE_REPORT.is_file(), "the reports are missing"
)
class ReportTests(unittest.TestCase):
    """The change from Stage 2 to Stage 3 is exactly what the two reports publish."""

    stage = THREE_RATES

    def published_words(self) -> dict[int, tuple[int, int, int, bool]]:
        """Return stock, Stage 2 and new value and the kind of every published word."""
        (codecs,) = published(CODEC_REPORT)
        rates = published(FRAME_RATE_REPORT)[self.stage.report_step]
        words = {
            int(row["address"], 16): (
                int(row["stock"], 16), int(row["stage2"], 16), int(row["new"], 16), row["is_code"]
            )
            for row in codecs["words"]
        }
        for address, stock, previous, new, kind in rates["words"]:
            values = (int(stock, 16), int(previous, 16), int(new, 16), kind == "code")
            words[int(address, 16)] = values
        if len(words) != len(codecs["words"]) + len(rates["words"]):
            raise AssertionError("the two reports edit the same word")
        return words

    def test_words(self) -> None:
        """Every published word has its three values in the stock, Stage 2 and new image."""
        words = self.published_words()
        self.assertEqual(len(words), self.stage.published_count)
        for address, (stock, previous, new, _) in words.items():
            images = (stock_ram(), stage2_image(), self.stage.image)
            values = tuple(word_at(image, address) for image in images)
            self.assertEqual(values, (stock, previous, new), hex(address))

    def test_nothing_else_changes(self) -> None:
        """Without the published words and the blob, the image is that of Stage 2."""
        image = bytearray(self.stage.image)
        for address, (_, previous, _, _) in self.published_words().items():
            struct.pack_into("<I", image, address, previous)
        image[STUBS_BASE : STUBS_BASE + STUBS_SIZE] = bytes(STUBS_SIZE)
        self.assertTrue(bytes(image) == stage2_image())

    def test_kinds(self) -> None:
        """Words that the reports call code are checked as code, all others as data."""
        kinds = {address: row[3] for address, row in self.published_words().items()}
        words = self.stage.plan.words
        actual = {edit.address: edit.is_code for edit in words if edit.address in kinds}
        self.assertEqual(set(kinds) - set(actual), set(self.stage.back_to_stock))
        self.assertEqual(actual, {address: kinds[address] for address in actual})

    def test_blob(self) -> None:
        """The stub bytes and their digest are those of this step, not those of the other one."""
        steps = published(FRAME_RATE_REPORT)
        row = steps[self.stage.report_step]["blob"]
        self.assertEqual(int(row["address"], 16), stage3.MULTI_RATE_STUBS_BASE)
        self.assertEqual((row["bytes"], row["sha256"]), (STUBS_SIZE, self.stage.stubs_sha256))
        stubs = self.stage.image[STUBS_BASE : STUBS_BASE + STUBS_SIZE]
        self.assertEqual(bytes.fromhex(row["hex"]), stubs)
        self.assertNotEqual(steps[1 - self.stage.report_step]["blob"]["sha256"], sha256_hex(stubs))


class FourRateReportTests(ReportTests):
    """Stage 3.2 is step 2 of the frame-rate report on top of the codec report."""

    stage = FOUR_RATES


class CompositionTests(unittest.TestCase):
    """The four tables join into one plan without a collision."""

    stage = THREE_RATES

    def test_counts(self) -> None:
        """The stages have 160, 179 and 218 words, and 15, 15 and 25 blobs."""
        plan = self.stage.plan
        totals = {
            Stage3Preset.STAGE_3_1: (160, 15),
            Stage3Preset.STAGE_3_2: (179, 15),
            Stage3Preset.STAGE_3_3: (218, 25),
        }
        self.assertEqual((len(plan.words), len(plan.blobs)), totals[self.stage.preset])
        self.assertEqual(
            plan.name, f"{self.stage.name}: core_recording + menu + liveview + playback"
        )
        parts = stage2.select_subsystem_plans(EVERYTHING, self.stage.plans)
        counts = {part.subsystem: len(part.plan.words) for part in parts}
        self.assertEqual(counts, dict(zip(Subsystem, self.stage.word_counts, strict=True)))
        blob_counts = {part.subsystem: len(part.plan.blobs) for part in parts}
        self.assertEqual(blob_counts, dict(zip(Subsystem, self.stage.blob_counts, strict=True)))

    def test_no_shared_byte(self) -> None:
        """No two of the 175, 194 or 243 edits touch the same byte."""
        plan = self.stage.plan
        spans = [range(edit.address, edit.address + 4) for edit in plan.words]
        spans += [range(blob.address, blob.address + len(blob.data)) for blob in plan.blobs]
        covered = {address for span in spans for address in span}
        self.assertEqual(len(covered), sum(len(span) for span in spans))
        self.assertTrue(covered.isdisjoint((*self.stage.stock_modes, *MODE_D6_ADDRESSES)))

    def test_blob_digests(self) -> None:
        """All Stage 2 blobs are kept byte for byte, and each added one has its own digest."""
        old = stage2.compose_stage2_plan(EVERYTHING, stock_ram())
        new = self.stage.plan
        added = set(new.blobs) - set(old.blobs)
        self.assertLess(set(old.blobs), set(new.blobs))
        rows = {(blob.address, len(blob.data), sha256_hex(blob.data)) for blob in added}
        self.assertEqual(rows, self.stage.added_blobs)
        for blob in new.blobs:
            self.assertEqual(blob.replaces_sha256, sha256_hex(bytes(len(blob.data))))

    @unittest.skipUnless(STOCK_FFBOOT.is_file(), "the stock card is missing")
    def test_stock_card(self) -> None:
        """Every old word is in the packaged stock ffboot.bin, and each stage has its digest.

        The Stage 3A digest was published by the codec report, and that of Stage 2 is the card
        that was tested on the camera.
        """
        stock = STOCK_FFBOOT.read_bytes()
        plan = stage3.compose_stage3_plan(stock, self.stage.preset)
        for edit in plan.words:
            self.assertEqual(word_at(stock, edit.address), edit.old, hex(edit.address))
        codec_tables = {**stage2.LIFECYCLE_PLANS, MENU: stage3.build_codec_menu_plan()}
        codecs = stage2.compose_stage2_plan(EVERYTHING, stock, codec_tables)
        self.assertEqual((len(codecs.words), len(codecs.blobs)), (135, 14))
        for expected, stage in (
            (STAGE2_SHA256, stage2.compose_stage2_plan(EVERYTHING, stock)),
            (STAGE3A_SHA256, codecs),
            (self.stage.image_sha256, plan),
        ):
            image = phase2.apply_plan_to_ram_image(stage, stock)
            self.assertEqual(sha256_hex(image), expected, stage.name)

    def test_dram(self) -> None:
        """The movie buffers of the emitted image pass all 13 checks."""
        report = phase2.verify_patched_dram_tables(self.stage.image, VERIFIER.image)
        self.assertEqual((report.passed, len(report.checks), report.violations), (True, 13, ()))

    def test_overrides(self) -> None:
        """An override replaces a word, removes it at its stock value or adds a new one."""
        table = stage2.edit_table("old", data=((0, 1, 2, "a"), (4, 1, 2, "b"), (8, 1, 2, "c")))
        rows = ((0, 1, 1, "stock"), (4, 1, 3, "other"), (12, 1, 2, "new"))
        result = stage3.override_table(table, "new", data=rows)
        words = [(edit.address, edit.old, edit.new) for edit in result.words]
        self.assertEqual((result.name, words), ("new", [(4, 1, 3), (8, 1, 2), (12, 1, 2)]))
        with self.assertRaisesRegex(ValueError, "new expects 0x00000005 at 0x4, but old expects"):
            stage3.override_table(table, "new", data=((4, 5, 3, "other firmware"),))


class FourRateCompositionTests(CompositionTests):
    """The four tables of Stage 3.2 join in the same way."""

    stage = FOUR_RATES


class TwoSizeCompositionTests(CompositionTests):
    """The four tables of Stage 3.3 join in the same way."""

    stage = TWO_SIZES


class PresetTests(unittest.TestCase):
    """The presets differ in what 29.97p needs, and Stage 3.1 stays the default."""

    def test_profiles(self) -> None:
        """Each preset has a profile with its own name and manifest."""
        without_logger = [item for item in Stage3Preset if item is not Stage3Preset.STAGE_3_4]
        self.assertEqual([stage.preset for stage in ALL_STAGES], without_logger)
        for stage in ALL_STAGES:
            names = (stage.profile.name, stage.profile.manifest_name)
            self.assertEqual(names, (stage.name, stage.manifest_name))

    def test_default(self) -> None:
        """Without a preset the plan is that of the card that was tested on the camera."""
        self.assertEqual(stage3.compose_stage3_plan(stock_ram()), THREE_RATES.plan)
        self.assertNotEqual(THREE_RATES.plan, FOUR_RATES.plan)

    def test_only_the_menu_table_differs(self) -> None:
        """The live view, the playback and the partitions are the same objects."""
        for subsystem in (LIVEVIEW, PLAYBACK):
            self.assertIs(THREE_RATES.plans[subsystem], FOUR_RATES.plans[subsystem])
        self.assertIs(THREE_RATES.profile.partitions, FOUR_RATES.profile.partitions)

    def test_difference(self) -> None:
        """The images differ in 26 words: two rules, three stub words and 21 words of row 94."""
        three, four = THREE_RATES.image, bytearray(FOUR_RATES.image)
        row94 = (
            address for start, size in ROW94_RANGES for address in range(start, start + size, 4)
        )
        candidates = (*RATE_WORDS_OF_2997, *STUB_WORDS_OF_2997, *row94)
        changed = [item for item in candidates if word_at(three, item) != word_at(four, item)]
        self.assertEqual(len(changed), 26)
        self.assertLess({*RATE_WORDS_OF_2997, *STUB_WORDS_OF_2997}, set(changed))
        for address in changed:
            struct.pack_into("<I", four, address, word_at(three, address))
        self.assertTrue(bytes(four) == three)

    def test_switched_words(self) -> None:
        """Only the timing row of mode 0xCF, 29.97p, depends on the preset."""
        three, four = THREE_RATES.open_gate_modes, FOUR_RATES.open_gate_modes
        self.assertEqual(set(three), set(four))
        changed = {address: four[address] for address in four if four[address] != three[address]}
        self.assertEqual(changed, {MODE_MAP + 8 * FIRST_MODE: 0x5E})
        stock = {row[0]: row[1] for row in stage3.STAGE3_2_SWITCHED_FIELDS}
        self.assertEqual(stock, STOCK_MODES)

    def test_other_base_stubs(self) -> None:
        """The three words are only changed in the audited stubs of Stage 3.1."""
        with (
            mock.patch.object(stage3, "MULTI_RATE_STUBS", bytes(STUBS_SIZE)),
            self.assertRaisesRegex(ValueError, "lack 0x710009ff at 0xc94040"),
        ):
            stage3.four_rate_stubs()


class PartitionTests(unittest.TestCase):
    """The new stubs have a named partition, and the others stay as in Stage 2."""

    stage = THREE_RATES

    def test_named_ranges(self) -> None:
        """Names and inclusive ends are fixed, without a gap or an overlap."""
        partitions = self.stage.profile.partitions
        rows = tuple((item.label, item.start, item.end - 1) for item in partitions)
        self.assertEqual(rows, PARTITION_ROWS)
        self.assertEqual(partitions[:7], stage2.RESIDENT_PARTITIONS[:7])
        for lower, upper in itertools.pairwise(partitions):
            self.assertEqual(lower.end, upper.start)

    def test_zero_in_stock(self) -> None:
        """No partition covers stock code or data, and the free rest stays zero."""
        self.assertEqual(stage2.window_errors(EVERYTHING, stock_ram(), self.stage.profile), [])
        self.assertEqual(stock_ram().count(0, 0x00C90000, 0x00CD0000), 0x40000)
        image = self.stage.image
        self.assertEqual(image.count(0, 0x00C96000, 0x00CD0000), 0x3A000)
        self.assertEqual(image.count(0, STUBS_BASE + STUBS_SIZE, 0x00C96000), 0x1E30)

    def test_every_blob_has_one_home(self) -> None:
        """Each blob lies inside a single active partition of its subsystem."""
        for part in stage2.select_subsystem_plans(EVERYTHING, self.stage.plans):
            self.assertEqual(stage2.partition_errors(part, EVERYTHING, self.stage.profile), [])

    def test_stage_2_has_no_room_for_the_stubs(self) -> None:
        """The Stage 2 partitions refuse the Stage 3 menu, so the stages cannot be mixed."""
        with self.assertRaisesRegex(ValueError, "0xc94000.*unassigned"):
            stage2.compose_stage2_plan(EVERYTHING, stock_ram(), self.stage.plans)


class FourRatePartitionTests(PartitionTests):
    """The stubs of Stage 3.2 use the same partition."""

    stage = FOUR_RATES


class RejectionTests(unittest.TestCase):
    """Changed tables are refused with the address that is wrong."""

    stage = THREE_RATES
    places = (
        (0x00C95000, "multi_rate_stubs (active)"), (0x00C96000, "unassigned (unassigned)")
    )

    def rejected(self, profile: stage2.StageProfile) -> str:
        """Compose a changed profile, require a refusal and return its message."""
        with self.assertRaises(ValueError) as caught:
            stage2.compose_stage_plan(profile, EVERYTHING, stock_ram())
        return str(caught.exception)

    def with_table(self, subsystem: Subsystem, plan: RamPatchPlan) -> stage2.StageProfile:
        """Return the profile with one table replaced."""
        return replace(self.stage.profile, lifecycle_plans={**self.stage.plans, subsystem: plan})

    def test_missing_write_access(self) -> None:
        """Without the mapping word the stub would hang the camera, so the plan is refused."""
        menu = self.stage.plans[MENU]
        words = tuple(edit for edit in menu.words if edit.address != 0x0292FFDC)
        self.assertEqual(len(words), len(menu.words) - 1)
        message = self.rejected(self.with_table(MENU, replace(menu, words=words)))
        self.assertIn("word 0x292ffdc is not edited", message)

    def test_switched_word_outside_the_writable_range(self) -> None:
        """A switched word in read-only or unknown memory is refused, up to the exact ends."""
        parts = stage2.select_subsystem_plans(EVERYTHING, self.stage.plans)
        for address, fits in (
            (0x030D6FFC, False), (0x030D7000, True), (0x037A4FFC, True), (0x037A5000, False)
        ):
            row = (address, 0, 1, "switched word")
            profile = replace(self.stage.profile, switched_fields=(row,))
            errors = stage2.switched_word_errors(parts, EVERYTHING, profile)
            self.assertEqual(not errors, fits, hex(address))

    def test_static_mode_words(self) -> None:
        """No table may set a word that the stub switches, nor one of mode 0xD6."""
        for address in (*self.stage.stock_modes, *MODE_D6_ADDRESSES):
            row = (address, stock_word(address), 1, "static mode word")
            parts = (SubsystemPlan(PLAYBACK, stage2.edit_table("playback", data=(row,))),)
            (error,) = stage2.static_mode_errors(parts, EVERYTHING, self.stage.profile)
            self.assertIn(f"playback edits word {address:#x}, which must stay stock", error)

    def test_blob_in_the_new_partition(self) -> None:
        """Another subsystem may not use the partition, and nobody the space behind it."""
        for address, touched in self.places:
            blob = stage2.zero_fill_blob(address, b"\x11" * 4, "test blob")
            table = stage2.edit_table("playback", blobs=(blob,))
            message = self.rejected(self.with_table(PLAYBACK, table))
            self.assertIn(f"it touches {touched}", message)


class FourRateRejectionTests(RejectionTests):
    """The same changes to the tables of Stage 3.2 are refused."""

    stage = FOUR_RATES


class MemoryAccessTests(unittest.TestCase):
    """Everything that the settings stub writes is writable once Section 5 has started."""

    stage = THREE_RATES

    @staticmethod
    def section5_mappings(image: bytes) -> list[tuple[int, int, int]]:
        """Run the start-up mapping code of Section 5 and return every range and its attributes."""
        calls: list[tuple[int, int, int]] = []

        def record(machine: MiniAArch64) -> None:
            """Note the arguments of the mapping function."""
            start, end, attributes = machine.registers[:3]
            calls.append((start, end, attributes))

        view = phase2.PatchedRamView(image, VERIFIER.image)
        machine = MiniAArch64(view, {SECTION5_MAPPER: record})
        machine.run(SECTION5_ENTRY, {}, stop=SECTION5_MAPPED)
        return calls

    @staticmethod
    def writable(mappings: list[tuple[int, int, int]], address: int) -> bool:
        """Return whether the last mapping of an address allows writes."""
        attributes = [value for start, end, value in mappings if start <= address < end]
        return bool(attributes and attributes[-1] & WRITE_ACCESS)

    def test_writable_range(self) -> None:
        """The firmware's own code makes each page of the checked range writable."""
        pages = range(stage2.SECTION5_DATA.start, stage2.SECTION5_DATA.end, 0x1000)
        self.assertEqual((pages.start, pages.stop), (0x030D7000, 0x037A5000))
        mappings = self.section5_mappings(self.stage.image)
        self.assertEqual(len(mappings), 10)
        self.assertTrue(all(self.writable(mappings, page) for page in pages))
        stock = self.section5_mappings(stock_ram())
        read_only = [page for page in pages if not self.writable(stock, page)]
        self.assertEqual((read_only[0], read_only[-1]), (0x030D7000, 0x03716000))

    def test_every_store(self) -> None:
        """In 48 runs the code stores to the switched words only, and all are writable."""
        mappings = self.section5_mappings(self.stage.image)
        for aspect, rate, codec in itertools.product((1, 2), ALL_RATES, (0, 1)):
            for before in (self.stage.stock_modes, self.stage.open_gate_modes):
                changes = {0x11C: aspect, 0x650: rate, 0x674: codec}
                _, _, stored = convert(self.stage, changes, before)
                self.assertEqual(stored, set(self.stage.stock_modes))
                self.assertTrue(all(self.writable(mappings, address) for address in stored))

    def test_mapping_word(self) -> None:
        """The write access fix of Stage 2 is in the image."""
        self.assertEqual(stock_word(0x0292FFDC), 0x52800022)
        self.assertEqual(word_at(self.stage.image, 0x0292FFDC), 0x52800062)


class FourRateMemoryAccessTests(MemoryAccessTests):
    """The settings stub of Stage 3.2 writes the same words, and they are writable."""

    stage = FOUR_RATES


class TwoSizeMemoryAccessTests(MemoryAccessTests):
    """The settings stub of Stage 3.3 writes 19 words, and all of them are writable."""

    stage = TWO_SIZES


class StubTests(unittest.TestCase):
    """The multi-rate stubs decode, are reached by four hooks and act on the open-gate rates."""

    stage = THREE_RATES

    def test_code(self) -> None:
        """All 116 words are instructions, and the last one returns."""
        stubs = self.stage.image[STUBS_BASE : STUBS_BASE + STUBS_SIZE]
        self.assertEqual(len(disassemble(stubs, STUBS_BASE)), STUBS_SIZE // 4)
        self.assertEqual(word_at(stubs, STUBS_SIZE - 4), RETURN)

    def test_hooks(self) -> None:
        """Four hooks enter the new stubs, and nothing enters the five retired Stage 2 stubs."""
        image = self.stage.image
        for hook, target in HOOK_ROWS:
            self.assertEqual(word_at(image, hook), encode_aarch64_b(hook, target, True))
        self.assertEqual(word_at(image, 0x0113C9C4), stock_word(0x0113C9C4))
        retired = (0x00C90F00, 0x00C90F64, 0x00C90FD4, 0x00C91008, 0x00C92090)
        for edit, target in itertools.product(self.stage.plan.words, retired):
            branches = {encode_aarch64_b(edit.address, target, link) for link in (False, True)}
            self.assertNotIn(edit.new, branches)

    def test_displaced_calls(self) -> None:
        """Where a hook replaces a call, the stub calls the same stock function."""
        for hook, relocated in DISPLACED_CALLS:
            (stock_call,) = disassemble(stock_ram()[hook : hook + 4], hook)
            stub_word = self.stage.image[relocated : relocated + 4]
            (stub_call,) = disassemble(stub_word, relocated)
            self.assertEqual(stock_call.split()[1], stub_call.split()[1])

    def test_switched_words_belong_to_the_four_modes(self) -> None:
        """The ten words are the row, window and kind of modes 0xCF to 0xD2, and all of them."""
        modes = range(FIRST_MODE, FIRST_MODE + MODE_COUNT)
        rows = {MODE_MAP + 8 * mode for mode in modes}
        windows = {MODE_GEOMETRY + 0x18 * mode + 4 for mode in modes}
        kinds = {(SENSOR_KINDS + mode) & ~3 for mode in modes}
        self.assertEqual(set(STOCK_MODES), rows | windows | kinds)
        for address, value in STOCK_MODES.items():
            self.assertEqual(stock_word(address), value)
            self.assertEqual(word_at(self.stage.image, address), value)
        image = bytearray(self.stage.image)
        for address, value in self.stage.open_gate_modes.items():
            struct.pack_into("<I", image, address, value)
        mode_rows = tuple(word_at(image, MODE_MAP + 8 * mode) for mode in modes)
        self.assertEqual(mode_rows, self.stage.mode_rows)
        changed = [
            mode for mode in range(0x100)
            if image[SENSOR_KINDS + mode] != stock_ram()[SENSOR_KINDS + mode]
        ]
        self.assertEqual(changed, list(modes))
        self.assertEqual({image[SENSOR_KINDS + mode] for mode in modes}, {0x0E})

    def test_open_gate_at_each_rate(self) -> None:
        """3:2 gives open gate at every rate of the preset, in 4:2:0 and 4:2:2 at each bitrate."""
        open_gate = (THREE_BY_TWO, self.stage.open_gate_modes)
        for rate, chroma, bitrate in itertools.product(self.stage.rates, (1, 3), (2, 3, 4, 5)):
            changes = {0x650: rate, 0x680: chroma, 0x688: bitrate}
            with self.subTest(rate=rate, chroma=chroma, bitrate=bitrate):
                self.assertEqual(convert(self.stage, changes, STOCK_MODES)[:2], open_gate)

    def test_higher_rates_stay_stock(self) -> None:
        """3:2 at 50p, 59.94p and unknown rates falls back to 16:9 with the stock modes.

        So does 29.97p in Stage 3.1.
        """
        for rate in {*range(8)} - {*self.stage.rates}:
            result = convert(self.stage, {0x650: rate}, self.stage.open_gate_modes)
            self.assertEqual(result[:2], (SIXTEEN_BY_NINE, STOCK_MODES), rate)

    def test_6k2_16_9_is_stock(self) -> None:
        """16:9 keeps its aspect and brings back all ten stock words at every rate and codec."""
        for rate, codec, chroma in itertools.product(ALL_RATES, (0, 1, 2), (1, 3)):
            changes = {0x11C: SIXTEEN_BY_NINE, 0x650: rate, 0x674: codec, 0x680: chroma}
            for before in (STOCK_MODES, self.stage.open_gate_modes):
                result = convert(self.stage, changes, before)
                self.assertEqual(result[:2], (SIXTEEN_BY_NINE, STOCK_MODES), changes)

    def test_other_settings_are_stock(self) -> None:
        """A still, another size or codec, HDMI RAW and stock buffers rule open gate out."""
        before, rate = self.stage.open_gate_modes, self.stage.rates[-1]
        for offset, value, aspect in (
            (0x000, 0x2C, 1), (0x114, 9, 1), (0x674, 0, 2), (0x674, 2, 2), (0x6A4, 1, 2)
        ):
            result = convert(self.stage, {offset: value, 0x650: rate}, before)
            self.assertEqual(result[:2], (aspect, STOCK_MODES), hex(offset))
        result = convert(self.stage, {}, before, tile_size=0x11000)
        self.assertEqual(result[:2], (SIXTEEN_BY_NINE, STOCK_MODES))

    def test_raw_pool_is_rebuilt_when_open_gate_changes(self) -> None:
        """The pool test keeps a stock yes and adds each change to or from open gate."""
        wide = {0x11C: SIXTEEN_BY_NINE}
        choices = [({0x650: rate}, True) for rate in self.stage.rates]
        choices += [({**wide, 0x650: rate}, False) for rate in ALL_RATES]
        for (old, was_open), (new, is_open) in itertools.product(choices, repeat=2):
            for stock_answer in (0, 1):
                machine = Stage3Machine(self.stage, {RAW_POOL_TEST: stock_answer})
                machine.put_settings(SETTINGS, new)
                machine.put_settings(RECORDER, old)
                answer = machine.run(0x00C94120, {19: SETTINGS, 20: RECORDER})
                self.assertEqual(answer, int(stock_answer or was_open != is_open))

    def standby_answer(self, changes: dict[int, int], program: int, stock_answer: int = 0) -> int:
        """Run the hooked standby test for a program row and return whether it says recording."""
        machine = Stage3Machine(self.stage, {STANDBY_MODE_TEST: stock_answer})
        machine.put_settings(LIVE_SETTINGS, changes)
        machine.store(SETTINGS + 4, program, 4)
        return machine.run(0x00C94154, {19: SETTINGS})

    def test_standby_accepts_each_rate_with_its_own_programs(self) -> None:
        """Each open-gate rate uses the recording mode in standby with its own three rows only."""
        accepted = {
            (rate, program)
            for rate in ALL_RATES
            for program in (*range(0x12E, 0x13A), *range(0x250, 0x25C), *range(0x372, 0x37E))
            if self.standby_answer({0x650: rate}, program)
        }
        expected = {
            (rate, base + rate) for rate in self.stage.rates for base in (0x130, 0x252, 0x374)
        }
        self.assertEqual(len(expected), 3 * len(self.stage.rates))
        self.assertEqual(accepted, expected)

    def test_standby_in_other_settings(self) -> None:
        """4:2:0 works like 4:2:2, and 16:9, other sizes, ProRes and HDMI RAW stay stock."""
        for rate, chroma in itertools.product(self.stage.rates, (1, 3)):
            changes = {0x650: rate, 0x680: chroma}
            self.assertEqual(self.standby_answer(changes, 0x130 + rate), 1)
            for offset, value in ((0x11C, 2), (0x114, 9), (0x674, 2), (0x6A4, 1)):
                other = {**changes, offset: value}
                self.assertEqual(self.standby_answer(other, 0x130 + rate), 0)
                self.assertEqual(self.standby_answer(other, 0x130 + rate, 1), 1)


class FourRateStubTests(StubTests):
    """The stubs of Stage 3.2 act on 29.97p too and send its mode to row 94."""

    stage = FOUR_RATES


class SensorRowTests(unittest.TestCase):
    """Row 92 is row 99 with the timing of 25p, and the image starts with stock modes."""

    stage = THREE_RATES

    def test_row_92_is_a_copy_of_row_99(self) -> None:
        """The record and both parameters are equal, so only the timing differs."""
        image = self.stage.image
        record92, record99 = ROW92[2], ROW99[2]
        self.assertEqual(image[record92 : record92 + 52], image[record99 : record99 + 52])
        for parameter92, parameter99 in ROW_PARAMETERS:
            self.assertEqual(word_at(image, parameter92), word_at(image, parameter99))

    def test_timing(self) -> None:
        """Both copies give exactly 25 frames per second at 72 MHz."""
        image = self.stage.image
        first, second = (struct.unpack_from("<8I", image, base) for base in ROW92[:2])
        self.assertEqual(first, second)
        total, base_lines, clock1, clock2, lines1, rate, blanking, readout = first
        self.assertEqual((total, base_lines, rate), (5647, 5647, 25000))
        self.assertEqual((clock1 * lines1 + clock2 * (total - lines1)) * 25, 72_000_000)
        self.assertEqual(total - blanking, 5308)
        row99 = struct.unpack_from("<8I", image, ROW99[0])
        self.assertEqual((clock1, clock2), row99[2:4])
        self.assertEqual(total - blanking, row99[0] - row99[6])
        self.assertGreater(readout + 20, 40_000 - 1_500)
        self.assertLess(readout, 40_000)

    def test_no_mode_uses_the_spare_rows(self) -> None:
        """In the image as it starts, no sensor mode uses row 92 or row 94."""
        for image in (stock_ram(), self.stage.image):
            rows = itertools.takewhile(
                lambda row: row <= 99, (word_at(image, MODE_MAP + 8 * mode) for mode in range(512))
            )
            used = list(rows)
            self.assertGreater(len(used), 0xD6)
            self.assertTrue({92, 94}.isdisjoint(used))


class FourRateSensorRowTests(SensorRowTests):
    """Stage 3.2 keeps row 92 and still starts without a mode on row 92 or 94."""

    stage = FOUR_RATES


class TwoSizeSensorRowTests(SensorRowTests):
    """Stage 3.3 keeps row 92 and starts without a mode on row 92 or 94 too."""

    stage = TWO_SIZES


class Row94Tests(unittest.TestCase):
    """Row 94 reads the full sensor in 10 bit at 29.97p, and only Stage 3.2 uses it."""

    def test_stage_3_1_leaves_row_94_stock(self) -> None:
        """Nothing of 29.97p is prepared there, neither the row nor a stub that selects it."""
        for start, size in ROW94_RANGES:
            self.assertEqual(
                THREE_RATES.image[start : start + size], stock_ram()[start : start + size]
            )
        self.assertNotIn(94, THREE_RATES.open_gate_modes.values())

    def test_registers(self) -> None:
        """Row 94 loads the 10-bit registers of stock row 49 through the same link settings."""
        image = full_view(FOUR_RATES.preset)
        row94, row49 = read_row_record(image, 94), read_row_record(VERIFIER.image, 49)
        self.assertEqual(replace(row94, row=49), row49)
        self.assertEqual((row94.block_index, row94.bits_per_pixel), (0xA98, 10))
        self.assertEqual((row94.receiver_code, row94.capture_code), (0, 0))
        self.assertEqual(read_register_block(image, 94), read_register_block(VERIFIER.image, 49))

    def test_record(self) -> None:
        """The record is that of row 49, except two fields that make it a movie row as row 99."""
        image = FOUR_RATES.image
        for offset in range(0, RECORD_SIZE, 4):
            source = ROW99 if offset in MOVIE_RECORD_FIELDS else ROW49
            expected = word_at(image, source[2] + offset)
            self.assertEqual(word_at(image, ROW94[2] + offset), expected, hex(offset))
        self.assertEqual(word_at(image, ROW94[2] + 0x30), 9)
        for parameter94, parameter49 in ROW94_PARAMETERS:
            self.assertEqual(word_at(image, parameter94), stock_word(parameter49))
            self.assertEqual(word_at(image, parameter49), stock_word(parameter49))

    def test_timing_follows_from_row_49(self) -> None:
        """The frame layout is the exact solution for 30000/1001 with the line of stock row 49."""
        stock = read_timing_row(VERIFIER.image, 49)
        solution = solve_frame(stock, FULL_AREA_LINES, RATE_2997, stock.line_clock + 2)
        timing = read_timing_row(full_view(FOUR_RATES.preset), 94)
        self.assertTrue(solution.fits_readout)
        self.assertEqual((timing.frame_lines, timing.base_lines), (solution.frame_lines,) * 2)
        self.assertEqual(timing.first_segment_lines, solution.split_first_lines)
        self.assertEqual(solution.split_second_lines, 24)
        self.assertEqual(timing.blanking_adjust, solution.blanking_lines)
        self.assertEqual((timing.line_clock, timing.second_line_clock), (432, 434))
        self.assertEqual(timing.readout_lines, stock.readout_lines)
        self.assertEqual(timing.millifps, 29970)
        self.assertEqual(timing.frame_clocks * RATE_2997, TIMING_CLOCK_HZ)

    def test_published_layout(self) -> None:
        """Both copies hold 5537 lines of 432 clocks and 24 of 434, 5561 in all."""
        first, second = (struct.unpack_from("<8I", FOUR_RATES.image, row) for row in ROW94[:2])
        self.assertEqual(first, second)
        self.assertEqual(first, (5561, 5561, 432, 434, 5537, 29970, 253, 33_000))

    def test_sensor_stays_awake(self) -> None:
        """The stored readout keeps sleep off by over 1 ms, where the true one had 2 us or less."""
        timing = read_timing_row(full_view(FOUR_RATES.preset), 94)
        frame_us = Fraction(10**6) / RATE_2997
        true_readout_us = Fraction(timing.readout_lines * timing.line_clock * 10**6, 72_000_000)
        self.assertEqual(true_readout_us, 31_848)
        self.assertLess(true_readout_us, timing.readout_us)
        self.assertLess(timing.readout_us, frame_us)
        latest_sleep_us = frame_us - WAKE_LEAD_US - SLEEP_MARGIN_US
        self.assertGreater(timing.readout_us - latest_sleep_us, 1000)
        self.assertLess(true_readout_us - latest_sleep_us, 2)

    def test_why_10_bit(self) -> None:
        """The 12-bit line is too slow for 29.97p, and 10 bit needs no faster link."""
        image = full_view(FOUR_RATES.preset)
        row92, row94 = (read_timing_row(image, row) for row in (92, 94))
        slow = solve_frame(row92, FULL_AREA_LINES, RATE_2997, row92.second_line_clock)
        self.assertFalse(slow.fits_readout)
        load92, load94 = (
            link_load_gbps(read_row_record(image, timing.row), timing.line_clock)
            for timing in (row92, row94)
        )
        self.assertLess(load94, load92)
        self.assertLess(load92, LINK_BUDGET_GBPS)


class MenuRuleTests(unittest.TestCase):
    """The rules of 6.2K 3:2 allow the new choices, and those of all other sizes are stock."""

    stage = THREE_RATES

    def test_frame_rates(self) -> None:
        """The open-gate rates are kept, and each higher rate becomes one of them."""
        rule = struct.unpack_from("<6I", self.stage.image, FRAME_RATE_RULE)
        self.assertEqual(rule, self.stage.rate_rule)
        kept = tuple(rate for rate, choice in enumerate(rule, start=1) if choice == KEEP)
        self.assertEqual(kept, self.stage.rates)
        self.assertLessEqual({choice + 1 for choice in rule if choice != KEEP}, {*kept})
        self.assertEqual(stock_word(FRAME_RATE_RULE - 4), 5)

    def test_codecs(self) -> None:
        """Both Long GOP forms of H.265 are kept, and every other codec becomes one of them."""
        rule = struct.unpack_from("<10I", self.stage.image, CODEC_RULE)
        self.assertEqual(rule, (4, 4, 4, KEEP, 4, KEEP, 6, 6, 6, 6))

    def test_other_rules_are_stock(self) -> None:
        """On the pages of both rules only words of the two rows differ from stock."""
        changed = {
            address
            for address in range(0x01600000, 0x01601000, 4)
            if word_at(self.stage.image, address) != stock_word(address)
        }
        rates = set(range(FRAME_RATE_RULE, FRAME_RATE_RULE + 24, 4))
        codecs = set(range(CODEC_RULE, CODEC_RULE + 40, 4))
        self.assertLess(changed, rates | codecs)
        self.assertEqual(len(changed), self.stage.changed_rule_words)

    def test_stock_modes_are_untouched(self) -> None:
        """4K HQ at 23.98p is stock, and 6.2K 16:9 starts stock and keeps its own size id."""
        image = self.stage.image
        for address in (*MODE_D6_ADDRESSES, *MODE_D2_STOCK):
            self.assertEqual(word_at(image, address), stock_word(address))
        self.assertEqual(image[SIZE_ID_BLOB : SIZE_ID_BLOB + 32], SIZE_ID_BYTES)
        self.assertEqual(word_at(image, 0x013256FC), 0x17E5AE95)


class FourRateMenuRuleTests(MenuRuleTests):
    """Stage 3.2 gives 6.2K 3:2 the stock rate rule, which allows 23.98p to 29.97p."""

    stage = FOUR_RATES

    def test_rate_rule_is_stock(self) -> None:
        """50p becomes 25p and 59.94p becomes 29.97p, both as in stock."""
        stock = struct.unpack_from("<6I", stock_ram(), FRAME_RATE_RULE)
        self.assertEqual(stock, self.stage.rate_rule)


class CardTests(unittest.TestCase):
    """The command builds a verified card or none at all."""

    stage = THREE_RATES

    def setUp(self) -> None:
        """Create an output path."""
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.out_dir = Path(scratch.name) / "out"

    def run_command(self, *arguments: str) -> tuple[int, str]:
        """Run the build command for the preset and return its exit code and output."""
        output = io.StringIO()
        command = ["build", "--out-dir", str(self.out_dir), *self.stage.build_arguments]
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
            code = stage3.main([*command, *arguments])
        return code, output.getvalue()

    def test_wrong_stock_image(self) -> None:
        """The image of another stage is not accepted as stock, and nothing is written."""
        patched = self.out_dir.with_name("patched.bin")
        for image in (stage2_image(), THREE_RATES.image):
            patched.write_bytes(image)
            code, output = self.run_command("--stock-ffboot", str(patched))
            self.assertEqual(code, 1)
            self.assertIn(f"BUILD FAILED: RAM patch plan '{self.stage.name}", output)
            self.assertFalse(self.out_dir.exists())

    def test_unknown_preset(self) -> None:
        """A preset that does not exist is refused before anything is written."""
        with self.assertRaises(SystemExit) as caught:
            self.run_command("--preset", "3.5")
        self.assertEqual(caught.exception.code, 2)
        self.assertFalse(self.out_dir.exists())

    def test_probe_words(self) -> None:
        """Each edit outside the core has a probe, and no probe reads a switched word."""
        parts = stage2.select_subsystem_plans(EVERYTHING, self.stage.plans)
        probes = stage2.probe_words(parts, self.stage.profile)
        addresses = [address for _, address in probes]
        self.assertEqual(len(set(addresses)), len(addresses))
        self.assertTrue(set(self.stage.stock_modes).isdisjoint(addresses))
        for part in parts[1:]:
            edits = {edit.address for edit in part.plan.words}
            self.assertLessEqual(edits | {blob.address for blob in part.plan.blobs}, {*addresses})

    @unittest.skipUnless(
        SD_CARD_TOOL.is_file() and STOCK_FFBOOT.is_file(), "the sd-card tool or stock is missing"
    )
    def test_build(self) -> None:
        """The tool packages exactly the verified image, and the manifest describes it."""
        code, output = self.run_command()
        self.assertEqual(code, 0, output)
        self.assertIn("DRAM: 13 checks, 0 violations.", output)
        built = (self.out_dir / "sd_card" / "ffboot.bin").read_bytes()
        self.assertEqual(sha256_hex(built), self.stage.image_sha256)
        loader = (self.out_dir / "sd_card" / "marble_init.bin").read_bytes()
        self.assertEqual(word_at(loader, CRC_OFFSET), zlib.crc32(built))
        manifest = json.loads((self.out_dir / self.stage.manifest_name).read_text("ascii"))
        self.assertEqual(manifest["word_edits"], sum(self.stage.word_counts))
        self.assertEqual(manifest["blob_edits"], sum(self.stage.blob_counts))
        self.assertEqual(manifest["subsystems"], [item.value for item in Subsystem])
        self.assertEqual(manifest["card_sha256"]["ffboot.bin"], self.stage.image_sha256)
        self.assertTrue(manifest["dram_verification"]["passed"])
        states = {item["name"]: item["state"] for item in manifest["resident_partitions"]}
        self.assertEqual(states["multi_rate_stubs"], PartitionState.ACTIVE.value)
        switched = {
            int(row["address"], 16): int(row["open_gate_value"], 16)
            for row in manifest["menu_switched_words"]
        }
        self.assertEqual(switched, self.stage.open_gate_modes)
        for item in manifest["expected_live_words"]:
            self.assertEqual(int(item["value"], 16), word_at(built, int(item["address"], 16)))
        self.check_words_written_on_the_camera(manifest)

    def check_words_written_on_the_camera(self, manifest: dict[str, Any]) -> None:
        """The stages with one 3:2 size write five overlay words and nothing in Segment 1."""
        self.assertEqual(len(manifest["playback_overlay"]["expected_live_words"]), 5)
        self.assertNotIn("segment1_reload", manifest)
        for row in manifest["menu_switched_words"]:
            self.assertEqual(set(row), {"address", "stock_value", "open_gate_value"})


class FourRateCardTests(CardTests):
    """The option --preset 3.2 packages Stage 3.2 with its own manifest."""

    stage = FOUR_RATES


CLASS_6K2, CLASS_4K = 10, 9
SIZE_ID_6K2, SIZE_ID_4K, SIZE_ID_4K_HQ = 5, 10, 8
TWO_SIZE_STUBS = 0x00C96000
TWO_SIZE_HOOKS = (
    (0x014E9838, 0x00C96080, True),
    (0x02CFA984, 0x00C960D8, True),
    (0x02CFAA68, 0x00C960D8, True),
    (0x02DA76FC, 0x00C9610C, True),
    (0x02DB7BD8, 0x00C96134, True),
    (0x02DBCF7C, 0x00C96160, False),
    (0x013256FC, 0x00C9617C, False),
    (0x0132C6C4, 0x00C961B4, False),
    (0x01329784, 0x00C961CC, False),
    (0x0149B370, 0x00C961E4, True),
    (0x014DACD4, 0x00C96248, True),
    (0x012E3B2C, 0x00C962B4, True),
    (0x02F8A9A0, 0x00C962FC, True),
    (0x02E8B26C, 0x00C963C4, True),
    (0x02EC0874, 0x00C963E8, False),
    (0x02F0BC5C, 0x00C96428, True),
    (0x02E8B3C4, 0x00C96444, True),
    (0x0113AAD0, 0x00C96464, True),
    (0x0113CA68, 0x00C96464, True),
    (0x0113CAC8, 0x00C96464, True),
    (0x0113CB58, 0x00C96464, True),
    (0x014D901C, 0x00C97800, True),
    (0x014970C4, 0x00C97B80, True),
)
RETIRED_STUBS = (
    0x00C91030, 0x00C91094, 0x00C91100, 0x00C91150, 0x00C92034, 0x00C92058, 0x00C92108,
    0x00C93000, 0x00C94068, 0x00C94120, 0x00C94154,
)
TWO_SIZE_PARTITION_ROWS = (
    *PARTITION_ROWS[:-1],
    ("stage3_3_menu", 0x00C96000, 0x00C977FF),
    ("stage3_3_playback", 0x00C97800, 0x00C979FF),
    ("stage3_3_tables", 0x00C97A00, 0x00C99FFF),
    ("unassigned", 0x00C9A000, 0x00CCFFFF),
)
SAVE_FLAGS = range(0x00C966E0, 0x00C966F8)
FREE_RANGES = ((0x00C92160, 0x00C92180), (0x00C966E0, 0x00C966F8), (0x00C99040, 0x00CD0000))
SAVED_OFFSETS = (0x0451, *(0x7C8A + 0x400 * bank for bank in range(7)))
SAVED_PARTNERS = {(5, 2): (0x0B, 0), (6, 2): (0x0C, 0)}
STOCK_SAVED_SIZES = ((0, 0), (1, 1), (2, 0), (3, 1), (0x0B, 0), (0x0C, 0), (0x0D, 1))
SAVE_COPY, BACKUP_READ, EXPORT_COPY = 0x014CA434, 0x0149B1D0, 0x011DC4A0
SETTINGS_BACKUP, PC_BACKUP = 0x024C9B40, 0x024D3D90
OVERLAY_MAPPER, OVERLAY_SIZE = 0x014C9A20, 14_499_840
CLEAN_CACHE_LINE, INVALIDATE_CODE_CACHE = 0x0005B888, 0x0005B890
SEGMENT1_LOAD_END, SEGMENT1_LAST_CALL = 0x014970C4, 0x00057E5C
LABEL_TEXT = 0x00BC367C
THREE_BY_TWO_PAIR = 0x00030002
LIVE_VIEW_FLAG, LIVE_VIEW_SCREEN, LIVE_VIEW_PAIR = 0x04BA5C94, 0x04BA5D80, 0x04BA0FA8


def open_gate_words(size_class: int) -> dict[int, int]:
    """Return the 19 switched words of Stage 3.3 for 6.2K 3:2 or 4K 3:2."""
    profile = TWO_SIZES.profile
    rows = profile.switched_fields if size_class == CLASS_6K2 else profile.switched_fields_4k
    return {row[0]: row[2] for row in rows}


@unittest.skipUnless(MERGED_SPEC.is_file(), "the merged spec is missing")
class MergedSpecTests(unittest.TestCase):
    """The change from Stage 3.2 to Stage 3.3 is exactly what the merged spec publishes."""

    spec: dict[str, Any]

    @classmethod
    def setUpClass(cls) -> None:
        """Read the only table of the spec."""
        (cls.spec,) = published(MERGED_SPEC)

    def test_words(self) -> None:
        """All 57 words have their stock, Stage 3.2 and new value, in the table of their owner."""
        rows = self.spec["word_edits"]
        self.assertEqual(len({row["address"] for row in rows}), 57)
        tables = {
            subsystem.name: {edit.address: edit for edit in plan.words}
            for subsystem, plan in TWO_SIZES.plans.items()
        }
        images = (stock_ram(), FOUR_RATES.image, TWO_SIZES.image)
        for row in rows:
            address = int(row["address"], 16)
            expected = tuple(int(row[name], 16) for name in ("stock", "stage3_2", "new"))
            self.assertEqual(tuple(word_at(image, address) for image in images), expected)
            self.assertEqual(tables[row["owner"]][address].is_code, row["kind"] == "code")

    def test_blobs(self) -> None:
        """All ten blobs have the published bytes and digest, in the table of their owner."""
        self.assertEqual(len(self.spec["blobs"]), 10)
        tables = {
            subsystem.name: {blob.address: blob.data for blob in plan.blobs}
            for subsystem, plan in TWO_SIZES.plans.items()
        }
        rows = []
        for row in self.spec["blobs"]:
            address, data = int(row["address"], 16), bytes.fromhex(row["hex"])
            self.assertEqual(tables[row["owner"]][address], data, row["name"])
            self.assertEqual(TWO_SIZES.image[address : address + len(data)], data)
            self.assertEqual((row["length"], row["sha256"]), (len(data), sha256_hex(data)))
            rows.append((address, len(data), row["sha256"]))
        self.assertEqual(tuple(rows), TWO_SIZE_BLOBS)

    def test_nothing_else_changes(self) -> None:
        """Without the published words and blobs, the image is that of Stage 3.2."""
        image = bytearray(TWO_SIZES.image)
        for row in self.spec["word_edits"]:
            struct.pack_into("<I", image, int(row["address"], 16), int(row["stage3_2"], 16))
        for row in self.spec["blobs"]:
            start = int(row["address"], 16)
            image[start : start + row["length"]] = bytes(row["length"])
        self.assertTrue(bytes(image) == FOUR_RATES.image)

    def test_switched_words(self) -> None:
        """The 19 words have the published values for stock, 6.2K 3:2 and 4K 3:2."""
        names = ("address", "stock", "open_gate_62k32", "open_gate_4k32")
        rows = [
            tuple(int(row[name], 16) for name in names)
            for row in self.spec["run_time_switched_words"]
        ]
        self.assertEqual(rows, [row[:4] for row in stage3.TWO_SIZE_SWITCHED_ROWS])
        self.assertEqual(len(rows), 19)

    def test_words_written_by_stubs(self) -> None:
        """The 14 overlay and 9 Segment 1 words are the published ones, at their file offsets."""
        profile = TWO_SIZES.profile
        for name, words, count, path, base in (
            ("overlay_edits", profile.overlay_words, 14, stage2.PLAYBACK_OVERLAY_FILE, 0x04E70000),
            ("segment1_edits", profile.segment1_words, 9, stage2.SEGMENT1_FILE, 0x00580000),
        ):
            table = self.spec[name]
            self.assertEqual(Path(table["stream"]).name, path.name)
            self.assertEqual((int(table["base"], 16), len(words)), (base, count))
            stream = path.read_bytes()
            self.assertEqual(sha256_hex(stream), table["stream_sha256"])
            rows = [
                tuple(int(row[key], 16) for key in ("address", "old", "new"))
                for row in table["words"]
            ]
            self.assertEqual(rows, [row[:3] for row in words])
            for row in table["words"]:
                offset = int(row["file_offset"], 16)
                self.assertEqual(base + offset, int(row["address"], 16))
                self.assertEqual(word_at(stream, offset), int(row["old"], 16))

    def test_partitions(self) -> None:
        """The four published partitions follow those of Stage 3.2."""
        rows = [
            (item.label, item.start, item.end, item.owner.name if item.owner else None)
            for item in TWO_SIZES.profile.partitions[-4:]
        ]
        published_rows = [
            (row["name"], int(row["start"], 16), int(row["end"], 16), row["owner"])
            for row in self.spec["partitions_added"]
        ]
        self.assertEqual(rows, published_rows)

    def test_listing(self) -> None:
        """Every word of the published disassembly is in the image, and so is every entry."""
        text = MERGED_SPEC.read_text("utf-8")
        listing = re.findall(r"^([0-9A-F]{8})  ([0-9A-F]{8})  ", text, re.MULTILINE)
        self.assertEqual(len(listing), 345)
        for address, word in listing:
            self.assertEqual(word_at(TWO_SIZES.image, int(address, 16)), int(word, 16), address)
        entries = {int(address, 16) for address in self.spec["stubs"].values()}
        self.assertLessEqual({target for _, target, _ in TWO_SIZE_HOOKS}, entries)

    @unittest.skipUnless(STOCK_FFBOOT.is_file(), "the stock card is missing")
    def test_identity(self) -> None:
        """Stock, Stage 3.2 and Stage 3.3 have the published digests, size and word count."""
        image = self.spec["image"]
        self.assertEqual(image["sha256"], TWO_SIZES.image_sha256)
        self.assertEqual(image["stage3_2_sha256"], FOUR_RATES.image_sha256)
        stock = STOCK_FFBOOT.read_bytes()
        self.assertEqual((len(stock), sha256_hex(stock)), (image["size"], image["stock_sha256"]))
        patched = phase2.apply_plan_to_ram_image(
            stage3.compose_stage3_plan(stock, TWO_SIZES.preset), stock
        )
        before, after = (memoryview(data).cast("I") for data in (stock, patched))
        spans = [(0x00C90000, 0x00C9A000)]
        spans += [(edit.address, edit.address + 4) for edit in TWO_SIZES.plan.words]
        changed = sum(
            before[index] != after[index]
            for start, end in spans
            for index in range(start // 4, end // 4)
        )
        self.assertEqual(changed, image["words_changed_vs_stock"])


class TwoSizePartitionTests(unittest.TestCase):
    """The new blobs have three named partitions, and the free space stays zero."""

    def test_named_ranges(self) -> None:
        """Names and inclusive ends are fixed, without a gap or an overlap."""
        partitions = TWO_SIZES.profile.partitions
        rows = tuple((item.label, item.start, item.end - 1) for item in partitions)
        self.assertEqual(rows, TWO_SIZE_PARTITION_ROWS)
        self.assertEqual(partitions[:8], FOUR_RATES.profile.partitions[:8])
        for lower, upper in itertools.pairwise(partitions):
            self.assertEqual(lower.end, upper.start)

    def test_free_space(self) -> None:
        """Unused ranges are zero, among them the 24 flags that the save stub sets."""
        self.assertEqual(stage2.window_errors(EVERYTHING, stock_ram(), TWO_SIZES.profile), [])
        for start, end in FREE_RANGES:
            self.assertEqual(TWO_SIZES.image.count(0, start, end), end - start, hex(start))
        blobs = {address: address + size for address, size, _ in TWO_SIZE_BLOBS}
        self.assertEqual(blobs[stage3.SAVED_PAIRS_BASE], SAVE_FLAGS.start)

    def test_every_blob_has_one_home(self) -> None:
        """Each blob lies inside a single active partition of its subsystem."""
        for part in stage2.select_subsystem_plans(EVERYTHING, TWO_SIZES.plans):
            self.assertEqual(stage2.partition_errors(part, EVERYTHING, TWO_SIZES.profile), [])

    def test_stage_3_2_has_no_room(self) -> None:
        """The partitions of Stage 3.2 refuse the new tables, so the stages cannot be mixed."""
        profile = replace(TWO_SIZES.profile, partitions=FOUR_RATES.profile.partitions)
        with self.assertRaisesRegex(ValueError, "0xc96000.*unassigned"):
            stage2.compose_stage_plan(profile, EVERYTHING, stock_ram())


class TwoSizeRejectionTests(RejectionTests):
    """The same changes to the tables of Stage 3.3 are refused, and some more."""

    stage = TWO_SIZES
    places = (
        (0x00C95000, "multi_rate_stubs (active)"),
        (0x00C96480, "stage3_3_menu (active)"),
        (0x00C99040, "stage3_3_tables (active)"),
        (0x00C9A000, "unassigned (unassigned)"),
    )

    def test_changed_blob(self) -> None:
        """Each blob is held to its digest, so a changed table or stub is not packaged."""
        for name, build in (
            ("TWO_SIZE_STUBS", lambda: stage3.build_stage3_3_menu_plan(stage2.read_segment1())),
            ("SEGMENT1_STUB_CODE", lambda: stage3.build_stage3_3_menu_plan(stage2.read_segment1())),
            ("TWO_SIZE_PLAYBACK_STUB_CODE", stage3.build_stage3_3_playback_plan),
        ):
            changed = b"\x00" + getattr(stage3, name)[1:]
            with (
                self.subTest(name=name),
                mock.patch.object(stage3, name, changed),
                self.assertRaisesRegex(ValueError, "has SHA-256 .* expected"),
            ):
                build()

    def test_image_edit_in_segment_1(self) -> None:
        """The camera would undo it without a sign, so it is refused up to the exact ends."""
        for address, fits in (
            (0x0057FFFC, True), (0x00580000, False), (0x00C7F1F4, False), (0x00C7F1F8, True)
        ):
            row = (address, 0, 1, "icon pointer")
            part = SubsystemPlan(PLAYBACK, stage2.edit_table("playback", data=(row,)))
            self.assertEqual(not stage2.segment1_errors((part,)), fits, hex(address))
        table = stage2.edit_table("playback", data=((0x0058E268, 0, 1, "icon pointer"),))
        self.assertIn("lies in Segment 1", self.rejected(self.with_table(PLAYBACK, table)))

    def test_other_overlay(self) -> None:
        """Each of the 14 overlay words is compared with the stock overlay."""
        overlay = stage2.PLAYBACK_OVERLAY_FILE.read_bytes()
        rows = self.stage.profile.overlay_words
        self.assertEqual(stage2.overlay_errors(overlay, rows), [])
        self.assertEqual(len(stage2.overlay_errors(bytes(16), rows)), 14)
        changed = bytearray(overlay)
        struct.pack_into("<I", changed, 0x05255174 - 0x04E70000, 0x1234)
        with mock.patch.object(stage2, "read_playback_overlay", return_value=bytes(changed)):
            message = self.rejected(self.stage.profile)
            stage3.compose_stage3_plan(stock_ram(), FOUR_RATES.preset)
        self.assertIn("overlay word 0x5255174 holds 0x00001234, expected 0x52800640", message)

    def test_other_segment_1(self) -> None:
        """Each of the nine Segment 1 words is compared with the stock file."""
        changed = bytearray(stage2.read_segment1())
        struct.pack_into("<I", changed, 0x0058E268 - 0x00580000, 0x1234)
        with mock.patch.object(stage2, "read_segment1", return_value=bytes(changed)):
            message = self.rejected(self.stage.profile)
        self.assertIn("Segment 1 word 0x58e268 holds 0x00001234, expected 0x008e1da0", message)
        rows = self.stage.profile.segment1_words
        errors = stage2.loaded_word_errors("Segment 1", bytes(16), 0x00580000, rows)
        self.assertEqual(len(errors), 9)
        (error,) = stage2.loaded_word_errors("Segment 1", bytes(16), 0x0058E26C, rows[:1])
        self.assertIn("starts after word 0x58e268", error)


class TwoSizeStubTests(unittest.TestCase):
    """The new stubs are reached by every hook and tell stock sizes, 6.2K 3:2 and 4K 3:2 apart."""

    def setUp(self) -> None:
        """Collect the switched words for stock and for both open-gate sizes."""
        self.stock = TWO_SIZES.stock_modes
        self.open_gate = {item: open_gate_words(item) for item in (CLASS_6K2, CLASS_4K)}

    def test_code(self) -> None:
        """All words of the three code blobs are instructions."""
        for start, size in ((TWO_SIZE_STUBS, 1144), (0x00C97800, 0x90), (0x00C97B80, 0x5C)):
            code = TWO_SIZES.image[start : start + size]
            self.assertEqual(len(disassemble(code, start)), size // 4, hex(start))

    def test_hooks(self) -> None:
        """All 23 hooks enter their stub, and no edited word enters a retired one."""
        for hook, target, link in TWO_SIZE_HOOKS:
            word = word_at(TWO_SIZES.image, hook)
            self.assertEqual(word, encode_aarch64_b(hook, target, link), hex(hook))
        for edit, target in itertools.product(TWO_SIZES.plan.words, RETIRED_STUBS):
            branches = {encode_aarch64_b(edit.address, target, link) for link in (False, True)}
            self.assertNotIn(edit.new, branches)

    def test_modes_of_each_size(self) -> None:
        """6.2K 3:2 opens the modes 0xCF to 0xD2 only, and 4K 3:2 the modes 0xD3 to 0xD6 only."""
        for size_class, first in ((CLASS_6K2, 0xCF), (CLASS_4K, 0xD3)):
            image = bytearray(TWO_SIZES.image)
            for address, value in self.open_gate[size_class].items():
                struct.pack_into("<I", image, address, value)
            opened = range(first, first + MODE_COUNT)
            rows = tuple(word_at(image, MODE_MAP + 8 * mode) for mode in opened)
            self.assertEqual(rows, (94, 92, 99, 99))
            for mode in range(0xC0, 0xE0):
                window = MODE_GEOMETRY + 0x18 * mode + 4
                wanted = 8 if mode in opened else stock_word(window)
                self.assertEqual(word_at(image, window), wanted, hex(mode))
                kind = 0x0E if mode in opened else stock_ram()[SENSOR_KINDS + mode]
                self.assertEqual(image[SENSOR_KINDS + mode], kind, hex(mode))

    def test_open_gate(self) -> None:
        """Both sizes open their own modes at four rates, whatever was selected before."""
        states = (self.stock, *self.open_gate.values())
        for size_class, rate, chroma, before in itertools.product(
            (CLASS_6K2, CLASS_4K), TWO_SIZES.rates, (1, 3), states
        ):
            changes = {0x114: size_class, 0x650: rate, 0x680: chroma}
            result = convert(TWO_SIZES, changes, before)
            self.assertEqual(result[:2], (THREE_BY_TWO, self.open_gate[size_class]), changes)
            self.assertEqual(result[2], set(self.stock))

    def test_unsupported_settings_record_16_9(self) -> None:
        """Higher rates, other codecs, HDMI RAW and stock buffers give 16:9 with stock modes."""
        cases = [{0x650: rate} for rate in (0, 5, 6, 7)]
        cases += [{0x674: 0}, {0x674: 2}, {0x6A4: 1}]
        for size_class, case in itertools.product((CLASS_6K2, CLASS_4K), cases):
            changes = {0x114: size_class, **case}
            result = convert(TWO_SIZES, changes, self.open_gate[size_class])
            self.assertEqual(result[:2], (SIXTEEN_BY_NINE, self.stock), changes)
        result = convert(TWO_SIZES, {0x114: CLASS_4K}, self.stock, tile_size=0x11000)
        self.assertEqual(result[:2], (SIXTEEN_BY_NINE, self.stock))

    def test_stock_sizes_are_stock(self) -> None:
        """Stills, other sizes and 16:9 keep their aspect and bring back all 19 stock words."""
        for before in self.open_gate.values():
            for size_class, aspect, rate in itertools.product((9, 10), (2, 7), ALL_RATES):
                changes = {0x114: size_class, 0x11C: aspect, 0x650: rate}
                self.assertEqual(convert(TWO_SIZES, changes, before)[:2], (aspect, self.stock))
            for changes in ({0x000: 0x2C}, {0x114: 6}, {0x114: 7}, {0x114: 11}):
                self.assertEqual(convert(TWO_SIZES, changes, before)[:2], (1, self.stock))

    def test_raw_pool_is_rebuilt(self) -> None:
        """Both hooks keep a stock yes and add each change into, out of or between the sizes."""
        sizes = [(CLASS_6K2, 1), (CLASS_4K, 1), (CLASS_6K2, 2), (CLASS_4K, 2)]
        choices = [
            ({0x114: size_class, 0x11C: aspect, 0x650: rate}, size_class if aspect == 1 else 0)
            for (size_class, aspect), rate in itertools.product(sizes, (1, 4))
        ]
        for (old, was), (new, now), stock_answer in itertools.product(choices, choices, (0, 1)):
            for hook in (0x02CFA984, 0x02CFAA68):
                machine = Stage3Machine(TWO_SIZES, {RAW_POOL_TEST: stock_answer})
                machine.put_settings(SETTINGS, new)
                machine.put_settings(RECORDER, old)
                answer = machine.run(hook, {19: SETTINGS, 20: RECORDER}, stop=hook + 4)
                self.assertEqual(answer, int(stock_answer or was != now), (old, new))

    def test_raw_pool_mode(self) -> None:
        """Class 9 uses the pool of mode 0xD6 while 4K 3:2 is open, and no other case changes."""
        for size_class, words, below in itertools.product(
            (6, 7, 9, 10, 11), (self.stock, *self.open_gate.values()), (False, True)
        ):
            machine = Stage3Machine(TWO_SIZES)
            for address, value in words.items():
                machine.store(address, value, 4)
            machine.zero_flag, machine.carry_flag = False, not below
            machine.run(0x02DA76F4, {22: size_class}, stop=0x02DA7700)
            stock_mode = 0xE4 if below else 0xCF
            opened = size_class == CLASS_4K and words == self.open_gate[CLASS_4K] and not below
            self.assertEqual(machine.registers[0], 0xD6 if opened else stock_mode)

    def test_encoder_clock(self) -> None:
        """Only 4K 3:2 at 29.97p gets the full clock, which is 0; every other case is stock."""
        for size_class, aspect, rate, fps in itertools.product(
            (7, 9, 10), (1, 2), ALL_RATES, (24, 30, 60)
        ):
            results = []
            for image in (VERIFIER.image, full_view(TWO_SIZES.preset)):
                machine = Stage3Machine(TWO_SIZES)
                machine.image = image
                for offset, value in ((0x39E4, size_class), (0x39E8, aspect), (0x3A08, rate)):
                    machine.store(SETTINGS + offset, value, 4)
                results.append(
                    machine.run(0x02DB7BB0, {0: fps, 19: SETTINGS}, stop=0x02DB7BEC)
                )
            stock, patched = results
            full_clock = (size_class, aspect, rate) == (CLASS_4K, THREE_BY_TWO, 4)
            self.assertEqual(patched, 0 if full_clock else stock)

    def test_encoder_level(self) -> None:
        """4K 3:2 takes the level rule of 6.2K, and other sizes reach it unchanged."""
        for size_class, aspect in itertools.product((6, 7, 9, 10, 11), (1, 2, 7)):
            machine = Stage3Machine(TWO_SIZES)
            machine.run(0x02DBCF7C, {3: size_class, 4: aspect}, stop=0x02DBCF80)
            is_4k = (size_class, aspect) == (CLASS_4K, THREE_BY_TWO)
            expected = [CLASS_6K2 if is_4k else size_class, 0x3E]
            self.assertEqual(machine.registers[3:5], expected)

    def standby_answer(self, changes: dict[int, int], program: int, stock_answer: int = 0) -> int:
        """Run the hooked standby test for a program row and return whether it says recording."""
        machine = Stage3Machine(TWO_SIZES, {STANDBY_MODE_TEST: stock_answer})
        machine.put_settings(LIVE_SETTINGS, changes)
        machine.store(SETTINGS + 4, program, 4)
        return machine.run(0x02F8A9A0, {19: SETTINGS}, stop=0x02F8A9A4)

    def test_standby(self) -> None:
        """Each size and rate uses the recording mode in standby with its own three rows only."""
        programs = [
            base + offset for base in (0, 0x122, 0x244) for offset in range(0x118, 0x13A)
        ]
        for (size_class, base), rate in itertools.product(((10, 0x130), (9, 0x11C)), ALL_RATES):
            changes = {0x114: size_class, 0x650: rate}
            accepted = {item for item in programs if self.standby_answer(changes, item)}
            rows = {base + rate, base + rate + 0x122, base + rate + 0x244}
            self.assertEqual(accepted, rows if rate in TWO_SIZES.rates else set())
            for offset, value in ((0x11C, 2), (0x674, 2), (0x6A4, 1), (0x114, 7)):
                other = {**changes, offset: value}
                self.assertEqual(self.standby_answer(other, base + rate), 0)
                self.assertEqual(self.standby_answer(other, base + rate, 1), 1)


class TwoSizeIdTests(unittest.TestCase):
    """Id 10 is class 9 with aspect 3:2 everywhere, and the other ids are as in Stage 3.2."""

    @staticmethod
    def size_id(stage: StageCase, size_class: int, aspect: int) -> int:
        """Run the size lookup, whose table search is replaced by a scan of the patched table."""

        def search(machine: MiniAArch64) -> None:
            """Return the number of the first row with the size class."""
            wanted = machine.registers[1]
            rows = (word_at(stage.image, SIZE_ID_TABLE + 16 * index + 8) for index in range(12))
            found = (index for index, value in enumerate(rows) if value == wanted)
            machine.registers[0:19] = [next(found, 0xFF), *range(0x101, 0x113)]

        machine = Stage3Machine(stage)
        machine.stubs[SIZE_ID_LOOKUP] = search
        result = machine.run(SIZE_ID_WORD, {0: 3, 1: aspect, 4: size_class})
        if machine.registers[31] != MiniAArch64.STACK_TOP:
            raise AssertionError("the size lookup does not restore the stack pointer")
        return result

    def test_size_ids(self) -> None:
        """Class 9 in 3:2 is id 10, the two 6.2K sizes keep their ids and nothing else moves."""
        self.assertEqual(self.size_id(TWO_SIZES, CLASS_4K, 1), SIZE_ID_4K)
        self.assertEqual(self.size_id(TWO_SIZES, CLASS_6K2, 1), SIZE_ID_6K2)
        self.assertEqual(self.size_id(TWO_SIZES, CLASS_6K2, 3), 7)
        for size_class, aspect in itertools.product(range(6, 16), range(10)):
            if (size_class, aspect) != (CLASS_4K, 1):
                expected = self.size_id(FOUR_RATES, size_class, aspect)
                self.assertEqual(self.size_id(TWO_SIZES, size_class, aspect), expected)

    def test_aspects(self) -> None:
        """Both copies of the aspect rule give 3:2 for ids 5 and 10 and stock for the others."""
        for size_id in range(14):
            for start, stop, setter in (
                (0x0132C6C4, 0x0132BBA8, 0x012E9B30), (0x01329784, 0x01329704, None)
            ):
                machine = Stage3Machine(TWO_SIZES)
                given: list[int] = []
                if setter is not None:
                    machine.stubs[setter] = lambda item, log=given: log.append(item.registers[0])
                machine.run(start, {0: size_id, 20: RECORDER}, stop=stop)
                aspect = given[0] if setter else machine.load(RECORDER, 4)
                self.assertEqual(aspect, 1 if size_id in (5, 10) else 2, (hex(start), size_id))

    def test_menu_rules_read_id_10_as_4k_hq(self) -> None:
        """The four hooked rule functions read id 10 as id 8 and every other id unchanged."""
        for hook, size_id in itertools.product(
            (0x0113AAD0, 0x0113CA68, 0x0113CAC8, 0x0113CB58), range(14)
        ):
            machine = Stage3Machine(TWO_SIZES)
            machine.store(SETTINGS + 0xAC, size_id, 4)
            machine.run(hook, {0: SETTINGS}, stop=hook + 4)
            expected = SIZE_ID_4K_HQ if size_id == SIZE_ID_4K else size_id
            self.assertEqual((machine.registers[0], machine.registers[3]), (SETTINGS, expected))


class TwoSizeMenuTests(unittest.TestCase):
    """The ninth row and the rule tables offer 4K 3:2, and all other rows are those before it."""

    def test_screens(self) -> None:
        """On each screen 4K 3:2 follows the eight rows of Stage 3.2, and both ends are kept."""
        new, old = TWO_SIZES.image, FOUR_RATES.image
        for item, _, _ in SCREEN_ITEMS:
            rows, labels = word_at(new, item + 0x20), word_at(new, item + 0x28)
            ids = [word_at(new, rows + 16 * index) for index in range(10)]
            self.assertEqual(ids, [*STOCK_SIZE_IDS, SIZE_ID_6K2, SIZE_ID_4K, KEEP])
            for start, offset, size in ((rows, 0x20, 16), (labels, 0x28, 96)):
                before = word_at(old, item + offset)
                self.assertEqual(new[start : start + 8 * size], old[before : before + 8 * size])
                end = old[before + 8 * size : before + 9 * size]
                self.assertEqual(new[start + 9 * size : start + 10 * size], end)

    def test_label(self) -> None:
        """The new rows name text 0x141F and the two icons whose pictures the stub replaces."""
        slots = []
        for item, _, _ in SCREEN_ITEMS:
            labels = word_at(TWO_SIZES.image, item + 0x28)
            row = struct.unpack_from("<12Q", TWO_SIZES.image, labels + 8 * 96)
            slots.append((0x141F in row, [value & 0xFFFF for value in row if value >> 24 == 0xFF]))
        self.assertEqual(slots[0], (True, [0xC51, 0x193]))
        self.assertEqual(slots[1:], [slots[0], (True, [0xAC4])])
        pointers = {row[0]: row[2] for row in TWO_SIZES.profile.segment1_words[:2]}
        records = {icons.ICON_TABLE + 16 * number + 8 for number in (0x193, 0xAC4)}
        self.assertEqual(set(pointers), records)
        self.assertEqual(set(pointers.values()), {0x00C98000, 0x00C98A00})

    def test_rule_tables_are_used(self) -> None:
        """The firmware passes the new tables with one more column and one more row."""
        for start, stop, pointers, counts in (
            (0x0113AA80, 0x0113AAA0, (0x00C97B38, 0x00C97A00), (6, 13)),
            (0x0113C878, 0x0113C898, (0x01600A98, 0x00C96700), (12, 16)),
        ):
            machine = Stage3Machine(TWO_SIZES)
            machine.run(start, {}, stop=stop)
            self.assertEqual(tuple(machine.registers[2:4]), pointers)
            self.assertEqual(tuple(machine.registers[4:6]), counts)

    def test_codec_rules(self) -> None:
        """Eleven rows are those of Stage 3.2, and 4K 3:2 allows H.265 only."""
        table = TWO_SIZES.image[0x00C96700:0x00C96A00]
        self.assertEqual(table[:704], FOUR_RATES.image[0x016007D8 : 0x016007D8 + 704])
        row = struct.unpack_from("<16I", table, 704)
        self.assertEqual(row, (10, *(KEEP,) * 5, 4, 4, 3, *(KEEP,) * 4, 5, 5, 5))

    def test_size_rules(self) -> None:
        """Twelve columns are stock, and that of id 10 is a copy of 4K HQ."""
        rows = list(struct.iter_unpack("<13I", TWO_SIZES.image[0x00C97A00:0x00C97B6C]))
        stock = list(struct.iter_unpack("<12I", stock_ram()[0x01600688:0x016007D8]))
        self.assertEqual([row[:12] for row in rows], stock)
        column_ids = rows[-1]
        self.assertEqual(column_ids[12], SIZE_ID_4K)
        like = column_ids.index(SIZE_ID_4K_HQ, 4)
        self.assertEqual([row[12] for row in rows[:-1]], [row[like] for row in rows[:-1]])

    def test_frame_rate_rule(self) -> None:
        """4K 3:2 has the rates of 6.2K 3:2, and that rule is still the one of Stage 3.2."""
        for start, size_id in ((FRAME_RATE_RULE - 4, 5), (0x0160056C, 10)):
            rule = struct.unpack_from("<7I", TWO_SIZES.image, start)
            self.assertEqual(rule, (size_id, *FOUR_RATES.rate_rule))

    def test_other_rules_are_stock(self) -> None:
        """On the page of the stock rules only the words of Stage 3.2 and three more differ."""
        changed = {
            address
            for address in range(0x01600000, 0x01601000, 4)
            if word_at(TWO_SIZES.image, address) != word_at(FOUR_RATES.image, address)
        }
        self.assertEqual(changed, {0x0160056C, 0x01600580, 0x01600584})


class SettingsMachine(Stage3Machine):
    """Runs the hooked save, read and export calls on a model of the settings backup."""

    BLOCK, RESULT = 0x3000_0000_0000, 0x4000_0000_0000

    def __init__(self, backup: dict[int, int] | None = None) -> None:
        """Start as after power-on, with a given backup and cleared flags."""
        super().__init__(TWO_SIZES)
        self.read_status = 0
        for offset, value in (backup or {}).items():
            self.store(SETTINGS_BACKUP + offset, value, 1)
        self.stubs[SAVE_COPY] = self._copy_to_backup
        self.stubs[BACKUP_READ] = self._copy_from_backup

    def _copy_to_backup(self, _: MiniAArch64) -> None:
        """Copy as the firmware does and lose the registers that a call may change."""
        target, source, size = self.registers[:3]
        for index in range(size):
            self.store(target + index, self.load(source + index, 1), 1)
        self._return_result(0, self)

    def _copy_from_backup(self, _: MiniAArch64) -> None:
        """Copy from the backup unless a read error is set."""
        target, size, offset = self.registers[:3]
        for index in range(0 if self.read_status else size):
            value = self.load(SETTINGS_BACKUP + offset + index, 1)
            self.store(target + index, value, 1)
        self._return_result(self.read_status, self)

    def save(self, offset: int, values: tuple[int, ...]) -> tuple[int, ...]:
        """Save bytes and return what the backup holds."""
        for index, value in enumerate(values):
            self.store(self.BLOCK + index, value, 1)
        size = len(values)
        self.stored.clear()
        self.run(
            0x0149B370,
            {0: SETTINGS_BACKUP + offset, 1: self.BLOCK, 2: size, 21: offset, 22: size},
            stop=0x0149B374,
        )
        return self.backup(offset, size)

    def backup(self, offset: int, size: int = 2) -> tuple[int, ...]:
        """Return bytes of the backup."""
        return tuple(self.load(SETTINGS_BACKUP + offset + index, 1) for index in range(size))

    def read(self, offset: int, size: int = 2) -> tuple[int, ...]:
        """Read saved bytes back through the hooked call."""
        for index in range(size):
            self.store(self.RESULT + index, 0xEE, 1)
        status = self.run(0x014DACD4, {0: self.RESULT, 1: size, 2: offset}, stop=0x014DACD8)
        if status != self.read_status:
            raise AssertionError("the stub changes the status of the read")
        return tuple(self.load(self.RESULT + index, 1) for index in range(size))


class SavedSizeTests(unittest.TestCase):
    """The backup never holds a 3:2 size, so stock firmware starts after either of them."""

    def test_round_trip(self) -> None:
        """In the main block and all seven banks RAM gets the choice and the backup its partner."""
        machine = SettingsMachine()
        choices = (*SAVED_PARTNERS, *STOCK_SAVED_SIZES)
        for offset, choice in itertools.product(SAVED_OFFSETS, choices):
            saved = SAVED_PARTNERS.get(choice, choice)
            self.assertEqual(machine.save(offset, choice), saved, (hex(offset), choice))
            self.assertEqual(machine.read(offset), choice)

    def test_places_are_independent(self) -> None:
        """Each bank keeps its own size while the others change."""
        machine = SettingsMachine()
        sizes = dict(zip(SAVED_OFFSETS, itertools.cycle((*SAVED_PARTNERS, (0x0C, 0)))))
        for offset, choice in sizes.items():
            machine.save(offset, choice)
        for offset, choice in sizes.items():
            self.assertEqual(machine.read(offset), choice)
            self.assertEqual(machine.backup(offset), SAVED_PARTNERS.get(choice, choice))

    def test_power_on(self) -> None:
        """The flags are lost with the power, so the camera starts in the 16:9 partner."""
        for offset, (choice, partner) in itertools.product(SAVED_OFFSETS, SAVED_PARTNERS.items()):
            saved = SettingsMachine().save(offset, choice)
            restarted = SettingsMachine(dict(enumerate(saved, start=offset)))
            self.assertEqual(restarted.read(offset), partner)

    def test_choosing_the_partner_after_3_2(self) -> None:
        """A partner that the user selects is not turned back into 3:2."""
        for choice, partner in SAVED_PARTNERS.items():
            machine = SettingsMachine()
            machine.save(0x451, choice)
            machine.save(0x451, partner)
            self.assertEqual(machine.read(0x451), partner)

    def test_bytes_around_the_size(self) -> None:
        """Longer, shorter and shifted transfers change the two bytes only."""
        for choice, partner in SAVED_PARTNERS.items():
            machine = SettingsMachine()
            block = (0x55, *choice, 0x66, 0x77)
            self.assertEqual(machine.save(0x450, block), (0x55, *partner, 0x66, 0x77))
            self.assertEqual(machine.read(0x450, 5), block)
            self.assertEqual(machine.read(0x451, 1), choice[:1])
            self.assertEqual(machine.read(0x452, 1), choice[1:])
            self.assertEqual(machine.read(0x453, 2), (0x66, 0x77))
            self.assertEqual(machine.save(0x600, choice), choice)

    def test_read_error(self) -> None:
        """A failed read is passed on, and the stub leaves the target alone."""
        machine = SettingsMachine()
        machine.save(0x451, (6, 2))
        machine.read_status = 0xFFFFFFC1
        self.assertEqual(machine.read(0x451), (0xEE, 0xEE))

    def test_stub_writes_its_flags_and_the_two_bytes_only(self) -> None:
        """The flags lie in the free bytes behind the table, inside the menu partition."""
        machine = SettingsMachine()
        machine.save(0x451, (6, 2))
        stored = {address for address in machine.stored if address < 1 << 32}
        backup = {SETTINGS_BACKUP + 0x451, SETTINGS_BACKUP + 0x452}
        self.assertLessEqual(backup, stored)
        self.assertLessEqual(stored - backup, set(SAVE_FLAGS))
        edits = {blob.address: blob.address + len(blob.data) for blob in TWO_SIZES.plan.blobs}
        for start, end in edits.items():
            self.assertTrue(end <= SAVE_FLAGS.start or start >= SAVE_FLAGS.stop, hex(start))

    def test_pc_backup(self) -> None:
        """The exported copy holds the partners in all eight places and stock sizes unchanged."""
        for choice in (*SAVED_PARTNERS, *STOCK_SAVED_SIZES):

            def export(machine: MiniAArch64, pair: tuple[int, int] = choice) -> None:
                """Fill the export buffer as the replaced function does."""
                for offset, index in itertools.product(SAVED_OFFSETS, (0, 1)):
                    machine.store(PC_BACKUP + offset + index, pair[index], 1)
                machine.registers[0:19] = range(0x101, 0x114)

            machine = Stage3Machine(TWO_SIZES)
            machine.stubs[EXPORT_COPY] = export
            machine.run(0x012E3B2C, {0: PC_BACKUP}, stop=0x012E3B30)
            for offset in SAVED_OFFSETS:
                pair = tuple(machine.load(PC_BACKUP + offset + index, 1) for index in (0, 1))
                self.assertEqual(pair, SAVED_PARTNERS.get(choice, choice))


class TwoSizeLiveViewTests(unittest.TestCase):
    """The live view keeps 3:2 in standby and during Touch-AF, and stock sizes are stock."""

    STATES = tuple(
        itertools.product((0, 1), (0x0C, 0x0D, 0x0E, 0x0F), (THREE_BY_TWO_PAIR, 0x00090010))
    )

    @staticmethod
    def is_open(state: tuple[int, int, int]) -> bool:
        """Return whether a live-view state is that of a 3:2 movie size."""
        flag, screen, pair = state
        return flag == 1 and screen in (0x0D, 0x0F) and pair == THREE_BY_TWO_PAIR

    @staticmethod
    def machine(state: tuple[int, int, int], stock: bool = False) -> Stage3Machine:
        """Return an emulator with the live-view flag, screen and aspect pair in memory."""
        machine = Stage3Machine(TWO_SIZES)
        if stock:
            machine.image = VERIFIER.image
        places = (LIVE_VIEW_FLAG, LIVE_VIEW_SCREEN, LIVE_VIEW_PAIR)
        for address, value in zip(places, state, strict=True):
            machine.store(address, value, 4)
        return machine

    def test_touch_af(self) -> None:
        """An AF scan takes the 16:9 crop in stock, and keeps the crop only for 3:2 sizes."""
        for state, scan in itertools.product(self.STATES, range(8)):
            results = []
            for stock in (True, False):
                machine = self.machine(state, stock)
                registers = {0: scan, 19: 0x111, 20: 0x222}
                results.append(machine.run(0x02E8B3C4, registers, stop=0x02E8B3D0))
            self.assertEqual(results[0], 0x222 if scan == 5 else 0x111)
            kept = scan == 5 and self.is_open(state)
            self.assertEqual(results[1], 0x111 if kept else results[0], (state, scan))

    def test_crop(self) -> None:
        """Crop case 8 becomes 0x13 for 3:2, and all others keep the stock result."""
        for state, case in itertools.product(self.STATES, (7, 8, 9, 0x16)):
            machine = self.machine(state)
            result = machine.run(0x02E8B26C, {19: case}, stop=0x02E8B270)
            self.assertEqual(result, 0x13 if case == 8 and self.is_open(state) else 0x0F)

    def test_aspect(self) -> None:
        """The rule that forces 16:9 leaves a 3:2 pair alone while a 3:2 size is active."""
        for screen, given, current in itertools.product(
            (8, 9, 0x0D, 0x0E, 0x0F, 0x10, 0x11), (THREE_BY_TWO_PAIR, 0x00040003),
            (THREE_BY_TWO_PAIR, 0x00090010),
        ):
            results = []
            for stock in (True, False):
                machine = self.machine((1, screen, current), stock)
                machine.store(RECORDER, given, 4)
                machine.run(0x02EC0874, {0: screen, 1: RECORDER})
                results.append(machine.load(RECORDER, 4))
            kept = screen in (0x0D, 0x0F) and given == current == THREE_BY_TWO_PAIR
            self.assertEqual(results[1], given if kept else results[0], (screen, given, current))

    def test_release(self) -> None:
        """For 3:2 the frame in W19 is given back, and otherwise the stock call is made."""
        for state in self.STATES:
            machine = self.machine(state)
            calls: list[tuple[int, int, int, int]] = []
            for target in (0x02FE5E64, 0x02EC4A18):
                machine.stubs[target] = lambda item, target=target, log=calls: log.append(
                    (target, *item.registers[:3])
                )
            machine.run(0x02F0BC5C, {0: 7, 1: 0x16, 2: 9, 19: 0x33}, stop=0x02F0BC60)
            wanted = (0x02FE5E64, 0x33) if self.is_open(state) else (0x02EC4A18, 7)
            self.assertEqual([call[:2] for call in calls], [wanted])
            self.assertEqual(calls[0][2:], (0x16, 9))


class WrittenLaterMachine(Stage3Machine):
    """Runs a stub that patches memory loaded after the card image and logs its cache calls."""

    def __init__(self, words: dict[int, int], results: dict[int, int]) -> None:
        """Hold the words as loaded and replace the cache functions and the given ones."""
        super().__init__(TWO_SIZES, results)
        self.cache_calls: list[tuple[int, ...]] = []
        for address, value in words.items():
            self.store(address, value, 4)
        self.words = tuple(words)
        self.stubs[CLEAN_CACHE_LINE] = self._clean
        self.stubs[INVALIDATE_CODE_CACHE] = self._invalidate

    def _clean(self, _: MiniAArch64) -> None:
        """Note address, size and the word that is in memory at this moment."""
        address, size = self.registers[:2]
        self.cache_calls.append((address, size, self.load(address, 4)))
        self._return_result(0, self)

    def _invalidate(self, _: MiniAArch64) -> None:
        """Note the call that makes changed code visible."""
        self.cache_calls.append(())
        self._return_result(0, self)

    def values(self) -> list[int]:
        """Return the current words."""
        return [self.load(address, 4) for address in self.words]


class TwoSizePlaybackTests(unittest.TestCase):
    """The new stub writes 14 overlay words for both 3:2 sizes, or none."""

    rows = stage3.STAGE3_3_OVERLAY_WORDS
    stock = {row[0]: row[1] for row in rows}
    new = [row[2] for row in rows]

    def map_overlay(
        self, words: dict[int, int], size: int = OVERLAY_SIZE, result: int = 0
    ) -> WrittenLaterMachine:
        """Run the hooked mapping call, whose status must be passed on."""
        machine = WrittenLaterMachine(words, {OVERLAY_MAPPER: result})
        status = machine.run(0x014D901C, {0: 0x04E70000, 1: size}, stop=0x014D9020)
        self.assertEqual(status, result)
        self.assertEqual(machine.registers[31], MiniAArch64.STACK_TOP)
        return machine

    def test_table_in_the_stub(self) -> None:
        """The blob holds 14 rows and an end mark, and the first five rows are those of Stage 2."""
        data = TWO_SIZES.image[0x00C978A0:0x00C97954]
        rows = list(struct.iter_unpack("<3I", data))
        self.assertEqual(rows, [*(row[:3] for row in self.rows), (0, 0, 0)])
        self.assertEqual((len(self.rows), self.rows[:5]), (14, stage2.PLAYBACK_OVERLAY_WORDS))

    def test_code_words(self) -> None:
        """The four code words replace instructions by the documented ones."""
        texts = {
            address: disassemble(struct.pack("<I", new), address)
            for address, _, new, _ in self.rows[10:]
        }
        self.assertEqual(
            texts,
            {
                0x0570C17C: ["add w3, w1, w1, lsl #1"],
                0x0570C180: ["cmp w3, w2, lsl #1"],
                0x0570C188: ["nop"],
                0x05255174: ["mov w0, #0x154"],
            },
        )

    def test_writes_and_cleans_every_word(self) -> None:
        """Each word is cleaned after its store, and the code cache is invalidated once, last."""
        machine = self.map_overlay(self.stock)
        self.assertEqual(machine.values(), self.new)
        cleaned = [(address, 4, new) for address, _, new, _ in self.rows]
        self.assertEqual(machine.cache_calls, [*cleaned, ()])

    def test_all_or_nothing(self) -> None:
        """A failed or short mapping or a single other word leaves the overlay as it is."""
        cases = [(self.stock, OVERLAY_SIZE, 7), (self.stock, 0x1000, 0)]
        cases += [({**self.stock, address: 0x1234}, OVERLAY_SIZE, 0) for address in self.stock]
        for words, size, result in cases:
            machine = self.map_overlay(words, size, result)
            self.assertEqual(machine.values(), list(words.values()))
            self.assertEqual(machine.cache_calls, [])

    def test_earlier_stages_keep_five_words(self) -> None:
        """Stage 3.1 and 3.2 still check and write the words of Stage 2 only."""
        for stage in (THREE_RATES, FOUR_RATES):
            self.assertEqual(stage.profile.overlay_words, stage2.PLAYBACK_OVERLAY_WORDS)
            self.assertEqual(stage.profile.segment1_words, ())


class Segment1Tests(unittest.TestCase):
    """The icon pointers and the label are written after Segment 1 has come from flash."""

    rows = stage3.SEGMENT1_WORDS
    stock = {row[0]: row[1] for row in rows}

    def finish_load(self, words: dict[int, int]) -> WrittenLaterMachine:
        """Run the hooked last call of the load and require that the stock call is still made."""
        machine = WrittenLaterMachine(words, {})
        calls: list[int] = []
        machine.stubs[SEGMENT1_LAST_CALL] = lambda item: calls.append(item.registers[0])
        registers = {0: 0x01AB2500, 19: 0x1919, 20: 0x2020}
        machine.run(SEGMENT1_LOAD_END, registers, stop=SEGMENT1_LOAD_END + 4)
        self.assertEqual(calls, [0x01AB2500])
        self.assertEqual(machine.registers[19:21], [0x1919, 0x2020])
        self.assertEqual(machine.registers[31], MiniAArch64.STACK_TOP)
        return machine

    def test_table_in_the_stub(self) -> None:
        """The blob holds the nine rows and an end mark."""
        rows = list(struct.iter_unpack("<3I", TWO_SIZES.image[0x00C97C00:0x00C97C78]))
        self.assertEqual(rows, [*(row[:3] for row in self.rows), (0, 0, 0)])

    def test_writes_and_cleans_every_word(self) -> None:
        """All nine words change, and each is cleaned after its store."""
        machine = self.finish_load(self.stock)
        self.assertEqual(machine.values(), [row[2] for row in self.rows])
        cleaned = [(address, 4, new) for address, _, new, _ in self.rows]
        self.assertEqual(machine.cache_calls, cleaned)

    def test_all_or_nothing(self) -> None:
        """A single other word leaves Segment 1 stock, and the camera still starts."""
        for address in self.stock:
            words = {**self.stock, address: 0x1234}
            machine = self.finish_load(words)
            self.assertEqual((machine.values(), machine.cache_calls), (list(words.values()), []))

    def test_text(self) -> None:
        """The slot of text 0x141F then holds the label and its end mark."""
        words = [row[2] for row in self.rows if LABEL_TEXT <= row[0] < LABEL_TEXT + 24]
        text = struct.pack("<6I", *words).decode("utf-16-le")
        self.assertEqual(text, "3840 x 2560\0")

    def test_no_stage_edits_segment_1_in_the_image(self) -> None:
        """Such an edit would be lost on the camera."""
        for stage in ALL_STAGES:
            parts = stage2.select_subsystem_plans(EVERYTHING, stage.plans)
            self.assertEqual(stage2.segment1_errors(parts), [])

    def test_missing_or_other_file(self) -> None:
        """Without stock Segment 1 there is no Stage 3.3, and the reason is named."""
        read = stage2.read_segment1.__wrapped__
        with tempfile.TemporaryDirectory() as scratch:
            path = Path(scratch) / "stream-024a0274.bin"
            with mock.patch.object(stage2, "SEGMENT1_FILE", path):
                with self.assertRaisesRegex(ValueError, "Segment 1 .* is not unpacked at"):
                    read()
                path.write_bytes(b"other firmware")
                with self.assertRaisesRegex(ValueError, "has SHA-256 .* expected bc4ed69b"):
                    read()

    @unittest.skipUnless(STOCK_FFBOOT.is_file(), "the stock card is missing")
    def test_file_is_segment_1_of_the_stock_card(self) -> None:
        """The unpacked file fills the range exactly and equals the packaged stock image."""
        start, end = stage2.SEGMENT1.start, stage2.SEGMENT1.end
        self.assertEqual((start, end), (0x00580000, 0x00C7F1F8))
        self.assertTrue(STOCK_FFBOOT.read_bytes()[start:end] == stage2.read_segment1())


class IconTests(unittest.TestCase):
    """The two new icons are made of stock outlines that are moved by whole units."""

    donors = (
        icons.MENU_4K_16_9, icons.MENU_6K2_3_2,
        icons.QUICK_4K_16_9, icons.QUICK_4K_HQ, icons.QUICK_6K2_3_2,
    )

    @staticmethod
    def blob(address: int) -> bytes:
        """Return the bytes of one icon of the plan."""
        (data,) = (blob.data for blob in TWO_SIZES.plans[MENU].blobs if blob.address == address)
        return data

    def test_composed_icons_are_the_blobs(self) -> None:
        """Both files start with the magic word and are what the plan contains."""
        segment1 = stage2.read_segment1()
        for address, data in (
            (0x00C98000, icons.compose_menu_icon(segment1)),
            (0x00C98A00, icons.compose_quick_menu_icon(segment1)),
        ):
            self.assertEqual(self.blob(address), data)
            self.assertEqual(data[:4], b"GVFF")

    def test_donors(self) -> None:
        """The donors are the icons in the stock labels of 4K 16:9, 4K HQ and 6.2K 3:2."""
        main = {row[2] & 0xFFFF for row in stage2.MAIN_MENU_LABELS}
        quick = {row[4] & 0xFFFF for row in stage2.QUICK_MENU_LABELS}
        self.assertLessEqual(set(self.donors[:2]), main)
        self.assertLessEqual(set(self.donors[2:]), quick)

    def test_stock_icons_survive_a_round_trip(self) -> None:
        """Reading and writing a donor changes nothing but unused bytes behind the commands."""
        segment1 = stage2.read_segment1()
        for number in self.donors:
            icon = icons.read_icon(segment1, number)
            data = icon.to_bytes()
            record = icons.ICON_TABLE + 16 * number + 8 - stage2.SEGMENT1.start
            start = word_at(segment1, record) - stage2.SEGMENT1.start
            stock = segment1[start : start + len(data)]
            unused: set[int] = set()
            position = len(icon.prologue)
            for path in icon.paths:
                commands = sum(len(contour.commands) for contour in path.contours)
                end = position + icons.PATH_STYLE_SIZE + 8 + commands
                unused |= set(range(end, end + 4 - commands % 4))
                position += len(path.to_bytes())
            unused |= set(range(position, len(data)))
            changed = {index for index in range(len(data)) if data[index] != stock[index]}
            self.assertLessEqual(changed, unused, hex(number))

    def shapes(self, icon: icons.VectorIcon) -> list[tuple[bytes, tuple[float, ...]]]:
        """Return every contour as drawn from its own first point, rounded to 1/1000 unit."""
        result = []
        for contour in (item for path in icon.paths[1:] for item in path.contours):
            left, top = contour.coordinates[:2]
            moved = contour.moved(-left, -top).coordinates
            result.append((contour.commands, tuple(round(value, 3) + 0.0 for value in moved)))
        return result

    def test_every_outline_is_stock(self) -> None:
        """No contour of the new icons has a shape that the donors do not have."""
        segment1 = stage2.read_segment1()
        stock: set[bytes] = set()
        points: dict[bytes, list[tuple[float, ...]]] = {}
        for number in self.donors:
            for commands, values in self.shapes(icons.read_icon(segment1, number)):
                stock.add(commands)
                points.setdefault(commands, []).append(values)
        for address, count in ((0x00C98000, 16), (0x00C98A00, 16)):
            icon = self.parse(self.blob(address))
            shapes = self.shapes(icon)
            self.assertEqual(len(shapes), count)
            for commands, values in shapes:
                self.assertIn(commands, stock)
                distance = min(
                    max(abs(first - second) for first, second in zip(values, other, strict=True))
                    for other in points[commands]
                )
                self.assertLess(distance, 0.002)

    @staticmethod
    def parse(data: bytes) -> icons.VectorIcon:
        """Read a composed icon through a one-entry icon table."""
        table = icons.ICON_TABLE - stage2.SEGMENT1.start
        segment = bytearray(table + 16) + data
        struct.pack_into("<Q", segment, table + 8, stage2.SEGMENT1.start + table + 16)
        return icons.read_icon(bytes(segment), 0)

    def test_drawing_boxes(self) -> None:
        """The icons are 66x32 and 80x48 units, and every outline lies inside the box."""
        for address, size in ((0x00C98000, (66, 32)), (0x00C98A00, (80, 48))):
            icon = self.parse(self.blob(address))
            left, top, right, bottom = struct.unpack_from("<4f", icon.prologue, icons.BOX_OFFSET)
            self.assertEqual((right - left, top - bottom), size)
            for contour in icon.paths[1].contours:
                self.assertTrue(all(left <= x <= right for x in contour.coordinates[::2]))
                self.assertTrue(all(bottom <= y <= top for y in contour.coordinates[1::2]))


class TwoSizeCardTests(CardTests):
    """The option --preset 3.3 packages Stage 3.3 and names every word written later."""

    stage = TWO_SIZES

    def check_words_written_on_the_camera(self, manifest: dict[str, Any]) -> None:
        """The manifest lists 19 words with both values, 14 overlay words and 9 of Segment 1."""
        second = {
            int(row["address"], 16): int(row["open_gate_4k_value"], 16)
            for row in manifest["menu_switched_words"]
        }
        self.assertEqual(second, open_gate_words(CLASS_4K))
        self.assertEqual(len(second), 19)
        for name, rows, path in (
            ("playback_overlay", stage3.STAGE3_3_OVERLAY_WORDS, stage2.PLAYBACK_OVERLAY_FILE),
            ("segment1_reload", stage3.SEGMENT1_WORDS, stage2.SEGMENT1_FILE),
        ):
            entry = manifest[name]
            words = [
                (int(row["address"], 16), int(row["value"], 16))
                for row in entry["expected_live_words"]
            ]
            self.assertEqual(words, [(row[0], row[2]) for row in rows])
            self.assertEqual(entry["stream"], path.name)
            self.assertEqual(entry["checked_sha256"], sha256_hex(path.read_bytes()))

    def test_missing_segment_1(self) -> None:
        """Without the unpacked file the command fails with the reason and writes nothing."""
        missing = ValueError("Segment 1 of the firmware is not unpacked")
        self.addCleanup(stage3.stage3_profile.cache_clear)
        stage3.stage3_profile.cache_clear()
        with mock.patch.object(stage3, "read_segment1", side_effect=missing):
            code, output = self.run_command()
        self.assertEqual(code, 1)
        self.assertIn("BUILD FAILED: Segment 1 of the firmware is not unpacked", output)
        self.assertFalse(self.out_dir.exists())


if __name__ == "__main__":
    unittest.main()
