"""Tests for the Stage 3 composition: codecs, bitrates and frame rates for 6.2K 3:2.

A StageCase holds what is expected of one preset. The tests are written against Stage 3.1, and
each class that depends on the preset has a subclass that repeats all of its tests for Stage 3.2.

The tables are compared with their two reports, with the stock image and with the Stage 2 image.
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
from capstone.arm64 import ARM64_CC_NE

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
    SECTION5_MAPPER,
    SIZE_ID_BLOB,
    SIZE_ID_BYTES,
    StubMachine,
    stock_word,
    word_at,
)
from tests.test_stage2_lifecycle_patch import full_image as stage2_image

CORE, MENU, LIVEVIEW, PLAYBACK = Subsystem
CODEC_REPORT = REPO_ROOT / "analysis/s3_codecs_bitrates.md"
FRAME_RATE_REPORT = REPO_ROOT / "analysis/s3_fps_row49.md"
STAGE2_SHA256 = "d4f15df86c2f558bd25b772087ec03bb22c2583b2d6c6fd5cbf62dfc248eea7b"
STAGE3A_SHA256 = "1fa4665876bb17e676e2b1bb4f96c30e2b7ef4ba19f16e2ac9d0457822504708"
STUBS_BASE, STUBS_SIZE = 0x00C94000, 464
BLOB_COUNTS = {CORE: 3, MENU: 10, LIVEVIEW: 1, PLAYBACK: 1}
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
    holds one entry for each of them. The mode rows belong to the modes 0xCF to 0xD2.
    """

    preset: Stage3Preset
    build_arguments: tuple[str, ...]
    manifest_name: str
    report_step: int
    published_count: int
    back_to_stock: tuple[int, ...]
    word_counts: tuple[int, int, int, int]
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
        return stage3.STAGE3_PROFILES[self.preset]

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


THREE_RATES = StageCase(
    preset=Stage3Preset.STAGE_3_1,
    build_arguments=(),
    manifest_name="stage3_1_build_manifest.json",
    report_step=0,
    published_count=43,
    back_to_stock=BACK_TO_STOCK,
    word_counts=(102, 52, 5, 1),
    image_sha256="2a5f6cadd676d2164376d244984e50230660da66d6ea3122c655f9630c7b3902",
    stubs_sha256="2169e0e8dafd0865f6e452a361de01623c17812e27766bd28b80922d56c14a6d",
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
    image_sha256="992b85575261529f0e56b0143d2ef2f5b8268568508bef9a716d723164cd83e9",
    stubs_sha256="ee7d4ee5450ce65bf3644bede5c5756f768ecc733e4954eaf2819fac2bcc0292",
    rates=(1, 2, 3, 4),
    mode_rows=(94, 92, 99, 99),
    rate_rule=(KEEP, KEEP, KEEP, KEEP, 2, 3),
    changed_rule_words=6,
)
STOCK_MODES = {row[0]: row[1] for row in stage3.SWITCHED_FIELDS}


class Stage3Machine(StubMachine):
    """Emulator of a Stage 3 image that also notes the address of every store."""

    def __init__(self, stage: StageCase, stub_results: dict[int, int] | None = None) -> None:
        """Replace each function in stub_results by its result and add CSET."""
        super().__init__({})
        self.image = full_view(stage.preset)
        self.stored: set[int] = set()
        self._handlers["cset"] = self._set_if_different
        for address, result in (stub_results or {}).items():
            self.stubs[address] = functools.partial(self._return_result, result)

    def store(self, address: int, value: int, size: int) -> None:
        """Write to the overlay memory and note the address."""
        self.stored.add(address)
        super().store(address, value, size)

    def _set_if_different(self, instruction: CsInsn) -> None:
        """Execute CSET for NE."""
        if instruction.cc != ARM64_CC_NE:
            raise self._unsupported(instruction)
        self._assign(instruction, instruction.operands[0], int(not self.zero_flag))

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
    words = {address: machine.load(address, 4) for address in STOCK_MODES}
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
        """Stage 3.1 has 160 words, Stage 3.2 has 179, and both have 15 blobs."""
        plan = self.stage.plan
        totals = {Stage3Preset.STAGE_3_1: 160, Stage3Preset.STAGE_3_2: 179}
        self.assertEqual(len(plan.words), totals[self.stage.preset])
        self.assertEqual(len(plan.blobs), 15)
        self.assertEqual(
            plan.name, f"{self.stage.name}: core_recording + menu + liveview + playback"
        )
        parts = stage2.select_subsystem_plans(EVERYTHING, self.stage.plans)
        counts = {part.subsystem: len(part.plan.words) for part in parts}
        self.assertEqual(counts, dict(zip(Subsystem, self.stage.word_counts, strict=True)))
        self.assertEqual({part.subsystem: len(part.plan.blobs) for part in parts}, BLOB_COUNTS)

    def test_no_shared_byte(self) -> None:
        """No two of the 175 or 194 edits touch the same byte."""
        plan = self.stage.plan
        spans = [range(edit.address, edit.address + 4) for edit in plan.words]
        spans += [range(blob.address, blob.address + len(blob.data)) for blob in plan.blobs]
        covered = {address for span in spans for address in span}
        self.assertEqual(len(covered), sum(len(span) for span in spans))
        self.assertTrue(covered.isdisjoint((*STOCK_MODES, *MODE_D6_ADDRESSES)))

    def test_blob_digests(self) -> None:
        """All Stage 2 blobs are kept byte for byte, and only the new stubs are added."""
        old = stage2.compose_stage2_plan(EVERYTHING, stock_ram())
        new = self.stage.plan
        added = set(new.blobs) - set(old.blobs)
        self.assertLess(set(old.blobs), set(new.blobs))
        rows = [(blob.address, len(blob.data), sha256_hex(blob.data)) for blob in added]
        self.assertEqual(rows, [(STUBS_BASE, STUBS_SIZE, self.stage.stubs_sha256)])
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


class PresetTests(unittest.TestCase):
    """The presets differ in what 29.97p needs, and Stage 3.1 stays the default."""

    def test_profiles(self) -> None:
        """Each preset has a profile with its own name and manifest."""
        self.assertEqual(set(stage3.STAGE3_PROFILES), set(Stage3Preset))
        for stage in (THREE_RATES, FOUR_RATES):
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
        for address in (*STOCK_MODES, *MODE_D6_ADDRESSES):
            row = (address, stock_word(address), 1, "static mode word")
            parts = (SubsystemPlan(PLAYBACK, stage2.edit_table("playback", data=(row,))),)
            (error,) = stage2.static_mode_errors(parts, EVERYTHING, self.stage.profile)
            self.assertIn(f"playback edits word {address:#x}, which must stay stock", error)

    def test_blob_in_the_new_partition(self) -> None:
        """Another subsystem may not use the partition, and nobody the space behind it."""
        for address, touched in (
            (0x00C95000, "multi_rate_stubs (active)"), (0x00C96000, "unassigned (unassigned)")
        ):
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
        """In 48 runs the code stores to the ten switched words only, and all are writable."""
        mappings = self.section5_mappings(self.stage.image)
        for aspect, rate, codec in itertools.product((1, 2), ALL_RATES, (0, 1)):
            for before in (STOCK_MODES, self.stage.open_gate_modes):
                changes = {0x11C: aspect, 0x650: rate, 0x674: codec}
                _, _, stored = convert(self.stage, changes, before)
                self.assertEqual(stored, set(STOCK_MODES))
                self.assertTrue(all(self.writable(mappings, address) for address in stored))

    def test_mapping_word(self) -> None:
        """The write access fix of Stage 2 is in the image."""
        self.assertEqual(stock_word(0x0292FFDC), 0x52800022)
        self.assertEqual(word_at(self.stage.image, 0x0292FFDC), 0x52800062)


class FourRateMemoryAccessTests(MemoryAccessTests):
    """The settings stub of Stage 3.2 writes the same words, and they are writable."""

    stage = FOUR_RATES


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
            self.run_command("--preset", "3.3")
        self.assertEqual(caught.exception.code, 2)
        self.assertFalse(self.out_dir.exists())

    def test_probe_words(self) -> None:
        """Each edit outside the core has a probe, and no probe reads a switched word."""
        parts = stage2.select_subsystem_plans(EVERYTHING, self.stage.plans)
        probes = stage2.probe_words(parts, self.stage.profile)
        addresses = [address for _, address in probes]
        self.assertEqual(len(set(addresses)), len(addresses))
        self.assertTrue(set(STOCK_MODES).isdisjoint(addresses))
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
        self.assertEqual(manifest["blob_edits"], sum(BLOB_COUNTS.values()))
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


class FourRateCardTests(CardTests):
    """The option --preset 3.2 packages Stage 3.2 with its own manifest."""

    stage = FOUR_RATES


if __name__ == "__main__":
    unittest.main()
