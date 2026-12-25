"""Tests for the Stage 2 composition: tables, partitions, collisions, dependencies and cards.

The menu, live view and playback tables are compared with their reports and with the stock image.
Parts of the stubs run in the project's small AArch64 emulator. Tests that build a card are
skipped when fujimod-sd-card or the stock card is missing.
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
from collections.abc import Callable, Mapping
from dataclasses import replace
from pathlib import Path
from typing import Any
from unittest import mock

from capstone import CsInsn
from capstone.arm64 import ARM64_CC_EQ

from opengate import phase2_patch as phase2
from opengate import phase3_patch as phase3
from opengate import stage2_lifecycle_patch as stage2
from opengate.memory_verifier import (
    RECORD_STRIDE,
    RESIDENT_LOADER,
    InvariantCode,
    MiniAArch64,
)
from opengate.phase2_patch import CardBuildInputs, RamPatchPlan, encode_aarch64_b
from opengate.stage2_lifecycle_patch import PartitionState, Subsystem, SubsystemPlan
from tests.test_phase2_patch import (
    REPO_ROOT,
    SD_CARD_TOOL,
    STOCK_FFBOOT,
    VERIFIER,
    disassemble,
    sha256_hex,
    stock_ram,
)

CORE, MENU, LIVEVIEW, PLAYBACK = Subsystem
TABLES = stage2.LIFECYCLE_PLANS
EVERYTHING = frozenset(Subsystem)
SUBSETS = tuple(
    frozenset(subset)
    for size in range(1, 5)
    for subset in itertools.combinations(Subsystem, size)
)
VALID_SUBSETS = tuple(
    subset for subset in SUBSETS if CORE in subset or subset == frozenset({PLAYBACK})
)
PARTITION_ROWS = (
    ("debug_gate", 0x00C90000, 0x00C9007F),
    ("legacy_phase2_hook", 0x00C90080, 0x00C900D7),
    ("pool_mode_stub", 0x00C900D8, 0x00C900FF),
    ("variant9_araw", 0x00C90100, 0x00C902FF),
    ("menu_reloc", 0x00C90300, 0x00C91FFF),
    ("liveview_stubs", 0x00C92000, 0x00C92FFF),
    ("playback_stubs", 0x00C93000, 0x00C93FFF),
    ("unassigned", 0x00C94000, 0x00CCFFFF),
)
MODE_D6_ADDRESSES = (0x036DD490, 0x037902F4, 0x032F7FD0, 0x03790304)
MODE_D2_STOCK = {0x036DD470: 0x3F, 0x03790294: 0x14, 0x032F7FCC: 0x22222222}
MODE_D2_OPEN_GATE = {0x036DD470: 0x63, 0x03790294: 0x08, 0x032F7FCC: 0x22220E22}
HOOK_CALL = 0x014E9838
HOOK_CALL_TO_MENU = 0x97DE9DCB
MAPPING_ROW = (0x0292FFDC, 0x52800022, 0x52800062)
MAPPING_WORD = MAPPING_ROW[0]
SIZE_ID_ROW = (0x013256FC, 0xA9BF7BFD, 0x17E5AE95)
SIZE_ID_WORD = SIZE_ID_ROW[0]
SIZE_ID_BLOB = 0x00C91150
SIZE_ID_BYTES = bytes.fromhex("9f280071a10000543f04007160000054e0008052c0035fd6fd7bbfa965511a14")
SIZE_ID_SHA256 = "27114556d28d93b0b89cb54698083fc7761ddab804916fc20ce4e3c29fae2cd9"
SIZE_ID_LOOKUP = 0x01135948
SIZE_ID_TABLE = 0x01766B10
MAPPING_CALL_END = 0x0292FFF4
SECTION5_MAPPER = 0x0292FF78
MAPPED_RANGE = (0x030D7000, 0x03717000)
READ_ONLY, READ_WRITE = 1, 3
HOOK_BLOB = 0x00C90080
SIZE_CLASS_WORD = 0x01ACF7D4
RETURN = 0xD65F03C0
FREE_CODE = 0x02E8396C
STOCK_FFBOOT_SHA256 = "776150e1368ad7ed5f7dc3bf180e3bc99f6adbd4d0e65070d9da0ac9d3b25987"
LIST_SHA256 = "40a7c97ef6fe98508a2acad3918413db46870cb5c50145db8aafadb3b6bb23b4"
MAIN_LABEL_SHA256 = "3d0fb3379f9765b167f7f4ab66364e1aaef1e93ce51244b59cf9793d83428b3c"
BLOB_ROWS = {
    MENU: (
        (0x00C90300, 144, LIST_SHA256),
        (0x00C90390, 864, MAIN_LABEL_SHA256),
        (0x00C906F0, 144, LIST_SHA256),
        (0x00C90780, 864, MAIN_LABEL_SHA256),
        (0x00C90AE0, 144, LIST_SHA256),
        (0x00C90B70, 864, "71b6eeda7801f9c04a3da25cceab95ac73becc185e004c14e291dd52a7eab161"),
        (0x00C90F00, 584, "36156bc4b81a4110e582946140848dfad5f2e419d4a8d9d82c2a0e20eca15bc9"),
        (SIZE_ID_BLOB, 32, SIZE_ID_SHA256),
        (0x00C91200, 80, "39650cc2db467248338881461fa6ea6814443dba738afff8153255ad40211988"),
    ),
    LIVEVIEW: (
        (0x00C92000, 344, "c59f045b210e3aae53060667c7d6203a1050fdc4954bc20a1044647df20498a4"),
    ),
    PLAYBACK: (
        (0x00C93000, 200, "7634023a125872908ff62b614a0c09f031f56f46a53b6d2accce1c10bda02ce8"),
    ),
}
WORD_COUNTS = {CORE: 106, MENU: 31, LIVEVIEW: 5, PLAYBACK: 1}
CORE_BLOB_COUNT = 4
WORDS_LEFT_TO_MENU = 4
HOOK_ROWS = (
    (MENU, 0x014E9838, 0x00C90F64, True),
    (MENU, 0x02CFA984, 0x00C90FD4, True),
    (MENU, 0x02CFAA68, 0x00C90FD4, True),
    (MENU, 0x0113C9C4, 0x00C91008, False),
    (MENU, 0x0149B370, 0x00C91030, True),
    (MENU, 0x014DACD4, 0x00C91094, True),
    (MENU, 0x012E3B2C, 0x00C91100, True),
    (MENU, 0x02D06F84, 0x02D06FD0, False),
    (MENU, SIZE_ID_WORD, SIZE_ID_BLOB, False),
    (LIVEVIEW, 0x02D12A60, 0x00C92124, True),
    (LIVEVIEW, 0x02E8B26C, 0x00C92034, True),
    (LIVEVIEW, 0x02EC0874, 0x00C92058, False),
    (LIVEVIEW, 0x02F0BC5C, 0x00C92108, True),
    (LIVEVIEW, 0x02F8A9A0, 0x00C92090, True),
    (PLAYBACK, 0x014D901C, 0x00C93000, True),
)
DISPLACED_CALLS = (
    (0x02CFA984, 0x00C90FD8),
    (0x02CFAA68, 0x00C90FD8),
    (0x0149B370, 0x00C91034),
    (0x014DACD4, 0x00C910A0),
    (0x012E3B2C, 0x00C91104),
    (0x02F8A9A0, 0x00C92094),
    (0x02F0BC5C, 0x00C92120),
    (0x014D901C, 0x00C9300C),
)
SCREEN_ITEMS = (
    (0x0185F8D8, 0x0185F558, 0x0185F5D8),
    (0x018601D0, 0x0185FE50, 0x0185FED0),
    (0x0180F880, 0x0180F500, 0x0180F580),
)
STOCK_SIZE_IDS = [7, 8, 0, 9, 1, 2, 3]
OVERLAY_BASE = 0x04E70000
OVERLAY_SIZE = 14_499_840
OVERLAY_MAPPER = 0x014C9A20
OVERLAY_ROWS = (
    (0x057DBF20, 0xFFFFFFFF, 0x10401860),
    (0x057DBF24, 0xFFFFFFFF, 0x0000000B),
    (0x057DB054, 0xFFFFFFFF, 0x10401860),
    (0x057DB058, 0x0000000F, 0x00000007),
    (0x057DB05C, 0x00000000, 0x00018000),
)
MENU_REPORT = REPO_ROOT / "analysis/s2_lc_menu.md"
LIVEVIEW_REPORT = REPO_ROOT / "analysis/s2_lc_liveview.md"
PLAYBACK_REPORT = REPO_ROOT / "analysis/s2_lc_playback.md"


def word_at(image: bytes, address: int) -> int:
    """Return one little-endian word of a flat image."""
    return struct.unpack_from("<I", image, address)[0]


def stock_word(address: int) -> int:
    """Return one word of the stock image."""
    return word_at(stock_ram(), address)


@functools.cache
def full_image() -> bytes:
    """Return the stock image with all four subsystems applied."""
    return phase2.apply_plan_to_ram_image(
        stage2.compose_stage2_plan(EVERYTHING, stock_ram()), stock_ram()
    )


@functools.cache
def full_view() -> phase2.PatchedRamView:
    """Return the full image in the form that the emulator reads."""
    return phase2.PatchedRamView(full_image(), VERIFIER.image)


def with_table(subsystem: Subsystem, plan: RamPatchPlan) -> Mapping[Subsystem, RamPatchPlan]:
    """Return the real tables with one of them replaced."""
    return {**TABLES, subsystem: plan}


def with_blob(subsystem: Subsystem, address: int, size: int = 4) -> RamPatchPlan:
    """Return a table that holds a single blob."""
    blob = stage2.zero_fill_blob(address, b"\x11" * size, "test blob")
    return stage2.edit_table(f"{subsystem.value} blob", blobs=(blob,))


class StubMachine(MiniAArch64):
    """Emulator of the full image with the extra instructions of the menu and playback stubs."""

    def __init__(self, stubs: dict[int, Callable[[MiniAArch64], None]] | None = None) -> None:
        """Add CSEL, ADR, B.LO and DSB to the modelled instructions."""
        super().__init__(full_view(), stubs or {})
        self._handlers["csel"] = self._select
        self._handlers["adr"] = self._move
        self._handlers["b.lo"] = self._branch_if_lower
        self._handlers["dsb"] = self._barrier

    def _select(self, instruction: CsInsn) -> None:
        """Execute CSEL for EQ."""
        if instruction.cc != ARM64_CC_EQ:
            raise self._unsupported(instruction)
        target, equal, other = instruction.operands
        chosen = equal if self.zero_flag else other
        self._assign(instruction, target, self._value(instruction, chosen))

    def _branch_if_lower(self, instruction: CsInsn) -> None:
        """Execute B.LO."""
        if not self.carry_flag:
            self.next_pc = instruction.operands[0].imm

    def _barrier(self, instruction: CsInsn) -> None:
        """Accept DSB, which has no effect in a model without caches."""


class PartitionTableTests(unittest.TestCase):
    """The table names every byte of resident RAM once and knows who may write to it."""

    def test_named_ranges(self) -> None:
        """Names and inclusive ends are fixed."""
        rows = tuple(
            (item.label, item.start, item.end - 1) for item in stage2.RESIDENT_PARTITIONS
        )
        self.assertEqual(rows, PARTITION_ROWS)

    def test_covers_the_window_without_gaps(self) -> None:
        """Each partition starts where the one before it ends, from 0xC90000 to 0xCD0000."""
        partitions = stage2.RESIDENT_PARTITIONS
        self.assertEqual((partitions[0].start, partitions[-1].end), (0x00C90000, 0x00CD0000))
        self.assertEqual(
            (RESIDENT_LOADER.start, RESIDENT_LOADER.end), (0x00C90000, 0x00CD0000)
        )
        for lower, upper in itertools.pairwise(partitions):
            self.assertEqual(lower.end, upper.start)

    def test_window_is_zero_in_the_stock_image(self) -> None:
        """No partition covers stock code or data."""
        window = stock_ram()[0x00C90000:0x00CD0000]
        self.assertEqual(window.count(0), len(window))
        self.assertEqual(stage2.window_errors(EVERYTHING, stock_ram()), [])

    def test_states(self) -> None:
        """The menu retires the recorder hook, and unselected owners disable their partitions."""
        for selection in SUBSETS:
            with self.subTest(selection=sorted(item.value for item in selection)):
                states = {
                    item.label: item.state(selection) for item in stage2.RESIDENT_PARTITIONS
                }
                core = PartitionState.ACTIVE if CORE in selection else PartitionState.DISABLED
                hook = PartitionState.RETIRED if MENU in selection else core
                self.assertEqual(states["legacy_phase2_hook"], hook)
                for name in ("debug_gate", "pool_mode_stub", "variant9_araw"):
                    self.assertEqual(states[name], core)
                self.assertEqual(states["menu_reloc"] is PartitionState.ACTIVE, MENU in selection)
                self.assertEqual(states["unassigned"], PartitionState.UNASSIGNED)

    def test_section_5_is_the_reloaded_segment(self) -> None:
        """The range that needs the retain edit is exactly the second firmware segment."""
        segment = VERIFIER.image.segments[1]
        self.assertEqual(
            (stage2.SECTION5.start, stage2.SECTION5.end),
            (segment.base_address, segment.end_address),
        )


class CoreRecordingTests(unittest.TestCase):
    """The recording core is the isolated Phase 3 plan, less what the menu takes over."""

    def test_alone(self) -> None:
        """Without a menu it equals Phase 3 with sleep off and mode 0xD6 isolated."""
        plan = stage2.build_core_recording_plan()
        self.assertEqual(plan, phase3.build_phase3_opengate_plan(include_mode_d6=False))
        self.assertEqual((len(plan.words), len(plan.blobs)), (106, 4))
        addresses = {edit.address for edit in plan.words}
        self.assertTrue(addresses.isdisjoint(MODE_D6_ADDRESSES))
        self.assertLessEqual(set(MODE_D2_OPEN_GATE), addresses)

    def test_with_menu(self) -> None:
        """The hook, its call and the three words of mode 0xD2 go, and nothing else changes."""
        alone = stage2.build_core_recording_plan()
        plan = stage2.build_core_recording_plan(menu_selected=True)
        dropped_words = {edit.address for edit in set(alone.words) - set(plan.words)}
        dropped_blobs = {blob.address for blob in set(alone.blobs) - set(plan.blobs)}
        self.assertEqual(dropped_words, {HOOK_CALL, *MODE_D2_STOCK})
        self.assertEqual(dropped_blobs, {HOOK_BLOB})
        self.assertEqual((len(plan.words), len(plan.blobs)), (102, 3))
        self.assertLess(set(plan.words), set(alone.words))
        self.assertIn(SIZE_CLASS_WORD, {edit.address for edit in plan.words})
        self.assertIn("hook retired", plan.name)

    def test_switched_words(self) -> None:
        """The words left to the menu are those of mode 0xD2 with their known values."""
        rows = stage2.MENU_SWITCHED_FIELDS
        self.assertEqual({row[0]: row[1] for row in rows}, MODE_D2_STOCK)
        self.assertEqual({row[0]: row[2] for row in rows}, MODE_D2_OPEN_GATE)


class SubsystemTableTests(unittest.TestCase):
    """Each table has the audited words and blobs and fits the stock image on its own."""

    def test_counts_and_digests(self) -> None:
        """Place, size and full SHA-256 of all eleven blobs are fixed."""
        self.assertEqual(set(TABLES), {MENU, LIVEVIEW, PLAYBACK})
        for subsystem, plan in TABLES.items():
            with self.subTest(subsystem=subsystem.value):
                rows = tuple(
                    (blob.address, len(blob.data), sha256_hex(blob.data)) for blob in plan.blobs
                )
                self.assertEqual(rows, BLOB_ROWS[subsystem])
                self.assertEqual(len(plan.words), WORD_COUNTS[subsystem])
                self.assertTrue(all(edit.old != edit.new for edit in plan.words))
                for blob in plan.blobs:
                    self.assertEqual(blob.replaces_sha256, sha256_hex(bytes(len(blob.data))))

    def test_changed_blob(self) -> None:
        """One changed byte is refused before a blob exists."""
        blob = TABLES[LIVEVIEW].blobs[0]
        digest = sha256_hex(blob.data)
        good = stage2.verified_blob(blob.address, blob.data, digest, blob.description)
        self.assertEqual(good, blob)
        with self.assertRaisesRegex(ValueError, f"0xc92000 has SHA-256 .* expected {digest}"):
            stage2.verified_blob(blob.address, blob.data[:-1] + b"\x00", digest, "changed")
        with mock.patch.object(stage2, "MENU_SIZE_IDS", (7, 8, 0, 9, 1, 2, 5, 3)):
            with self.assertRaisesRegex(ValueError, "Blob 0xc90300"):
                stage2.build_menu_plan()

    def test_fits_the_stock_image(self) -> None:
        """Every old word matches, every code word decodes and every blob covers zeros."""
        for subsystem, plan in TABLES.items():
            with self.subTest(subsystem=subsystem.value):
                part = SubsystemPlan(subsystem, plan)
                self.assertEqual(stage2.precondition_errors(part, stock_ram()), [])
                self.assertEqual(stage2.partition_errors(part, EVERYTHING), [])

    def test_hooks_enter_the_stubs(self) -> None:
        """Every code word but the mapping word branches from its address to the stub entry."""
        for subsystem, plan in TABLES.items():
            code = {
                edit.address: edit.new
                for edit in plan.words
                if edit.is_code and edit.address != MAPPING_WORD
            }
            expected = {
                hook: encode_aarch64_b(hook, target, link)
                for owner, hook, target, link in HOOK_ROWS
                if owner is subsystem
            }
            self.assertEqual(code, expected)

    def test_stubs_make_the_displaced_call(self) -> None:
        """Where a hook replaces a call, the stub calls the same stock function."""
        for hook, relocated in DISPLACED_CALLS:
            with self.subTest(hook=hex(hook)):
                (stock_call,) = disassemble(stock_ram()[hook : hook + 4], hook)
                (stub_call,) = disassemble(full_image()[relocated : relocated + 4], relocated)
                self.assertEqual(stock_call.split()[1], stub_call.split()[1])

    def test_stub_code_decodes(self) -> None:
        """The three large stub blobs hold only instructions, up to the playback table."""
        for address, size in ((0x00C90F00, 584), (0x00C92000, 344), (0x00C93000, 0x78)):
            code = full_image()[address : address + size]
            self.assertEqual(len(disassemble(code, address)), size // 4)
            self.assertEqual(word_at(code, size - 4), RETURN)

    @unittest.skipUnless(STOCK_FFBOOT.is_file(), "the stock card is missing")
    def test_fits_the_stock_card(self) -> None:
        """The packaged stock ffboot.bin satisfies the full plan, word by word.

        It also holds boot code below the segments, which the rebuilt stock image leaves out.
        """
        stock = STOCK_FFBOOT.read_bytes()
        self.assertEqual(sha256_hex(stock), STOCK_FFBOOT_SHA256)
        for start, end in ((0x00C90000, 0x00CD0000), (OVERLAY_BASE, OVERLAY_BASE + OVERLAY_SIZE)):
            self.assertEqual(stock.count(0, start, end), end - start)
        plan = stage2.compose_stage2_plan(EVERYTHING, stock)
        report = phase2.verify_plan_against_ram_image(plan, stock)
        self.assertEqual((report.passed, report.errors), (True, ()))
        for edit in plan.words:
            self.assertEqual(word_at(stock, edit.address), edit.old, hex(edit.address))


@unittest.skipUnless(
    all(path.is_file() for path in (MENU_REPORT, LIVEVIEW_REPORT, PLAYBACK_REPORT)),
    "the reports are missing",
)
class ReportTests(unittest.TestCase):
    """The tables are those that the three reports publish, plus two later menu corrections."""

    @staticmethod
    def published(path: Path) -> dict[str, Any]:
        """Return the machine-readable table of a report."""
        block = re.search(r"```json\n(.*?)```", path.read_text("utf-8"), re.DOTALL)
        if block is None:
            raise AssertionError(f"{path.name} has no JSON table")
        table: dict[str, Any] = json.loads(block.group(1))
        return table

    def test_menu(self) -> None:
        """All 29 words and 8 blobs are equal; only the mapping and size-id edits are new."""
        table = self.published(MENU_REPORT)
        self.assertEqual(table["stock_sha256"], STOCK_FFBOOT_SHA256)
        words = {
            (int(address, 16), int(old, 16), int(new, 16), kind == "code")
            for address, old, new, kind in table["words"]
        }
        plan = TABLES[MENU]
        actual = {(edit.address, edit.old, edit.new, edit.is_code) for edit in plan.words}
        self.assertEqual(len(table["words"]), 29)
        self.assertEqual(actual - words, {(*MAPPING_ROW, True), (*SIZE_ID_ROW, True)})
        self.assertEqual((words - actual, len(plan.words)), (set(), len(words) + 2))
        blobs = [
            (int(row["address"], 16), bytes.fromhex("".join(row["hex"])), row["sha256"])
            for row in table["blobs"]
        ]
        self.assertEqual(len(blobs), 8)
        rows = [(blob.address, blob.data, sha256_hex(blob.data)) for blob in plan.blobs]
        rows.remove((SIZE_ID_BLOB, SIZE_ID_BYTES, SIZE_ID_SHA256))
        self.assertEqual(rows, blobs)

    def test_liveview(self) -> None:
        """The five words and the 86 listed stub words are equal."""
        table = self.published(LIVEVIEW_REPORT)
        plan = TABLES[LIVEVIEW]
        self.assertEqual(
            [(edit.address, edit.old, edit.new) for edit in plan.words],
            [tuple(int(value, 16) for value in row[:3]) for row in table["words"]],
        )
        text = LIVEVIEW_REPORT.read_text("utf-8")
        listing = re.findall(r"^00C92[0-9A-F]{3}: ([0-9A-F]{8})  ", text, re.MULTILINE)
        words = [f"{value:08X}" for value in struct.unpack("<86I", plan.blobs[0].data)]
        self.assertEqual(words, listing)
        self.assertEqual(sha256_hex(plan.blobs[0].data), table["blob"]["sha256"])

    def test_playback(self) -> None:
        """The hook word, the listed stub words, the overlay rows and the digest are equal."""
        text = PLAYBACK_REPORT.read_text("utf-8")
        rows = {
            tuple(int(value, 16) for value in row)
            for row in re.findall(
                r"^\| `(0x[0-9A-F]{8})` \| `(0x[0-9A-F]{8})` \| `(0x[0-9A-F]{8})` \|",
                text,
                re.MULTILINE,
            )
        }
        plan = TABLES[PLAYBACK]
        hook = {(edit.address, edit.old, edit.new) for edit in plan.words}
        self.assertEqual(rows, hook | set(OVERLAY_ROWS))
        listing = re.findall(r"^00C930[0-9A-F]{2}: ([0-9A-F]{8})  [a-z]", text, re.MULTILINE)
        words = [f"{value:08X}" for value in struct.unpack_from("<30I", plan.blobs[0].data)]
        self.assertEqual(words, listing)
        self.assertIn(sha256_hex(plan.blobs[0].data), text)


class MenuTests(unittest.TestCase):
    """The menu gains one row and switches mode 0xD2 with it."""

    def test_screens_show_the_stock_rows_and_one_more(self) -> None:
        """On each screen 6.2K 3:2 follows the unchanged stock rows, and both ends are kept."""
        image = full_image()
        for item, stock_list, stock_labels in SCREEN_ITEMS:
            with self.subTest(item=hex(item)):
                self.assertEqual(word_at(stock_ram(), item + 0x20), stock_list)
                self.assertEqual(word_at(stock_ram(), item + 0x28), stock_labels)
                rows, labels = word_at(image, item + 0x20), word_at(image, item + 0x28)
                ids = [word_at(image, rows + 16 * index) for index in range(9)]
                self.assertEqual(ids, [*STOCK_SIZE_IDS, 5, 0x7FFFFFFE])
                tables = ((rows, stock_list, 16), (labels, stock_labels, 96))
                for start, stock_start, size in tables:
                    stock_rows = stock_ram()[stock_start : stock_start + 8 * size]
                    self.assertEqual(image[start : start + 7 * size], stock_rows[: 7 * size])
                    self.assertEqual(
                        image[start + 8 * size : start + 9 * size], stock_rows[7 * size :]
                    )

    def test_saved_size_table(self) -> None:
        """For the main block and seven banks, size 5 is saved as 0x0B and aspect 2 as 0."""
        data = TABLES[MENU].blobs[-1].data
        rows = list(struct.iter_unpack("<HBB", data[:64]))
        offsets = [0x0451, *(0x7C8A + 0x400 * bank for bank in range(7))]
        sizes = [(offset, 5, 0x0B) for offset in offsets]
        aspects = [(offset + 1, 2, 0) for offset in offsets]
        self.assertEqual(rows, sizes + aspects)
        self.assertEqual(data[64:], bytes(16))

    @staticmethod
    def convert(
        changes: dict[int, int], mode_words: dict[int, int], tile_size: int = 0x20000
    ) -> tuple[int, int, dict[int, int]]:
        """Run the hooked settings conversion for 6.2K 3:2 with some settings changed.

        Return the recorder aspect, the field that the displaced load copies and mode 0xD2.
        """
        settings, recorder = 0x1000_0000_0000, 0x2000_0000_0000
        selected = {0x000: 0x2D, 0x114: 10, 0x11C: 1, 0x650: 1, 0x654: 0x77, 0x674: 1, 0x6A4: 0}
        machine = StubMachine()
        for offset, value in {**selected, **changes}.items():
            machine.store(settings + offset, value, 4)
        for address, value in {**mode_words, 0x0331B280: tile_size}.items():
            machine.store(address, value, 4)
        machine.run(0x014E9828, {19: settings, 20: recorder}, stop=0x014E9840)
        return (
            machine.load(recorder + 0x38, 4),
            machine.load(recorder + 0x5C, 4),
            {address: machine.load(address, 4) for address in MODE_D2_STOCK},
        )

    def test_mode_d2_follows_the_selection(self) -> None:
        """Only 6.2K 3:2 gives open gate, whatever the three words held before."""
        for before in (MODE_D2_STOCK, MODE_D2_OPEN_GATE):
            self.assertEqual(self.convert({}, before), (1, 0x77, MODE_D2_OPEN_GATE))
            self.assertEqual(self.convert({0x11C: 2}, before), (2, 0x77, MODE_D2_STOCK))

    def test_other_settings_keep_mode_d2_stock(self) -> None:
        """A still, another size, codec or rate, HDMI RAW and stock buffers rule open gate out."""
        for offset, value in ((0x000, 0x2C), (0x114, 9)):
            result = self.convert({offset: value}, MODE_D2_OPEN_GATE)
            self.assertEqual(result, (1, 0x77, MODE_D2_STOCK))
        for offset, value in ((0x650, 2), (0x674, 2), (0x6A4, 1)):
            result = self.convert({offset: value}, MODE_D2_OPEN_GATE)
            self.assertEqual(result, (2, 0x77, MODE_D2_STOCK))
        result = self.convert({}, MODE_D2_OPEN_GATE, tile_size=0x11000)
        self.assertEqual(result, (2, 0x77, MODE_D2_STOCK))


class MappingWordTests(unittest.TestCase):
    """Section 5 leaves its constants writable exactly when the menu stub writes there."""

    def test_only_with_the_menu(self) -> None:
        """Each valid subset has the word once with the menu and never without it."""
        for selection in VALID_SUBSETS:
            with self.subTest(selection=sorted(item.value for item in selection)):
                plan = stage2.compose_stage2_plan(selection, stock_ram())
                rows = [
                    (edit.address, edit.old, edit.new, edit.is_code)
                    for edit in plan.words
                    if edit.address == MAPPING_WORD
                ]
                self.assertEqual(rows, [(*MAPPING_ROW, True)] if MENU in selection else [])
                image = phase2.apply_plan_to_ram_image(plan, stock_ram())
                expected = MAPPING_ROW[2] if MENU in selection else MAPPING_ROW[1]
                self.assertEqual(word_at(image, MAPPING_WORD), expected)

    def test_owner(self) -> None:
        """Of the four tables only that of the menu has the word."""
        tables = {CORE: stage2.build_core_recording_plan(), **TABLES}
        owners = [
            subsystem
            for subsystem, plan in tables.items()
            if MAPPING_WORD in {edit.address for edit in plan.words}
        ]
        self.assertEqual(owners, [MENU])

    @staticmethod
    def mapping_arguments(image: bytes) -> list[tuple[int, int, int]]:
        """Run the edited mapping call and return its start, end and attributes."""
        calls: list[tuple[int, int, int]] = []

        def record(machine: MiniAArch64) -> None:
            """Note the arguments of the mapping function."""
            start, end, attributes = machine.registers[:3]
            calls.append((start, end, attributes))

        view = phase2.PatchedRamView(image, VERIFIER.image)
        machine = MiniAArch64(view, {SECTION5_MAPPER: record})
        machine.run(MAPPING_WORD, {}, stop=MAPPING_CALL_END)
        return calls

    def test_changes_only_the_attributes(self) -> None:
        """The same range is mapped, with write access and still without execute access."""
        self.assertEqual(self.mapping_arguments(stock_ram()), [(*MAPPED_RANGE, READ_ONLY)])
        self.assertEqual(self.mapping_arguments(full_image()), [(*MAPPED_RANGE, READ_WRITE)])

    def test_covers_the_words_of_the_stub(self) -> None:
        """Two words that the menu stub writes lie in the range, and the third lies above it."""
        inside = {address for address in MODE_D2_STOCK if address in range(*MAPPED_RANGE)}
        self.assertEqual(inside, {0x036DD470, 0x032F7FCC})


class SizeIdTests(unittest.TestCase):
    """With the menu, 6.2K 16:9 has its own size id instead of that of 6.2K 3:2."""

    def test_only_with_the_menu(self) -> None:
        """Each valid subset has the word and the stub once with the menu, never without it."""
        for selection in VALID_SUBSETS:
            with self.subTest(selection=sorted(item.value for item in selection)):
                plan = stage2.compose_stage2_plan(selection, stock_ram())
                words = [
                    (edit.address, edit.old, edit.new, edit.is_code)
                    for edit in plan.words
                    if edit.address == SIZE_ID_WORD
                ]
                blobs = [blob.data for blob in plan.blobs if blob.address == SIZE_ID_BLOB]
                with_menu = MENU in selection
                self.assertEqual(words, [(*SIZE_ID_ROW, True)] if with_menu else [])
                self.assertEqual(blobs, [SIZE_ID_BYTES] if with_menu else [])
                image = phase2.apply_plan_to_ram_image(plan, stock_ram())
                self.assertEqual(word_at(image, SIZE_ID_WORD), SIZE_ID_ROW[2 if with_menu else 1])
                self.assertEqual(
                    image[SIZE_ID_BLOB : SIZE_ID_BLOB + 32],
                    SIZE_ID_BYTES if with_menu else bytes(32),
                )

    def test_place(self) -> None:
        """The stub lies between the menu stubs and the saved-size table."""
        ends = {blob.address: blob.address + len(blob.data) for blob in TABLES[MENU].blobs}
        self.assertLessEqual(ends[0x00C90F00], SIZE_ID_BLOB)
        self.assertLessEqual(ends[SIZE_ID_BLOB], 0x00C91200)

    def test_code(self) -> None:
        """The stub ends with the instruction that its hook replaces and the way back."""
        listing = disassemble(SIZE_ID_BYTES, SIZE_ID_BLOB)
        self.assertEqual(len(listing), 8)
        self.assertEqual(word_at(SIZE_ID_BYTES, 24), stock_word(SIZE_ID_WORD))
        back = encode_aarch64_b(SIZE_ID_BLOB + 28, SIZE_ID_WORD + 4, False)
        self.assertEqual(word_at(SIZE_ID_BYTES, 28), back)

    @staticmethod
    def size_id(
        size_class: int, aspect: int, patched: bool = True
    ) -> tuple[int, list[tuple[int, ...]]]:
        """Run the end of the size lookup and return its result and the table searches it made.

        The search is replaced by a scan for the first row of the size class, as in the firmware.
        """
        searches: list[tuple[int, ...]] = []

        def search(machine: MiniAArch64) -> None:
            """Note the arguments and return the number of the first row with the size class."""
            searches.append(tuple(machine.registers[:4]))
            wanted = machine.registers[1]
            rows = (stock_word(SIZE_ID_TABLE + 16 * index + 8) for index in range(12))
            found = (index for index, value in enumerate(rows) if value == wanted)
            machine.registers[0:19] = [next(found, 0xFF), *range(0x101, 0x113)]

        view = full_view() if patched else VERIFIER.image
        machine = MiniAArch64(view, {SIZE_ID_LOOKUP: search})
        result = machine.run(SIZE_ID_WORD, {0: 3, 1: aspect, 4: size_class})
        if machine.registers[31] != MiniAArch64.STACK_TOP:
            raise AssertionError("the size lookup does not restore the stack pointer")
        return result, searches

    def test_6k2_sizes(self) -> None:
        """Stock gives id 5 for both 6.2K sizes; with the stub 16:9 gets 7 and 3:2 keeps 5."""
        for index, aspect in ((5, 1), (7, 3)):
            row = struct.unpack_from("<4I", stock_ram(), SIZE_ID_TABLE + 16 * index)
            self.assertEqual(row[2:], (10, aspect))
        stock_ids = [self.size_id(10, aspect, patched=False)[0] for aspect in (1, 3)]
        self.assertEqual(stock_ids, [5, 5])
        self.assertEqual([self.size_id(10, aspect)[0] for aspect in (1, 3)], [5, 7])

    def test_other_sizes(self) -> None:
        """Every other size class, and 6.2K 3:2, makes the same search as stock."""
        for size_class, aspect in itertools.product(range(16), range(10)):
            if size_class == 10 and aspect != 1:
                self.assertEqual(self.size_id(size_class, aspect), (7, []))
                continue
            stock = self.size_id(size_class, aspect, patched=False)
            self.assertEqual(stock[1], [(0x616, size_class, 3, 0)])
            self.assertEqual(self.size_id(size_class, aspect), stock)


class PlaybackTests(unittest.TestCase):
    """The stub carries the overlay words, whose old values match the stock overlay."""

    def test_table_in_the_stub(self) -> None:
        """The emitted blob holds the five rows and a row of zeros as the end."""
        data = TABLES[PLAYBACK].blobs[0].data
        rows = tuple(struct.iter_unpack("<3I", data[0x80:]))
        self.assertEqual(rows, (*OVERLAY_ROWS, (0, 0, 0)))
        self.assertEqual(tuple(row[:3] for row in stage2.PLAYBACK_OVERLAY_WORDS), OVERLAY_ROWS)

    def test_overlay_is_not_in_the_image(self) -> None:
        """The image is zero where the overlay goes, so no plan edits those words directly."""
        window = stock_ram()[OVERLAY_BASE : OVERLAY_BASE + OVERLAY_SIZE]
        self.assertEqual(window.count(0), OVERLAY_SIZE)
        plan = stage2.compose_stage2_plan(EVERYTHING, stock_ram())
        self.assertTrue(all(edit.address < OVERLAY_BASE for edit in plan.words))

    @unittest.skipUnless(stage2.PLAYBACK_OVERLAY_FILE.is_file(), "the overlay is not unpacked")
    def test_old_words_match_the_stock_overlay(self) -> None:
        """All five old words are found in stream-00f20274.bin."""
        self.assertEqual(stage2.PLAYBACK_OVERLAY_FILE.name, "stream-00f20274.bin")
        overlay = stage2.PLAYBACK_OVERLAY_FILE.read_bytes()
        self.assertEqual(len(overlay), OVERLAY_SIZE)
        for address, old, _ in OVERLAY_ROWS:
            self.assertEqual(word_at(overlay, address - OVERLAY_BASE), old, hex(address))
        self.assertEqual(stage2.overlay_errors(overlay), [])
        self.assertEqual(stage2.read_playback_overlay(), overlay)

    def test_wrong_overlay(self) -> None:
        """An overlay with another old word or a short one is refused, but only with playback."""
        overlay = bytearray(OVERLAY_SIZE)
        for address, old, _ in OVERLAY_ROWS:
            struct.pack_into("<I", overlay, address - OVERLAY_BASE, old)
        self.assertEqual(stage2.overlay_errors(bytes(overlay)), [])
        overlay[0x057DB058 - OVERLAY_BASE] = 0x0E
        with mock.patch.object(stage2, "read_playback_overlay", return_value=bytes(overlay)):
            with self.assertRaisesRegex(ValueError, "0x57db058 holds 0x0000000e, expected 0x0000"):
                stage2.compose_stage2_plan(frozenset({PLAYBACK}), stock_ram())
            stage2.compose_stage2_plan(frozenset({CORE, MENU, LIVEVIEW}), stock_ram())
        errors = stage2.overlay_errors(bytes(16))
        self.assertEqual(len(errors), 5)
        self.assertIn("ends before word 0x57dbf20", errors[0])

    def test_missing_overlay(self) -> None:
        """Without the unpacked file the plan is the same, and the manifest entry says so."""
        selection = frozenset({PLAYBACK})
        expected = stage2.compose_stage2_plan(selection, stock_ram())
        with mock.patch.object(stage2, "read_playback_overlay", return_value=None):
            self.assertEqual(stage2.compose_stage2_plan(selection, stock_ram()), expected)
            entry = stage2.describe_playback_overlay(selection)
        self.assertIsNotNone(entry)
        self.assertIsNone((entry or {"checked_sha256": ""})["checked_sha256"])
        self.assertIsNone(stage2.describe_playback_overlay(stage2.CORE_ONLY))

    @staticmethod
    def map_overlay(words: dict[int, int], size: int, result: int = 0) -> tuple[int, list[int]]:
        """Run the hooked mapping call and return its result and the five overlay words."""

        def finish_mapping(machine: MiniAArch64) -> None:
            """Return the result of the stock function and lose its argument registers."""
            machine.registers[0:19] = [result, *range(0x101, 0x113)]

        machine = StubMachine({OVERLAY_MAPPER: finish_mapping})
        for address, value in words.items():
            machine.store(address, value, 4)
        status = machine.run(0x014D901C, {0: OVERLAY_BASE, 1: size}, stop=0x014D9020)
        return status, [machine.load(address, 4) for address in words]

    def test_stub_writes_all_words_or_none(self) -> None:
        """The words change only after a good mapping and if every old word matches."""
        stock = {address: old for address, old, _ in OVERLAY_ROWS}
        new = [value for _, _, value in OVERLAY_ROWS]
        self.assertEqual(self.map_overlay(stock, OVERLAY_SIZE), (0, new))
        self.assertEqual(self.map_overlay(stock, OVERLAY_SIZE, 7), (7, list(stock.values())))
        self.assertEqual(self.map_overlay(stock, 0x1000), (0, list(stock.values())))
        for address in stock:
            changed = {**stock, address: 0x1234}
            with self.subTest(address=hex(address)):
                self.assertEqual(
                    self.map_overlay(changed, OVERLAY_SIZE), (0, list(changed.values()))
                )


class CompositionTests(unittest.TestCase):
    """Every valid subset gives one verified plan in a fixed order."""

    def test_every_valid_subset(self) -> None:
        """All eight subsets with the core, and playback alone, are the sum of their parts."""
        self.assertEqual(len(VALID_SUBSETS), 9)
        for selection in VALID_SUBSETS:
            with self.subTest(selection=sorted(item.value for item in selection)):
                plan = stage2.compose_stage2_plan(selection, stock_ram())
                core = stage2.build_core_recording_plan(MENU in selection)
                tables = {CORE: core, **TABLES}
                parts = [tables[item] for item in Subsystem if item in selection]
                self.assertEqual(plan.words, tuple(edit for part in parts for edit in part.words))
                self.assertEqual(plan.blobs, tuple(blob for part in parts for blob in part.blobs))
                names = " + ".join(item.value for item in Subsystem if item in selection)
                self.assertEqual(plan.name, f"Stage 2: {names}")
                words = sum(WORD_COUNTS[item] for item in selection)
                self.assertEqual(
                    len(plan.words), words - (WORDS_LEFT_TO_MENU if MENU in selection else 0)
                )

    def test_missing_core(self) -> None:
        """The menu and the live view are refused without the recording core, alone or together."""
        invalid = [selection for selection in SUBSETS if selection not in VALID_SUBSETS]
        self.assertEqual(len(invalid), 6)
        for selection in invalid:
            dependents = [item.value for item in (MENU, LIVEVIEW) if item in selection]
            message = f"core_recording is required by {', '.join(dependents)}."
            with self.subTest(selection=sorted(item.value for item in selection)):
                with self.assertRaises(ValueError) as caught:
                    stage2.compose_stage2_plan(selection, stock_ram())
                self.assertEqual(str(caught.exception), message)

    def test_full_plan(self) -> None:
        """All four subsystems give 139 words and 14 blobs, and no two edits share a byte."""
        plan = stage2.compose_stage2_plan(EVERYTHING, stock_ram())
        self.assertEqual((len(plan.words), len(plan.blobs)), (139, 14))
        spans = [range(edit.address, edit.address + 4) for edit in plan.words]
        spans += [range(blob.address, blob.address + len(blob.data)) for blob in plan.blobs]
        covered = {address for span in spans for address in span}
        self.assertEqual(len(covered), sum(len(span) for span in spans))
        stock_places = (*MODE_D2_STOCK, *MODE_D6_ADDRESSES)
        self.assertTrue(covered.isdisjoint(stock_places))
        self.assertTrue(covered.isdisjoint(range(0x00C90080, 0x00C900D8)))
        self.assertEqual(plan, stage2.compose_stage2_plan(EVERYTHING, stock_ram()))

    def test_full_image_starts_in_stock_6k2(self) -> None:
        """Modes 0xD2 and 0xD6 are stock, and the old hook gives way to the menu stub."""
        image = full_image()
        for address, value in MODE_D2_STOCK.items():
            self.assertEqual((stock_word(address), word_at(image, address)), (value, value))
        for address in MODE_D6_ADDRESSES:
            self.assertEqual(word_at(image, address), stock_word(address))
        self.assertEqual(image[0x00C90080:0x00C900D8], bytes(0x58))
        self.assertEqual(word_at(image, HOOK_CALL), HOOK_CALL_TO_MENU)
        self.assertEqual(word_at(image, SIZE_CLASS_WORD), 10)
        self.assertEqual(image[0x00C94000:0x00CD0000], bytes(0x3C000))

    def test_core_without_menu_is_static(self) -> None:
        """Without the menu nothing would switch mode 0xD2, so the core sets it in the image."""
        plan = stage2.compose_stage2_plan(frozenset({CORE, LIVEVIEW, PLAYBACK}), stock_ram())
        image = phase2.apply_plan_to_ram_image(plan, stock_ram())
        for address, value in MODE_D2_OPEN_GATE.items():
            self.assertEqual(word_at(image, address), value)
        self.assertIn(HOOK_BLOB, {blob.address for blob in plan.blobs})

    def test_missing_tables(self) -> None:
        """A subsystem without a verified table is refused instead of being left out."""
        with self.assertRaisesRegex(ValueError, "integrated for menu, playback"):
            stage2.compose_stage2_plan(EVERYTHING, stock_ram(), {LIVEVIEW: TABLES[LIVEVIEW]})

    def test_empty_selection(self) -> None:
        """Selecting nothing is an error."""
        with self.assertRaisesRegex(ValueError, "at least one"):
            stage2.compose_stage2_plan(frozenset(), stock_ram())

    def test_section_5_needs_the_recording_core(self) -> None:
        """Section 5 edits without the retain edit would be lost and are refused."""
        row = (FREE_CODE, stock_word(FREE_CODE), RETURN, "Section 5 word")
        tables = with_table(PLAYBACK, stage2.edit_table("playback", code=(row,)))
        with self.assertRaisesRegex(ValueError, "playback edits Section 5.*core_recording"):
            stage2.compose_stage2_plan(frozenset({PLAYBACK}), stock_ram(), tables)
        stage2.compose_stage2_plan(frozenset({CORE, PLAYBACK}), stock_ram(), tables)

    def test_changed_pool_stub(self) -> None:
        """A core whose stub is not the audited isolated one is refused."""
        shared = phase3.build_phase3_opengate_plan()
        with mock.patch.object(stage2, "build_core_recording_plan", return_value=shared):
            with self.assertRaisesRegex(ValueError, "stub 0xc900d8 decodes as") as caught:
                stage2.compose_stage2_plan(stage2.CORE_ONLY, stock_ram())
        self.assertIn("core_recording edits word 0x36dd490", str(caught.exception))

    def test_probe_words(self) -> None:
        """The core keeps its named probes and every other edit gets one of its own."""
        core = (*phase2.LIVE_PROBE_WORDS, *phase3.PHASE3_PROBE_WORDS)
        self.assertEqual(stage2.probe_words(stage2.select_subsystem_plans(stage2.CORE_ONLY)), core)
        probes = stage2.probe_words(stage2.select_subsystem_plans(EVERYTHING))
        kept = tuple(row for row in core if row[1] not in {HOOK_CALL, *MODE_D2_STOCK})
        self.assertEqual((probes[: len(kept)], len(core) - len(kept)), (kept, 4))
        others = probes[len(kept) :]
        self.assertEqual(len(others), 31 + 9 + 5 + 1 + 1 + 1)
        for row in (
            ("menu_word_014e9838", HOOK_CALL),
            ("menu_word_0292ffdc", MAPPING_WORD),
            ("menu_word_013256fc", SIZE_ID_WORD),
            ("menu_blob_00c90300", 0x00C90300),
            ("menu_blob_00c91150", SIZE_ID_BLOB),
            ("liveview_word_02f8a9a0", 0x02F8A9A0),
            ("liveview_blob_00c92000", 0x00C92000),
            ("playback_word_014d901c", 0x014D901C),
            ("playback_blob_00c93000", 0x00C93000),
        ):
            self.assertIn(row, others)
        addresses = [address for _, address in probes]
        self.assertEqual(len(set(addresses)), len(addresses))


class RejectionTests(unittest.TestCase):
    """Each broken table is refused with a message that names the subsystem and the address."""

    def rejected(self, tables: Mapping[Subsystem, RamPatchPlan], ram: bytes | None = None) -> str:
        """Compose everything, require a refusal and return its message."""
        with self.assertRaises(ValueError) as caught:
            stage2.compose_stage2_plan(EVERYTHING, ram or stock_ram(), tables)
        return str(caught.exception)

    def test_word_collision(self) -> None:
        """The same word in two subsystems is refused, even with equal values."""
        message = self.rejected(with_table(PLAYBACK, TABLES[LIVEVIEW]))
        self.assertIn(
            "liveview word 0x2d12a60..0x2d12a64 overlaps playback word 0x2d12a60..0x2d12a64",
            message,
        )

    def test_word_collision_with_the_core(self) -> None:
        """A menu table that repeats the size class word of the core is refused."""
        row = (SIZE_CLASS_WORD, 0xFF, 0x0A, "size class again")
        message = self.rejected(with_table(MENU, stage2.edit_table("menu", data=(row,))))
        self.assertIn("core_recording word 0x1acf7d4", message)
        self.assertIn("overlaps menu word 0x1acf7d4", message)

    def test_static_mode_words(self) -> None:
        """No table may set mode 0xD6, nor mode 0xD2 once the menu switches it."""
        for address in (*MODE_D2_STOCK, *MODE_D6_ADDRESSES):
            row = (address, stock_word(address), 1, "static mode word")
            table = stage2.edit_table("playback", data=(row,))
            with self.subTest(address=hex(address)):
                message = self.rejected(with_table(PLAYBACK, table))
                self.assertIn(f"playback edits word {address:#x}, which must stay stock", message)

    def test_blob_collision(self) -> None:
        """A blob that runs into the next subsystem collides and leaves its partition."""
        message = self.rejected(with_table(MENU, with_blob(MENU, 0x00C91FFC, 8)))
        self.assertIn(
            "menu blob 0xc91ffc..0xc92004 overlaps liveview blob 0xc92000..0xc92158", message
        )
        self.assertIn("menu_reloc (active), liveview_stubs (active)", message)

    def test_word_inside_a_foreign_blob(self) -> None:
        """A word edit in resident RAM is held to the partitions like a blob."""
        table = stage2.edit_table("playback", data=((0x00C92010, 0, 1, "foreign word"),))
        message = self.rejected(with_table(PLAYBACK, table))
        self.assertIn("overlaps playback word 0xc92010..0xc92014", message)
        self.assertIn("playback word 0xc92010..0xc92014 does not lie inside", message)

    def test_word_in_the_own_partition(self) -> None:
        """A word edit may use the partition of its own subsystem."""
        table = stage2.edit_table("playback", data=((0x00C93000, 0, 1, "own word"),))
        part = SubsystemPlan(PLAYBACK, table)
        self.assertEqual(stage2.partition_errors(part, EVERYTHING), [])

    def test_collision_inside_one_subsystem(self) -> None:
        """Two overlapping blobs of one table are refused as well."""
        blobs = tuple(
            stage2.zero_fill_blob(address, b"\x11" * 8, "blob")
            for address in (0x00C90300, 0x00C90304)
        )
        message = self.rejected(with_table(MENU, stage2.edit_table("menu", blobs=blobs)))
        self.assertIn("menu blob 0xc90304..0xc9030c overlaps blob 0xc90300..0xc90308", message)

    def test_blob_outside_its_partition(self) -> None:
        """Retired, foreign, unassigned and non-resident places are all refused."""
        places = {
            0x00C90080: "legacy_phase2_hook (retired)",
            0x00C93FF0: "playback_stubs (active)",
            0x00C94000: "unassigned (unassigned)",
            0x00C8FFFC: "no resident partition",
        }
        for address, touched in places.items():
            with self.subTest(address=hex(address)):
                part = SubsystemPlan(MENU, with_blob(MENU, address))
                (message,) = stage2.partition_errors(part, EVERYTHING)
                self.assertTrue(message.startswith(f"menu blob {address:#x}.."), message)
                self.assertTrue(message.endswith(f"it touches {touched}"), message)
                self.assertIn(message, self.rejected(with_table(MENU, part.plan)))

    def test_core_hook_needs_the_menu_to_be_off(self) -> None:
        """The full core is refused together with the menu, because its hook is retired."""
        part = SubsystemPlan(CORE, stage2.build_core_recording_plan())
        self.assertEqual(stage2.partition_errors(part, stage2.CORE_ONLY), [])
        (message,) = stage2.partition_errors(part, frozenset({CORE, MENU}))
        self.assertIn("legacy_phase2_hook (retired)", message)

    def test_blob_over_firmware_bytes(self) -> None:
        """Used bytes are refused even when the blob names their correct digest."""
        used = bytearray(stock_ram())
        used[0x00C93078:0x00C9307A] = b"\x01\x02"
        blob = TABLES[PLAYBACK].blobs[0]
        replaced = bytes(used[blob.address : blob.address + len(blob.data)])
        honest = replace(blob, replaces_sha256=sha256_hex(replaced))
        table = replace(TABLES[PLAYBACK], blobs=(honest,))
        message = self.rejected(with_table(PLAYBACK, table), bytes(used))
        self.assertIn("playback blob 0xc93000 covers 2 non-zero firmware bytes", message)
        self.assertNotIn("expected", message)

    def test_used_byte_behind_a_blob(self) -> None:
        """The whole partition must be empty, but only while its subsystem is selected."""
        used = bytearray(stock_ram())
        used[0x00C93FFF] = 1
        message = self.rejected(TABLES, bytes(used))
        self.assertIn("partition playback_stubs holds 1 non-zero firmware bytes", message)
        stage2.compose_stage2_plan(frozenset({CORE, MENU, LIVEVIEW}), bytes(used))

    def test_wrong_old_word(self) -> None:
        """A table made for another firmware is refused with the word that differs."""
        row = (FREE_CODE, stock_word(FREE_CODE) ^ 1, RETURN, "wrong old word")
        message = self.rejected(with_table(LIVEVIEW, stage2.edit_table("live view", code=(row,))))
        self.assertIn(f"liveview word 0x2e8396c holds {stock_word(FREE_CODE):#010x}", message)

    def test_undecodable_code(self) -> None:
        """A code row must be an instruction, while a data row may hold any value."""
        row = (FREE_CODE, stock_word(FREE_CODE), 0xFFFFFFFF, "no instruction")
        message = self.rejected(with_table(LIVEVIEW, stage2.edit_table("live view", code=(row,))))
        self.assertIn("is not AArch64 code", message)
        part = SubsystemPlan(LIVEVIEW, stage2.edit_table("live view", data=(row,)))
        self.assertEqual(stage2.precondition_errors(part, stock_ram()), [])

    def test_all_problems_are_reported_together(self) -> None:
        """One message lists the problems of several subsystems."""
        tables = {
            **TABLES,
            MENU: with_blob(MENU, 0x00C94000),
            PLAYBACK: with_blob(PLAYBACK, 0x00C92000),
        }
        message = self.rejected(tables)
        for text in ("menu blob 0xc94000", "playback blob 0xc92000", "overlaps playback blob"):
            self.assertIn(text, message)


class CardRefusalTests(unittest.TestCase):
    """A card that cannot be verified is not built, and nothing is written."""

    def setUp(self) -> None:
        """Create an output path and a stock image rebuilt from the segments."""
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.out_dir = Path(scratch.name) / "out"
        self.stock = Path(scratch.name) / "stock.bin"
        self.stock.write_bytes(stock_ram())
        self.inputs = CardBuildInputs(stock_ffboot=self.stock)

    def test_core_without_enlarged_buffers(self) -> None:
        """The DRAM proof stops a card that could start 6240x4160 with stock image buffers."""
        image_records = range(
            phase2.AENCYC_RECORDS, phase2.AENCYC_RECORDS + 12 * RECORD_STRIDE
        )
        core = stage2.build_core_recording_plan(menu_selected=True)
        words = tuple(edit for edit in core.words if edit.address not in image_records)
        self.assertLess(len(words), len(core.words))
        small = replace(core, words=words)
        with mock.patch.object(stage2, "build_core_recording_plan", return_value=small):
            with self.assertRaisesRegex(ValueError, InvariantCode.CAPACITY_AENCYC.value):
                stage2.build_stage2_card(self.inputs, self.out_dir, EVERYTHING)
        self.assertFalse(self.out_dir.exists())

    def test_command_line_refuses_a_missing_core(self) -> None:
        """The command reports subsystems that need the core and returns 1."""
        output = io.StringIO()
        arguments = ["build", "--out-dir", str(self.out_dir), "--stock-ffboot", str(self.stock)]
        with contextlib.redirect_stderr(output):
            code = stage2.main([*arguments, "--subsystems", "liveview", "menu", "playback"])
        self.assertEqual(code, 1)
        self.assertIn(
            "BUILD FAILED: core_recording is required by menu, liveview.", output.getvalue()
        )
        self.assertFalse(self.out_dir.exists())

    def test_firmware_directory(self) -> None:
        """The read-only firmware directory is refused as output."""
        blocked = REPO_ROOT / "firmware" / "blocked_out"
        with self.assertRaisesRegex(ValueError, "Refusing to write"):
            stage2.build_stage2_card(self.inputs, blocked)
        self.assertFalse(blocked.exists())


@unittest.skipUnless(
    SD_CARD_TOOL.is_file() and STOCK_FFBOOT.is_file(), "the sd-card tool or stock card is missing"
)
class CardBuildTests(unittest.TestCase):
    """The real tool accepts the emitted patch files and packages the verified image."""

    def setUp(self) -> None:
        """Create an output directory."""
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.out_dir = Path(scratch.name) / "out"

    def build(self, *subsystems: str) -> str:
        """Build a card from the command line and return what the command printed."""
        output = io.StringIO()
        arguments = ["build", "--out-dir", str(self.out_dir)]
        if subsystems:
            arguments += ["--subsystems", *subsystems]
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
            code = stage2.main(arguments)
        self.assertEqual(code, 0, output.getvalue())
        return output.getvalue()

    def check_card(self, selection: frozenset[Subsystem]) -> dict[str, Any]:
        """Compare card, patch files and live words with the composed plan."""
        stock = STOCK_FFBOOT.read_bytes()
        plan = stage2.compose_stage2_plan(selection, stock)
        expected = phase2.apply_plan_to_ram_image(plan, stock)
        self.assertTrue((self.out_dir / "sd_card" / "ffboot.bin").read_bytes() == expected)
        patches = json.loads((self.out_dir / "patches" / "patches.json").read_text("ascii"))
        words = [(row["address"], row["old"], row["new"]) for row in patches["words"]]
        self.assertEqual(words, [(edit.address, edit.old, edit.new) for edit in plan.words])
        payloads = [
            (row["address"], (self.out_dir / "patches" / row["file"]).read_bytes())
            for row in patches["payloads"]
        ]
        self.assertEqual(payloads, [(blob.address, blob.data) for blob in plan.blobs])
        manifest: dict[str, Any] = json.loads(
            (self.out_dir / "stage2_build_manifest.json").read_text("ascii")
        )
        self.assertEqual(manifest["plan"], plan.name)
        self.assertEqual(manifest["card_sha256"]["ffboot.bin"], sha256_hex(expected))
        self.assertEqual(
            manifest["subsystems"], [item.value for item in Subsystem if item in selection]
        )
        for item in manifest["expected_live_words"]:
            value = word_at(expected, int(item["address"], 16))
            self.assertEqual(int(item["value"], 16), value)
        return manifest

    def test_core_alone(self) -> None:
        """The default selection is the isolated recording core with a full DRAM proof."""
        self.assertIn("DRAM: 13 checks, 0 violations.", self.build())
        manifest = self.check_card(stage2.CORE_ONLY)
        self.assertEqual((manifest["word_edits"], manifest["blob_edits"]), (106, 4))
        self.assertTrue(manifest["dram_verification"]["passed"])
        self.assertEqual(manifest["menu_switched_words"], [])
        self.assertIsNone(manifest["playback_overlay"])

    def test_all_subsystems(self) -> None:
        """The full set keeps the DRAM proof and records what changes while the camera runs."""
        self.assertIn("DRAM: 13 checks, 0 violations.", self.build(*(s.value for s in Subsystem)))
        manifest = self.check_card(EVERYTHING)
        self.assertEqual((manifest["word_edits"], manifest["blob_edits"]), (139, 14))
        self.assertTrue(manifest["dram_verification"]["passed"])
        states = {item["name"]: item["state"] for item in manifest["resident_partitions"]}
        self.assertEqual(states.pop("legacy_phase2_hook"), "retired")
        self.assertEqual(states.pop("unassigned"), "unassigned")
        self.assertEqual(set(states.values()), {"active"})
        switched = {
            int(row["address"], 16): (int(row["stock_value"], 16), int(row["open_gate_value"], 16))
            for row in manifest["menu_switched_words"]
        }
        self.assertEqual(
            switched,
            {item: (MODE_D2_STOCK[item], MODE_D2_OPEN_GATE[item]) for item in MODE_D2_STOCK},
        )
        overlay = [
            (int(row["address"], 16), int(row["value"], 16))
            for row in manifest["playback_overlay"]["expected_live_words"]
        ]
        self.assertEqual(overlay, [(address, new) for address, _, new in OVERLAY_ROWS])
        self.assertEqual(
            manifest["playback_overlay"]["checked_sha256"],
            sha256_hex(stage2.PLAYBACK_OVERLAY_FILE.read_bytes()),
        )

    def test_playback_alone(self) -> None:
        """A card that cannot record 6240x4160 says that no DRAM proof was made."""
        self.assertIn("DRAM: not checked", self.build("playback"))
        manifest = self.check_card(frozenset({PLAYBACK}))
        self.assertIsNone(manifest["dram_verification"])


if __name__ == "__main__":
    unittest.main()
