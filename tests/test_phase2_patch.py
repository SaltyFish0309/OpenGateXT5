"""Tests for the RAM-patch compiler: exact plans, rejected plans, export, DRAM proof and build.

The stock RAM image is rebuilt from the unpacked segments, which match ffboot.bin at their
addresses. Tests against the real fujimod-sd-card tool are skipped when it has not been built.
"""

from __future__ import annotations

import contextlib
import functools
import hashlib
import io
import json
import struct
import subprocess
import sys
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from typing import Any
from unittest import mock

from capstone import CS_ARCH_ARM64, CS_MODE_ARM, Cs

from opengate import phase2_patch as patch
from opengate.memory_verifier import (
    RECMR_LIST_TABLE,
    RECMR_LISTS_PER_VARIANT,
    RECORD_STRIDE,
    STOCK_VARIANT,
    BufferRecord,
    InvariantCode,
    ListId,
    MemoryPlan,
    MemoryVerifier,
    MiniAArch64,
)
from opengate.phase2_patch import BlobEdit, RamPatchPlan, WordEdit
from tests.firmware_guard import require_firmware

require_firmware()

REPO_ROOT = Path(__file__).resolve().parent.parent
UPDATE_FILE = REPO_ROOT / "firmware" / "FWUP0030.DAT"
SD_CARD_TOOL = REPO_ROOT / ".tools/fujimod/target/release/fujimod-sd-card.exe"
STOCK_FFBOOT = REPO_ROOT / ".tools/sd-boot-v1-stock/ffboot.bin"

STOCK_RAM_SIZE = 96_747_520
GATE_SHA256 = "e2ab4c5b5932c1913f8c69542260d4a34345c5ad20f0038b3cf92ffdf348385f"
GATE_ENTRY_BRANCH = 0x17DFEC4E
GATE_CODE_SIZE = 64
RAW_LIST_COPY = 0x00C90100
RECUT_LIST_IDS = (ListId.ARAW, ListId.AENCYC, ListId.A265REF, ListId.A265TILE)

NOP = 0xD503201F
RETURN = 0xD65F03C0
UNDECODABLE = 0xFFFFFFFF
SMALL_IMAGE = struct.pack("<4I", NOP, RETURN, NOP, NOP) + bytes(range(48))
GOOD_WORD = WordEdit(4, RETURN, NOP, "good word")

RAW_RECORDS_SHA256 = "f9eda2802e0d07126e1b0e6ecff9ce19e9912572b110f2ace5ad2fcb41d156af"
ZERO_288_SHA256 = "2d5565fb483d8ea4525a7a9229677d1038ad34b6e22c8d5152e1d7f7b9817597"
PIPELINE_CODE = (
    (0x02DA77B0, 0x52920018, 0xB94012D8, "mov w24, #0x9000", "ldr w24, [x22, #0x10]"),
    (0x02DA77B4, 0x72A056B8, 0xD503201F, "movk w24, #0x2b5, lsl #16", "nop"),
    (0x02DA77F8, 0x52800140, 0x2A1703E0, "mov w0, #0xa", "mov w0, w23"),
    (0x02D16F18, 0xD2800002, 0x52800040, "mov x2, #0", "mov w0, #2"),
    (0x02D16F1C, 0x52800001, 0xB9006FE0, "mov w1, #0", "str w0, [sp, #0x6c]"),
    (0x02D16F20, 0x90003060, 0xB940B7E0, "adrp x0, #0x3322000", "ldr w0, [sp, #0xb4]"),
    (0x02D16F24, 0x91278000, 0x51006000, "add x0, x0, #0x9e0", "sub w0, w0, #0x18"),
    (0x02D16F28, 0x9401F471, 0xB900BFE0, "bl #0x2d940ec", "str w0, [sp, #0xbc]"),
    (0x02D16F2C, 0x90003060, 0x5280001B, "adrp x0, #0x3322000", "mov w27, #0"),
    (0x02D16F30, 0x91266000, 0x1400002B, "add x0, x0, #0x998", "b #0x2d16fdc"),
)
PIPELINE_DATA_SAMPLES = (
    (0x03319B40, 0x01D39000, 0x02289000),
    (0x03319B60, 0x1AB3B000, 0x1B08B000),
    (0x03319D48, 0x743CC000, 0x77E3C000),
    (0x03319D54, 0x01D39000, 0x02289000),
    (0x0331ABB0, 0x9BC6A000, 0x997AD000),
    (0x0331ABF0, 0x0353C000, 0x03EE9000),
    (0x0331B270, 0xE93AE000, 0xCF36A000),
    (0x0331B280, 0x00011000, 0x00020000),
    (0x0331B2B0, 0x00011000, 0x00020000),
    (0x0331F6E8, 0x0000000A, 0x00000006),
    (0x0331F6F0, 0x0331BF58, 0x00C90100),
)
HOOK_LISTING = (
    "ldr w0, [x19]",
    "cmp w0, #0x2d",
    "b.ne #0xc900c8",
    "ldr w0, [x19, #0x114]",
    "cmp w0, #0xa",
    "b.ne #0xc900c8",
    "ldr w0, [x19, #0x674]",
    "cmp w0, #1",
    "b.ne #0xc900c8",
    "ldr w0, [x19, #0x650]",
    "cmp w0, #1",
    "b.ne #0xc900c8",
    "adrp x0, #0x331b000",
    "ldr w0, [x0, #0x280]",
    "cmp w0, #0x20, lsl #12",
    "b.ne #0xc900c8",
    "mov w0, #1",
    "str w0, [x20, #0x38]",
    "ldr w0, [x19, #0x654]",
    "ret",
)
HOOK_TARGET = {0x000: 0x2D, 0x114: 10, 0x674: 1, 0x650: 1}
LIVE_WORDS = {
    0x01494F04: 0x17DFEC4E,
    0x01495FB4: 0xD2A40000,
    0x014E9838: 0x97DE9A12,
    0x01ACF7D4: 0x0000000A,
    0x02DA77B0: 0xB94012D8,
    0x02DA77F8: 0x2A1703E0,
    0x02D16F18: 0x52800040,
    0x0331B280: 0x00020000,
    0x0331F6E8: 0x00000006,
    0x0331F6F0: 0x00C90100,
    0x00C90080: 0xB9400260,
    0x00C90100: 0x00000002,
}

VERIFIER = MemoryVerifier()


@functools.cache
def stock_ram() -> bytes:
    """Return the flat stock RAM image with both ARM64 segments at their addresses."""
    ram = bytearray(STOCK_RAM_SIZE)
    for segment in VERIFIER.image.segments:
        ram[segment.base_address : segment.end_address] = segment.data
    return bytes(ram)


def disassemble(data: bytes, address: int) -> list[str]:
    """Return the text of every instruction in data."""
    decoder = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    return [f"{item.mnemonic} {item.op_str}".rstrip() for item in decoder.disasm(data, address)]


def sha256_hex(data: bytes) -> str:
    """Return the lower-case SHA-256 of data."""
    return hashlib.sha256(data).hexdigest()


def word_text(word: int, address: int) -> str:
    """Return the disassembly of one instruction word."""
    return disassemble(struct.pack("<I", word), address)[0]


def plan_of(*edits: WordEdit | BlobEdit) -> RamPatchPlan:
    """Build a plan from word and blob edits in any order."""
    words = tuple(edit for edit in edits if isinstance(edit, WordEdit))
    blobs = tuple(edit for edit in edits if isinstance(edit, BlobEdit))
    return RamPatchPlan("test plan", words, blobs)


def replacing_blob(address: int, data: bytes) -> BlobEdit:
    """Build a blob that names the SMALL_IMAGE bytes it replaces."""
    replaced = SMALL_IMAGE[address : address + len(data)]
    return BlobEdit(address, data, sha256_hex(replaced), "replacing blob")


def data_edits(address: int, new: bytes) -> tuple[WordEdit, ...]:
    """Return one data word edit for every stock word that new changes at address."""
    count = len(new) // 4
    old_words = VERIFIER.image.read_u32(address, count)
    pairs = zip(old_words, struct.unpack(f"<{count}I", new), strict=True)
    return tuple(
        WordEdit(address + 4 * index, old, value, "buffer list", is_code=False)
        for index, (old, value) in enumerate(pairs)
        if old != value
    )


def list_slot(list_id: ListId) -> tuple[int, int]:
    """Return the variant 9 table slot of a list and the stock address of its records."""
    slot = RECMR_LIST_TABLE + 16 * (RECMR_LISTS_PER_VARIANT * STOCK_VARIANT + list_id)
    return slot, VERIFIER.image.read_u64(slot + 8)[0]


def encode_records(records: tuple[BufferRecord, ...], array: int) -> bytes:
    """Serialize records, keeping the undecoded tail of the first stock record of the array."""
    tail = VERIFIER.image.read_bytes(array, RECORD_STRIDE)[32:]
    return b"".join(
        struct.pack(
            "<3Q2I", item.kind, item.address_a, item.address_b, item.size_a, item.size_b
        )
        + tail
        for item in records
    )


def table_patch(plan: MemoryPlan, raw_copy: int | None = RAW_LIST_COPY) -> RamPatchPlan:
    """Compile the recut lists of a memory plan into edits of the variant 9 tables.

    The aRAW records go to raw_copy because other variants share their stock array. With None
    they are edited in place, which is the mistake one test provokes.
    """
    words: list[WordEdit] = []
    blobs: list[BlobEdit] = []
    for list_id in RECUT_LIST_IDS:
        slot, array = list_slot(list_id)
        records = plan.list_records(list_id)
        data = encode_records(records, array)
        words += data_edits(slot, struct.pack("<I", len(records)))
        if list_id == ListId.ARAW and raw_copy is not None:
            words += data_edits(slot + 8, struct.pack("<Q", raw_copy))
            blobs.append(BlobEdit(raw_copy, data, sha256_hex(bytes(len(data))), "aRAW records"))
        else:
            words += data_edits(array, data)
    return RamPatchPlan(f"{plan.name} tables", tuple(words), tuple(blobs))


class EncoderTests(unittest.TestCase):
    """The public encoders agree with Capstone and reject operands that do not fit."""

    def test_branches(self) -> None:
        """B and BL reach both ends of the 128 MiB range."""
        pc = 0x10000000
        cases = (
            (pc + 4, False, "b #0x10000004"),
            (pc - 4, True, "bl #0xffffffc"),
            (pc + (1 << 27) - 4, False, "b #0x17fffffc"),
            (pc - (1 << 27), True, "bl #0x8000000"),
        )
        for target, link, text in cases:
            with self.subTest(text=text):
                word = patch.encode_aarch64_b(pc, target, link)
                self.assertEqual(disassemble(struct.pack("<I", word), pc), [text])

    def test_branch_rejects_range_and_alignment(self) -> None:
        """Targets one word past the range and unaligned addresses raise."""
        pc = 0x10000000
        bad = (
            (pc, pc + (1 << 27)), (pc, pc - (1 << 27) - 4), (pc, pc + 2), (pc + 1, pc + 5),
        )
        for source, target in bad:
            with self.subTest(source=source, target=target), self.assertRaises(ValueError):
                patch.encode_aarch64_b(source, target)

    def test_move_wide(self) -> None:
        """MOVZ and MOVK encode register, immediate and shift."""
        cases = (
            (patch.encode_movz_w(0, 1), "mov w0, #1"),
            (patch.encode_movz_w(8, 0x6D90), "mov w8, #0x6d90"),
            (patch.encode_movz_w(30, 0x3C0, 16), "mov w30, #0x3c00000"),
            (patch.encode_movk_w(8, 0x206, 16), "movk w8, #0x206, lsl #16"),
            (patch.encode_movk_w(3, 0xFFFF, 0), "movk w3, #0xffff"),
        )
        for word, text in cases:
            with self.subTest(text=text):
                self.assertEqual(disassemble(struct.pack("<I", word), 0), [text])

    def test_move_wide_x(self) -> None:
        """The 64-bit MOVZ reaches the scratch address in one instruction."""
        self.assertEqual(patch.encode_movz_x(0, 0x2000, 16), 0xD2A40000)
        self.assertEqual(word_text(patch.encode_movz_x(2, 0), 0), "mov x2, #0")
        for reg, immediate, shift in ((31, 0, 0), (0, 0x10000, 0), (0, 0, 8)):
            with self.subTest(reg=reg, shift=shift), self.assertRaises(ValueError):
                patch.encode_movz_x(reg, immediate, shift)

    def test_move_wide_rejects_bad_operands(self) -> None:
        """Register 31, a 17-bit immediate and other shifts raise."""
        for reg, immediate, shift in ((31, 0, 0), (-1, 0, 0), (0, 0x10000, 0), (0, -1, 0),
                                      (0, 0, 8), (0, 0, 32)):
            with self.subTest(reg=reg, immediate=immediate, shift=shift):
                with self.assertRaises(ValueError):
                    patch.encode_movz_w(reg, immediate, shift)
                with self.assertRaises(ValueError):
                    patch.encode_movk_w(reg, immediate, shift)


class DebugGateTests(unittest.TestCase):
    """The generated gate is the exact binary that already ran on the camera."""

    def test_exact_binary_and_entry_branch(self) -> None:
        """Size, SHA-256, addresses, replaced hash and entry branch are fixed."""
        plan = patch.build_xt5_432_debug_gate_plan()
        (blob,), (entry,) = plan.blobs, plan.words
        self.assertEqual((blob.address, len(blob.data)), (0x00C90000, 88))
        self.assertEqual(sha256_hex(blob.data), GATE_SHA256)
        self.assertEqual(blob.replaces_sha256, sha256_hex(bytes(88)))
        self.assertEqual((entry.address, entry.old), (0x01494F04, 0xA9BE7BFD))
        self.assertEqual(entry.new, GATE_ENTRY_BRANCH)
        self.assertTrue(entry.is_code)
        self.assertEqual(plan, patch.build_xt5_432_debug_gate_plan())

    def test_code_and_record(self) -> None:
        """Every instruction decodes to the intended operation and the record follows."""
        data = patch.build_xt5_432_debug_gate_plan().blobs[0].data
        self.assertEqual(
            disassemble(data[:GATE_CODE_SIZE], 0x00C90000),
            [
                "cmp w0, #0xf7",
                "b.ne #0xc90010",
                "mov w0, #1",
                "ret",
                "stp x29, x30, [sp, #-0x20]!",
                "mov w8, #0x6d90",
                "str x19, [sp, #0x10]",
                "mov x29, sp",
                "movk w8, #0x206, lsl #16",
                "ldr x19, [x8]",
                "bl #0x1494e78",
                "ldrb w0, [x19, w0, uxtw]",
                "ldr x19, [sp, #0x10]",
                "ldp x29, x30, [sp], #0x20",
                "ret",
                "b #0xc90000",
            ],
        )
        record = struct.unpack("<3Q", data[GATE_CODE_SIZE:])
        self.assertEqual(record, (0x00C9003C, 0x00C90000, 0xA9BE7BFD))

    def test_verifies_and_applies_to_the_stock_image(self) -> None:
        """Only the gate region and the entry word change in the stock RAM image."""
        plan = patch.build_xt5_432_debug_gate_plan()
        report = patch.verify_plan_against_ram_image(plan, stock_ram())
        self.assertEqual(report.errors, ())
        self.assertTrue(report.passed)
        self.assertEqual(len(report.disassemblies), 1)
        self.assertIn("stp x29, x30, [sp, #-0x20]! -> b #0xc9003c", report.disassemblies[0])
        patched = patch.apply_plan_to_ram_image(plan, stock_ram())
        expected = bytearray(stock_ram())
        expected[0x00C90000 : 0x00C90000 + 88] = plan.blobs[0].data
        expected[0x01494F04 : 0x01494F08] = GATE_ENTRY_BRANCH.to_bytes(4, "little")
        self.assertTrue(patched == expected)

    def test_second_application_is_rejected(self) -> None:
        """An image that already holds the gate matches neither old bytes nor old word."""
        plan = patch.build_xt5_432_debug_gate_plan()
        patched = patch.apply_plan_to_ram_image(plan, stock_ram())
        report = patch.verify_plan_against_ram_image(plan, patched)
        self.assertEqual(len(report.errors), 2)


class Section5RetainTests(unittest.TestCase):
    """The Section 5 load writes to scratch memory instead of the card's copy."""

    def test_redirects_the_destination_load(self) -> None:
        """One code word changes from the table load to the scratch address."""
        plan = patch.build_section5_retain_plan()
        (edit,) = plan.words
        self.assertEqual(plan.blobs, ())
        self.assertEqual((edit.address, edit.old, edit.new), (0x01495FB4, 0xF9400660, 0xD2A40000))
        self.assertTrue(edit.is_code)
        self.assertEqual(word_text(edit.old, edit.address), "ldr x0, [x19, #8]")
        self.assertEqual(word_text(edit.new, edit.address), "mov x0, #0x20000000")

    def test_only_the_destination_argument_changes(self) -> None:
        """The decompressor call that follows still gets its source buffer from x22."""
        patched = patch.apply_plan_to_ram_image(patch.build_section5_retain_plan(), stock_ram())
        self.assertEqual(
            disassemble(patched[0x01495FB0:0x01495FBC], 0x01495FB0),
            ["mov x1, x22", "mov x0, #0x20000000", "bl #0x139f6d8"],
        )


class PipelinePlanTests(unittest.TestCase):
    """The pipeline plan holds the audited 66 words and the aRAW record copy."""

    def test_code_words(self) -> None:
        """All ten code words match the audit as numbers and as instructions."""
        edits = {edit.address: edit for edit in patch.build_phase2_pipeline_plan().words}
        self.assertEqual({key for key, edit in edits.items() if edit.is_code},
                         {row[0] for row in PIPELINE_CODE})
        for address, old, new, before, after in PIPELINE_CODE:
            with self.subTest(address=hex(address)):
                self.assertEqual((edits[address].old, edits[address].new), (old, new))
                self.assertEqual(word_text(old, address), before)
                self.assertEqual(word_text(new, address), after)

    def test_data_words(self) -> None:
        """The 56 data words equal the independently computed Profile A tables."""
        plan = patch.build_phase2_pipeline_plan()
        data = {(edit.address, edit.old, edit.new) for edit in plan.words if not edit.is_code}
        profile = table_patch(VERIFIER.profile_a())
        self.assertEqual(len(plan.words), 66)
        self.assertEqual(len(data), 56)
        self.assertEqual(data, {(edit.address, edit.old, edit.new) for edit in profile.words})
        self.assertLessEqual(set(PIPELINE_DATA_SAMPLES), data)

    def test_raw_record_copy(self) -> None:
        """The blob has the audited place, size and both digests."""
        (blob,) = patch.build_phase2_pipeline_plan().blobs
        self.assertEqual((blob.address, len(blob.data)), (0x00C90100, 288))
        self.assertEqual(blob.replaces_sha256, ZERO_288_SHA256)
        self.assertEqual(sha256_hex(blob.data), RAW_RECORDS_SHA256)
        self.assertEqual(blob.data, table_patch(VERIFIER.profile_a()).blobs[0].data)


class OptionBHookTests(unittest.TestCase):
    """The hook changes the recorder aspect in one mode and only with enlarged buffers."""

    def test_exact_edits(self) -> None:
        """Blob placement, the size class entry and the call are fixed."""
        plan = patch.build_phase2_option_b_hook_plan()
        (blob,) = plan.blobs
        self.assertEqual((blob.address, len(blob.data)), (0x00C90080, 80))
        self.assertEqual(blob.replaces_sha256, sha256_hex(bytes(80)))
        self.assertEqual(
            [(edit.address, edit.old, edit.new, edit.is_code) for edit in plan.words],
            [
                (0x01ACF7D4, 0x000000FF, 0x0000000A, False),
                (0x014E9838, 0xB9465660, 0x97DE9A12, True),
            ],
        )
        self.assertEqual(word_text(0x97DE9A12, 0x014E9838), "bl #0xc90080")

    def test_disassembly(self) -> None:
        """All 20 instructions decode as audited, ending with the displaced load."""
        plan = patch.build_phase2_option_b_hook_plan()
        self.assertEqual(disassemble(plan.blobs[0].data, 0x00C90080), list(HOOK_LISTING))
        self.assertEqual(word_text(plan.words[1].old, 0x014E9838), HOOK_LISTING[-2])

    def converted(self, ram_image: bytes, changes: dict[int, int]) -> tuple[int, int]:
        """Run the real call site and return the recorder aspect and the copied field 0x654."""
        settings, recorder = 0x1000_0000_0000, 0x2000_0000_0000
        machine = MiniAArch64(patch.PatchedRamView(ram_image, VERIFIER.image), {})
        for offset, value in {**HOOK_TARGET, 0x11C: 2, 0x654: 0x77, **changes}.items():
            machine.store(settings + offset, value, 4)
        machine.run(0x014E9828, {19: settings, 20: recorder}, stop=0x014E9840)
        return machine.load(recorder + 0x38, 4), machine.load(recorder + 0x5C, 4)

    def test_acts_only_on_the_target_mode(self) -> None:
        """Any other record mode, size class, codec or rate keeps the 16:9 aspect."""
        patched = patch.apply_plan_to_ram_image(patch.build_phase2_smoke_test_plan(), stock_ram())
        self.assertEqual(self.converted(patched, {}), (1, 0x77))
        for offset, value in HOOK_TARGET.items():
            for other in (value - 1, value + 1):
                with self.subTest(offset=hex(offset), value=other):
                    self.assertEqual(self.converted(patched, {offset: other}), (2, 0x77))

    def test_is_inert_with_stock_buffers(self) -> None:
        """A reloaded stock Section 5 fails the interlock, so the clip stays 16:9."""
        hook = patch.build_phase2_option_b_hook_plan()
        patched = patch.apply_plan_to_ram_image(hook, stock_ram())
        self.assertEqual(self.converted(patched, {}), (2, 0x77))
        self.assertEqual(self.converted(stock_ram(), {}), (2, 0x77))


class SmokeTestPlanTests(unittest.TestCase):
    """The merged plan fits the stock image and leaves the movie buffers free of collisions."""

    def test_contains_all_four_plans(self) -> None:
        """Every edit of the four plans is present once, in order."""
        plan = patch.build_phase2_smoke_test_plan()
        parts = (
            patch.build_xt5_432_debug_gate_plan(),
            patch.build_section5_retain_plan(),
            patch.build_phase2_pipeline_plan(),
            patch.build_phase2_option_b_hook_plan(),
        )
        self.assertEqual(plan.words, tuple(edit for part in parts for edit in part.words))
        self.assertEqual(plan.blobs, tuple(blob for part in parts for blob in part.blobs))
        self.assertEqual((len(plan.words), len(plan.blobs)), (70, 3))
        self.assertEqual(plan, patch.build_phase2_smoke_test_plan())

    def test_verifies_with_zero_dram_violations(self) -> None:
        """All old bytes match, all new code decodes and all 13 DRAM checks pass."""
        plan = patch.build_phase2_smoke_test_plan()
        report = patch.verify_plan_against_ram_image(plan, stock_ram())
        self.assertEqual(report.errors, ())
        self.assertEqual(len(report.disassemblies), sum(edit.is_code for edit in plan.words))
        patched = patch.apply_plan_to_ram_image(plan, stock_ram())
        dram = patch.verify_patched_dram_tables(patched, VERIFIER.image)
        self.assertEqual(dram.violations, ())
        self.assertEqual(len(dram.checks), 13)

    def test_changes_nothing_else(self) -> None:
        """Undoing the named edits gives back the stock image."""
        plan = patch.build_phase2_smoke_test_plan()
        patched = bytearray(patch.apply_plan_to_ram_image(plan, stock_ram()))
        for edit in plan.words:
            struct.pack_into("<I", patched, edit.address, edit.old)
        for blob in plan.blobs:
            patched[blob.address : blob.address + len(blob.data)] = bytes(len(blob.data))
        self.assertTrue(patched == stock_ram())

    def test_expected_live_words(self) -> None:
        """The probe words are the ones that phase2-verify compares on the camera."""
        patched = patch.apply_plan_to_ram_image(patch.build_phase2_smoke_test_plan(), stock_ram())
        words = patch.expected_live_words(patched)
        self.assertEqual({address: value for _, address, value in words}, LIVE_WORDS)
        self.assertEqual(len({name for name, _, _ in words}), len(LIVE_WORDS))


class VerificationTests(unittest.TestCase):
    """Each kind of bad edit is rejected for its own reason."""

    def assert_rejected(self, plan: RamPatchPlan, *fragments: str) -> None:
        """Require exactly one error per fragment, in order, and a refusal to apply."""
        report = patch.verify_plan_against_ram_image(plan, SMALL_IMAGE)
        self.assertFalse(report.passed)
        self.assertEqual(len(report.errors), len(fragments), report.errors)
        for error, fragment in zip(report.errors, fragments, strict=True):
            self.assertIn(fragment, error)
        with self.assertRaises(ValueError):
            patch.apply_plan_to_ram_image(plan, SMALL_IMAGE)

    def test_good_plan(self) -> None:
        """A word, a replacing blob and a blob past the end pass and apply exactly."""
        plan = plan_of(
            GOOD_WORD,
            replacing_blob(16, b"\xaa" * 8),
            BlobEdit(72, b"\x01\x02\x03", None, "past the end"),
        )
        report = patch.verify_plan_against_ram_image(plan, SMALL_IMAGE)
        self.assertEqual(report.errors, ())
        self.assertEqual(report.disassemblies, ("0x00000004: ret -> nop [good word]",))
        patched = patch.apply_plan_to_ram_image(plan, SMALL_IMAGE)
        middle = struct.pack("<4I", NOP, NOP, NOP, NOP) + b"\xaa" * 8 + SMALL_IMAGE[24:]
        self.assertEqual(patched, middle + bytes(8) + b"\x01\x02\x03")

    def test_mismatched_old_word(self) -> None:
        """The error names the word that the image really holds."""
        self.assert_rejected(plan_of(replace(GOOD_WORD, old=NOP)), "holds 0xd65f03c0")

    def test_mismatched_replaced_hash(self) -> None:
        """A digest of other bytes or in upper case does not match, as in ram_patch.rs."""
        blob = replacing_blob(16, b"\xaa" * 8)
        upper = (blob.replaces_sha256 or "").upper()
        self.assert_rejected(
            plan_of(replace(blob, replaces_sha256=sha256_hex(b"other"))), "expected"
        )
        self.assert_rejected(plan_of(replace(blob, replaces_sha256=upper)), "expected")

    def test_overlaps(self) -> None:
        """Word with blob, word with itself and blob with blob are rejected."""
        covering = replacing_blob(0, bytes(32))
        self.assert_rejected(plan_of(GOOD_WORD, covering), "word 0x4..0x8 overlaps blob 0x0")
        self.assert_rejected(plan_of(GOOD_WORD, GOOD_WORD), "overlaps word 0x4..0x8")
        self.assert_rejected(
            plan_of(covering, replacing_blob(4, b"1"), replacing_blob(20, b"2")),
            "blob 0x4..0x5 overlaps blob 0x0..0x20",
            "blob 0x14..0x15 overlaps blob 0x0..0x20",
        )

    def test_adjacent_edits_do_not_overlap(self) -> None:
        """Edits that only touch are accepted."""
        plan = plan_of(GOOD_WORD, replacing_blob(0, bytes(4)), replacing_blob(8, bytes(4)))
        self.assertTrue(patch.verify_plan_against_ram_image(plan, SMALL_IMAGE).passed)

    def test_unaligned_word(self) -> None:
        """A word address must be a multiple of four."""
        self.assert_rejected(plan_of(replace(GOOD_WORD, address=6)), "not 4-byte aligned")

    def test_undecodable_instruction(self) -> None:
        """Code must decode, UDF counts as undecodable and data words are exempt."""
        for value in (UNDECODABLE, 0):
            with self.subTest(value=value):
                bad = replace(GOOD_WORD, new=value)
                self.assert_rejected(plan_of(bad), "is not AArch64 code")
                data = plan_of(replace(bad, is_code=False))
                report = patch.verify_plan_against_ram_image(data, SMALL_IMAGE)
                self.assertTrue(report.passed)
                self.assertEqual(report.disassemblies, ())

    def test_undecodable_stock_word_is_shown_as_data(self) -> None:
        """Only the new word has to be code."""
        image = struct.pack("<I", UNDECODABLE)
        report = patch.verify_plan_against_ram_image(
            plan_of(WordEdit(0, UNDECODABLE, NOP, "new code")), image
        )
        self.assertTrue(report.passed)
        self.assertEqual(report.disassemblies, ("0x00000000: .word 0xffffffff -> nop [new code]",))

    def test_values_wider_than_a_word(self) -> None:
        """Old and new values must be unsigned 32-bit integers."""
        self.assert_rejected(plan_of(replace(GOOD_WORD, new=1 << 32)), "is not a u32")
        self.assert_rejected(plan_of(replace(GOOD_WORD, new=-1)), "is not a u32")

    def test_out_of_range_words(self) -> None:
        """Words must lie inside the image, below 1 GiB and below device memory."""
        outside = "outside the RAM image"
        cases = (
            (64, (outside,)),
            (-4, ("starts below address 0", outside)),
            (0x3FFFFFFC, ("does not end below 1 GiB", outside)),
            (0xF0000000, ("touches MMIO", outside)),
        )
        for address, fragments in cases:
            with self.subTest(address=address):
                self.assert_rejected(plan_of(replace(GOOD_WORD, address=address)), *fragments)

    def test_blob_placement(self) -> None:
        """Blob rules match ram_patch.rs for placement, size and the 1 GiB limit."""
        past = BlobEdit(64, b"\x01", None, "past the end")
        cases = (
            (replace(past, address=63), "names no replaced bytes"),
            (replacing_blob(60, bytes(8)), "outside the RAM image"),
            (replace(past, data=b""), "is empty"),
            (replace(past, address=(1 << 30) - 1), "does not end below 1 GiB"),
            (replace(past, address=0xF0000000), "touches MMIO"),
        )
        for blob, fragment in cases:
            with self.subTest(fragment=fragment):
                self.assert_rejected(plan_of(blob), fragment)
        limit = plan_of(replace(past, address=(1 << 30) - 2))
        self.assertTrue(patch.verify_plan_against_ram_image(limit, SMALL_IMAGE).passed)


class MergeTests(unittest.TestCase):
    """Merging keeps the order of edits and rejects shared bytes."""

    def test_merge(self) -> None:
        """Words and blobs of all plans are joined in argument order."""
        first = plan_of(GOOD_WORD, replacing_blob(16, b"a"))
        second = plan_of(replace(GOOD_WORD, address=0, old=NOP), replacing_blob(20, b"b"))
        merged = patch.merge_plans("merged", first, second)
        self.assertEqual(merged.name, "merged")
        self.assertEqual(merged.words, first.words + second.words)
        self.assertEqual(merged.blobs, first.blobs + second.blobs)

    def test_merge_rejects_shared_bytes(self) -> None:
        """A repeated word and a word inside another plan's blob raise."""
        word_plan = plan_of(GOOD_WORD)
        for other in (word_plan, plan_of(replacing_blob(0, bytes(8)))):
            with self.subTest(other=other), self.assertRaisesRegex(ValueError, "overlaps"):
                patch.merge_plans("merged", word_plan, other)


class ExportTests(unittest.TestCase):
    """Exported directories follow the ram_patch.rs schema and never hold a bad plan."""

    def setUp(self) -> None:
        """Create a scratch directory for every test."""
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.out_dir = Path(scratch.name) / "export"

    def test_schema_and_payload(self) -> None:
        """Keys are exactly those of ram_patch.rs, which denies unknown fields."""
        plan = patch.build_xt5_432_debug_gate_plan()
        path = patch.export_fujimod_ram_patches(plan, self.out_dir, stock_ram())
        self.assertEqual(path, self.out_dir / "patches.json")
        document = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(
            document,
            {
                "words": [{"address": 0x01494F04, "old": 0xA9BE7BFD, "new": GATE_ENTRY_BRANCH}],
                "payloads": [
                    {
                        "address": 0x00C90000,
                        "file": "payload_00c90000.bin",
                        "sha256": GATE_SHA256,
                        "replaces": sha256_hex(bytes(88)),
                    }
                ],
            },
        )
        payload = (self.out_dir / "payload_00c90000.bin").read_bytes()
        self.assertEqual(sha256_hex(payload), GATE_SHA256)

    def test_blob_past_the_end_has_no_replaces_key(self) -> None:
        """The optional key is absent when nothing is replaced."""
        plan = plan_of(BlobEdit(64, b"\x01", None, "past the end"))
        path = patch.export_fujimod_ram_patches(plan, self.out_dir, SMALL_IMAGE)
        (entry,) = json.loads(path.read_text(encoding="utf-8"))["payloads"]
        self.assertEqual(set(entry), {"address", "file", "sha256"})

    def test_refuses_a_plan_that_fails_verification(self) -> None:
        """Nothing is written when the image does not match or the plan is malformed."""
        mismatch = plan_of(replace(GOOD_WORD, old=NOP))
        malformed = plan_of(GOOD_WORD, GOOD_WORD)
        for plan, image in ((mismatch, SMALL_IMAGE), (malformed, None)):
            with self.subTest(image=image is not None), self.assertRaises(ValueError):
                patch.export_fujimod_ram_patches(plan, self.out_dir, image)
        self.assertFalse(self.out_dir.exists())

    def test_refuses_the_firmware_directory(self) -> None:
        """The read-only firmware directory is never a target."""
        target = REPO_ROOT / "firmware" / "blocked_out"
        with self.assertRaises(ValueError):
            patch.export_fujimod_ram_patches(plan_of(GOOD_WORD), target)
        self.assertFalse(target.exists())


class PatchedTableTests(unittest.TestCase):
    """The DRAM proof reads the emitted bytes, not the plan they were meant to encode."""

    def verify_patched(self, *plans: RamPatchPlan) -> patch.VerificationReport:
        """Apply plans to the stock image and verify the resulting tables."""
        merged = patch.merge_plans("merged", *plans)
        patched = patch.apply_plan_to_ram_image(merged, stock_ram())
        return patch.verify_patched_dram_tables(patched, VERIFIER.image)

    def test_both_profiles_pass_together_with_the_debug_gate(self) -> None:
        """Profile A and Profile B tables satisfy all 13 checks."""
        gate = patch.build_xt5_432_debug_gate_plan()
        for profile in (VERIFIER.profile_a(), VERIFIER.profile_b()):
            with self.subTest(profile=profile.name):
                report = self.verify_patched(gate, table_patch(profile))
                self.assertEqual(report.violations, ())
                self.assertEqual(len(report.checks), 13)

    def test_stock_tables_are_rejected(self) -> None:
        """Control: stock variant 9 is too small, so the proof is not vacuous."""
        report = patch.verify_patched_dram_tables(stock_ram(), VERIFIER.image)
        self.assertEqual(report.codes, VERIFIER.verify(VERIFIER.stock_plan()).codes)

    def test_collision_in_the_emitted_bytes(self) -> None:
        """A tile record that points into a reference buffer is a pairwise overlap."""
        profile = VERIFIER.profile_a()
        target = profile.list_records(ListId.A265REF)[1].address_a
        tile = replace(profile.list_records(ListId.A265TILE)[0], address_a=target)
        report = self.verify_patched(table_patch(profile.with_record(tile)))
        self.assertEqual(report.codes, {InvariantCode.PAIRWISE_OVERLAP})

    def test_unapproved_slot_count(self) -> None:
        """Eleven aEncYC slots match neither profile."""
        profile = VERIFIER.profile_a()
        last = profile.list_records(ListId.AENCYC)[11]
        kept = tuple(record for record in profile.records if record != last)
        report = self.verify_patched(table_patch(replace(profile, records=kept)))
        self.assertEqual(report.codes, {InvariantCode.PROFILE_SHAPE})

    def test_editing_the_shared_raw_array_changes_other_variants(self) -> None:
        """In-place aRAW edits reach the five other variants that use the same array."""
        report = self.verify_patched(table_patch(VERIFIER.profile_a(), raw_copy=None))
        self.assertEqual(
            [violation.detail for violation in report.violations],
            [f"variant {index} list 0x14 differs from stock" for index in (0, 2, 3, 4, 18)],
        )

    def test_encoder_setup_runs_on_patched_code(self) -> None:
        """Loading all 64 bits of P01 at 0x2DB8140 makes the driver refuse the addresses."""
        old = VERIFIER.image.read_u32(0x2DB8140)[0]
        self.assertEqual(disassemble(struct.pack("<I", old), 0), ["ldr w0, [x19, #0x98]"])
        edit = WordEdit(0x2DB8140, old, 0xF9404E60, "ldr x0, [x19, #0x98]")
        report = self.verify_patched(table_patch(VERIFIER.profile_a()), plan_of(edit))
        self.assertEqual(
            report.codes,
            {InvariantCode.EMULATION_RETURN_CODE, InvariantCode.EMULATION_REGISTERS},
        )

    def test_unreadable_tables_raise(self) -> None:
        """Records outside the segments and patch window, or a cut image, are errors."""
        with self.assertRaisesRegex(ValueError, "outside mapped segments"):
            self.verify_patched(table_patch(VERIFIER.profile_a(), raw_copy=0x00D00000))
        with self.assertRaisesRegex(ValueError, "ends before segment"):
            patch.verify_patched_dram_tables(stock_ram()[:0x3000000], VERIFIER.image)


@unittest.skipUnless(SD_CARD_TOOL.is_file(), "fujimod-sd-card has not been built")
class UpstreamToolTests(unittest.TestCase):
    """The real fujimod-sd-card tool reads and applies exported patches as this module does."""

    def setUp(self) -> None:
        """Create a scratch directory for every test."""
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.scratch = Path(scratch.name)

    def run_tool(self, firmware_id: str, patch_file: Path) -> subprocess.CompletedProcess[str]:
        """Build an SD card startup with a patch file into the scratch directory."""
        command = [str(SD_CARD_TOOL), "sd-boot-v1-startup", firmware_id, str(UPDATE_FILE)]
        command += [str(self.scratch / "card"), "--ram-patches", str(patch_file)]
        return subprocess.run(command, capture_output=True, text=True, timeout=60, check=False)

    def test_patch_file_parses(self) -> None:
        """Patches are read before the recipe lookup, so a parsed file fails only there."""
        plan = patch.build_xt5_432_debug_gate_plan()
        path = patch.export_fujimod_ram_patches(plan, self.scratch / "good", stock_ram())
        self.assertIn("Missing SD card recipe", self.run_tool("no-such-firmware", path).stderr)
        path.write_text('{"words": [], "extra": 1}', encoding="utf-8")
        self.assertIn("RAM patch file", self.run_tool("no-such-firmware", path).stderr)

    @unittest.skipUnless(STOCK_FFBOOT.is_file(), "the stock ffboot.bin has not been built")
    def test_built_image_equals_the_applied_plan(self) -> None:
        """The packaged ffboot.bin equals this module's patched image byte for byte."""
        plan = patch.merge_plans(
            "gate and Profile A tables",
            patch.build_xt5_432_debug_gate_plan(),
            table_patch(VERIFIER.profile_a()),
        )
        stock = STOCK_FFBOOT.read_bytes()
        path = patch.export_fujimod_ram_patches(plan, self.scratch / "patches", stock)
        result = self.run_tool("xt5-432", path)
        self.assertEqual(result.returncode, 0, result.stderr)
        built = (self.scratch / "card" / "ffboot.bin").read_bytes()
        self.assertTrue(built == patch.apply_plan_to_ram_image(plan, stock))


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
        self.manifest = self.out_dir / "phase2_build_manifest.json"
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

    def test_changed_stock_image(self) -> None:
        """One different old word stops the build before anything is written."""
        with self.stock.open("r+b") as stream:
            stream.seek(0x01495FB4)
            stream.write(bytes(4))
        self.assertIn("word 0x1495fb4 holds 0x00000000", self.build())
        self.assertFalse(self.out_dir.exists())

    def test_dram_violation(self) -> None:
        """A plan without the enlarged buffers fails the DRAM proof."""
        gate = patch.build_xt5_432_debug_gate_plan()
        with mock.patch.object(patch, "build_phase2_smoke_test_plan", return_value=gate):
            self.assertIn(InvariantCode.CAPACITY_AENCYC.value, self.build())
        self.assertFalse(self.out_dir.exists())

    def test_firmware_directory(self) -> None:
        """The read-only firmware directory is refused as output."""
        self.out_dir = REPO_ROOT / "firmware" / "blocked_out"
        self.assertIn("Refusing to write", self.build())
        self.assertFalse(self.out_dir.exists())

    def test_card_directory_with_foreign_files(self) -> None:
        """Cleaning never deletes a file that a build does not write."""
        self.add_earlier_build()
        photo = self.card_dir / "DSCF0001.RAF"
        photo.write_bytes(b"photo")
        self.assertIn("unexpected DSCF0001.RAF", self.build())
        self.assertEqual(photo.read_bytes(), b"photo")
        self.assertTrue((self.card_dir / "ffboot.bin").is_file())

    def test_input_inside_the_card_directory(self) -> None:
        """An input that cleaning would delete is refused."""
        self.add_earlier_build()
        update = self.card_dir / UPDATE_FILE.name
        update.write_bytes(b"update")
        self.assertIn("lies inside", self.build("--fw-dat", update))
        self.assertTrue(update.is_file())

    def test_failing_tool(self) -> None:
        """A tool error is reported, and the earlier card and manifest are gone."""
        self.add_earlier_build()
        self.assertIn("fujimod-sd-card failed", self.build("--sd-card-exe", sys.executable))
        self.assertFalse(self.card_dir.exists())
        self.assertFalse(self.manifest.exists())

    def test_different_packaged_image(self) -> None:
        """A card whose ffboot.bin differs in one byte is deleted."""
        def write_card(_: patch.CardBuildInputs, __: Path, card_dir: Path) -> None:
            """Write a patched image with its last byte changed."""
            plan = patch.build_phase2_smoke_test_plan()
            image = bytearray(patch.apply_plan_to_ram_image(plan, stock_ram()))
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
    """The build command packages exactly the image that was verified."""

    def test_build_parity_manifest_and_rebuild(self) -> None:
        """Card bytes, manifest and a second build over the first all agree."""
        with tempfile.TemporaryDirectory() as scratch:
            out_dir = Path(scratch) / "out"
            code, output = run_build("--out-dir", out_dir)
            self.assertEqual(code, 0, output)
            stock = STOCK_FFBOOT.read_bytes()
            expected = patch.apply_plan_to_ram_image(patch.build_phase2_smoke_test_plan(), stock)
            built = (out_dir / "sd_card" / "ffboot.bin").read_bytes()
            self.assertTrue(built == expected)
            manifest_path = out_dir / "phase2_build_manifest.json"
            first = manifest_path.read_bytes()
            self.check_manifest(json.loads(first), out_dir / "sd_card", sha256_hex(expected))
            code, output = run_build("--out-dir", out_dir)
            self.assertEqual(code, 0, output)
            self.assertEqual(manifest_path.read_bytes(), first)

    def check_manifest(
        self, manifest: dict[str, Any], card_dir: Path, image_sha256: str
    ) -> None:
        """Compare the manifest with the card files, the DRAM proof and the probe words."""
        loader = sha256_hex((card_dir / "marble_init.bin").read_bytes())
        self.assertEqual(
            manifest["card_sha256"], {"marble_init.bin": loader, "ffboot.bin": image_sha256}
        )
        self.assertEqual((manifest["word_edits"], manifest["blob_edits"]), (70, 3))
        dram = manifest["dram_verification"]
        self.assertEqual(
            (dram["passed"], dram["check_count"], dram["violation_count"]), (True, 13, 0)
        )
        words = {
            int(item["address"], 16): int(item["value"], 16)
            for item in manifest["expected_live_words"]
        }
        self.assertEqual(words, LIVE_WORDS)


if __name__ == "__main__":
    unittest.main()
