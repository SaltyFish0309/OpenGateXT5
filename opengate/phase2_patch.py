"""Deterministic RAM-patch compiler and validator for X-T5 firmware 4.32.

A plan is a set of checked 32-bit word edits and byte blobs for the flat RAM image that
fujimod-sd-card packages as ffboot.bin, where file offset equals RAM address. Nothing here
touches a camera, internal flash or the firmware directory.

The acceptance rules mirror RamPatches::apply in .tools/fujimod/crates/recovery/src/ram_patch.rs,
so a plan that passes here is also accepted by fujimod-sd-card --ram-patches. On top of those
rules, code words must decode as AArch64 and patched movie buffer lists can be proven free of
DRAM collisions from the emitted bytes.

A passing report describes the bytes of the image only. It does not show that the running
firmware keeps them. Stock firmware decodes Section 5 from flash again after the handoff, which
build_section5_retain_plan sends to scratch memory; only a read-back on the camera proves it.

The build command packages the Phase 2 smoke test:
python -m opengate.phase2_patch build --out-dir DIR
"""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
import subprocess
import sys
from collections.abc import Iterable
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

from capstone import CS_ARCH_ARM64, CS_MODE_ARM, Cs

from opengate.firmware_image import DEFAULT_UNPACKED_DIR, FirmwareImage, FirmwareSegment
from opengate.memory_verifier import (
    A265REF_SLOT,
    A265TILE_SLOT,
    AENCYC_SLOT,
    ARAW_SLOT,
    COMPACT_LISTS,
    DEVICE_NGNRE_BASE,
    MASK32,
    RECMR_LIST_TABLE,
    RECMR_LISTS_PER_VARIANT,
    RECORD_STRIDE,
    RECUT_LISTS,
    RESIDENT_LOADER,
    SIZE_CLASS_6K,
    STOCK_VARIANT,
    CheckResult,
    EmulationError,
    FirmwareMemoryMap,
    InvariantCode,
    ListId,
    MemoryPlan,
    MemoryVerifier,
    Span,
    VerificationReport,
    Violation,
)

RAM_LIMIT = 1 << 30
PATCH_FILE_NAME = "patches.json"
PATCH_WINDOW = Span("RAM patch window", RESIDENT_LOADER.start, RESIDENT_LOADER.end)

DEBUG_GATE_BASE = 0x00C90000
DEBUG_GATE_ENTRY = 0x00C9003C
DEBUG_GATE_SIZE = 88
DEBUG_GATE_KEY = 0xF7
CONFIGURATION_POINTER = 0x02066D90
CONFIGURATION_MAP_KEY = 0x01494E78
CONFIGURATION_READER = 0x01494F04
CONFIGURATION_READER_FIRST_WORD = 0xA9BE7BFD

SECTION5_DESTINATION_LOAD = 0x01495FB4
SECTION5_SCRATCH = 0x20000000

ARAW_POOL_SIZE_LOAD = 0x02DA77B0
ARAW_POOL_COUNT_MOVE = 0x02DA77F8
ARAW_RECORD_COPY = 0x00C90100
ARAW_STOCK_RECORDS = 0x0331BF58
ARAW_STOCK_COUNT = 10
ARAW_COUNT = 6
ARAW_CHANNELS = ((2, 0x8E3AD000), (3, 0x1C0081000))
ARAW_LIST_HEADER = RECMR_LIST_TABLE + 16 * (RECMR_LISTS_PER_VARIANT * STOCK_VARIANT + ListId.ARAW)

AENCYC_RECORDS = 0x03319B28
AENCYC_STOCK_SLOT = 0x01D39000
AENCYC_PLANE_A = 0x18E02000
AENCYC_PLANE_B = 0x60259000
A265REF_RECORDS = 0x0331ABA8
A265REF_STOCK_SLOT = 0x0353C000
A265TILE_RECORDS = 0x0331B268
A265TILE_STOCK_SLOT = 0x00011000

RECORD_ADDRESS_A = 0x08
RECORD_ADDRESS_B = 0x10
RECORD_SIZE_A = 0x18
RECORD_SIZE_B = 0x1C

RESIZE_RANGE_ERROR = 0x02D16F18
RESIZE_FIT_BY_HEIGHT = 0x02D16FDC
RESIZE_MARGIN_LINES = 24

OPTION_B_BASE = 0x00C90080
OPTION_B_EXIT = 0x00C900C8
OPTION_B_SIZE = 80
OPTION_B_CALL_SITE = 0x014E9838
OPTION_B_INTERLOCK = A265TILE_RECORDS + RECORD_SIZE_A
OPTION_B_CONDITIONS = ((0x000, 0x2D), (0x114, SIZE_CLASS_6K), (0x674, 1), (0x650, 1))
ASPECT_3_2 = 1
SIZE_CLASS_ENTRY_6K_3_2 = 0x01ACF7D4

RECMR_VARIANT_COUNT = 19
FULL_IMAGE_SLOTS = 12
ZERO_GAP_IMAGE_SLOTS = 10
PATCHED_PLAN_NAME = "PATCHED_VARIANT_9"

FRAME_POINTER = 29
LINK_REGISTER = 30
STACK_POINTER = 31
CONDITION_NE = 1
NOP = 0xD503201F

FIRMWARE_ID = "xt5-432"
FIRMWARE_DIR = DEFAULT_UNPACKED_DIR.parent
REPO_ROOT = FIRMWARE_DIR.parent
DEFAULT_STOCK_FFBOOT = REPO_ROOT / ".tools/sd-boot-v1-stock/ffboot.bin"
DEFAULT_UPDATE_FILE = FIRMWARE_DIR / "FWUP0030.DAT"
DEFAULT_SD_CARD_TOOL = REPO_ROOT / ".tools/fujimod/target/release/fujimod-sd-card.exe"
PATCH_DIR_NAME = "patches"
CARD_DIR_NAME = "sd_card"
LOADER_FILE_NAME = "marble_init.bin"
RAM_FILE_NAME = "ffboot.bin"
CARD_FILE_NAMES = frozenset({LOADER_FILE_NAME, RAM_FILE_NAME, DEFAULT_UPDATE_FILE.name})
MANIFEST_NAME = "phase2_build_manifest.json"
CARD_TOOL_TIMEOUT_SECONDS = 120
LIVE_PROBE_WORDS = (
    ("debug_gate_hook", CONFIGURATION_READER),
    ("sec5_retain_redirect", SECTION5_DESTINATION_LOAD),
    ("option_b_hook_bl", OPTION_B_CALL_SITE),
    ("class10_3_2_entry", SIZE_CLASS_ENTRY_6K_3_2),
    ("araw_pool_size_ldr", ARAW_POOL_SIZE_LOAD),
    ("araw_pool_count_mov", ARAW_POOL_COUNT_MOVE),
    ("resz_fit_patch", RESIZE_RANGE_ERROR),
    ("a265tile_interlock", OPTION_B_INTERLOCK),
    ("araw_hdr_count", ARAW_LIST_HEADER),
    ("araw_hdr_ptr", ARAW_LIST_HEADER + 8),
    ("option_b_stub_first", OPTION_B_BASE),
    ("araw_copy_first", ARAW_RECORD_COPY),
)


@dataclass(frozen=True)
class WordEdit:
    """One aligned 32-bit word that must hold old before it becomes new."""

    address: int
    old: int
    new: int
    description: str
    is_code: bool = True


@dataclass(frozen=True)
class BlobEdit:
    """Bytes that replace a hashed stock span, or that lie past the end of the image.

    replaces_sha256 is the lower-case SHA-256 of the replaced bytes, or None past the end.
    """

    address: int
    data: bytes
    replaces_sha256: str | None
    description: str


@dataclass(frozen=True)
class RamPatchPlan:
    """Named, ordered collection of word and blob edits."""

    name: str
    words: tuple[WordEdit, ...]
    blobs: tuple[BlobEdit, ...]


@dataclass(frozen=True)
class PatchVerificationReport:
    """Verdict, every problem found and the before and after text of each code word."""

    plan_name: str
    passed: bool
    errors: tuple[str, ...]
    disassemblies: tuple[str, ...]


def _unsigned_field(value: int, bits: int, name: str) -> int:
    """Return value when it fits an unsigned instruction field."""
    if not 0 <= value < 1 << bits:
        raise ValueError(f"{name} {value:#x} does not fit {bits} unsigned bits.")
    return value


def _scaled_signed_field(value: int, scale: int, bits: int, name: str) -> int:
    """Encode a byte offset as a two's complement field counted in units of scale."""
    units, remainder = divmod(value, scale)
    if remainder:
        raise ValueError(f"{name} {value:#x} is not a multiple of {scale}.")
    if not -(1 << (bits - 1)) <= units < 1 << (bits - 1):
        raise ValueError(f"{name} {value:#x} is out of range.")
    return units & ((1 << bits) - 1)


def _branch_offset(pc: int, target: int, bits: int) -> int:
    """Encode the word distance of a PC-relative branch between aligned addresses."""
    if pc % 4 or target % 4:
        raise ValueError(f"Branch {pc:#x} -> {target:#x} is not 4-byte aligned.")
    return _scaled_signed_field(target - pc, 4, bits, "Branch offset")


def encode_aarch64_b(pc: int, target: int, link: bool = False) -> int:
    """Encode B target, or BL target when link is set, for an instruction at pc."""
    opcode = 0x94000000 if link else 0x14000000
    return opcode | _branch_offset(pc, target, 26)


def _encode_move_wide(opcode: int, reg: int, imm16: int, shift: int) -> int:
    """Encode a MOVZ or MOVK with a halfword shift of 0 or 16."""
    if not 0 <= reg < STACK_POINTER:
        raise ValueError(f"Register {reg} is outside 0..30.")
    if shift not in (0, 16):
        raise ValueError(f"Shift {shift} is not 0 or 16.")
    immediate = _unsigned_field(imm16, 16, "Immediate")
    return opcode | (shift // 16) << 21 | immediate << 5 | reg


def encode_movz_w(reg: int, imm16: int, shift: int = 0) -> int:
    """Encode MOVZ Wreg, #imm16, LSL #shift."""
    return _encode_move_wide(0x52800000, reg, imm16, shift)


def encode_movz_x(reg: int, imm16: int, shift: int = 0) -> int:
    """Encode MOVZ Xreg, #imm16, LSL #shift."""
    return _encode_move_wide(0xD2800000, reg, imm16, shift)


def encode_movk_w(reg: int, imm16: int, shift: int) -> int:
    """Encode MOVK Wreg, #imm16, LSL #shift."""
    return _encode_move_wide(0x72800000, reg, imm16, shift)


def _encode_b_cond(pc: int, target: int, condition: int) -> int:
    """Encode B.cond target for an instruction at pc."""
    return 0x54000000 | _branch_offset(pc, target, 19) << 5 | condition


def _encode_adrp(reg: int, pc: int, target: int) -> int:
    """Encode ADRP Xreg for the 4 KiB page that holds target."""
    pages = _scaled_signed_field((target & ~0xFFF) - (pc & ~0xFFF), 0x1000, 21, "Page offset")
    return 0x90000000 | (pages & 3) << 29 | pages >> 2 << 5 | reg


def _encode_cmp_w(reg: int, imm12: int) -> int:
    """Encode CMP Wreg, #imm12."""
    return 0x7100001F | _unsigned_field(imm12, 12, "Immediate") << 10 | reg << 5


def _encode_cmp_w_pages(reg: int, value: int) -> int:
    """Encode CMP Wreg, #value for a multiple of 4096, as an immediate with LSL #12."""
    units, remainder = divmod(value, 0x1000)
    if remainder:
        raise ValueError(f"Immediate {value:#x} is not a multiple of 4096.")
    return 1 << 22 | _encode_cmp_w(reg, units)


def _encode_sub_w(target: int, source: int, imm12: int) -> int:
    """Encode SUB Wtarget, Wsource, #imm12."""
    return 0x51000000 | _unsigned_field(imm12, 12, "Immediate") << 10 | source << 5 | target


def _encode_mov_w(target: int, source: int) -> int:
    """Encode MOV Wtarget, Wsource."""
    return 0x2A0003E0 | source << 16 | target


def _encode_add_x(target: int, source: int, imm12: int) -> int:
    """Encode ADD Xtarget, Xsource, #imm12, which is MOV to or from SP when imm12 is 0."""
    return 0x91000000 | _unsigned_field(imm12, 12, "Immediate") << 10 | source << 5 | target


def _encode_ret() -> int:
    """Encode RET through the link register."""
    return 0xD65F0000 | LINK_REGISTER << 5


def _encode_push_pair(first: int, second: int, size: int) -> int:
    """Encode STP Xfirst, Xsecond, [SP, #-size]!."""
    offset = _scaled_signed_field(-size, 8, 7, "Pair offset")
    return 0xA9800000 | offset << 15 | second << 10 | STACK_POINTER << 5 | first


def _encode_pop_pair(first: int, second: int, size: int) -> int:
    """Encode LDP Xfirst, Xsecond, [SP], #size."""
    offset = _scaled_signed_field(size, 8, 7, "Pair offset")
    return 0xA8C00000 | offset << 15 | second << 10 | STACK_POINTER << 5 | first


def _encode_transfer(opcode: int, size: int, reg: int, base: int, offset: int) -> int:
    """Encode a load or store of size bytes with an unsigned offset scaled by size."""
    units, remainder = divmod(offset, size)
    if remainder:
        raise ValueError(f"Offset {offset:#x} is not a multiple of {size}.")
    return opcode | _unsigned_field(units, 12, "Offset") << 10 | base << 5 | reg


def _encode_str_x(reg: int, base: int, offset: int) -> int:
    """Encode STR Xreg, [Xbase, #offset]."""
    return _encode_transfer(0xF9000000, 8, reg, base, offset)


def _encode_ldr_x(reg: int, base: int, offset: int) -> int:
    """Encode LDR Xreg, [Xbase, #offset]."""
    return _encode_transfer(0xF9400000, 8, reg, base, offset)


def _encode_str_w(reg: int, base: int, offset: int) -> int:
    """Encode STR Wreg, [Xbase, #offset]."""
    return _encode_transfer(0xB9000000, 4, reg, base, offset)


def _encode_ldr_w(reg: int, base: int, offset: int) -> int:
    """Encode LDR Wreg, [Xbase, #offset]."""
    return _encode_transfer(0xB9400000, 4, reg, base, offset)


def _encode_ldrb_uxtw(reg: int, base: int, index: int) -> int:
    """Encode LDRB Wreg, [Xbase, Windex, UXTW]."""
    return 0x38604800 | index << 16 | base << 5 | reg


def _assemble_debug_gate() -> bytes:
    """Assemble the gate code followed by its record of entry, base and replaced word.

    The code returns 1 for the debug key and otherwise repeats the stock configuration reader.
    Its last instruction, the entry, stands in for the first instruction of that reader.
    """
    base = DEBUG_GATE_BASE
    stock_path = base + 0x10
    code = (
        _encode_cmp_w(0, DEBUG_GATE_KEY),
        _encode_b_cond(base + 0x04, stock_path, CONDITION_NE),
        encode_movz_w(0, 1),
        _encode_ret(),
        _encode_push_pair(FRAME_POINTER, LINK_REGISTER, 0x20),
        encode_movz_w(8, CONFIGURATION_POINTER & 0xFFFF),
        _encode_str_x(19, STACK_POINTER, 0x10),
        _encode_add_x(FRAME_POINTER, STACK_POINTER, 0),
        encode_movk_w(8, CONFIGURATION_POINTER >> 16, 16),
        _encode_ldr_x(19, 8, 0),
        encode_aarch64_b(base + 0x28, CONFIGURATION_MAP_KEY, link=True),
        _encode_ldrb_uxtw(0, 19, 0),
        _encode_ldr_x(19, STACK_POINTER, 0x10),
        _encode_pop_pair(FRAME_POINTER, LINK_REGISTER, 0x20),
        _encode_ret(),
        encode_aarch64_b(DEBUG_GATE_ENTRY, base),
    )
    record = (DEBUG_GATE_ENTRY, base, CONFIGURATION_READER_FIRST_WORD)
    return struct.pack("<16I3Q", *code, *record)


def build_xt5_432_debug_gate_plan() -> RamPatchPlan:
    """Return the RAM-only debug gate: 88 bytes of code and the branch that enters them.

    The gate region is all zeros in the stock image, so the blob replaces 88 zero bytes.
    """
    blob = BlobEdit(
        address=DEBUG_GATE_BASE,
        data=_assemble_debug_gate(),
        replaces_sha256=hashlib.sha256(bytes(DEBUG_GATE_SIZE)).hexdigest(),
        description="debug gate code and record",
    )
    entry = WordEdit(
        address=CONFIGURATION_READER,
        old=CONFIGURATION_READER_FIRST_WORD,
        new=encode_aarch64_b(CONFIGURATION_READER, DEBUG_GATE_ENTRY),
        description="configuration reader enters the debug gate",
    )
    return RamPatchPlan("xt5-432 debug gate", (entry,), (blob,))


def build_section5_retain_plan() -> RamPatchPlan:
    """Return the edit that keeps the card's Section 5 when the firmware loads it from flash.

    The load at 0x01495F30 still runs, but its decompressor output goes to scratch memory.
    """
    edit = WordEdit(
        address=SECTION5_DESTINATION_LOAD,
        old=_encode_ldr_x(0, 19, 8),
        new=encode_movz_x(0, SECTION5_SCRATCH >> 16, 16),
        description="Section 5 is decoded from flash to scratch memory",
    )
    return RamPatchPlan("Section 5 retain", (edit,), ())


def _data_word(address: int, old: int, new: int, description: str) -> WordEdit:
    """Build the edit of one data word."""
    return WordEdit(address, old, new, description, is_code=False)


def _raw_pool_edits() -> tuple[WordEdit, ...]:
    """Take the aRAW slot size and count from the active list instead of stock constants."""
    size_load = ARAW_POOL_SIZE_LOAD
    count_move = ARAW_POOL_COUNT_MOVE
    list_size = _encode_ldr_w(24, 22, RECORD_SIZE_A - RECORD_ADDRESS_A)
    return (
        WordEdit(size_load, encode_movz_w(24, 0x9000), list_size, "aRAW slot size from the list"),
        WordEdit(size_load + 4, encode_movk_w(24, 0x2B5, 16), NOP, "aRAW stock slot size removed"),
        WordEdit(
            count_move, encode_movz_w(0, 10), _encode_mov_w(0, 23), "aRAW count from the list"
        ),
    )


def _raw_slot_address(channel: int, row: int) -> int:
    """Return the address of an aRAW slot, or with row 3 the end of the slots of a channel."""
    return ARAW_CHANNELS[channel][1] + ARAW_SLOT * row


def _raw_record_blob() -> BlobEdit:
    """Build the six aRAW records, alternating between the two channels.

    They need their own array because five other variants share the stock one.
    """
    data = b"".join(
        struct.pack(
            "<3QI20x", ARAW_CHANNELS[slot % 2][0], _raw_slot_address(slot % 2, slot // 2), 0,
            ARAW_SLOT,
        )
        for slot in range(ARAW_COUNT)
    )
    replaced = hashlib.sha256(bytes(len(data))).hexdigest()
    return BlobEdit(ARAW_RECORD_COPY, data, replaced, "aRAW records of variant 9")


def _image_list_edits() -> tuple[WordEdit, ...]:
    """Enlarge the 12 aEncYC slots in place; slot 0 keeps its addresses."""
    edits: list[WordEdit] = []
    planes = (
        ("A", RECORD_ADDRESS_A, RECORD_SIZE_A, AENCYC_PLANE_A),
        ("B", RECORD_ADDRESS_B, RECORD_SIZE_B, AENCYC_PLANE_B),
    )
    for slot in range(FULL_IMAGE_SLOTS):
        record = AENCYC_RECORDS + RECORD_STRIDE * slot
        for plane, address_field, size_field, base in planes:
            name = f"aEncYC slot {slot} plane {plane}"
            if slot:
                old = base + AENCYC_STOCK_SLOT * slot
                new = base + AENCYC_SLOT * slot
                edits.append(_data_word(record + address_field, old, new, f"{name} address"))
            edits.append(
                _data_word(record + size_field, AENCYC_STOCK_SLOT, AENCYC_SLOT, f"{name} size")
            )
    return tuple(edits)


def _encoder_list_edits() -> tuple[WordEdit, ...]:
    """Move and enlarge a265Ref and a265Tile, which follow the aRAW slots without a gap.

    Only the low address words change, because every buffer stays in its stock channel.
    """
    references = (_raw_slot_address(0, 3), _raw_slot_address(1, 3))
    first_tile = references[1] + A265REF_SLOT
    tiles = (first_tile, first_tile + A265TILE_SLOT)
    lists = (
        ("a265Ref", A265REF_RECORDS, (0x9BC6A000, 0xCD93E000), references,
         A265REF_STOCK_SLOT, A265REF_SLOT),
        ("a265Tile", A265TILE_RECORDS, (0xE93AE000, 0xE93BF000), tiles,
         A265TILE_STOCK_SLOT, A265TILE_SLOT),
    )
    edits: list[WordEdit] = []
    for name, array, stock_addresses, addresses, stock_size, size in lists:
        for slot, (old, new) in enumerate(zip(stock_addresses, addresses, strict=True)):
            record = array + RECORD_STRIDE * slot
            text = f"{name} slot {slot}"
            address_word = record + RECORD_ADDRESS_A
            edits.append(_data_word(address_word, old, new & MASK32, f"{text} address"))
            edits.append(_data_word(record + RECORD_SIZE_A, stock_size, size, f"{text} size"))
    return tuple(edits)


def _raw_header_edits() -> tuple[WordEdit, ...]:
    """Point the aRAW list of variant 9 at the six records of the copy."""
    header = ARAW_LIST_HEADER
    return (
        _data_word(header, ARAW_STOCK_COUNT, ARAW_COUNT, "aRAW record count"),
        _data_word(header + 8, ARAW_STOCK_RECORDS, ARAW_RECORD_COPY, "aRAW record pointer"),
    )


def _resize_fit_edits() -> tuple[WordEdit, ...]:
    """Replace the resize range-error log with a crop that follows the source height.

    The block runs only for jobs that stock already found out of range. It selects mode 2, uses
    the source height minus the stock margin and rejoins the calculation of the crop width.
    """
    base = RESIZE_RANGE_ERROR
    stack = STACK_POINTER
    words = (
        (encode_movz_x(2, 0), encode_movz_w(0, 2), "fit by height"),
        (encode_movz_w(1, 0), _encode_str_w(0, stack, 0x6C), "store the fit mode"),
        (0x90003060, _encode_ldr_w(0, stack, 0xB4), "load the source height"),
        (0x91278000, _encode_sub_w(0, 0, RESIZE_MARGIN_LINES), "subtract the stock margin"),
        (0x9401F471, _encode_str_w(0, stack, 0xBC), "store the crop height"),
        (0x90003060, encode_movz_w(27, 0), "no vertical offset"),
        (0x91266000, encode_aarch64_b(base + 0x18, RESIZE_FIT_BY_HEIGHT), "crop the width"),
    )
    return tuple(
        WordEdit(base + 4 * index, old, new, f"resize fit: {text}")
        for index, (old, new, text) in enumerate(words)
    )


def build_phase2_pipeline_plan() -> RamPatchPlan:
    """Return the buffer, aRAW pool and resize edits for 6240x4160: 66 words and one blob.

    Table edits without the pool edits leave empty aRAW slots, so the plan is one unit.
    """
    words = (
        *_raw_pool_edits(),
        *_image_list_edits(),
        *_encoder_list_edits(),
        *_raw_header_edits(),
        *_resize_fit_edits(),
    )
    return RamPatchPlan("Phase 2 pipeline", words, (_raw_record_blob(),))


def _assemble_option_b_hook() -> bytes:
    """Assemble the hook that gives the recorder a 3:2 aspect in one selected mode.

    x19 holds the settings and x20 the recorder copy. The hook acts only on 6.2K H.265 movies at
    23.98p, and only while the a265Tile size in Section 5 shows the enlarged buffers. It ends
    with the instruction that the call replaced.
    """
    code: list[int] = []
    for offset, required in OPTION_B_CONDITIONS:
        code += [_encode_ldr_w(0, 19, offset), _encode_cmp_w(0, required)]
        code.append(_encode_b_cond(OPTION_B_BASE + 4 * len(code), OPTION_B_EXIT, CONDITION_NE))
    code.append(_encode_adrp(0, OPTION_B_BASE + 4 * len(code), OPTION_B_INTERLOCK))
    code.append(_encode_ldr_w(0, 0, OPTION_B_INTERLOCK & 0xFFF))
    code.append(_encode_cmp_w_pages(0, A265TILE_SLOT))
    code.append(_encode_b_cond(OPTION_B_BASE + 4 * len(code), OPTION_B_EXIT, CONDITION_NE))
    code += [encode_movz_w(0, ASPECT_3_2), _encode_str_w(0, 20, 0x38)]
    code += [_encode_ldr_w(0, 19, 0x654), _encode_ret()]
    return struct.pack(f"<{len(code)}I", *code)


def build_phase2_option_b_hook_plan() -> RamPatchPlan:
    """Return the recorder-only 3:2 hook, its call and the size class of 6K 3:2.

    Menu, saved settings and live view keep their stock 16:9 values.
    """
    blob = BlobEdit(
        address=OPTION_B_BASE,
        data=_assemble_option_b_hook(),
        replaces_sha256=hashlib.sha256(bytes(OPTION_B_SIZE)).hexdigest(),
        description="recorder 3:2 hook",
    )
    size_class = _data_word(
        SIZE_CLASS_ENTRY_6K_3_2, 0xFF, SIZE_CLASS_6K, "6K 3:2 belongs to the 6K size class"
    )
    call = WordEdit(
        address=OPTION_B_CALL_SITE,
        old=_encode_ldr_w(0, 19, 0x654),
        new=encode_aarch64_b(OPTION_B_CALL_SITE, OPTION_B_BASE, link=True),
        description="settings conversion calls the recorder 3:2 hook",
    )
    return RamPatchPlan("Phase 2 Option B hook", (size_class, call), (blob,))


def build_phase2_smoke_test_plan() -> RamPatchPlan:
    """Return every edit of the first 6240x4160 recording test."""
    return merge_plans(
        "Phase 2 smoke test",
        build_xt5_432_debug_gate_plan(),
        build_section5_retain_plan(),
        build_phase2_pipeline_plan(),
        build_phase2_option_b_hook_plan(),
    )


def _plan_spans(plan: RamPatchPlan) -> list[Span]:
    """Return the labelled address range of every edit."""
    spans = [Span("word", edit.address, edit.address + 4) for edit in plan.words]
    spans += [Span("blob", blob.address, blob.address + len(blob.data)) for blob in plan.blobs]
    return spans


def _range_errors(spans: Iterable[Span]) -> list[str]:
    """Reject ranges below 0, ranges that do not end below 1 GiB and device memory."""
    errors: list[str] = []
    for span in spans:
        if span.start < 0:
            errors.append(f"{span.describe()} starts below address 0")
        if span.end > DEVICE_NGNRE_BASE:
            errors.append(f"{span.describe()} touches MMIO at {DEVICE_NGNRE_BASE:#x} or above")
        elif span.end >= RAM_LIMIT:
            errors.append(f"{span.describe()} does not end below 1 GiB")
    return errors


def _overlap_errors(spans: Iterable[Span]) -> list[str]:
    """Report every range that starts before all lower ranges have ended."""
    errors: list[str] = []
    furthest: Span | None = None
    for span in sorted(spans, key=lambda item: (item.start, item.end)):
        if furthest is not None and span.start < furthest.end:
            errors.append(f"{span.describe()} overlaps {furthest.describe()}")
        if furthest is None or span.end > furthest.end:
            furthest = span
    return errors


def _structural_errors(plan: RamPatchPlan) -> list[str]:
    """Collect every problem that can be found without the RAM image."""
    errors: list[str] = []
    for edit in plan.words:
        if edit.address % 4:
            errors.append(f"word {edit.address:#x} is not 4-byte aligned")
        for label, value in (("old", edit.old), ("new", edit.new)):
            if not 0 <= value <= MASK32:
                errors.append(f"word {edit.address:#x} {label} value {value:#x} is not a u32")
    errors.extend(f"blob {blob.address:#x} is empty" for blob in plan.blobs if not blob.data)
    spans = _plan_spans(plan)
    return errors + _range_errors(spans) + _overlap_errors(spans)


def _decode_word(decoder: Cs, word: int, address: int) -> str | None:
    """Disassemble one word, treating the permanently undefined UDF as undecodable."""
    instruction = next(decoder.disasm(struct.pack("<I", word), address), None)
    if instruction is None or instruction.mnemonic == "udf":
        return None
    return f"{instruction.mnemonic} {instruction.op_str}".rstrip()


def _check_word(edit: WordEdit, ram_image: bytes, decoder: Cs) -> tuple[list[str], list[str]]:
    """Compare one word with the image and return its errors and its disassembly line."""
    if edit.address < 0 or edit.address + 4 > len(ram_image):
        return [f"word {edit.address:#x} lies outside the RAM image"], []
    if edit.address % 4 or not 0 <= edit.new <= MASK32:
        return [], []
    errors: list[str] = []
    actual = struct.unpack_from("<I", ram_image, edit.address)[0]
    if actual != edit.old:
        errors.append(f"word {edit.address:#x} holds {actual:#010x}, expected {edit.old:#010x}")
    if not edit.is_code:
        return errors, []
    before = _decode_word(decoder, actual, edit.address) or f".word {actual:#010x}"
    after = _decode_word(decoder, edit.new, edit.address)
    if after is None:
        errors.append(f"word {edit.address:#x} new value {edit.new:#010x} is not AArch64 code")
        after = f".word {edit.new:#010x}"
    return errors, [f"{edit.address:#010x}: {before} -> {after} [{edit.description}]"]


def _check_blob(blob: BlobEdit, ram_image: bytes) -> list[str]:
    """Compare the replaced span with its digest, or require a place past the image."""
    end = blob.address + len(blob.data)
    if blob.replaces_sha256 is None:
        if blob.address < len(ram_image):
            return [f"blob {blob.address:#x} inside the RAM image names no replaced bytes"]
        return []
    if blob.address < 0 or end > len(ram_image):
        return [f"blob {blob.address:#x} replaces bytes outside the RAM image"]
    actual = hashlib.sha256(ram_image[blob.address : end]).hexdigest()
    if actual != blob.replaces_sha256:
        return [f"blob {blob.address:#x} replaces {actual}, expected {blob.replaces_sha256}"]
    return []


def verify_plan_against_ram_image(plan: RamPatchPlan, ram_image: bytes) -> PatchVerificationReport:
    """Check every edit of a plan against the unpatched RAM image and collect all problems."""
    decoder = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    errors = _structural_errors(plan)
    disassemblies: list[str] = []
    for edit in plan.words:
        problems, lines = _check_word(edit, ram_image, decoder)
        errors.extend(problems)
        disassemblies.extend(lines)
    for blob in plan.blobs:
        errors.extend(_check_blob(blob, ram_image))
    return PatchVerificationReport(plan.name, not errors, tuple(errors), tuple(disassemblies))


def _require_no_errors(plan_name: str, errors: Iterable[str]) -> None:
    """Raise one ValueError that names every problem of a plan."""
    summary = "; ".join(errors)
    if summary:
        raise ValueError(f"RAM patch plan '{plan_name}' rejected: {summary}")


def apply_plan_to_ram_image(plan: RamPatchPlan, ram_image: bytes) -> bytes:
    """Verify a plan and return the patched image, grown with zeros for blobs past the end."""
    _require_no_errors(plan.name, verify_plan_against_ram_image(plan, ram_image).errors)
    end = max((span.end for span in _plan_spans(plan)), default=0)
    patched = bytearray(ram_image)
    patched.extend(bytes(max(0, end - len(patched))))
    for edit in plan.words:
        struct.pack_into("<I", patched, edit.address, edit.new)
    for blob in plan.blobs:
        patched[blob.address : blob.address + len(blob.data)] = blob.data
    return bytes(patched)


class PatchedRamView(FirmwareImage):
    """FirmwareImage whose segments are slices of a flat RAM image.

    Only the stock segments and the RAM patch window can be read. Zero-initialised memory stays
    unreadable, so emulated code that depends on runtime state still fails instead of reading 0.
    """

    def __init__(self, ram_image: bytes, stock_image: FirmwareImage) -> None:
        """Cut the stock segment ranges and the patch window out of the RAM image."""
        self.unpacked_dir = stock_image.unpacked_dir
        self.unmapped_streams = stock_image.unmapped_streams
        self.segments = tuple(_cut_segment(ram_image, item) for item in stock_image.segments)
        self._patch_window = ram_image[PATCH_WINDOW.start : PATCH_WINDOW.end]

    def read_bytes(self, address: int, size: int) -> bytes:
        """Read from the patch window or from one of the patched segments."""
        if PATCH_WINDOW.contains(Span("read", address, address + size)):
            offset = address - PATCH_WINDOW.start
            return self._patch_window[offset : offset + size]
        return super().read_bytes(address, size)


def _cut_segment(ram_image: bytes, segment: FirmwareSegment) -> FirmwareSegment:
    """Return a stock segment with its bytes taken from the RAM image."""
    if segment.end_address > len(ram_image):
        raise ValueError(f"RAM image ends before segment {segment.name}.")
    data = ram_image[segment.base_address : segment.end_address]
    return replace(segment, data=data, sha256_hex=hashlib.sha256(data).hexdigest())


def _variant_lists(image: FirmwareImage, variant: int) -> tuple[bytes, ...]:
    """Return the raw record bytes of every list of one RECMR variant."""
    lists: list[bytes] = []
    for list_id in range(RECMR_LISTS_PER_VARIANT):
        slot = RECMR_LIST_TABLE + 16 * (RECMR_LISTS_PER_VARIANT * variant + list_id)
        count = image.read_u16(slot)[0]
        pointer = image.read_u64(slot + 8)[0]
        lists.append(image.read_bytes(pointer, RECORD_STRIDE * count) if count else b"")
    return tuple(lists)


def _check_other_variants(patched: FirmwareImage, stock: FirmwareImage) -> CheckResult:
    """Require unchanged lists in all other variants, several of which share record arrays."""
    variants = [index for index in range(RECMR_VARIANT_COUNT) if index != STOCK_VARIANT]
    violations = [
        Violation(
            InvariantCode.STOCK_BOUNDS,
            f"variant {variant} list {list_id:#x} differs from stock",
        )
        for variant in variants
        for list_id, (new, old) in enumerate(
            zip(_variant_lists(patched, variant), _variant_lists(stock, variant), strict=True)
        )
        if new != old
    ]
    comparisons = len(variants) * RECMR_LISTS_PER_VARIANT
    return CheckResult("other variants", comparisons, tuple(violations))


def verify_patched_dram_tables(
    patched_ram_image: bytes, stock_image: FirmwareImage
) -> VerificationReport:
    """Prove the movie buffer lists that the patched image really contains.

    Variant 9 is decoded from the patched bytes, and picture geometry and encoder address setup
    run on the patched code. Footprint limits come from the stock image, and reservations from
    both images. Ten aEncYC slots select the zero-gap bounds of Profile B; any other count is
    held to the 12 slots of Profile A. Tables outside the segments and the patch window raise
    ValueError, and patched code outside the emulator's model raises EmulationError.
    """
    view = PatchedRamView(patched_ram_image, stock_image)
    verifier = MemoryVerifier(view)
    patched_map = verifier.memory_map
    records = patched_map.stock_records
    image_slots = sum(record.list_id == ListId.AENCYC for record in records)
    zero_gap = image_slots == ZERO_GAP_IMAGE_SLOTS
    plan = MemoryPlan(
        name=PATCHED_PLAN_NAME,
        records=records,
        aencyc_slots=ZERO_GAP_IMAGE_SLOTS if zero_gap else FULL_IMAGE_SLOTS,
        bounded_lists=RECUT_LISTS if zero_gap else COMPACT_LISTS,
    )
    baseline = FirmwareMemoryMap(stock_image)
    baseline.reservations = tuple(
        dict.fromkeys((*baseline.reservations, *patched_map.reservations))
    )
    verifier.memory_map = baseline
    report = verifier.verify(plan)
    return replace(report, checks=(*report.checks, _check_other_variants(view, stock_image)))


def _require_outside_firmware(path: Path) -> None:
    """Refuse an output path inside the read-only firmware directory."""
    if path.resolve().is_relative_to(FIRMWARE_DIR):
        raise ValueError(f"Refusing to write into {path}.")


def _payload_entry(blob: BlobEdit, file_name: str) -> dict[str, int | str]:
    """Describe one payload file with the keys that ram_patch.rs accepts."""
    entry: dict[str, int | str] = {
        "address": blob.address,
        "file": file_name,
        "sha256": hashlib.sha256(blob.data).hexdigest(),
    }
    if blob.replaces_sha256 is not None:
        entry["replaces"] = blob.replaces_sha256
    return entry


def export_fujimod_ram_patches(
    plan: RamPatchPlan, out_dir: Path, ram_image: bytes | None = None
) -> Path:
    """Write payload files and patches.json for fujimod-sd-card --ram-patches.

    Without a RAM image only the checks that need no image run. Any problem raises ValueError
    before the first file is written.
    """
    _require_outside_firmware(out_dir)
    if ram_image is None:
        _require_no_errors(plan.name, _structural_errors(plan))
    else:
        _require_no_errors(plan.name, verify_plan_against_ram_image(plan, ram_image).errors)
    out_dir.mkdir(parents=True, exist_ok=True)
    payloads: list[dict[str, int | str]] = []
    for blob in plan.blobs:
        file_name = f"payload_{blob.address:08x}.bin"
        (out_dir / file_name).write_bytes(blob.data)
        payloads.append(_payload_entry(blob, file_name))
    words = [{"address": edit.address, "old": edit.old, "new": edit.new} for edit in plan.words]
    patch_file = out_dir / PATCH_FILE_NAME
    document = json.dumps({"words": words, "payloads": payloads}, indent=2) + "\n"
    patch_file.write_bytes(document.encode("ascii"))
    return patch_file


def merge_plans(name: str, *plans: RamPatchPlan) -> RamPatchPlan:
    """Join plans in order and raise ValueError when any two edits share a byte."""
    merged = RamPatchPlan(
        name=name,
        words=tuple(edit for plan in plans for edit in plan.words),
        blobs=tuple(blob for plan in plans for blob in plan.blobs),
    )
    _require_no_errors(name, _overlap_errors(_plan_spans(merged)))
    return merged


class CardBuildError(RuntimeError):
    """Raised when fujimod-sd-card fails or its image differs from the verified one."""


@dataclass(frozen=True)
class CardBuildInputs:
    """Files that a card build only reads."""

    stock_ffboot: Path = DEFAULT_STOCK_FFBOOT
    update_file: Path = DEFAULT_UPDATE_FILE
    sd_card_tool: Path = DEFAULT_SD_CARD_TOOL


@dataclass(frozen=True)
class CardBuildResult:
    """Card directory, manifest path and manifest content of a finished build."""

    card_dir: Path
    manifest_path: Path
    manifest: dict[str, Any]


def _file_sha256(path: Path) -> str:
    """Return the lower-case SHA-256 of a file."""
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def _require_separate_inputs(inputs: CardBuildInputs, card_dir: Path) -> None:
    """Refuse a card directory inside firmware or one that holds an input of the build."""
    _require_outside_firmware(card_dir)
    for path in (inputs.stock_ffboot, inputs.update_file, inputs.sd_card_tool):
        if path.resolve().is_relative_to(card_dir.resolve()):
            raise ValueError(f"Build input {path} lies inside {card_dir}, which is replaced.")


def _remove_card(card_dir: Path) -> None:
    """Delete an earlier card directory, unless it holds anything a build does not write."""
    if not card_dir.exists():
        return
    entries = sorted(card_dir.iterdir())
    foreign = [
        item.name for item in entries if item.name not in CARD_FILE_NAMES or not item.is_file()
    ]
    if foreign:
        raise ValueError(f"Refusing to clean {card_dir}: unexpected {', '.join(foreign)}.")
    for item in entries:
        item.unlink()
    card_dir.rmdir()


def _run_sd_card_tool(inputs: CardBuildInputs, patch_file: Path, card_dir: Path) -> None:
    """Let fujimod-sd-card write the startup files into a new card directory."""
    command = [str(inputs.sd_card_tool.resolve()), "sd-boot-v1-startup", FIRMWARE_ID]
    command += [str(inputs.update_file), str(card_dir), "--ram-patches", str(patch_file)]
    try:
        result = subprocess.run(
            command,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            check=False,
            encoding="utf-8",
            errors="replace",
            timeout=CARD_TOOL_TIMEOUT_SECONDS,
        )
    except subprocess.TimeoutExpired as error:
        raise CardBuildError(f"fujimod-sd-card exceeded {error.timeout} seconds.") from error
    if result.returncode:
        raise CardBuildError(f"fujimod-sd-card failed: {result.stderr.strip()}")


def _require_identical_ram_file(card_dir: Path, patched: bytes) -> None:
    """Require the packaged ffboot.bin to equal the image that was verified in memory."""
    built = (card_dir / RAM_FILE_NAME).read_bytes()
    if built != patched:
        raise CardBuildError(
            f"{RAM_FILE_NAME} has SHA-256 {hashlib.sha256(built).hexdigest()}, expected "
            f"{hashlib.sha256(patched).hexdigest()}"
        )


def expected_live_words(patched_ram_image: bytes) -> tuple[tuple[str, int, int], ...]:
    """Return name, address and value of each word that phase2-verify reads on the camera."""
    return tuple(
        (name, address, struct.unpack_from("<I", patched_ram_image, address)[0])
        for name, address in LIVE_PROBE_WORDS
    )


def _dram_summary(report: VerificationReport) -> dict[str, Any]:
    """Summarize the DRAM proof with its comparison count per check."""
    return {
        "passed": report.passed,
        "check_count": len(report.checks),
        "violation_count": len(report.violations),
        "comparisons": {check.name: check.comparisons for check in report.checks},
    }


def _build_manifest(
    inputs: CardBuildInputs, plan: RamPatchPlan, patch_file: Path, card_dir: Path
) -> dict[str, Any]:
    """Describe the inputs, the plan and the card files; it holds no paths and no times."""
    return {
        "plan": plan.name,
        "firmware_id": FIRMWARE_ID,
        "input_sha256": {
            "stock_ffboot": _file_sha256(inputs.stock_ffboot),
            "update_file": _file_sha256(inputs.update_file),
            "sd_card_tool": _file_sha256(inputs.sd_card_tool),
        },
        "word_edits": len(plan.words),
        "blob_edits": len(plan.blobs),
        "patches_json_sha256": _file_sha256(patch_file),
        "card_sha256": {
            name: _file_sha256(card_dir / name) for name in (LOADER_FILE_NAME, RAM_FILE_NAME)
        },
    }


def build_phase2_card(inputs: CardBuildInputs, out_dir: Path) -> CardBuildResult:
    """Build the smoke-test card and its manifest, or raise without leaving an unverified one.

    Nothing is written before the plan and the patched movie buffers have been verified. The
    manifest of an earlier build is removed first, so a manifest always describes a finished
    build. The verified image and the card's ffboot.bin must be identical.
    """
    card_dir = out_dir / CARD_DIR_NAME
    manifest_path = out_dir / MANIFEST_NAME
    _require_separate_inputs(inputs, card_dir)
    plan = build_phase2_smoke_test_plan()
    stock_ram = inputs.stock_ffboot.read_bytes()
    patched = apply_plan_to_ram_image(plan, stock_ram)
    dram_report = verify_patched_dram_tables(patched, FirmwareImage())
    _require_no_errors(
        plan.name, (f"{item.code.value}: {item.detail}" for item in dram_report.violations)
    )
    manifest_path.unlink(missing_ok=True)
    _remove_card(card_dir)
    patch_file = export_fujimod_ram_patches(plan, out_dir / PATCH_DIR_NAME, stock_ram)
    try:
        _run_sd_card_tool(inputs, patch_file, card_dir)
        _require_identical_ram_file(card_dir, patched)
        manifest = _build_manifest(inputs, plan, patch_file, card_dir)
    except (CardBuildError, OSError):
        _remove_card(card_dir)
        raise
    manifest["dram_verification"] = _dram_summary(dram_report)
    manifest["expected_live_words"] = [
        {"name": name, "address": f"{address:#010x}", "value": f"{value:#010x}"}
        for name, address, value in expected_live_words(patched)
    ]
    manifest_path.write_bytes((json.dumps(manifest, indent=2) + "\n").encode("ascii"))
    return CardBuildResult(card_dir, manifest_path, manifest)


def _build_parser() -> argparse.ArgumentParser:
    """Create the command-line parser."""
    parser = argparse.ArgumentParser(
        prog="python -m opengate.phase2_patch", description="Compile the X-T5 Phase 2 RAM patches."
    )
    commands = parser.add_subparsers(dest="command", required=True)
    build = commands.add_parser("build", help="verify the plan and build the SD card files")
    build.add_argument("--out-dir", type=Path, required=True)
    build.add_argument("--stock-ffboot", type=Path, default=DEFAULT_STOCK_FFBOOT)
    build.add_argument("--fw-dat", type=Path, default=DEFAULT_UPDATE_FILE)
    build.add_argument("--sd-card-exe", type=Path, default=DEFAULT_SD_CARD_TOOL)
    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint returning 0 for a verified build and 1 for any failure."""
    args = _build_parser().parse_args(argv)
    inputs = CardBuildInputs(args.stock_ffboot, args.fw_dat, args.sd_card_exe)
    try:
        result = build_phase2_card(inputs, args.out_dir)
    except (CardBuildError, EmulationError, OSError, ValueError) as error:
        print(f"BUILD FAILED: {error}", file=sys.stderr)
        return 1
    manifest = result.manifest
    dram = manifest["dram_verification"]
    print(f"Plan: {manifest['word_edits']} words, {manifest['blob_edits']} blobs verified.")
    print(f"DRAM: {dram['check_count']} checks, {dram['violation_count']} violations.")
    for name, digest in manifest["card_sha256"].items():
        print(f"{name}: {digest}")
    print(f"Card files: {result.card_dir}")
    print(f"Manifest: {result.manifest_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
