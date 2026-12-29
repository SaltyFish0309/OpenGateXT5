"""Stage 2 composition: recording core, menu, live view and playback as separate subsystems.

Each subsystem contributes one table of checked word edits and resident blobs. Any subset can be
composed, and the result is one plan in a fixed order for the Phase 3 card emitter. A subset is
rejected when a stock word differs, when two subsystems share a byte, when a blob leaves the
resident partitions of its subsystem or when a blob covers firmware bytes that are not zero.

The recording core is Phase 3 with sensor sleep off and with mode 0xD6, 4K HQ at 23.98p, isolated.
With the menu, its Phase 2 recorder hook is retired and mode 0xD2 keeps its stock words in the
image. The camera then starts in stock 6.2K 16:9, and the menu stubs switch mode 0xD2 to open gate
only while 6.2K 3:2 is selected.

The other three tables come from analysis/s2_lc_menu.md, analysis/s2_lc_liveview.md and
analysis/s2_lc_playback.md. Every blob is held to the SHA-256 of its report. The menu and the live
view need the recording core; playback works with or without it.

The menu has two code words and one blob that its report lacks. Section 5 maps its own constants
read-only when it starts, and the settings stub writes two words of mode 0xD2 there, which hung the
camera at start-up. The word at 0x0292FFDC keeps that range writable, not executable and cached.
The word at 0x013256FC and the stub at 0x00C91150 correct the size id that the menu rules look up.
Stock firmware returns id 5 for both 6.2K sizes, so the rules of 6.2K 3:2 also limited 6.2K 16:9.

A passing composition describes the bytes of the image only, not how the camera behaves.

The build command packages a card:
python -m opengate.stage2_lifecycle_patch build --out-dir DIR [--subsystems NAME [NAME ...]]
"""

from __future__ import annotations

import argparse
import functools
import hashlib
import itertools
import struct
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, replace
from enum import Enum
from pathlib import Path
from types import MappingProxyType
from typing import Any

from opengate.firmware_image import DEFAULT_UNPACKED_DIR, FirmwareImage
from opengate.memory_verifier import RESIDENT_LOADER, MemoryVerifier, MovieLease, Span
from opengate.phase2_patch import (
    LIVE_PROBE_WORDS,
    OPTION_B_BASE,
    OPTION_B_CALL_SITE,
    SECTION5_DESTINATION_LOAD,
    BlobEdit,
    CardBuildInputs,
    CardBuildResult,
    RamPatchPlan,
    _plan_spans,
    _require_no_errors,
    merge_plans,
    verify_plan_against_ram_image,
)
from opengate.phase3_patch import (
    MODE_D6_ADDRESSES,
    MODE_FIELDS,
    PHASE3_PROBE_WORDS,
    SENSOR_KIND_FIELDS,
    CardRecipe,
    _code_edits,
    _data_edits,
    add_card_arguments,
    build_phase3_opengate_plan,
    build_verified_card,
    card_inputs,
    pool_mode_stub_errors,
    run_card_build,
)

MANIFEST_NAME = "stage2_build_manifest.json"
SECTION5 = Span("Section 5", 0x028EB000, 0x037A6000)
SECTION5_DATA = Span("Section 5 data", 0x030D7000, 0x037A5000)
SEGMENT1 = Span("Segment 1", 0x00580000, 0x00C7F1F8)
SEGMENT1_FILE = DEFAULT_UNPACKED_DIR / "stream-024a0274.bin"
SEGMENT1_SHA256 = "bc4ed69b2d6781da36146a73a720a72cdd8a1fcc976a77167763540cedaf20e5"

EditRow = tuple[int, int, int, str]

WRITABLE_CONSTANTS_ROW: EditRow = (
    0x0292FFDC, 0x52800022, 0x52800062, "Section 5 constants stay writable for the menu stub"
)


class Subsystem(Enum):
    """Independently selectable parts of Stage 2, in the order in which plans are joined."""

    CORE_RECORDING = "core_recording"
    MENU = "menu"
    LIVEVIEW = "liveview"
    PLAYBACK = "playback"


class AddOn(Enum):
    """Optional features that join a stage after its subsystems and are never part of Stage 2."""

    GYRO_LOGGER = "gyro_logger"


Feature = Subsystem | AddOn
FEATURE_ORDER: tuple[Feature, ...] = (*Subsystem, *AddOn)


class PartitionState(Enum):
    """Whether a selection of features may write to a partition, and if not, why.

    Run-time RAM belongs to code that fills it on the camera, so the image must leave it zero.
    """

    ACTIVE = "active"
    RUNTIME_RAM = "runtime_ram"
    RETIRED = "retired"
    DISABLED = "disabled"
    UNASSIGNED = "unassigned"


@dataclass(frozen=True)
class ResidentPartition(Span):
    """Named part of the resident RAM window that belongs to at most one feature."""

    owner: Feature | None
    retired_by: Feature | None = None
    runtime_ram: bool = False

    def state(self, selection: frozenset[Feature]) -> PartitionState:
        """Return the state of this partition for the selected features."""
        if self.owner is None:
            return PartitionState.UNASSIGNED
        if self.retired_by in selection:
            return PartitionState.RETIRED
        if self.owner not in selection:
            return PartitionState.DISABLED
        return PartitionState.RUNTIME_RAM if self.runtime_ram else PartitionState.ACTIVE


RESIDENT_PARTITIONS = (
    ResidentPartition("debug_gate", 0x00C90000, 0x00C90080, Subsystem.CORE_RECORDING),
    ResidentPartition(
        "legacy_phase2_hook", 0x00C90080, 0x00C900D8, Subsystem.CORE_RECORDING, Subsystem.MENU
    ),
    ResidentPartition("pool_mode_stub", 0x00C900D8, 0x00C90100, Subsystem.CORE_RECORDING),
    ResidentPartition("variant9_araw", 0x00C90100, 0x00C90300, Subsystem.CORE_RECORDING),
    ResidentPartition("menu_reloc", 0x00C90300, 0x00C92000, Subsystem.MENU),
    ResidentPartition("liveview_stubs", 0x00C92000, 0x00C93000, Subsystem.LIVEVIEW),
    ResidentPartition("playback_stubs", 0x00C93000, 0x00C94000, Subsystem.PLAYBACK),
    ResidentPartition("unassigned", 0x00C94000, 0x00CD0000, None),
)
GYRO_STAGE1_PARTITIONS = (
    ResidentPartition("gyro_stage1_logger", 0x00C99600, 0x00CA0000, AddOn.GYRO_LOGGER),
    ResidentPartition(
        "gyro_stage1_buffers", 0x00CA0000, 0x00CD0000, AddOn.GYRO_LOGGER, runtime_ram=True
    ),
)
GYRO_STAGE2_PARTITIONS = (
    ResidentPartition("gyro_stage2_logger", 0x00C99600, 0x00CA0000, AddOn.GYRO_LOGGER),
    ResidentPartition(
        "gyro_stage2_buffers", 0x00CA0000, 0x00CD0000, AddOn.GYRO_LOGGER, runtime_ram=True
    ),
)


def reserve_partitions(
    table: tuple[ResidentPartition, ...], reserved: tuple[ResidentPartition, ...]
) -> tuple[ResidentPartition, ...]:
    """Return a partition table whose upper end is given to the reserved partitions.

    A partition that reaches into them is cut short. If one of its blobs lies there, the
    composition refuses that blob, so space in use cannot be reserved by mistake.
    """
    start = reserved[0].start
    kept = (replace(item, end=min(item.end, start)) for item in table if item.start < start)
    return (*kept, *reserved)


def zero_fill_blob(address: int, data: bytes, description: str) -> BlobEdit:
    """Return a blob that may only replace zero bytes."""
    return BlobEdit(address, data, hashlib.sha256(bytes(len(data))).hexdigest(), description)


def verified_blob(address: int, data: bytes, sha256: str, description: str) -> BlobEdit:
    """Return a zero-fill blob, or raise ValueError when its bytes are not the audited ones."""
    actual = hashlib.sha256(data).hexdigest()
    if actual != sha256:
        raise ValueError(f"Blob {address:#x} has SHA-256 {actual}, expected {sha256}.")
    return zero_fill_blob(address, data, description)


def edit_table(
    name: str,
    code: tuple[EditRow, ...] = (),
    data: tuple[EditRow, ...] = (),
    blobs: tuple[BlobEdit, ...] = (),
) -> RamPatchPlan:
    """Return the plan of a report table with rows of address, old word, new word and purpose.

    Code rows must decode as AArch64 instructions; data rows may hold any value.
    """
    return RamPatchPlan(name, (*_code_edits(code), *_data_edits(data)), blobs)


MENU_CODE = (
    (0x014E9838, 0xB9465660, 0x97DE9DCB, "settings conversion switches mode 0xD2"),
    (0x02CFA984, 0x940115A7, 0x977E5994, "first RAW pool test sees open gate"),
    (0x02CFAA68, 0x9401156E, 0x977E595B, "second RAW pool test sees open gate"),
    (0x0113C9C4, 0xD100C3FF, 0x17ED5191, "bitrate rule for 6.2K 3:2"),
    (0x0149B370, 0x9400BC31, 0x97DFD730, "settings backup never stores 6.2K 3:2"),
    (0x014DACD4, 0x97FF013F, 0x97DED8F0, "settings read restores 6.2K 3:2"),
    (0x012E3B2C, 0x97FBE25D, 0x97E6B575, "PC settings backup never holds 6.2K 3:2"),
    (0x02D06F84, 0x54000260, 0x14000013, "HDMI format accepts 6K 3:2"),
    WRITABLE_CONSTANTS_ROW,
    (0x013256FC, 0xA9BF7BFD, 0x17E5AE95, "size id of 6.2K depends on the aspect"),
)
MENU_DATA = (
    (0x0185F8F8, 0x0185F558, 0x00C90300, "screen 0x360 size list"),
    (0x0185F900, 0x0185F5D8, 0x00C90390, "screen 0x360 size labels"),
    (0x018601F0, 0x0185FE50, 0x00C906F0, "screen 0x2DA size list"),
    (0x018601F8, 0x0185FED0, 0x00C90780, "screen 0x2DA size labels"),
    (0x0180F8A0, 0x0180F500, 0x00C90AE0, "quick menu size list"),
    (0x0180F8A8, 0x0180F580, 0x00C90B70, "quick menu size labels"),
    (0x016007F0, 0x00000004, 0x00000006, "codec rule of 6.2K 3:2"),
    (0x016007F4, 0x00000004, 0x00000006, "codec rule of 6.2K 3:2"),
    (0x016007F8, 0x00000003, 0x00000006, "codec rule of 6.2K 3:2"),
    (0x016007FC, 0x7FFFFFFE, 0x00000006, "codec rule of 6.2K 3:2"),
    (0x01600800, 0x7FFFFFFE, 0x00000006, "codec rule of 6.2K 3:2"),
    (0x01600808, 0x7FFFFFFE, 0x00000006, "codec rule of 6.2K 3:2"),
    (0x0160080C, 0x7FFFFFFE, 0x00000006, "codec rule of 6.2K 3:2"),
    (0x01600810, 0x7FFFFFFE, 0x00000006, "codec rule of 6.2K 3:2"),
    (0x01600814, 0x7FFFFFFE, 0x00000006, "codec rule of 6.2K 3:2"),
    (0x016004F4, 0x7FFFFFFE, 0x00000000, "frame-rate rule of 6.2K 3:2"),
    (0x016004F8, 0x7FFFFFFE, 0x00000000, "frame-rate rule of 6.2K 3:2"),
    (0x016004FC, 0x7FFFFFFE, 0x00000000, "frame-rate rule of 6.2K 3:2"),
    (0x01600500, 0x00000002, 0x00000000, "frame-rate rule of 6.2K 3:2"),
    (0x01600504, 0x00000003, 0x00000000, "frame-rate rule of 6.2K 3:2"),
    (0x0330DDAC, 0x00000000, 0x00000001, "size check accepts 6K 3:2"),
)
MENU_SIZE_IDS = (7, 8, 0, 9, 1, 2, 3, 5)
MENU_LIST_END = 0x7FFFFFFE
MENU_LABEL_SIZE = 0x60
MAIN_MENU_LABELS = (
    (0x94F, 0xFF000C4D, 0xFF000194, 0x125B),
    (0x94F, 0xFF000C4F, 0xFF000C50, 0x95B),
    (0x94F, 0xFF000C51, 0xFF00058D, 0x95B),
    (0x94F, 0xFF000C52, 0xFF000C53, 0x959),
    (0x94F, 0xFF000C54, 0xFF00058C, 0x959),
    (0x94F, 0xFF0001D1, 0xFF000197, 0x95C),
    (0x94F, 0xFF0001D1, 0xFF000C55, 0x95A),
    (0x94F, 0xFF000C4D, 0xFF000C4E, 0xF12),
)
QUICK_MENU_LABELS = (
    (0xCC6, 0, 0x130C, 0, 0xFF000AC6),
    (0xCC6, 0, 0x130D, 0, 0xFF000AC7),
    (0xCC6, 0, 0x130E, 0, 0xFF000AC8),
    (0xCC6, 0, 0x130F, 0, 0xFF000AC9),
    (0xCC6, 0, 0x1310, 0, 0xFF000ACA),
    (0xCC6, 0, 0x1311, 0, 0xFF000ACB),
    (0xCC6, 0, 0x1312, 0, 0xFF000ACC),
    (0xCC6, 0, 0xF12, 0, 0xFF000AC5),
)
MENU_LIST_SHA256 = "40a7c97ef6fe98508a2acad3918413db46870cb5c50145db8aafadb3b6bb23b4"
MAIN_LABELS_SHA256 = "3d0fb3379f9765b167f7f4ab66364e1aaef1e93ce51244b59cf9793d83428b3c"
QUICK_LABELS_SHA256 = "71b6eeda7801f9c04a3da25cceab95ac73becc185e004c14e291dd52a7eab161"
MENU_STUBS_SHA256 = "36156bc4b81a4110e582946140848dfad5f2e419d4a8d9d82c2a0e20eca15bc9"
SAVED_SIZES_SHA256 = "39650cc2db467248338881461fa6ea6814443dba738afff8153255ad40211988"
MENU_STUBS = bytes.fromhex(
    "100080522f0240b9ffb50071a10200542f1641b9ff290071410200542f1e41b9ff050071e101005430008052"
    "2f7646b9ff050071610100542f5246b9ff050071010100542fa646b9cf0000354f3401f0ef8142b9ff814071"
    "4100005450008052c0035fd6fd7bbfa9f10313aae5ffff971f0600716100005440008052803a00b91f0a0071"
    "e0078052610c80522000801a625201b0407004b980028052010180522000801a02580190409402b940448452"
    "4044a47241c481524144a4722000801a223301f040cc0fb9605646b9fd7bc1a8c0035fd6fd7bbfa912bc8294"
    "1f04007100010054f10313aac6ffff97ee03102af10314aac3ffff97df01106be0079f1afd7bc1a8c0035fd6"
    "03ac40b97f140071c100005403c041b97f1000716100005460008052c0035fd6ffc300d167ae1214fd7bbfa9"
    "00e52094c9c1009029012d910a0e0010eb0f00104c4540b88d3d0053ae01154bdf01166b220100548f5d1053"
    "30696d381f020f6bf1179f1a71010039610000548f7d18532f692d386b0500910c0e00105f010ceb01feff54"
    "fd7bc1a8c0035fd6fd7bbda9e00701a9e22300b94c282094a0020035e92341a9e72340b98a0a00106b0c0010"
    "4c4540b8701540388d3d0053ae01074bdf01086b02010054f00000348f7d185330696e381f020f6b61000054"
    "8f5d10532f692e38ac0a00105f010ceb21feff54fd7bc3a8c0035fd6fd7bbfa9e72c159409c200d029413691"
    "8a0700106b0900104c4540b88d3d00538f5d105330696d381f020f6b610000548f7d18532f692d385f010beb"
    "e1feff54fd7bc1a8c0035fd6"
)
SIZE_ID_STUB_BASE = 0x00C91150
SIZE_ID_STUB_SHA256 = "27114556d28d93b0b89cb54698083fc7761ddab804916fc20ce4e3c29fae2cd9"
SIZE_ID_STUB = bytes.fromhex("9f280071a10000543f04007160000054e0008052c0035fd6fd7bbfa965511a14")
SAVED_SIZE_OFFSETS = (0x451, *(0x7C8A + 0x400 * bank for bank in range(7)))
SAVED_SIZE_FLAGS = 16

LIVEVIEW_CODE = (
    (0x02D12A60, 0xB900F3F6, 0x977DFDB1, "AF and face reference is the full 3:2 area"),
    (0x02E8B26C, 0x528001E0, 0x97781B72, "3:2 crop of the live view"),
    (0x02EC0874, 0x7100241F, 0x177745F9, "aspect rule keeps 3:2"),
    (0x02F0BC5C, 0x97FEE36F, 0x9776192B, "standby returns each RAW frame"),
    (0x02F8A9A0, 0x9400D471, 0x97741DBC, "standby uses the recording mode"),
)
LIVEVIEW_STUBS_BASE = 0x00C92000
LIVEVIEW_STUBS_SHA256 = "c59f045b210e3aae53060667c7d6203a1050fdc4954bc20a1044647df20498a4"
LIVEVIEW_STUBS = bytes.fromhex(
    "90f801f011964cb93f0600712101005411824db93f3e0071c100005470f801d010aa4fb9510080527100a072"
    "1f02116bc0035fd6e00180527f220071c1000054fd7bbfa9efffff97fd7bc1a84100005460028052c0035fd6"
    "1f3c007161010054300040b9510080527100a0721f02116bc100005470f801d010aa4fb91f02116b41000054"
    "c0035fd61f240071fbb98814fd7bbfa9b4b68c94fd7bc1a81f04007120030054700640b91fc60471a0000054"
    "1f4e0971600000541fd60d7141020054b06001d0113648b93f060071c1010054112e48b93f2a007161010054"
    "116a4db93f06007101010054118e4db93f0a0071a000005411be4db93f0200714100005420008052c0035fd6"
    "fd7bbfa9bdffff97fd7bc1a861000054e003132a524f8d143eca881470c279b91fb600712101005470ea79b9"
    "1f060071c100005470124091106e42b91f3a007141000054d6018052f6f300b9c0035fd6"
)

PLAYBACK_CODE = (
    (0x014D901C, 0x97FFC281, 0x97DEE7F9, "overlay mapping applies the playback sizes"),
)
PLAYBACK_OVERLAY_BASE = 0x04E70000
PLAYBACK_OVERLAY_FILE = DEFAULT_UNPACKED_DIR / "stream-00f20274.bin"
PLAYBACK_OVERLAY_WORDS = (
    (0x057DBF20, 0xFFFFFFFF, 0x10401860, "allowed sizes: 6240x4160"),
    (0x057DBF24, 0xFFFFFFFF, 0x0000000B, "allowed sizes: class 11"),
    (0x057DB054, 0xFFFFFFFF, 0x10401860, "display info: 6240x4160"),
    (0x057DB058, 0x0000000F, 0x00000007, "display info: size id of 6240x3510"),
    (0x057DB05C, 0x00000000, 0x00018000, "display info: aspect 3:2"),
)
PLAYBACK_STUB_BASE = 0x00C93000
PLAYBACK_TABLE_OFFSET = 0x80
PLAYBACK_STUB_SHA256 = "7634023a125872908ff62b614a0c09f031f56f46a53b6d2accce1c10bda02ce8"
PLAYBACK_STUB_CODE = bytes.fromhex(
    "fd7bbea9fd030091e00701a985da2094e92b41a9fd7bc2a8e00200352a010a8b"
    "0b030010ec030baa8d3940296d010034bf0109eb03020054af110091ff010aeb"
    "a8010054af0140b9ff010e6b410100548c310091f5ffff176d394029ad000034"
    "6f0940b9af0100b96b310091fbffff179f3b03d5c0035fd6"
)


def menu_list(size_ids: tuple[int, ...]) -> bytes:
    """Return the Movie Size rows of one screen with the given size ids and the end row."""
    return b"".join(struct.pack("<IIQ", size_id, 0, 0) for size_id in (*size_ids, MENU_LIST_END))


def menu_labels(rows: tuple[tuple[int, ...], ...]) -> bytes:
    """Return label rows of twelve 64-bit fields and the end row, in which every bit is set."""
    labels = (struct.pack(f"<{len(row)}Q", *row).ljust(MENU_LABEL_SIZE, b"\x00") for row in rows)
    return b"".join(labels) + b"\xff" * MENU_LABEL_SIZE


def table_stub(code: bytes, table_offset: int, rows: tuple[EditRow, ...]) -> bytes:
    """Return a stub that carries the words it writes: code, rows of address, old, new, and zeros.

    The stub writes them on the camera, in memory that is loaded after the card image has started.
    """
    table = b"".join(struct.pack("<3I", *row[:3]) for row in rows)
    return code.ljust(table_offset, b"\x00") + table + bytes(12)


def _saved_size_table() -> bytes:
    """Return what the settings stubs replace, followed by one cleared run-time flag per row.

    A row holds the offset in the settings block, the open-gate value and the value to save. The
    size 5 is saved as 0x0B, which is 6.2K 16:9, and the aspect 2 in the next byte as 0.
    """
    sizes = (struct.pack("<HBB", offset, 5, 0x0B) for offset in SAVED_SIZE_OFFSETS)
    aspects = (struct.pack("<HBB", offset + 1, 2, 0) for offset in SAVED_SIZE_OFFSETS)
    return b"".join((*sizes, *aspects)) + bytes(SAVED_SIZE_FLAGS)


def build_menu_plan() -> RamPatchPlan:
    """Return the edits that add 6.2K 3:2 as an eighth Movie Size: 31 words and 9 blobs.

    Each screen has its own list, because the firmware can reorder a list in place. The stubs
    set mode 0xD2 to open gate only while 6.2K 3:2 is selected and never let it be saved. One
    word keeps the constants of Section 5 writable, because two words of mode 0xD2 lie there. The
    size-id stub returns id 7 for 6.2K unless the aspect is 3:2, so 6.2K 16:9 keeps its own rules.
    """
    sizes = menu_list(MENU_SIZE_IDS)
    main_labels = menu_labels(MAIN_MENU_LABELS)
    quick_labels = menu_labels(QUICK_MENU_LABELS)
    blobs = (
        verified_blob(0x00C90300, sizes, MENU_LIST_SHA256, "screen 0x360 size list"),
        verified_blob(0x00C90390, main_labels, MAIN_LABELS_SHA256, "screen 0x360 size labels"),
        verified_blob(0x00C906F0, sizes, MENU_LIST_SHA256, "screen 0x2DA size list"),
        verified_blob(0x00C90780, main_labels, MAIN_LABELS_SHA256, "screen 0x2DA size labels"),
        verified_blob(0x00C90AE0, sizes, MENU_LIST_SHA256, "quick menu size list"),
        verified_blob(0x00C90B70, quick_labels, QUICK_LABELS_SHA256, "quick menu size labels"),
        verified_blob(0x00C90F00, MENU_STUBS, MENU_STUBS_SHA256, "menu stubs"),
        verified_blob(SIZE_ID_STUB_BASE, SIZE_ID_STUB, SIZE_ID_STUB_SHA256, "size-id stub"),
        verified_blob(0x00C91200, _saved_size_table(), SAVED_SIZES_SHA256, "saved-size table"),
    )
    return edit_table("Stage 2 menu", MENU_CODE, MENU_DATA, blobs)


def build_liveview_plan() -> RamPatchPlan:
    """Return the edits that show the full 3:2 frame in standby: five words and one blob.

    They belong together. Without the RAW release edit, standby would run out of RAW frames.
    """
    stubs = verified_blob(
        LIVEVIEW_STUBS_BASE, LIVEVIEW_STUBS, LIVEVIEW_STUBS_SHA256, "live-view stubs"
    )
    return edit_table("Stage 2 live view", code=LIVEVIEW_CODE, blobs=(stubs,))


def build_playback_plan() -> RamPatchPlan:
    """Return the edits that let the camera play 6240x4160 clips: one word and one blob.

    The size tables belong to an overlay that the camera loads from flash after the handoff. The
    stub therefore carries the overlay words and writes them once the overlay is mapped, but only
    if all of their old values match.
    """
    data = table_stub(PLAYBACK_STUB_CODE, PLAYBACK_TABLE_OFFSET, PLAYBACK_OVERLAY_WORDS)
    stub = verified_blob(PLAYBACK_STUB_BASE, data, PLAYBACK_STUB_SHA256, "playback size stub")
    return edit_table("Stage 2 playback", code=PLAYBACK_CODE, blobs=(stub,))


LIFECYCLE_PLANS: Mapping[Subsystem, RamPatchPlan] = MappingProxyType(
    {
        Subsystem.MENU: build_menu_plan(),
        Subsystem.LIVEVIEW: build_liveview_plan(),
        Subsystem.PLAYBACK: build_playback_plan(),
    }
)
FeaturePlans = Mapping[Subsystem, RamPatchPlan] | Mapping[Feature, RamPatchPlan]
CORE_ONLY = frozenset({Subsystem.CORE_RECORDING})
NEEDS_CORE = frozenset({Subsystem.MENU, Subsystem.LIVEVIEW, AddOn.GYRO_LOGGER})
MENU_SWITCHED_FIELDS = tuple(
    row for row in (*MODE_FIELDS, *SENSOR_KIND_FIELDS) if row[0] not in MODE_D6_ADDRESSES
)
MENU_SWITCHED_ADDRESSES = frozenset(row[0] for row in MENU_SWITCHED_FIELDS)


@dataclass(frozen=True)
class StageProfile:
    """What tells one stage from another; the composition rules are the same for all of them.

    The switched fields are the mode words that the menu stub writes while the camera runs, with
    their stock and open-gate values. They must hold their stock values in the image. A stage with
    a second open-gate size, 4K 3:2, lists the same words again with the values of that size.

    The overlay and Segment 1 words are written by stubs too, because the camera loads both parts
    after the card image has started. They are checked against the stock files, not patched.

    A run-time lease is RAM above the image that resident code borrows while a clip is recorded.
    """

    name: str
    manifest_name: str
    lifecycle_plans: FeaturePlans
    partitions: tuple[ResidentPartition, ...]
    switched_fields: tuple[EditRow, ...]
    switched_fields_4k: tuple[EditRow, ...] = ()
    overlay_words: tuple[EditRow, ...] = PLAYBACK_OVERLAY_WORDS
    segment1_words: tuple[EditRow, ...] = ()
    runtime_leases: tuple[MovieLease, ...] = ()

    @property
    def switched_addresses(self) -> frozenset[int]:
        """Return the address of every word that the menu stub switches."""
        return frozenset(row[0] for row in (*self.switched_fields, *self.switched_fields_4k))


STAGE2 = StageProfile(
    "Stage 2", MANIFEST_NAME, LIFECYCLE_PLANS, RESIDENT_PARTITIONS, MENU_SWITCHED_FIELDS
)


@dataclass(frozen=True)
class SubsystemPlan:
    """The edits that one subsystem or add-on contributes to a composition."""

    subsystem: Feature
    plan: RamPatchPlan

    @property
    def spans(self) -> tuple[Span, ...]:
        """Return the range of every word and blob, labelled with the subsystem."""
        name = self.subsystem.value
        return tuple(
            replace(span, label=f"{name} {span.label}") for span in _plan_spans(self.plan)
        )

    @property
    def resident_spans(self) -> tuple[Span, ...]:
        """Return every blob, and every word that lies in the resident RAM window."""
        word_count = len(self.plan.words)
        words, blobs = self.spans[:word_count], self.spans[word_count:]
        return (*(span for span in words if span.overlaps(RESIDENT_LOADER)), *blobs)


def build_core_recording_plan(menu_selected: bool = False) -> RamPatchPlan:
    """Return the recording edits, without those that the menu replaces when it is selected.

    The Phase 2 recorder hook turns stock 6.2K 16:9 into 3:2. The menu has its own entry for that
    and its stub takes over the call, so the hook blob and its call are left out. The three words
    that put mode 0xD2 on the full sensor are left out too, because the menu stub writes them only
    while 6.2K 3:2 is selected. The size class of 6K 3:2 stays, because both ways need it.
    """
    plan = build_phase3_opengate_plan(include_mode_d6=False)
    if not menu_selected:
        return plan
    replaced = MENU_SWITCHED_ADDRESSES | {OPTION_B_CALL_SITE}
    return RamPatchPlan(
        name=f"{plan.name}, recorder hook retired, mode 0xD2 switched by the menu",
        words=tuple(edit for edit in plan.words if edit.address not in replaced),
        blobs=tuple(blob for blob in plan.blobs if blob.address != OPTION_B_BASE),
    )


def select_subsystem_plans(
    selection: frozenset[Feature],
    lifecycle_plans: FeaturePlans = LIFECYCLE_PLANS,
) -> tuple[SubsystemPlan, ...]:
    """Return the plan of each selected subsystem and add-on in a fixed order.

    An empty selection, a feature without the recording core that it needs and a feature
    without an integrated edit table raise ValueError.
    """
    if not selection:
        raise ValueError("Select at least one subsystem.")
    if Subsystem.CORE_RECORDING not in selection and selection & NEEDS_CORE:
        names = ", ".join(item.value for item in FEATURE_ORDER if item in selection & NEEDS_CORE)
        raise ValueError(f"{Subsystem.CORE_RECORDING.value} is required by {names}.")
    core = build_core_recording_plan(Subsystem.MENU in selection)
    available = {**lifecycle_plans, Subsystem.CORE_RECORDING: core}
    chosen = tuple(item for item in FEATURE_ORDER if item in selection)
    missing = [item.value for item in chosen if item not in available]
    if missing:
        raise ValueError(f"No verified edit table is integrated for {', '.join(missing)}.")
    return tuple(SubsystemPlan(item, available[item]) for item in chosen)


def precondition_errors(part: SubsystemPlan, stock_ram: bytes) -> list[str]:
    """Compare every old word with the stock image and require zero bytes below every blob."""
    name = part.subsystem.value
    errors = [
        f"{name} {error}" for error in verify_plan_against_ram_image(part.plan, stock_ram).errors
    ]
    for blob in part.plan.blobs:
        replaced = stock_ram[blob.address : blob.address + len(blob.data)]
        used = len(replaced) - replaced.count(0)
        if used:
            errors.append(f"{name} blob {blob.address:#x} covers {used} non-zero firmware bytes")
    return errors


def partition_errors(
    part: SubsystemPlan, selection: frozenset[Feature], profile: StageProfile = STAGE2
) -> list[str]:
    """Require each blob, and each word in resident RAM, inside one active own partition."""
    homes = [
        partition
        for partition in profile.partitions
        if partition.owner is part.subsystem and partition.state(selection) is PartitionState.ACTIVE
    ]
    errors: list[str] = []
    for span in part.resident_spans:
        if any(home.contains(span) for home in homes):
            continue
        touched = [
            f"{partition.label} ({partition.state(selection).value})"
            for partition in profile.partitions
            if partition.overlaps(span)
        ]
        errors.append(
            f"{span.describe()} does not lie inside one active partition of its subsystem; "
            f"it touches {', '.join(touched) or 'no resident partition'}"
        )
    return errors


def window_errors(
    selection: frozenset[Feature], stock_ram: bytes, profile: StageProfile = STAGE2
) -> list[str]:
    """Require only zero bytes in every resident partition that the selection uses."""
    used_states = (PartitionState.ACTIVE, PartitionState.RUNTIME_RAM)
    errors: list[str] = []
    for partition in profile.partitions:
        window = stock_ram[partition.start : partition.end]
        used = len(window) - window.count(0)
        if used and partition.state(selection) in used_states:
            errors.append(f"partition {partition.label} holds {used} non-zero firmware bytes")
    return errors


def static_mode_errors(
    parts: Iterable[SubsystemPlan],
    selection: frozenset[Feature],
    profile: StageProfile = STAGE2,
) -> list[str]:
    """Reject edits of mode 0xD6 and, with the menu, edits of the words its stub switches."""
    stock_only = MODE_D6_ADDRESSES
    if Subsystem.MENU in selection:
        stock_only |= profile.switched_addresses
    return [
        f"{part.subsystem.value} edits word {edit.address:#x}, which must stay stock in the image"
        for part in parts
        for edit in part.plan.words
        if edit.address in stock_only
    ]


def switched_word_errors(
    parts: Iterable[SubsystemPlan],
    selection: frozenset[Feature],
    profile: StageProfile = STAGE2,
) -> list[str]:
    """Require write access to every word that the menu stub switches while the camera runs.

    The writable range is only as large as this if the start-up code of Section 5 is edited too.
    Without that edit the first settings change is a data abort, which hangs the camera.
    """
    if Subsystem.MENU not in selection:
        return []
    errors = [
        f"menu switches word {address:#x}, which lies outside the writable range "
        f"{SECTION5_DATA.start:#x}..{SECTION5_DATA.end:#x}"
        for address in sorted(profile.switched_addresses)
        if not SECTION5_DATA.contains(Span("switched word", address, address + 4))
    ]
    address, _, writable, _ = WRITABLE_CONSTANTS_ROW
    edits = {(edit.address, edit.new) for part in parts for edit in part.plan.words}
    if (address, writable) not in edits:
        errors.append(f"menu switches words of Section 5, but word {address:#x} is not edited")
    return errors


@functools.cache
def read_playback_overlay() -> bytes | None:
    """Return the stock overlay that holds the playback size tables, or None if it is missing."""
    if not PLAYBACK_OVERLAY_FILE.is_file():
        return None
    return PLAYBACK_OVERLAY_FILE.read_bytes()


@functools.cache
def read_segment1() -> bytes:
    """Return stock Segment 1, which holds the icons and texts, or raise ValueError.

    A missing file is an error, because a stage that needs Segment 1 is made of its contents.
    """
    if not SEGMENT1_FILE.is_file():
        raise ValueError(f"Segment 1 of the firmware is not unpacked at {SEGMENT1_FILE}.")
    data = SEGMENT1_FILE.read_bytes()
    actual = hashlib.sha256(data).hexdigest()
    if actual != SEGMENT1_SHA256:
        raise ValueError(f"{SEGMENT1_FILE.name} has SHA-256 {actual}, expected {SEGMENT1_SHA256}.")
    return data


def loaded_word_errors(
    name: str, stream: bytes, base: int, rows: tuple[EditRow, ...]
) -> list[str]:
    """Compare the old words that a stub expects with the firmware file that the camera loads."""
    errors: list[str] = []
    for address, old, _, _ in rows:
        offset = address - base
        actual = int.from_bytes(stream[offset : offset + 4], "little")
        if not 0 <= offset <= len(stream) - 4:
            place = "ends before" if offset >= 0 else "starts after"
            errors.append(f"{name} {place} word {address:#x}")
        elif actual != old:
            errors.append(f"{name} word {address:#x} holds {actual:#010x}, expected {old:#010x}")
    return errors


def overlay_errors(
    overlay: bytes, rows: tuple[EditRow, ...] = PLAYBACK_OVERLAY_WORDS
) -> list[str]:
    """Compare the old words that the playback stub expects with the stock overlay."""
    return loaded_word_errors("playback overlay", overlay, PLAYBACK_OVERLAY_BASE, rows)


def segment1_errors(parts: Iterable[SubsystemPlan]) -> list[str]:
    """Reject image edits in Segment 1, which the camera loads from flash over the card image."""
    return [
        f"{span.describe()} lies in Segment 1, which is loaded from flash after the card image"
        for part in parts
        for span in part.spans
        if span.overlaps(SEGMENT1)
    ]


def collision_errors(parts: Iterable[SubsystemPlan]) -> list[str]:
    """Name every pair of edits from two different subsystems that share a byte."""
    return [
        f"{first.describe()} overlaps {second.describe()}"
        for left, right in itertools.combinations(parts, 2)
        for first, second in itertools.product(left.spans, right.spans)
        if first.overlaps(second)
    ]


def section5_errors(parts: tuple[SubsystemPlan, ...]) -> list[str]:
    """Reject Section 5 edits that the firmware would overwrite when it reloads Section 5.

    Stock firmware decodes Section 5 from flash after the handoff. One edit of the recording core
    sends that copy to scratch memory, so the other subsystems depend on it for these addresses.
    """
    if any(edit.address == SECTION5_DESTINATION_LOAD for part in parts for edit in part.plan.words):
        return []
    return [
        f"{part.subsystem.value} edits Section 5, which is reloaded from flash "
        f"unless {Subsystem.CORE_RECORDING.value} is selected"
        for part in parts
        if any(span.overlaps(SECTION5) for span in part.spans)
    ]


@functools.cache
def verify_runtime_lease(lease: MovieLease) -> tuple[int, tuple[str, ...]]:
    """Compare a lease with the movie memory of the unpacked firmware, once per process."""
    return MemoryVerifier(FirmwareImage()).verify_movie_lease(lease)


def lease_errors(parts: Iterable[SubsystemPlan], leases: tuple[MovieLease, ...]) -> list[str]:
    """Reject leases that share memory, that hold a word or blob, or that movie mode uses."""
    errors = [
        f"lease {first.describe()} overlaps lease {second.describe()}"
        for first, second in itertools.combinations(leases, 2)
        if first.overlaps(second)
    ]
    errors += [
        f"{span.describe()} lies in the run-time lease {lease.describe()}"
        for part in parts
        for span in part.spans
        for lease in leases
        if span.overlaps(lease)
    ]
    for lease in leases:
        errors += verify_runtime_lease(lease)[1]
    return errors


def compose_stage_plan(
    profile: StageProfile, selection: frozenset[Feature], stock_ram: bytes
) -> RamPatchPlan:
    """Return one verified plan for the selected subsystems, or raise with every problem found.

    With playback, the old words of the overlay are checked too if its file has been unpacked.
    The words that the menu writes to Segment 1 are always checked.
    """
    parts = select_subsystem_plans(selection, profile.lifecycle_plans)
    name = f"{profile.name}: " + " + ".join(part.subsystem.value for part in parts)
    errors: list[str] = []
    for part in parts:
        errors += precondition_errors(part, stock_ram)
        errors += partition_errors(part, selection, profile)
    errors += window_errors(selection, stock_ram, profile)
    errors += collision_errors(parts)
    errors += section5_errors(parts)
    errors += segment1_errors(parts)
    errors += static_mode_errors(parts, selection, profile)
    errors += switched_word_errors(parts, selection, profile)
    errors += lease_errors(parts, profile.runtime_leases)
    overlay = read_playback_overlay() if Subsystem.PLAYBACK in selection else None
    if overlay is not None:
        errors += overlay_errors(overlay, profile.overlay_words)
    if Subsystem.MENU in selection and profile.segment1_words:
        errors += loaded_word_errors(
            "Segment 1", read_segment1(), SEGMENT1.start, profile.segment1_words
        )
    for part in parts:
        if part.subsystem is Subsystem.CORE_RECORDING:
            errors += pool_mode_stub_errors(part.plan, include_mode_d6=False)
    _require_no_errors(name, errors)
    return merge_plans(name, *(part.plan for part in parts))


def compose_stage2_plan(
    selection: frozenset[Subsystem],
    stock_ram: bytes,
    lifecycle_plans: Mapping[Subsystem, RamPatchPlan] = LIFECYCLE_PLANS,
) -> RamPatchPlan:
    """Return the verified Stage 2 plan for the selected subsystems."""
    profile = replace(STAGE2, lifecycle_plans=lifecycle_plans)
    return compose_stage_plan(profile, selection, stock_ram)


def probe_words(
    parts: tuple[SubsystemPlan, ...], profile: StageProfile = STAGE2
) -> tuple[tuple[str, int], ...]:
    """Return the words to read on the camera to show that each selected subsystem is live.

    The recording core keeps its named Phase 2 and Phase 3 probes, except those of the words that
    the menu took over. Of the other subsystems every edited word and the first word of every blob
    is read.
    """
    with_menu = any(part.subsystem is Subsystem.MENU for part in parts)
    taken_over = profile.switched_addresses | {OPTION_B_CALL_SITE} if with_menu else frozenset()
    probes: list[tuple[str, int]] = []
    for part in parts:
        if part.subsystem is Subsystem.CORE_RECORDING:
            named = (*LIVE_PROBE_WORDS, *PHASE3_PROBE_WORDS)
            probes += [probe for probe in named if probe[1] not in taken_over]
            continue
        name = part.subsystem.value
        probes += [(f"{name}_word_{edit.address:08x}", edit.address) for edit in part.plan.words]
        probes += [(f"{name}_blob_{blob.address:08x}", blob.address) for blob in part.plan.blobs]
    return tuple(probes)


def describe_partitions(
    selection: frozenset[Feature], profile: StageProfile = STAGE2
) -> list[dict[str, Any]]:
    """Return the resident partition table with the state that a selection gives each entry."""
    return [
        {
            "name": partition.label,
            "start": f"{partition.start:#010x}",
            "end": f"{partition.end:#010x}",
            "state": partition.state(selection).value,
        }
        for partition in profile.partitions
    ]


def describe_switched_words(
    selection: frozenset[Feature], profile: StageProfile = STAGE2
) -> list[dict[str, str]]:
    """Return the mode words that the menu stub writes, with all of their live values.

    The open-gate value is that of 6.2K 3:2. A stage with 4K 3:2 gives the value of that size too.
    """
    if Subsystem.MENU not in selection:
        return []
    words = {
        address: {
            "address": f"{address:#010x}",
            "stock_value": f"{stock:#010x}",
            "open_gate_value": f"{open_gate:#010x}",
        }
        for address, stock, open_gate, _ in profile.switched_fields
    }
    for address, _, open_gate, _ in profile.switched_fields_4k:
        words[address]["open_gate_4k_value"] = f"{open_gate:#010x}"
    return list(words.values())


def _live_words(rows: tuple[EditRow, ...]) -> list[dict[str, str]]:
    """Return address and new value of words that a stub writes on the camera."""
    return [{"address": f"{row[0]:#010x}", "value": f"{row[2]:#010x}"} for row in rows]


def describe_segment1(
    selection: frozenset[Feature], profile: StageProfile
) -> dict[str, dict[str, Any]]:
    """Return the manifest entry of the Segment 1 words, or nothing for a stage without them."""
    if Subsystem.MENU not in selection or not profile.segment1_words:
        return {}
    entry = {
        "stream": SEGMENT1_FILE.name,
        "checked_sha256": SEGMENT1_SHA256,
        "expected_live_words": _live_words(profile.segment1_words),
    }
    return {"segment1_reload": entry}


def describe_runtime_leases(profile: StageProfile) -> dict[str, list[dict[str, Any]]]:
    """Return the manifest entry of the leases, or nothing for a stage without them."""
    if not profile.runtime_leases:
        return {}
    entries = [
        {
            "name": lease.label,
            "start": f"{lease.start:#010x}",
            "end": f"{lease.end:#010x}",
            "size": lease.size,
            "comparisons": verify_runtime_lease(lease)[0],
            "violations": list(verify_runtime_lease(lease)[1]),
        }
        for lease in profile.runtime_leases
    ]
    return {"runtime_leases": entries}


def describe_playback_overlay(
    selection: frozenset[Feature], profile: StageProfile = STAGE2
) -> dict[str, Any] | None:
    """Return the overlay words that the playback stub writes on the camera, or None without it.

    They are not part of the card image. The digest is None if the overlay file was missing and
    its old words were therefore only left to the check in the stub.
    """
    if Subsystem.PLAYBACK not in selection:
        return None
    overlay = read_playback_overlay()
    return {
        "stream": PLAYBACK_OVERLAY_FILE.name,
        "checked_sha256": None if overlay is None else hashlib.sha256(overlay).hexdigest(),
        "expected_live_words": _live_words(profile.overlay_words),
    }


def build_stage_card(
    profile: StageProfile,
    inputs: CardBuildInputs,
    out_dir: Path,
    selection: frozenset[Feature],
) -> CardBuildResult:
    """Compose the selected subsystems and package them with the Phase 3 card emitter.

    The DRAM proof is required with the recording core, which alone makes 6240x4160 recordable.
    """
    plan = compose_stage_plan(profile, selection, inputs.stock_ffboot.read_bytes())
    parts = select_subsystem_plans(selection, profile.lifecycle_plans)
    recipe = CardRecipe(
        plan=plan,
        manifest_name=profile.manifest_name,
        settings={
            "subsystems": [part.subsystem.value for part in parts],
            "resident_partitions": describe_partitions(selection, profile),
            "menu_switched_words": describe_switched_words(selection, profile),
            "playback_overlay": describe_playback_overlay(selection, profile),
            **describe_segment1(selection, profile),
            **describe_runtime_leases(profile),
        },
        probes=probe_words(parts, profile),
        needs_dram_proof=Subsystem.CORE_RECORDING in selection,
    )
    return build_verified_card(inputs, out_dir, recipe)


def build_stage2_card(
    inputs: CardBuildInputs,
    out_dir: Path,
    selection: frozenset[Subsystem] = CORE_ONLY,
) -> CardBuildResult:
    """Build the Stage 2 card for the selected subsystems."""
    return build_stage_card(STAGE2, inputs, out_dir, selection)


def _build_parser() -> argparse.ArgumentParser:
    """Create the command-line parser."""
    parser = argparse.ArgumentParser(
        prog="python -m opengate.stage2_lifecycle_patch",
        description="Compile the X-T5 Stage 2 RAM patches.",
    )
    commands = parser.add_subparsers(dest="command", required=True)
    build = commands.add_parser("build", help="verify the plan and build the SD card files")
    add_card_arguments(build)
    build.add_argument(
        "--subsystems",
        nargs="+",
        choices=[item.value for item in Subsystem],
        default=[Subsystem.CORE_RECORDING.value],
        help="parts of Stage 2 to include; the recording core alone by default",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint returning 0 for a verified build and 1 for any failure."""
    args = _build_parser().parse_args(argv)
    selection = frozenset(Subsystem(name) for name in args.subsystems)
    return run_card_build(lambda: build_stage2_card(card_inputs(args), args.out_dir, selection))


if __name__ == "__main__":
    raise SystemExit(main())
