"""Stage 3.1 composition: 6.2K 3:2 with 4:2:0 and 4:2:2, 50 to 360 Mbps, at 23.98p, 24p and 25p.

The card holds all four Stage 2 subsystems. Two of their tables change, and the rules that check
and join the tables are those of Stage 2.

Stage 3A, from section 7 of analysis/s3_codecs_bitrates.md, allows H.265 4:2:0 10-bit Long GOP
and 50 Mbps. It needs no new code. H.264 and All-Intra stay blocked for 6.2K 3:2.

Step 1 of Stage 3B, from section 9.1 of analysis/s3_fps_row49.md, allows 24p and 25p. One blob
replaces four Stage 2 stubs, whose hooks now lead to it; the old stubs stay in the image unused.
It switches the sensor modes of all four 6.2K frame rates together, because the RAW pool setup
asks for the mode of 29.97p at 24p and 25p too. 25p has its own timing row 92. The other rates
share row 99, for which the firmware computes the frame length.

29.97p stays blocked for 6.2K 3:2: the menu turns it into 25p, and the stubs answer it with stock
16:9. It would need timing row 94, and first a measurement of the RAW conversion time.

A passing composition describes the bytes of the image only, not how the camera behaves.

The build command packages the card:
python -m opengate.stage3_patch build --out-dir DIR
"""

from __future__ import annotations

import argparse
from collections.abc import Mapping
from pathlib import Path
from types import MappingProxyType

from opengate.phase2_patch import BlobEdit, CardBuildInputs, CardBuildResult, RamPatchPlan
from opengate.phase3_patch import add_card_arguments, card_inputs, run_card_build
from opengate.stage2_lifecycle_patch import (
    LIFECYCLE_PLANS,
    RESIDENT_PARTITIONS,
    EditRow,
    ResidentPartition,
    StageProfile,
    Subsystem,
    build_stage_card,
    compose_stage_plan,
    edit_table,
    verified_blob,
)

MANIFEST_NAME = "stage3_1_build_manifest.json"
ALL_SUBSYSTEMS = frozenset(Subsystem)
STAGE3_PARTITIONS = (
    *RESIDENT_PARTITIONS[:-1],
    ResidentPartition("multi_rate_stubs", 0x00C94000, 0x00C96000, Subsystem.MENU),
    ResidentPartition("unassigned", 0x00C96000, 0x00CD0000, None),
)

BITRATE_CODE = ((0x0113C9C4, 0xD100C3FF, 0xD100C3FF, "stock bitrate rule, which allows 50 Mbps"),)
CODEC_DATA = (
    (0x016007F0, 0x00000004, 0x00000004, "6.2K 3:2: H.264 MOV becomes 4:2:0 Long GOP"),
    (0x016007F4, 0x00000004, 0x00000004, "6.2K 3:2: H.264 MP4 becomes 4:2:0 Long GOP"),
    (0x016007F8, 0x00000003, 0x00000004, "6.2K 3:2: H.264 All-Intra becomes 4:2:0 Long GOP"),
    (0x016007FC, 0x7FFFFFFE, 0x7FFFFFFE, "6.2K 3:2: 4:2:0 Long GOP is allowed"),
    (0x01600800, 0x7FFFFFFE, 0x00000004, "6.2K 3:2: 4:2:0 All-Intra becomes Long GOP"),
)

MULTI_RATE_MENU_CODE = (
    (0x014E9838, 0xB9465660, 0x97DEAA0C, "settings conversion switches the 6.2K modes"),
    (0x02CFA984, 0x940115A7, 0x977E65E7, "first RAW pool test sees open gate at three rates"),
    (0x02CFAA68, 0x9401156E, 0x977E65AE, "second RAW pool test sees open gate at three rates"),
)
STANDBY_CODE = (
    (0x02F8A9A0, 0x9400D471, 0x977425ED, "standby uses the recording mode of each rate"),
)
FRAME_RATE_DATA = (
    (0x016004F4, 0x7FFFFFFE, 0x7FFFFFFE, "6.2K 3:2: 24p is allowed"),
    (0x016004F8, 0x7FFFFFFE, 0x7FFFFFFE, "6.2K 3:2: 25p is allowed"),
    (0x016004FC, 0x7FFFFFFE, 0x00000002, "6.2K 3:2: 29.97p becomes 25p"),
    (0x01600500, 0x00000002, 0x00000002, "6.2K 3:2: 50p becomes 25p"),
    (0x01600504, 0x00000003, 0x00000002, "6.2K 3:2: 59.94p becomes 25p"),
)

ROW92_TIMING_TABLES = (("primary", 0x036DAB38), ("second", 0x036DB7B8))
ROW92_TIMING_FIELDS = (
    (0x0000FFDC, 5647, "total lines"),
    (0x00000724, 5647, "base lines"),
    (0x000001B0, 510, "first line clock"),
    (0x000001B2, 512, "second line clock"),
    (0x0000FFDC, 5632, "lines at the first clock"),
    (0x00016426, 25000, "frames per 1000 s"),
    (0x00000000, 339, "blanking"),
    (0x00002AD8, 39500, "readout in us, raised to keep the sensor awake"),
)
ROW92_TIMING_DATA = tuple(
    (base + 4 * index, old, new, f"row 92 {table} timing: {text}")
    for table, base in ROW92_TIMING_TABLES
    for index, (old, new, text) in enumerate(ROW92_TIMING_FIELDS)
)
ROW92_RECORD_DATA = (
    (0x036DCB68, 0x0000218C, 0x00000710, "row 92 record as row 99: register block of row 28"),
    (0x036DCB6C, 0x00000001, 0x00000002, "row 92 record as row 99: field +0x04"),
    (0x036DCB70, 0x00000000, 0x00000003, "row 92 record as row 99: field +0x08"),
    (0x036DCB74, 0x00000001, 0x00000003, "row 92 record as row 99: field +0x0C"),
    (0x036DCB78, 0x0020004C, 0x003C004C, "row 92 record as row 99: field +0x10"),
    (0x036DCB80, 0x00000014, 0x00000024, "row 92 record as row 99: field +0x18"),
    (0x036DCB84, 0x00014889, 0x0001487C, "row 92 record as row 99: table-select parameter"),
    (0x036DCB88, 0x00000001, 0x00000000, "row 92 record as row 99: field +0x20"),
    (0x036DCB90, 0x00000000, 0x00000001, "row 92 record as row 99: field +0x28"),
    (0x036DCB98, 0x00000015, 0x00000009, "row 92 record as row 99: movie kind"),
    (0x036D9CA0, 0x00001717, 0x0000170B, "row 92 rounding parameter as row 99"),
    (0x036D9E30, 0x00014BE8, 0x00014BC4, "row 92 shutter offset parameter as row 99"),
)

SWITCHED_FIELDS = (
    (0x036DD458, 0x3F, 0x63, "mode 0xCF, 29.97p, uses timing row 99"),
    (0x036DD460, 0x3F, 0x5C, "mode 0xD0, 25p, uses timing row 92"),
    (0x036DD468, 0x3F, 0x63, "mode 0xD1, 24p, uses timing row 99"),
    (0x036DD470, 0x3F, 0x63, "mode 0xD2, 23.98p, uses timing row 99"),
    (0x0379024C, 0x14, 0x08, "mode 0xCF uses the full-area window"),
    (0x03790264, 0x14, 0x08, "mode 0xD0 uses the full-area window"),
    (0x0379027C, 0x14, 0x08, "mode 0xD1 uses the full-area window"),
    (0x03790294, 0x14, 0x08, "mode 0xD2 uses the full-area window"),
    (0x032F7FC8, 0x22222E2E, 0x0E0E2E2E, "modes 0xCF and 0xD0 have sensor kind 0x0E"),
    (0x032F7FCC, 0x22222222, 0x22220E0E, "modes 0xD1 and 0xD2 have sensor kind 0x0E"),
)

MULTI_RATE_STUBS_BASE = 0x00C94000
MULTI_RATE_STUBS_SHA256 = "2169e0e8dafd0865f6e452a361de01623c17812e27766bd28b80922d56c14a6d"
MULTI_RATE_STUBS = bytes.fromhex(
    "100080522f0240b9ffb50071c10200542f1641b9ff290071610200542f1e41b9ff0500710102005430008052"
    "2f7646b9ff050071810100542f5246b9ef050051ff090071080100542fa646b9cf0000352f3401f0ef8142b9"
    "ff8140714100005450008052c0035fd6fd7bbfa9f10313aae4ffff971f0600716100005440008052803a00b9"
    "1f0a0071e0078052610c80522000801a425201b0405804b9e0078052810b80522000801a406004b9e0078052"
    "610c80522000801a406804b9407004b980028052010180522000801ae2570190404c02b9406402b9407c02b9"
    "409402b9c0c585524044a472c1c58552c1c1a1722000801a023301f040c80fb9404484524044a472c1c18152"
    "4144a4722000801a40cc0fb9605646b9fd7bc1a8c0035fd6fd7bbfa9bfaf82941f04007100010054f10313aa"
    "b3ffff97ee03102af10314aab0ffff97df01106be0079f1afd7bc1a8c0035fd6fd7bbfa983ae8c94fd7bc1a8"
    "1f04007140030054b0600190113648b93f060071c1020054112e48b93f2a007161020054118e4db93f0a0071"
    "0002005411be4db9d1010035116a4db9300600511f0a007148010054700640b91002114b1fc20471a0000054"
    "1f4a0971600000541fd20d714100005420008052c0035fd6"
)


def override_table(
    table: RamPatchPlan,
    name: str,
    code: tuple[EditRow, ...] = (),
    data: tuple[EditRow, ...] = (),
    blobs: tuple[BlobEdit, ...] = (),
) -> RamPatchPlan:
    """Return a table with some of its words set anew and further words and blobs added.

    A word whose new value is its stock value leaves the table. An override that expects another
    stock word than the table does raises ValueError, because one of the two must be wrong.
    """
    words = {edit.address: edit for edit in table.words}
    for edit in edit_table(name, code, data).words:
        previous = words.get(edit.address, edit)
        if previous.old != edit.old:
            raise ValueError(
                f"{name} expects {edit.old:#010x} at {edit.address:#x}, "
                f"but {table.name} expects {previous.old:#010x}."
            )
        words[edit.address] = edit
    changed = tuple(edit for edit in words.values() if edit.old != edit.new)
    return RamPatchPlan(name, changed, (*table.blobs, *blobs))


def build_codec_menu_plan() -> RamPatchPlan:
    """Return the Stage 2 menu with 4:2:0 Long GOP and 50 Mbps for 6.2K 3:2: 27 words, 9 blobs."""
    menu = LIFECYCLE_PLANS[Subsystem.MENU]
    return override_table(menu, "Stage 3A menu", BITRATE_CODE, CODEC_DATA)


def build_stage3_menu_plan() -> RamPatchPlan:
    """Return the Stage 3A menu with 24p and 25p: 52 words and 10 blobs.

    The blob, its hooks and row 92 belong together. The stub sends mode 0xD0 to row 92, which no
    stock mode uses and which holds the timing of 25p only with these words.
    """
    stubs = verified_blob(
        MULTI_RATE_STUBS_BASE, MULTI_RATE_STUBS, MULTI_RATE_STUBS_SHA256, "multi-rate stubs"
    )
    data = (*FRAME_RATE_DATA, *ROW92_TIMING_DATA, *ROW92_RECORD_DATA)
    return override_table(
        build_codec_menu_plan(), "Stage 3.1 menu", MULTI_RATE_MENU_CODE, data, (stubs,)
    )


def build_stage3_liveview_plan() -> RamPatchPlan:
    """Return the Stage 2 live view with standby in the recording mode of each of three rates.

    Its standby hook enters the blob of the Stage 3.1 menu, so it must not be used without it.
    """
    liveview = LIFECYCLE_PLANS[Subsystem.LIVEVIEW]
    return override_table(liveview, "Stage 3.1 live view", STANDBY_CODE)


STAGE3_PLANS: Mapping[Subsystem, RamPatchPlan] = MappingProxyType(
    {
        **LIFECYCLE_PLANS,
        Subsystem.MENU: build_stage3_menu_plan(),
        Subsystem.LIVEVIEW: build_stage3_liveview_plan(),
    }
)
STAGE3 = StageProfile(
    "Stage 3.1", MANIFEST_NAME, STAGE3_PLANS, STAGE3_PARTITIONS, SWITCHED_FIELDS
)


def compose_stage3_plan(stock_ram: bytes) -> RamPatchPlan:
    """Return the verified plan of all four subsystems, or raise with every problem found."""
    return compose_stage_plan(STAGE3, ALL_SUBSYSTEMS, stock_ram)


def build_stage3_card(inputs: CardBuildInputs, out_dir: Path) -> CardBuildResult:
    """Build the Stage 3.1 card, or raise without leaving an unverified one."""
    return build_stage_card(STAGE3, inputs, out_dir, ALL_SUBSYSTEMS)


def _build_parser() -> argparse.ArgumentParser:
    """Create the command-line parser."""
    parser = argparse.ArgumentParser(
        prog="python -m opengate.stage3_patch",
        description="Compile the X-T5 Stage 3.1 RAM patches.",
    )
    commands = parser.add_subparsers(dest="command", required=True)
    build = commands.add_parser("build", help="verify the plan and build the SD card files")
    add_card_arguments(build)
    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint returning 0 for a verified build and 1 for any failure."""
    args = _build_parser().parse_args(argv)
    return run_card_build(lambda: build_stage3_card(card_inputs(args), args.out_dir))


if __name__ == "__main__":
    raise SystemExit(main())
