"""Stage 3 composition: 6.2K 3:2 and 4K 3:2 with 4:2:0 and 4:2:2, at 23.98p to 29.97p.

The card holds all four Stage 2 subsystems. Their tables change, and the rules that check and join
the tables are those of Stage 2. A preset selects the frame rates and sizes:

Stage 3.1, the default, has 6.2K 3:2 at 23.98p, 24p and 25p in 12 bit.
Stage 3.2 adds 29.97p in 10 bit.
Stage 3.3 adds 4K 3:2, 3840x2560 from the full sensor, at the same rates.
Stage 3.4 adds the gyro logger of opengate/gyro_stage2_patch.py to Stage 3.3.

The first three were tested on the camera, see analysis/STAGE3_HARDWARE_REPORT.md. Stage 3.4 has
not run there yet.

All share Stage 3A, from section 7 of analysis/s3_codecs_bitrates.md, which allows H.265 4:2:0
10-bit Long GOP and 50 Mbps. It needs no new code. H.264, All-Intra and ProRes stay blocked for
6.2K 3:2.

Stage 3.1 adds step 1 of Stage 3B, from section 9.1 of analysis/s3_fps_row49.md. One blob
replaces four Stage 2 stubs, whose hooks now lead to it; the old stubs stay in the image unused.
It switches the sensor modes of all four 6.2K frame rates together, because the RAW pool setup
asks for the mode of 29.97p at 24p and 25p too. 25p has its own timing row 92. The other rates
share row 99, for which the firmware computes the frame length. The menu turns 29.97p into 25p,
and the stubs answer it with stock 16:9.

Stage 3.2 adds step 2, from section 9.2 of the same report. A full 12-bit readout takes 37.6 ms,
longer than a frame of 29.97p, so this rate reads the sensor in 10 bit with the registers of row
49, in 31.85 ms. Its timing is in row 94. The blob differs in three words: two of them accept the
fourth rate, and one sends mode 0xCF to row 94. 50p and 59.94p are impossible in full height, and
the menu turns them into 25p and 29.97p as in stock.

Stage 3.3 follows analysis/s3_3_merged_spec.md. The unused size id 10 becomes 4K HQ with aspect
3:2, the ninth Movie Size. It also records All-Intra at 360 Mbps. One new blob replaces the stubs
of the menu and the live view for both 3:2 sizes and stops the jump of the live view during
Touch-AF; the old stubs stay in the image unused. The settings backup holds the 16:9 partner of
either size, so stock firmware always starts. The icons and the label lie in Segment 1, which the
camera loads over the card image, so a stub writes them after that load. The two icons are made
from stock outlines, and this preset therefore needs the unpacked firmware.

A passing composition describes the bytes of the image only, not how the camera behaves.

The build command packages the card:
python -m opengate.stage3_patch build --out-dir DIR [--preset {3.1,3.2,3.3,3.4}]
"""

from __future__ import annotations

import argparse
import functools
import struct
from collections.abc import Mapping
from dataclasses import replace
from enum import Enum
from pathlib import Path
from types import MappingProxyType

from opengate.gvff_icons import compose_menu_icon, compose_quick_menu_icon
from opengate.gyro_stage2_patch import with_gyro_stage2
from opengate.phase2_patch import BlobEdit, CardBuildInputs, CardBuildResult, RamPatchPlan
from opengate.phase3_patch import add_card_arguments, card_inputs, run_card_build
from opengate.stage2_lifecycle_patch import (
    LIFECYCLE_PLANS,
    MAIN_MENU_LABELS,
    MENU_SIZE_IDS,
    PLAYBACK_OVERLAY_WORDS,
    QUICK_MENU_LABELS,
    RESIDENT_PARTITIONS,
    SAVED_SIZE_OFFSETS,
    AddOn,
    EditRow,
    Feature,
    ResidentPartition,
    StageProfile,
    Subsystem,
    build_stage_card,
    compose_stage_plan,
    edit_table,
    menu_labels,
    menu_list,
    read_segment1,
    table_stub,
    verified_blob,
)


class Stage3Preset(Enum):
    """The selectable sets of 3:2 sizes and frame rates, and the last one with the gyro logger."""

    STAGE_3_1 = "3.1"
    STAGE_3_2 = "3.2"
    STAGE_3_3 = "3.3"
    STAGE_3_4 = "3.4"


MANIFEST_NAME = "stage3_1_build_manifest.json"
STAGE3_2_MANIFEST_NAME = "stage3_2_build_manifest.json"
STAGE3_3_MANIFEST_NAME = "stage3_3_build_manifest.json"
ALL_SUBSYSTEMS = frozenset(Subsystem)
STAGE3_PARTITIONS = (
    *RESIDENT_PARTITIONS[:-1],
    ResidentPartition("multi_rate_stubs", 0x00C94000, 0x00C96000, Subsystem.MENU),
    ResidentPartition("unassigned", 0x00C96000, 0x00CD0000, None),
)
STAGE3_3_PARTITIONS = (
    *STAGE3_PARTITIONS[:-1],
    ResidentPartition("stage3_3_menu", 0x00C96000, 0x00C97800, Subsystem.MENU),
    ResidentPartition("stage3_3_playback", 0x00C97800, 0x00C97A00, Subsystem.PLAYBACK),
    ResidentPartition("stage3_3_tables", 0x00C97A00, 0x00C9A000, Subsystem.MENU),
    ResidentPartition("unassigned", 0x00C9A000, 0x00CD0000, None),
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
    (0x02CFA984, 0x940115A7, 0x977E65E7, "first RAW pool test sees open gate at each rate"),
    (0x02CFAA68, 0x9401156E, 0x977E65AE, "second RAW pool test sees open gate at each rate"),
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
FRAME_RATE_2997_DATA = (
    (0x016004FC, 0x7FFFFFFE, 0x7FFFFFFE, "6.2K 3:2: 29.97p is allowed"),
    (0x01600504, 0x00000003, 0x00000003, "6.2K 3:2: 59.94p becomes 29.97p"),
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

ROW94_TIMING_TABLES = (("primary", 0x036DAB78), ("second", 0x036DB7F8))
ROW94_TIMING_FIELDS = (
    (0x0000FFDC, 5561, "total lines"),
    (0x00000556, 5561, "base lines"),
    (0x000001B0, 432, "first line clock of row 49, which is stock here"),
    (0x000001B2, 434, "second line clock, which is stock here"),
    (0x0000FFDC, 5537, "lines at the first clock"),
    (0x0001DC9B, 29970, "frames per 1000 s"),
    (0x00000000, 253, "blanking"),
    (0x00002004, 33000, "readout in us, raised to keep the sensor awake"),
)
ROW94_TIMING_DATA = tuple(
    (base + 4 * index, old, new, f"row 94 {table} timing: {text}")
    for table, base in ROW94_TIMING_TABLES
    for index, (old, new, text) in enumerate(ROW94_TIMING_FIELDS)
)
ROW94_RECORD_DATA = (
    (0x036DCBD0, 0x00002350, 0x00000A98, "row 94 record as row 49: 10-bit register block"),
    (0x036DCBDC, 0x00000001, 0x00000000, "row 94 record as row 49: 10-bit capture code"),
    (0x036DCBE0, 0x000F0017, 0x003C004C, "row 94 record as row 49: field +0x10"),
    (0x036DCBE8, 0x0000000A, 0x00000024, "row 94 record as row 49: field +0x18"),
    (0x036DCBEC, 0x0001488A, 0x0001487C, "row 94 record as row 99: table-select parameter"),
    (0x036DCBF0, 0x00000001, 0x00000000, "row 94 record as row 49: field +0x20"),
    (0x036DCC00, 0x00000016, 0x00000009, "row 94 record as row 99: movie kind"),
    (0x036D9CA8, 0x00001718, 0x00001708, "row 94 rounding parameter as row 49"),
    (0x036D9E38, 0x00014BEA, 0x000148CB, "row 94 shutter offset parameter as row 49"),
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
STAGE3_2_SWITCHED_FIELDS = (
    (0x036DD458, 0x3F, 0x5E, "mode 0xCF, 29.97p, uses timing row 94"),
    *SWITCHED_FIELDS[1:],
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
FOUR_RATE_STUBS_SHA256 = "ee7d4ee5450ce65bf3644bede5c5756f768ecc733e4954eaf2819fac2bcc0292"
FOUR_RATE_STUB_WORDS = (
    (0x00C94040, 0x710009FF, 0x71000DFF, "cmp w15, #3: open gate up to 29.97p"),
    (0x00C9408C, 0x52800C61, 0x52800BC1, "mov w1, #0x5e: mode 0xCF uses timing row 94"),
    (0x00C941A0, 0x71000A1F, 0x71000E1F, "cmp w16, #3: standby up to 29.97p"),
)

TWO_SIZE_MENU_CODE = (
    (0x0113AA84, 0x52800185, 0x528001A5, "size rules have 13 columns"),
    (0x0113AA8C, 0xD0002623, 0xB0FFDAE3, "size rules: page of the table"),
    (0x0113AA90, 0x911A2063, 0x91280063, "size rules: offset of the table"),
    (0x0113AA94, 0xD0002622, 0xB0FFDAE2, "size rules: page of the column ids"),
    (0x0113AA98, 0x911EA042, 0x912CE042, "size rules: offset of the column ids"),
    (0x0113AAD0, 0xB940AC03, 0x97ED6E65, "rule of property 0x644 takes id 10 as 4K HQ"),
    (0x0113CA68, 0xB940AC03, 0x97ED667F, "rule with input 0x278 takes id 10 as 4K HQ"),
    (0x0113CAC8, 0xB940AC03, 0x97ED6667, "rule of property 0x5E1 takes id 10 as 4K HQ"),
    (0x0113CB58, 0xB940AC03, 0x97ED6643, "rule with input 0xC4 takes id 10 as 4K HQ"),
    (0x0113C880, 0x52800164, 0x52800184, "codec rules have 12 rows"),
    (0x0113C884, 0x90002623, 0xD0FFDAC3, "codec rules: page of the table"),
    (0x0113C888, 0x911F6063, 0x911C0063, "codec rules: offset of the table"),
    (0x012E3B2C, 0x97FBE25D, 0x97E6C9E2, "PC settings backup never holds a 3:2 size"),
    (0x013256FC, 0xA9BF7BFD, 0x17E5C2A0, "class 9 or 10 with aspect 3:2 has its own size id"),
    (0x01329784, 0x7100141F, 0x17E5B292, "ids 5 and 10 have aspect 3:2, second copy"),
    (0x0132C6C4, 0x7100141F, 0x17E5A6BC, "ids 5 and 10 have aspect 3:2"),
    (0x014970C4, 0x97AF0366, 0x97E002AF, "end of the Segment 1 load sets icons and label"),
    (0x0149B370, 0x9400BC31, 0x97DFEB9D, "settings backup never stores a 3:2 size"),
    (0x014DACD4, 0x97FF013F, 0x97DEED5D, "settings read restores the 3:2 size"),
    (0x014E9838, 0xB9465660, 0x97DEB212, "settings conversion switches both groups of modes"),
    (0x02B462D4, 0x5280C2C0, 0x7100281F, "UI value: compare with id 10"),
    (0x02B462D8, 0x94023E78, 0x54FFFEA0, "UI value: id 10 as 4K HQ"),
    (0x02CFA984, 0x940115A7, 0x977E6DD5, "first RAW pool test sees both 3:2 sizes"),
    (0x02CFAA68, 0x9401156E, 0x977E6D9C, "second RAW pool test sees both 3:2 sizes"),
    (0x02DA76FC, 0x1A819000, 0x977BBA84, "RAW pool of 4K 3:2 is that of mode 0xD6"),
    (0x02DB7BD8, 0x531F7800, 0x977B7957, "4K 3:2 at 29.97p has the full encoder clock"),
    (0x02DBCF7C, 0x528007C4, 0x177B6479, "4K 3:2 has HEVC level 6.1"),
)
TWO_SIZE_MENU_DATA = (
    (0x0160056C, 0x7FFFFFFE, 0x0000000A, "frame-rate rule for id 10"),
    (0x01600580, 0x7FFFFFFE, 0x00000002, "4K 3:2: 50p becomes 25p"),
    (0x01600584, 0x7FFFFFFE, 0x00000003, "4K 3:2: 59.94p becomes 29.97p"),
    (0x01766BB8, 0x00000005, 0x00000009, "size map: id 10 has class 9"),
    (0x0185F8F8, 0x0185F558, 0x00C96A00, "screen 0x360 size list"),
    (0x0185F900, 0x0185F5D8, 0x00C96AA0, "screen 0x360 size labels"),
    (0x018601F0, 0x0185FE50, 0x00C96E60, "screen 0x2DA size list"),
    (0x018601F8, 0x0185FED0, 0x00C96F00, "screen 0x2DA size labels"),
    (0x0180F8A0, 0x0180F500, 0x00C972C0, "quick menu size list"),
    (0x0180F8A8, 0x0180F580, 0x00C97360, "quick menu size labels"),
    (0x018BAAF0, 0x0000000A, 0x00000009, "id table: id 10 has class 9"),
    (0x018BAAF4, 0x00000002, 0x00000001, "id table: id 10 has aspect 3:2"),
    (0x01ACEF4C, 0x00000000, 0x00000F00, "class 9 in 3:2: width 3840"),
    (0x01ACF2AC, 0x00000000, 0x00000A00, "class 9 in 3:2: height 2560"),
    (0x01ACF7B4, 0x000000FF, 0x00000009, "class 9 in 3:2: size class 9"),
    (0x0330DD6C, 0x00000000, 0x00000001, "size check accepts class 9 in 3:2"),
    (0x03787F98, 0x0000000A, 0x00000009, "first spare encoder row: class 9"),
    (0x03787F9C, 0x00000007, 0x00000001, "first spare encoder row: aspect 3:2"),
    (0x03787FA4, 0x00000C00, 0x00000000, "first spare encoder row: field +0x0C"),
    (0x03787FA8, 0x00000000, 0x00000400, "first spare encoder row: field +0x10"),
    (0x03787FAC, 0x0000000A, 0x00000009, "second spare encoder row: class 9"),
    (0x03787FB0, 0x00000007, 0x00000001, "second spare encoder row: aspect 3:2"),
    (0x03787FB8, 0x00000B00, 0x00000000, "second spare encoder row: field +0x0C"),
    (0x03787FBC, 0x00000000, 0x00000400, "second spare encoder row: field +0x10"),
)
TWO_SIZE_LIVEVIEW_CODE = (
    (0x02E8B26C, 0x528001E0, 0x97782C56, "3:2 crop of the live view"),
    (0x02E8B3C4, 0x7100141F, 0x97782C20, "no 16:9 crop during AF scan, so Touch-AF does not jump"),
    (0x02EC0874, 0x7100241F, 0x177756DD, "aspect rule keeps 3:2"),
    (0x02F0BC5C, 0x97FEE36F, 0x977629F3, "standby returns each RAW frame"),
    (0x02F8A9A0, 0x9400D471, 0x97742E57, "standby uses the recording mode"),
)
TWO_SIZE_PLAYBACK_CODE = (
    (0x014D901C, 0x97FFC281, 0x97DEF9F9, "overlay mapping applies the playback sizes"),
)

TWO_SIZE_SWITCHED_ROWS = (
    (0x036DD458, 0x3F, 0x5E, 0x3F, "mode 0xCF, 29.97p in 6.2K: timing row"),
    (0x036DD460, 0x3F, 0x5C, 0x3F, "mode 0xD0, 25p in 6.2K: timing row"),
    (0x036DD468, 0x3F, 0x63, 0x3F, "mode 0xD1, 24p in 6.2K: timing row"),
    (0x036DD470, 0x3F, 0x63, 0x3F, "mode 0xD2, 23.98p in 6.2K: timing row"),
    (0x036DD478, 0x3F, 0x3F, 0x5E, "mode 0xD3, 29.97p in 4K HQ: timing row"),
    (0x036DD480, 0x3F, 0x3F, 0x5C, "mode 0xD4, 25p in 4K HQ: timing row"),
    (0x036DD488, 0x3F, 0x3F, 0x63, "mode 0xD5, 24p in 4K HQ: timing row"),
    (0x036DD490, 0x3F, 0x3F, 0x63, "mode 0xD6, 23.98p in 4K HQ: timing row"),
    (0x0379024C, 0x14, 0x08, 0x14, "mode 0xCF window"),
    (0x03790264, 0x14, 0x08, 0x14, "mode 0xD0 window"),
    (0x0379027C, 0x14, 0x08, 0x14, "mode 0xD1 window"),
    (0x03790294, 0x14, 0x08, 0x14, "mode 0xD2 window"),
    (0x037902AC, 0x14, 0x14, 0x08, "mode 0xD3 window"),
    (0x037902C4, 0x14, 0x14, 0x08, "mode 0xD4 window"),
    (0x037902DC, 0x14, 0x14, 0x08, "mode 0xD5 window"),
    (0x037902F4, 0x14, 0x14, 0x08, "mode 0xD6 window"),
    (0x032F7FC8, 0x22222E2E, 0x0E0E2E2E, 0x22222E2E, "sensor kinds of modes 0xCD..0xD0"),
    (0x032F7FCC, 0x22222222, 0x22220E0E, 0x0E0E2222, "sensor kinds of modes 0xD1..0xD4"),
    (0x032F7FD0, 0x26262222, 0x26262222, 0x26260E0E, "sensor kinds of modes 0xD5..0xD8"),
)
STAGE3_3_SWITCHED_FIELDS = tuple(
    (address, stock, open_gate, f"6.2K 3:2, {text}")
    for address, stock, open_gate, _, text in TWO_SIZE_SWITCHED_ROWS
)
STAGE3_3_SWITCHED_FIELDS_4K = tuple(
    (address, stock, open_gate, f"4K 3:2, {text}")
    for address, stock, _, open_gate, text in TWO_SIZE_SWITCHED_ROWS
)

TWO_SIZE_STUBS_BASE = 0x00C96000
TWO_SIZE_STUBS_SHA256 = "7846175f68049666b484654b7638a5d1a9326d806923f9bd32ee4a732b2fc53f"
TWO_SIZE_STUBS = bytes.fromhex(
    "100080522f0240b9ffb50071810300542f1e41b9ff050071210300542f1641b9ff29007160000054ff250071"
    "81020054300080522f7646b9ff050071010200542f5246b9ef050051ff0d0071880100542fa646b94f010035"
    "2f3401b0ef8142b9ff814071c1000054500080522f1641b9ff2500714100005470008052c0035fd6fd7bbfa9"
    "f10313aadeffff971f0600716100005440008052803a00b9210080521f0600713090901a1002100b1002100b"
    "91220010220240b9a2000034216a70b8410000b931420091fbffff17605646b9fd7bc1a8c0035fd6fd7bbfa9"
    "d1a782941f04007100010054f10313aac5ffff97ee03102af10314aac2ffff97df01106be0079f1afd7bc1a8"
    "c0035fd60090811a09010054df260071c1000054c15701d021f442b93f20007141000054c01a8052c0035fd6"
    "0000000b3f2400710101005461ea79b93f040071a1000054610a7ab93f1000714100005400008052c0035fd6"
    "7f240071810000549f0400714100005443018052c4078052829b84149f280071a10000543f04007120010054"
    "e0008052c0035fd69f240071a10000543f0400716100005440018052c0035fd6fd7bbfa9543d1a141f140071"
    "800000541f2800714000005442591a1444591a141f140071800000541f280071400000546c4d1a146f4d1a14"
    "fd7bbfa993d0209489c100f029012d916a2400104b2700104c4540b88d3d0053ae01154bdf01166b22010054"
    "8f5d105330696d381f020f6bf1179f1a71010039610000548f7d18532f692d386b0500916c2500105f010ceb"
    "01feff54fd7bc1a8c0035fd6fd7bbda9e00701a9e22300b9df132094a0020035e92341a9e72340b9ea200010"
    "cb2300104c4540b8701540388d3d0053ae01074bdf01086b02010054f00000348f7d185330696e381f020f6b"
    "610000548f5d10532f692e380c2200105f010ceb21feff54fd7bc3a8c0035fd6fd7bbfa97a181594e9c100b0"
    "29413691ea1d0010cb2000104c4540b88d3d00538f5d105330696d381f020f6b610000548f7d18532f692d38"
    "5f010bebe1feff54fd7bc1a8c0035fd6fd7bbfa919a68c94fd7bc1a81f040071c0030054906001d0113648b9"
    "3f06007141030054118e4db93f0a0071e0020054112e48b90f2680523f2a0071800000548f2380523f260071"
    "0102005411be4db9d1010035116a4db9300600511f0e007148010054700640b91002114b10020f4bb0000034"
    "1f8a0471600000541f1209714100005420008052c0035fd670f801f011964cb93f0600716101005411824db9"
    "3f360071600000543f3e0071c100005450f801d010aa4fb9510080527100a0721f02116bc0035fd6e0018052"
    "7f220071c1000054fd7bbfa9edffff97fd7bc1a84100005460028052c0035fd61f340071600000541f3c0071"
    "61010054300040b9510080527100a0721f02116bc100005450f801d010aa4fb91f02116b41000054c0035fd6"
    "1f24007115a98814fd7bbfa9d7ffff97fd7bc1a861000054e003132a8a3e8d1476b988141f140071c1000054"
    "fd7bbfa9ceffff97e0179f1afd7bc1a81f000071c0035fd603ac40b97f2800714100005403018052c0035fd6"
)
SWITCH_TABLE_BASE = 0x00C96500
SWITCH_TABLE_SHA256 = "6ab7badeb417f9b4d81e4e0efbd7cf382a9060f49ac01ac5a44476b16215a445"
SAVED_PAIRS_BASE = 0x00C96680
SAVED_PAIRS_SHA256 = "88a9b87bab15b79af93e10f3a54913fde9f01a55f80ae0a2b49d0b8645e50843"
SAVED_SIZE_PARTNERS = ((0x05, 0x0B), (0x06, 0x0C))
SAVED_ASPECT_PARTNER = (0x02, 0x00)

KEEP = 0x7FFFFFFE
CODEC_RULES_BASE = 0x00C96700
CODEC_RULES_SHA256 = "8f4b47f61959a5620019f0434d0c475bbdd2ef09db9b309e2d68d852bfffdf35"
CODEC_RULES = (
    (5, KEEP, KEEP, KEEP, KEEP, KEEP, 4, 4, 4, KEEP, 4, KEEP, 6, 6, 6, 6),
    (7, KEEP, KEEP, KEEP, KEEP, KEEP, 4, 4, 3, KEEP, KEEP, KEEP, KEEP, KEEP, KEEP, KEEP),
    (KEEP, 2, KEEP, KEEP, KEEP, 1, 4, 4, 3, KEEP, KEEP, KEEP, KEEP, KEEP, KEEP, KEEP),
    (KEEP, 2, KEEP, KEEP, KEEP, 0, 4, 4, 3, KEEP, KEEP, KEEP, KEEP, 5, 5, 5),
    (KEEP, KEEP, KEEP, KEEP, KEEP, 0, KEEP, KEEP, KEEP, KEEP, KEEP, KEEP, KEEP, 5, 5, 5),
    (KEEP, KEEP, 2, KEEP, KEEP, KEEP, KEEP, KEEP, KEEP, KEEP, KEEP, KEEP, KEEP, 4, 4, 4),
    (KEEP, KEEP, 7, KEEP, KEEP, KEEP, 5, 5, 5, 5, 5, 5, KEEP, 5, 5, 5),
    (KEEP, KEEP, KEEP, 0, 0, KEEP, 4, 4, 4, KEEP, KEEP, 5, KEEP, 4, 4, 4),
    (KEEP, KEEP, KEEP, 0, 1, KEEP, 4, 4, 4, KEEP, KEEP, 5, KEEP, 4, 4, 4),
    (KEEP, KEEP, KEEP, 2, 0, KEEP, 4, 4, 4, KEEP, KEEP, KEEP, KEEP, 4, 4, 4),
    (KEEP, KEEP, KEEP, 2, 1, KEEP, 4, 4, 4, KEEP, KEEP, KEEP, KEEP, 4, 4, 4),
    (10, KEEP, KEEP, KEEP, KEEP, KEEP, 4, 4, 3, KEEP, KEEP, KEEP, KEEP, 5, 5, 5),
)
SIZE_RULES_BASE = 0x00C97A00
SIZE_RULES_SHA256 = "98a901a232849bb31b887307100fca82a71f0c2828ad97a3abcd41e8774760f3"
SIZE_RULES = (
    (1, KEEP, KEEP, KEEP, 2, 2, 2, 2, 2, 2, KEEP, 2, 2),
    (KEEP, 0, KEEP, KEEP, 14, 14, 14, 14, 14, 14, 14, 14, 14),
    (KEEP, 2, KEEP, KEEP, 14, 14, 14, 14, 14, 14, 14, 14, 14),
    (KEEP, KEEP, KEEP, 0, 0, 0, 0, 0, KEEP, 0, KEEP, 2, 0),
    (KEEP, KEEP, 0, KEEP, 14, 14, 14, 14, 14, 14, 14, 14, 14),
    (KEEP, KEEP, 1, KEEP, 14, 14, 14, 14, 14, 14, 14, 14, 14),
)
SIZE_RULE_COLUMN_IDS = (0x3F, 0x7D, 0x6B, 0xA9, 5, 7, 8, 9, 0, 1, 2, 3, 10)

OVERSAMPLED_SIZE_ID = 10
NINE_ROW_MENUS_BASE = 0x00C96A00
NINE_ROW_MENUS_SHA256 = "80ed4cd3062c68b02e4e91e2da87fbb0dabdc14a0c4840a7a6aefe9bbb3e6ef9"
OVERSAMPLED_MAIN_LABEL = (0x94F, 0xFF000C51, 0xFF000193, 0x141F)
OVERSAMPLED_QUICK_LABEL = (0xCC6, 0, 0x141F, 0, 0xFF000AC4)

STAGE3_3_OVERLAY_WORDS = (
    *PLAYBACK_OVERLAY_WORDS,
    (0x057DBF28, 0x79616C70, 0x0A000F00, "allowed sizes: 3840x2560"),
    (0x057DBF2C, 0x495F4343, 0x00000009, "allowed sizes: class 9"),
    (0x057DB000, 0x00700140, 0x0A000F00, "decoder sizes: 3840x2560"),
    (0x057DB004, 0x00000001, 0x00000006, "decoder sizes: kind 6"),
    (0x057DB008, 0x00000000, 0x00018000, "decoder sizes: buffer"),
    (0x0570C17C, 0x52830C00, 0x0B010423, "size test: add w3, w1, w1, lsl #1"),
    (0x0570C180, 0x6B00005F, 0x6B02047F, "size test: cmp w3, w2, lsl #1"),
    (0x0570C188, 0x7A400020, 0xD503201F, "size test: nop"),
    (0x05255174, 0x52800640, 0x52802A80, "fixed text slots: box width 340"),
)
TWO_SIZE_PLAYBACK_BASE = 0x00C97800
TWO_SIZE_PLAYBACK_TABLE_OFFSET = 0xA0
TWO_SIZE_PLAYBACK_SHA256 = "d14d1aac9ab21cd369372685d356d81ef9144dc1a0ac69ecf4d3d334e63ac88a"
TWO_SIZE_PLAYBACK_STUB_CODE = bytes.fromhex(
    "fd7bbca9e00701a9f31300f985c82094a0030035e90b40f9ea0f40f92a010a8b0c0400108d0140b98d010034"
    "bf0109eba3020054af110091ff010aeb480200548e0540b9af0140b9ff010e6bc10100548c310091f4ffff17"
    "53020010600240b9e00000346f0a40b90f0000b9810080d20610cf9773320091f9ffff170510cf9700008052"
    "f31340f9fd7bc4a8c0035fd6"
)

SEGMENT1_WORDS = (
    (0x0058E268, 0x008E1DA0, 0x00C98000, "icon 0x193, 8K 16:9, shows 4K 3:2"),
    (0x00597578, 0x00993918, 0x00C98A00, "quick-menu icon 0xAC4, 8K 16:9, shows 4K 3:2"),
    (0x00BC367C, 0xE14D003F, 0x00380033, "text 0x141F: 38"),
    (0x00BC3680, 0xE147E153, 0x00300034, "text 0x141F: 40"),
    (0x00BC3684, 0xE156E15F, 0x00780020, "text 0x141F: space and x"),
    (0x00BC3688, 0xE14CE141, 0x00320020, "text 0x141F: space and 2"),
    (0x00BC368C, 0xE15FE14D, 0x00360035, "text 0x141F: 56"),
    (0x00BC3690, 0xE14FE14D, 0x00000030, "text 0x141F: 0 and end"),
    (0x00BC36B4, 0x00010001, 0x00000000, "text 0x141F: default position"),
)
SEGMENT1_STUB_BASE = 0x00C97B80
SEGMENT1_STUB_TABLE_OFFSET = 0x80
SEGMENT1_STUB_SHA256 = "7b80a0201a688c04171c8f0558e32712f041eb38609277fd38684b186e83984b"
SEGMENT1_STUB_CODE = bytes.fromhex(
    "fd7bbea9e04f01a9cc0300108d0140b9ed0000348e0540b9af0140b9ff010e6b810100548c310091f9ffff17"
    "b3020010600240b9e00000346f0a40b90f0000b9810080d2310fcf9773320091f9ffff17e04f41a9fd7bc2a8"
    "a100cf17"
)
MENU_ICON_BASE = 0x00C98000
MENU_ICON_SHA256 = "48a150290c557e103c3693935850be2ca7865257202467876348c025b99645af"
QUICK_MENU_ICON_BASE = 0x00C98A00
QUICK_MENU_ICON_SHA256 = "a826cd1dd7342f4577c7840a3410d2a7bf7877d967196076a8acf644f0fff7b1"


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


def four_rate_stubs() -> bytes:
    """Return the multi-rate stubs with the three words that add 29.97p."""
    stubs = bytearray(MULTI_RATE_STUBS)
    for address, old, new, text in FOUR_RATE_STUB_WORDS:
        offset = address - MULTI_RATE_STUBS_BASE
        if struct.unpack_from("<I", stubs, offset) != (old,):
            raise ValueError(f"The multi-rate stubs lack {old:#010x} at {address:#x}: {text}")
        struct.pack_into("<I", stubs, offset, new)
    return bytes(stubs)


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


def build_stage3_2_menu_plan() -> RamPatchPlan:
    """Return the Stage 3.1 menu with 29.97p: 71 words and 10 blobs.

    The stubs send mode 0xCF to row 94, so its 21 words belong to them as row 92 does to 25p. The
    two rules that Stage 3.1 changed for the higher rates are stock again and leave the table.
    """
    menu = build_stage3_menu_plan()
    stubs = verified_blob(
        MULTI_RATE_STUBS_BASE, four_rate_stubs(), FOUR_RATE_STUBS_SHA256, "four-rate stubs"
    )
    kept = tuple(blob for blob in menu.blobs if blob.address != MULTI_RATE_STUBS_BASE)
    data = (*FRAME_RATE_2997_DATA, *ROW94_TIMING_DATA, *ROW94_RECORD_DATA)
    return override_table(replace(menu, blobs=kept), "Stage 3.2 menu", data=data, blobs=(stubs,))


def build_stage3_liveview_plan() -> RamPatchPlan:
    """Return the Stage 2 live view with standby in the recording mode of each open-gate rate.

    Its standby hook enters the stubs of the Stage 3 menu, which decide about the rates. Both
    presets use this table, and it must not be used without one of the two menus.
    """
    liveview = LIFECYCLE_PLANS[Subsystem.LIVEVIEW]
    return override_table(liveview, "Stage 3 live view", STANDBY_CODE)


def _words(*rows: tuple[int, ...]) -> bytes:
    """Return rows of 32-bit words as the firmware stores them."""
    return b"".join(struct.pack(f"<{len(row)}I", *row) for row in rows)


def _switch_table() -> bytes:
    """Return address, stock, 6.2K 3:2 and 4K 3:2 value of every switched word, and an end mark."""
    return _words(*(row[:4] for row in TWO_SIZE_SWITCHED_ROWS), (0,))


def _saved_pairs() -> bytes:
    """Return the open-gate value and the value to save for each size and aspect byte.

    The save stub keeps one flag per row right behind the table. Its 24 bytes are zero in the image
    and must stay free.
    """
    aspect, saved_aspect = SAVED_ASPECT_PARTNER
    rows = [
        (offset, size, partner)
        for size, partner in SAVED_SIZE_PARTNERS
        for offset in SAVED_SIZE_OFFSETS
    ]
    rows += [(offset + 1, aspect, saved_aspect) for offset in SAVED_SIZE_OFFSETS]
    return b"".join(struct.pack("<HBB", *row) for row in rows)


def _nine_row_menus() -> bytes:
    """Return list and labels of the screens 0x360 and 0x2DA and of the quick menu."""
    sizes = menu_list((*MENU_SIZE_IDS, OVERSAMPLED_SIZE_ID))
    main_screen = sizes + menu_labels((*MAIN_MENU_LABELS, OVERSAMPLED_MAIN_LABEL))
    quick_menu = sizes + menu_labels((*QUICK_MENU_LABELS, OVERSAMPLED_QUICK_LABEL))
    return main_screen + main_screen + quick_menu


def build_stage3_3_menu_plan(segment1: bytes) -> RamPatchPlan:
    """Return the Stage 3.2 menu with 4K 3:2 as ninth Movie Size: 109 words and 19 blobs.

    The stubs serve both 3:2 sizes, and those of the earlier stages are no longer called. The new
    icons are composed from the outlines in stock Segment 1.
    """
    segment1_stub = table_stub(SEGMENT1_STUB_CODE, SEGMENT1_STUB_TABLE_OFFSET, SEGMENT1_WORDS)
    size_rules = _words(*SIZE_RULES, SIZE_RULE_COLUMN_IDS)
    menu_icon, quick_icon = compose_menu_icon(segment1), compose_quick_menu_icon(segment1)
    rows = (
        (TWO_SIZE_STUBS_BASE, TWO_SIZE_STUBS, TWO_SIZE_STUBS_SHA256, "two-size stubs"),
        (SWITCH_TABLE_BASE, _switch_table(), SWITCH_TABLE_SHA256, "mode switch table"),
        (SAVED_PAIRS_BASE, _saved_pairs(), SAVED_PAIRS_SHA256, "saved-size table"),
        (CODEC_RULES_BASE, _words(*CODEC_RULES), CODEC_RULES_SHA256, "codec rules"),
        (NINE_ROW_MENUS_BASE, _nine_row_menus(), NINE_ROW_MENUS_SHA256, "nine-row size menus"),
        (SIZE_RULES_BASE, size_rules, SIZE_RULES_SHA256, "size rules"),
        (SEGMENT1_STUB_BASE, segment1_stub, SEGMENT1_STUB_SHA256, "Segment 1 stub"),
        (MENU_ICON_BASE, menu_icon, MENU_ICON_SHA256, "4K 3:2 icon, 66x32"),
        (QUICK_MENU_ICON_BASE, quick_icon, QUICK_MENU_ICON_SHA256, "4K 3:2 icon, 80x48"),
    )
    blobs = tuple(verified_blob(*row) for row in rows)
    return override_table(
        build_stage3_2_menu_plan(), "Stage 3.3 menu", TWO_SIZE_MENU_CODE, TWO_SIZE_MENU_DATA, blobs
    )


def build_stage3_3_liveview_plan() -> RamPatchPlan:
    """Return the Stage 3 live view for both 3:2 sizes, without the jump during Touch-AF.

    Its hooks enter the stubs of the Stage 3.3 menu, so it must not be used without that menu.
    """
    return override_table(
        build_stage3_liveview_plan(), "Stage 3.3 live view", TWO_SIZE_LIVEVIEW_CODE
    )


def build_stage3_3_playback_plan() -> RamPatchPlan:
    """Return the edits that let the camera play 6240x4160 and 3840x2560: one word, two blobs.

    The new stub writes its 14 overlay words only if all old ones match, and then cleans the data
    cache, because four of them are code. The Stage 2 stub stays in the image unused.
    """
    data = table_stub(
        TWO_SIZE_PLAYBACK_STUB_CODE, TWO_SIZE_PLAYBACK_TABLE_OFFSET, STAGE3_3_OVERLAY_WORDS
    )
    stub = verified_blob(
        TWO_SIZE_PLAYBACK_BASE, data, TWO_SIZE_PLAYBACK_SHA256, "two-size playback stub"
    )
    playback = LIFECYCLE_PLANS[Subsystem.PLAYBACK]
    return override_table(playback, "Stage 3.3 playback", TWO_SIZE_PLAYBACK_CODE, blobs=(stub,))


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
STAGE3_2 = StageProfile(
    "Stage 3.2",
    STAGE3_2_MANIFEST_NAME,
    MappingProxyType({**STAGE3_PLANS, Subsystem.MENU: build_stage3_2_menu_plan()}),
    STAGE3_PARTITIONS,
    STAGE3_2_SWITCHED_FIELDS,
)


@functools.cache
def stage3_profile(preset: Stage3Preset) -> StageProfile:
    """Return the profile of a preset.

    That of Stage 3.3 is made on demand. It raises ValueError when stock Segment 1, the source of
    its icons, is missing or not that of firmware 4.32. Stage 3.4 is made from it.
    """
    if preset is Stage3Preset.STAGE_3_1:
        return STAGE3
    if preset is Stage3Preset.STAGE_3_2:
        return STAGE3_2
    if preset is Stage3Preset.STAGE_3_4:
        return with_gyro_stage2(stage3_profile(Stage3Preset.STAGE_3_3))
    plans = {
        Subsystem.MENU: build_stage3_3_menu_plan(read_segment1()),
        Subsystem.LIVEVIEW: build_stage3_3_liveview_plan(),
        Subsystem.PLAYBACK: build_stage3_3_playback_plan(),
    }
    return StageProfile(
        "Stage 3.3",
        STAGE3_3_MANIFEST_NAME,
        MappingProxyType(plans),
        STAGE3_3_PARTITIONS,
        STAGE3_3_SWITCHED_FIELDS,
        STAGE3_3_SWITCHED_FIELDS_4K,
        STAGE3_3_OVERLAY_WORDS,
        SEGMENT1_WORDS,
    )


def preset_features(preset: Stage3Preset) -> frozenset[Feature]:
    """Return the four subsystems, and for Stage 3.4 the gyro logger as well."""
    if preset is Stage3Preset.STAGE_3_4:
        return ALL_SUBSYSTEMS | {AddOn.GYRO_LOGGER}
    return ALL_SUBSYSTEMS


def compose_stage3_plan(
    stock_ram: bytes, preset: Stage3Preset = Stage3Preset.STAGE_3_1
) -> RamPatchPlan:
    """Return the verified plan of a preset, or raise with every problem found."""
    return compose_stage_plan(stage3_profile(preset), preset_features(preset), stock_ram)


def build_stage3_card(
    inputs: CardBuildInputs, out_dir: Path, preset: Stage3Preset = Stage3Preset.STAGE_3_1
) -> CardBuildResult:
    """Build the card of one preset, or raise without leaving an unverified one."""
    return build_stage_card(stage3_profile(preset), inputs, out_dir, preset_features(preset))


def _build_parser() -> argparse.ArgumentParser:
    """Create the command-line parser."""
    parser = argparse.ArgumentParser(
        prog="python -m opengate.stage3_patch",
        description="Compile the X-T5 Stage 3 RAM patches.",
    )
    commands = parser.add_subparsers(dest="command", required=True)
    build = commands.add_parser("build", help="verify the plan and build the SD card files")
    add_card_arguments(build)
    build.add_argument(
        "--preset",
        choices=[item.value for item in Stage3Preset],
        default=Stage3Preset.STAGE_3_1.value,
        help="3.1: 6.2K 3:2 up to 25p (default); 3.2 adds 29.97p in 10 bit; 3.3 adds 4K 3:2; "
        "3.4 adds the gyro logger",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint returning 0 for a verified build and 1 for any failure."""
    args = _build_parser().parse_args(argv)
    preset = Stage3Preset(args.preset)
    return run_card_build(lambda: build_stage3_card(card_inputs(args), args.out_dir, preset))


if __name__ == "__main__":
    raise SystemExit(main())
