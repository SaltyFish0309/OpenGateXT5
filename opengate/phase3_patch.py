"""Phase 3 RAM patches for X-T5 firmware 4.32: full-area 3:2 readout at 23.976p.

The plans extend the Phase 2 smoke test so that 6.2K 23.98p reads the whole 7784x5250 sensor
area in 12 bit and scales it to 6240x4160. Four parts depend on each other and are only useful
together: a spare timing row, the RAW DMA width and pool origin, the recorder ISP and Phase 2.

Every word comes from analysis/p3_sensor_timing.md, analysis/p3_raw_dma_pitch.md and
analysis/p3_isp_resz_fullarea.md. Those results are static or emulated, so a passing build
proves the bytes of the image, not that the sensor or the capture DMA accepts them.

By default the edits cover modes 0xD2 and 0xD6, because the image alone does not tell which one
records 6.2K. On the camera 6.2K 23.98p uses 0xD2 and 4K HQ 23.98p uses 0xD6. With --isolate-d6
only 0xD2 changes and 4K HQ keeps its stock mode, window, sensor kind and RAW pool origin.
Use the card for 6.2K H.265 at 23.98p only.

The first card recorded at half the frame rate. By default the plan therefore also keeps the
sensor awake between frames, which is fix 1 of analysis/p3_10s_diagnosis_sensor.md. That this
restores the full rate is not proven. With --keep-sleep the words are those of the first card.

The build command packages the card:
python -m opengate.phase3_patch build --out-dir DIR [--sync-group-4] [--keep-sleep] [--isolate-d6]
"""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
import sys
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from capstone import CS_ARCH_ARM64, CS_MODE_ARM, Cs

from opengate.firmware_image import FirmwareImage
from opengate.memory_verifier import EmulationError
from opengate.phase2_patch import (
    CARD_DIR_NAME,
    DEFAULT_SD_CARD_TOOL,
    DEFAULT_STOCK_FFBOOT,
    DEFAULT_UPDATE_FILE,
    LIVE_PROBE_WORDS,
    PATCH_DIR_NAME,
    BlobEdit,
    CardBuildError,
    CardBuildInputs,
    CardBuildResult,
    RamPatchPlan,
    WordEdit,
    _build_manifest,
    _data_word,
    _dram_summary,
    _remove_card,
    _require_identical_ram_file,
    _require_no_errors,
    _require_separate_inputs,
    _run_sd_card_tool,
    apply_plan_to_ram_image,
    build_phase2_smoke_test_plan,
    encode_aarch64_b,
    export_fujimod_ram_patches,
    merge_plans,
    verify_patched_dram_tables,
)

TIMING_ROWS = (("primary", 0x036DAC18), ("second", 0x036DB898))
TIMING_FIELDS = (
    (5888, "total lines"),
    (5888, "base lines"),
    (510, "first line clock"),
    (512, "second line clock"),
    (5828, "lines at the first clock"),
    (23976, "frames per 1000 s"),
    (580, "blanking"),
)
READOUT_FIELD = (37599, "readout in us")
SLEEPLESS_READOUT_FIELD = (41000, "readout in us, raised to keep the sensor awake")
ROW_RECORD_FIELDS = (
    (0x036DCCD4, 0x00003A44, 0x00000710, "register block of row 28"),
    (0x036DCCE4, 0x00000000, 0x003C004C, "field +0x10 of rows 28 and 63"),
    (0x036DCCE8, 0x00000000, 0x00001E60, "field +0x14 of rows 28 and 63"),
    (0x036DCCEC, 0x00000000, 0x00000024, "field +0x18 of rows 28 and 63"),
    (0x036DCCF0, 0x00000000, 0x0001487C, "table-select parameter of row 63"),
    (0x036DCCFC, 0x00000000, 0x00000001, "field +0x28 of rows 28 and 63"),
    (0x036DCD00, 0x00000000, 0x00000001, "field +0x2C of rows 28 and 63"),
    (0x036DCD04, 0x00000000, 0x00000009, "movie kind of row 63"),
    (0x036D9CBC, 0x00000000, 0x0000170B, "rounding parameter of row 63"),
    (0x036D9E4C, 0x00000000, 0x00014BC4, "shutter offset parameter of row 63"),
)
MODE_FIELDS = (
    (0x036DD470, 0x3F, 0x63, "mode 0xD2 uses timing row 99"),
    (0x036DD490, 0x3F, 0x63, "mode 0xD6 uses timing row 99"),
    (0x03790294, 0x14, 0x08, "mode 0xD2 uses the full-area window"),
    (0x037902F4, 0x14, 0x08, "mode 0xD6 uses the full-area window"),
)
SYNC_GROUP_FIELDS = (
    (0x037902A4, 0x3, 0x4, "mode 0xD2 uses sync group 4"),
    (0x03790304, 0x2, 0x4, "mode 0xD6 uses sync group 4"),
)
MODE_D6_ADDRESSES = frozenset({0x036DD490, 0x037902F4, 0x032F7FD0, 0x03790304})

DMA_WIDTH_CODE = (
    (0x02FFF9DC, 0x52831800, 0x295303E1, "load window lines and width"),
    (0x02FFF9E0, 0xB9008FE0, 0x11016000, "add the container margin"),
    (0x02FFF9E4, 0xB9409BE0, 0x121A6400, "round down to 64 px"),
    (0x02FFF9E8, 0xB9008BE0, 0x291103E1, "store lines and DMA width"),
)
POOL_MODE_CALL_SITE = 0x02DA76F8
POOL_MODE_STOCK_WORD = 0x528019E1
POOL_MODE_STUB = 0x00C900D8
POOL_MODE_STUB_CODE = (
    (0x51000661, "sub w1, w19, #1"),
    (0x35000061, "cbnz w1, #0xc900e8"),
    (0x52801A41, "mov w1, #0xd2"),
    (0xD65F03C0, "ret"),
    (0x528019E1, "mov w1, #0xcf"),
    (0xD65F03C0, "ret"),
)
ISOLATED_POOL_MODE_STUB_CODE = (
    (0x51000661, "sub w1, w19, #1"),
    (0x350000A1, "cbnz w1, #0xc900f0"),
    (0x510026C1, "sub w1, w22, #9"),
    (0x34000061, "cbz w1, #0xc900f0"),
    (0x52801A41, "mov w1, #0xd2"),
    (0xD65F03C0, "ret"),
    (0x528019E1, "mov w1, #0xcf"),
    (0xD65F03C0, "ret"),
)

STRIP_FLAG_CODE = (
    (0x02D0FB10, 0x721E7A9F, 0x71000A9F, "compare the sensor kind with 0x20"),
    (0x02D0FB14, 0x1A9F07E1, 0x1A9FD7E1, "strips only for kinds above 0x20"),
)
SENSOR_KIND_FIELDS = (
    (0x032F7FCC, 0x22222222, 0x22220E22, "mode 0xD2 has sensor kind 0x0E"),
    (0x032F7FD0, 0x26262222, 0x26260E22, "mode 0xD6 has sensor kind 0x0E"),
)

MANIFEST_NAME = "phase3_build_manifest.json"
PHASE3_PROBE_WORDS = (
    ("row99_t1_lines", 0x036DAC18),
    ("row99_t2_lines", 0x036DB898),
    ("row99_reg_block", 0x036DCCD4),
    ("mode_d2_row99", 0x036DD470),
    ("mode_d6_row99", 0x036DD490),
    ("mode_d2_geom8", 0x03790294),
    ("mode_d6_geom8", 0x037902F4),
    ("dma_width_ldp", 0x02FFF9DC),
    ("pool_mode_hook_bl", POOL_MODE_CALL_SITE),
    ("pool_mode_stub_first", POOL_MODE_STUB),
    ("rifp_strip_cmp", 0x02D0FB10),
    ("rifp_strip_cset", 0x02D0FB14),
    ("mode_d2_kind0e", 0x032F7FCC),
    ("mode_d6_kind0e", 0x032F7FD0),
    ("row99_t1_readout_us", 0x036DAC34),
    ("row99_t2_readout_us", 0x036DB8B4),
)
SYNC_GROUP_PROBE_WORDS = (("mode_d2_sync4", 0x037902A4), ("mode_d6_sync4", 0x03790304))


def _mode_fields(
    fields: tuple[tuple[int, int, int, str], ...], include_mode_d6: bool
) -> tuple[tuple[int, int, int, str], ...]:
    """Return the rows in order, without those of mode 0xD6 unless they are wanted."""
    return tuple(row for row in fields if include_mode_d6 or row[0] not in MODE_D6_ADDRESSES)


def _data_edits(fields: tuple[tuple[int, int, int, str], ...]) -> tuple[WordEdit, ...]:
    """Turn rows of address, old value, new value and text into data word edits."""
    return tuple(_data_word(*field) for field in fields)


def _code_edits(fields: tuple[tuple[int, int, int, str], ...]) -> tuple[WordEdit, ...]:
    """Turn rows of address, old word, new word and text into code word edits."""
    return tuple(WordEdit(*field) for field in fields)


def build_row99_sensor_timing_plan(
    disable_sleep: bool = True, include_mode_d6: bool = True
) -> RamPatchPlan:
    """Return the words that give the recording modes a full-area readout at 23.976p.

    These are 30 words for modes 0xD2 and 0xD6, or 28 without mode 0xD6.

    Row 28 has the wanted readout, but nine still modes share it. Spare row 99 therefore becomes
    a movie copy of it: 5828 lines of 510 clocks and 60 of 512, which is 3,003,000 clocks at
    72 MHz. Both copies of the timing table are filled because a camera parameter selects one.

    The firmware puts the sensor and its data link to sleep between the end of the readout and
    1.5 or 3.5 ms before the next frame. Only this sleep code reads the readout field. With
    disable_sleep the field ends later than the wake-up, so the firmware skips the sleep.
    """
    fields = (*TIMING_FIELDS, SLEEPLESS_READOUT_FIELD if disable_sleep else READOUT_FIELD)
    timing = tuple(
        _data_word(base + 4 * index, 0, value, f"row 99 {table} timing: {text}")
        for table, base in TIMING_ROWS
        for index, (value, text) in enumerate(fields)
    )
    modes = _data_edits(_mode_fields(MODE_FIELDS, include_mode_d6))
    words = (*timing, *_data_edits(ROW_RECORD_FIELDS), *modes)
    return RamPatchPlan("Phase 3 row 99 sensor timing", words, ())


def _pool_mode_stub_code(include_mode_d6: bool) -> tuple[tuple[int, str], ...]:
    """Return the audited words and listing of the pool origin stub."""
    return POOL_MODE_STUB_CODE if include_mode_d6 else ISOLATED_POOL_MODE_STUB_CODE


def build_raw_dma_pitch_plan(include_mode_d6: bool = True) -> RamPatchPlan:
    """Return the DMA width and pool origin edits: five code words and a stub of 24 or 32 bytes.

    The DMA width becomes (window width + 0x58) & ~0x3F, which keeps 6336 px for the stock window
    and gives 7872 px, or 11,808 bytes per line, for the full area. The stub selects the crop
    origin of the RAW pool: mode 0xD2 at frame-rate index 1 (23.98p), stock 0xCF otherwise. It
    leaves the flags alone, which the csel after the call still needs.

    The frame rate alone also matches 4K HQ, which is size class 9 in W22. Without mode 0xD6 the
    stub therefore tests the size class too, so that 4K HQ keeps the origin of its stock window.
    """
    code = _pool_mode_stub_code(include_mode_d6)
    stub = struct.pack(f"<{len(code)}I", *(word for word, _ in code))
    blob = BlobEdit(
        address=POOL_MODE_STUB,
        data=stub,
        replaces_sha256=hashlib.sha256(bytes(len(stub))).hexdigest(),
        description="RAW pool origin follows the frame rate",
    )
    call = WordEdit(
        address=POOL_MODE_CALL_SITE,
        old=POOL_MODE_STOCK_WORD,
        new=encode_aarch64_b(POOL_MODE_CALL_SITE, POOL_MODE_STUB, link=True),
        description="RAW pool setup calls the origin stub",
    )
    return RamPatchPlan("Phase 3 RAW DMA pitch", (*_code_edits(DMA_WIDTH_CODE), call), (blob,))


def build_fullarea_isp_plan(include_mode_d6: bool = True) -> RamPatchPlan:
    """Return the words that let the recorder ISP scale 7728x5152 to 6240x4160.

    These are four words, or three without mode 0xD6.
    The strip flag stays as in stock for every sensor kind that stock movie modes use.
    """
    kinds = _data_edits(_mode_fields(SENSOR_KIND_FIELDS, include_mode_d6))
    return RamPatchPlan("Phase 3 full-area ISP", (*_code_edits(STRIP_FLAG_CODE), *kinds), ())


def build_sync_group4_fallback_plan(include_mode_d6: bool = True) -> RamPatchPlan:
    """Return one word per recording mode that selects the frame-sync group of standby.

    This is the fallback for a recording that hangs or a live view that tears.
    """
    words = _data_edits(_mode_fields(SYNC_GROUP_FIELDS, include_mode_d6))
    return RamPatchPlan("Phase 3 sync group 4 fallback", words, ())


def build_phase3_opengate_plan(
    sync_group_4: bool = False, disable_sleep: bool = True, include_mode_d6: bool = True
) -> RamPatchPlan:
    """Return Phase 2 and Phase 3 as one plan whose name tells the variants apart.

    The sensor stays awake between frames unless disable_sleep is false. The sync group 4
    fallback is only added on request. Without include_mode_d6 the plan leaves the 4K HQ mode
    0xD6 as in stock.
    """
    plans = [
        build_phase2_smoke_test_plan(),
        build_row99_sensor_timing_plan(disable_sleep, include_mode_d6),
        build_raw_dma_pitch_plan(include_mode_d6),
        build_fullarea_isp_plan(include_mode_d6),
    ]
    name = "Phase 3 open gate"
    if disable_sleep:
        name += ", sensor sleep off"
    if sync_group_4:
        name += ", sync group 4"
        plans.append(build_sync_group4_fallback_plan(include_mode_d6))
    if not include_mode_d6:
        name += ", mode 0xD6 isolated"
    return merge_plans(name, *plans)


def pool_mode_stub_errors(plan: RamPatchPlan, include_mode_d6: bool = True) -> tuple[str, ...]:
    """Compare the disassembly of the pool origin stub in a plan with the audited listing."""
    data = b"".join(blob.data for blob in plan.blobs if blob.address == POOL_MODE_STUB)
    decoder = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    actual = [
        f"{item.mnemonic} {item.op_str}".rstrip() for item in decoder.disasm(data, POOL_MODE_STUB)
    ]
    expected = [text for _, text in _pool_mode_stub_code(include_mode_d6)]
    if actual == expected and len(data) == 4 * len(expected):
        return ()
    return (f"stub {POOL_MODE_STUB:#x} decodes as {actual}, expected {expected}",)


def read_probe_words(
    ram_image: bytes, probes: tuple[tuple[str, int], ...]
) -> tuple[tuple[str, int, int], ...]:
    """Return name, address and value of each probe word in a RAM image."""
    return tuple(
        (name, address, struct.unpack_from("<I", ram_image, address)[0])
        for name, address in probes
    )


def _phase3_probes(sync_group_4: bool) -> tuple[tuple[str, int], ...]:
    """Return the words to read on the camera; mode 0xD6 is included to show its isolation."""
    fallback = SYNC_GROUP_PROBE_WORDS if sync_group_4 else ()
    return (*LIVE_PROBE_WORDS, *PHASE3_PROBE_WORDS, *fallback)


def expected_phase3_live_words(
    patched_ram_image: bytes, sync_group_4: bool = False
) -> tuple[tuple[str, int, int], ...]:
    """Return name, address and value of each Phase 2 and Phase 3 word to read on the camera.

    The two readout words tell whether sensor sleep is off, and the words of mode 0xD6 whether
    it is isolated. The fallback adds its own two words.
    """
    return read_probe_words(patched_ram_image, _phase3_probes(sync_group_4))


@dataclass(frozen=True)
class CardRecipe:
    """A plan to package and what its manifest records besides the plan.

    The DRAM proof covers 6240x4160 recording. Only a card that cannot record it may skip that.
    """

    plan: RamPatchPlan
    manifest_name: str
    settings: dict[str, Any]
    probes: tuple[tuple[str, int], ...]
    needs_dram_proof: bool = True


def _prove_dram(plan_name: str, patched: bytes) -> dict[str, Any]:
    """Summarize the DRAM proof of a patched image, or raise with every violation."""
    report = verify_patched_dram_tables(patched, FirmwareImage())
    _require_no_errors(
        plan_name, (f"{item.code.value}: {item.detail}" for item in report.violations)
    )
    return _dram_summary(report)


def build_verified_card(
    inputs: CardBuildInputs, out_dir: Path, recipe: CardRecipe
) -> CardBuildResult:
    """Build a card and its manifest, or raise without leaving an unverified one.

    Nothing is written before the plan and the patched movie buffers have been verified. The
    manifest of an earlier build is removed first, so a manifest always describes a finished
    build. The verified image and the card's ffboot.bin must be identical.
    """
    card_dir = out_dir / CARD_DIR_NAME
    manifest_path = out_dir / recipe.manifest_name
    _require_separate_inputs(inputs, card_dir)
    stock_ram = inputs.stock_ffboot.read_bytes()
    patched = apply_plan_to_ram_image(recipe.plan, stock_ram)
    dram = _prove_dram(recipe.plan.name, patched) if recipe.needs_dram_proof else None
    manifest_path.unlink(missing_ok=True)
    _remove_card(card_dir)
    patch_file = export_fujimod_ram_patches(recipe.plan, out_dir / PATCH_DIR_NAME, stock_ram)
    try:
        _run_sd_card_tool(inputs, patch_file, card_dir)
        _require_identical_ram_file(card_dir, patched)
        manifest = _build_manifest(inputs, recipe.plan, patch_file, card_dir)
    except (CardBuildError, OSError):
        _remove_card(card_dir)
        raise
    manifest.update(recipe.settings)
    manifest["dram_verification"] = dram
    manifest["expected_live_words"] = [
        {"name": name, "address": f"{address:#010x}", "value": f"{value:#010x}"}
        for name, address, value in read_probe_words(patched, recipe.probes)
    ]
    manifest_path.write_bytes((json.dumps(manifest, indent=2) + "\n").encode("ascii"))
    return CardBuildResult(card_dir, manifest_path, manifest)


def build_phase3_card(
    inputs: CardBuildInputs,
    out_dir: Path,
    sync_group_4: bool = False,
    disable_sleep: bool = True,
    include_mode_d6: bool = True,
) -> CardBuildResult:
    """Build the full-area card after checking the stub of the chosen variant."""
    plan = build_phase3_opengate_plan(sync_group_4, disable_sleep, include_mode_d6)
    _require_no_errors(plan.name, pool_mode_stub_errors(plan, include_mode_d6))
    settings = {
        "sync_group_4": sync_group_4,
        "disable_sleep": disable_sleep,
        "include_mode_d6": include_mode_d6,
    }
    recipe = CardRecipe(plan, MANIFEST_NAME, settings, _phase3_probes(sync_group_4))
    return build_verified_card(inputs, out_dir, recipe)


def add_card_arguments(parser: argparse.ArgumentParser) -> None:
    """Add the output directory and the input files that every card build takes."""
    parser.add_argument("--out-dir", type=Path, required=True)
    parser.add_argument("--stock-ffboot", type=Path, default=DEFAULT_STOCK_FFBOOT)
    parser.add_argument("--fw-dat", type=Path, default=DEFAULT_UPDATE_FILE)
    parser.add_argument("--sd-card-exe", type=Path, default=DEFAULT_SD_CARD_TOOL)


def card_inputs(args: argparse.Namespace) -> CardBuildInputs:
    """Return the input files named by the arguments of add_card_arguments."""
    return CardBuildInputs(args.stock_ffboot, args.fw_dat, args.sd_card_exe)


def run_card_build(build: Callable[[], CardBuildResult]) -> int:
    """Run a card build, print its result and return the exit code of the command."""
    try:
        result = build()
    except (CardBuildError, EmulationError, OSError, ValueError) as error:
        print(f"BUILD FAILED: {error}", file=sys.stderr)
        return 1
    manifest = result.manifest
    dram = manifest["dram_verification"]
    print(f"Plan: {manifest['plan']}")
    print(f"Edits: {manifest['word_edits']} words, {manifest['blob_edits']} blobs verified.")
    if dram is None:
        print("DRAM: not checked, because this card cannot record 6240x4160.")
    else:
        print(f"DRAM: {dram['check_count']} checks, {dram['violation_count']} violations.")
    print(f"Live probe words: {len(manifest['expected_live_words'])}")
    for name, digest in manifest["card_sha256"].items():
        print(f"{name}: {digest}")
    print(f"Card files: {result.card_dir}")
    print(f"Manifest: {result.manifest_path}")
    return 0


def _build_parser() -> argparse.ArgumentParser:
    """Create the command-line parser."""
    parser = argparse.ArgumentParser(
        prog="python -m opengate.phase3_patch", description="Compile the X-T5 Phase 3 RAM patches."
    )
    commands = parser.add_subparsers(dest="command", required=True)
    build = commands.add_parser("build", help="verify the plan and build the SD card files")
    add_card_arguments(build)
    build.add_argument(
        "--sync-group-4", action="store_true", help="add the frame-sync fallback of standby"
    )
    build.add_argument(
        "--keep-sleep", action="store_true", help="let the sensor sleep between frames as in stock"
    )
    build.add_argument(
        "--isolate-d6", action="store_true", help="leave mode 0xD6, 4K HQ at 23.98p, as in stock"
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint returning 0 for a verified build and 1 for any failure."""
    args = _build_parser().parse_args(argv)
    return run_card_build(
        lambda: build_phase3_card(
            card_inputs(args),
            args.out_dir,
            args.sync_group_4,
            disable_sleep=not args.keep_sleep,
            include_mode_d6=not args.isolate_d6,
        )
    )


if __name__ == "__main__":
    raise SystemExit(main())
