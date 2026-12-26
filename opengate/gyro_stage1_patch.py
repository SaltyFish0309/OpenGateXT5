"""Gyro Stage 1 v2: a 400 Hz gyro log for Gyroflow next to each clip, on top of Stage 3.3.

Each recorded DSCFxxxx.MOV gets a DSCFxxxx.GCSV with raw gyro values. Only the first 28.16 s of a
clip are logged. Two calls of the movie recorder lead to one blob, which holds three routines.
Section 10 of analysis/s4_s1_gyro_logger_spec.md describes version 1 of them.

The clip-start routine clears the counters, creates a timer and calls the stock function. If that
fails, it deletes the timer again.
The timer routine stores one sample every 2.5 ms while a clip is recorded.
The clip-end routine deletes the timer, calls the stock function and writes the file only if that
succeeded. It writes no file if the buffer is full and no stop was requested: the recorder then
only splits the clip at 4 GB, and writing the log could disturb the recording that goes on.

The blob differs from the report in three ways:
The two words of the split rule at 0x00C9988C test the stop flag that stock code sets at
0x02DAE738, because the stop frame that the report tests never has the value it expects (Read).
The timer ends with every clip instead of running until power-off. Two words lead to the stop code
at 0x00C99CC0 (Emulated). This is a clean-up and not a proven cure for the freeze after USB
plug-in that was seen once on the camera.
The header has the orientation code yxZ (Hardware-measured) and readout times for the 5,152 sensor
lines of the picture instead of all 5,308. The time of row 0x5E is Read and lies within 1% of the
Hardware-measured 31.0 to 31.2 ms; those of rows 0x5C and 0x63 are Inferred.

Both hooks return the result of the stock function, so an error of the log never becomes an error
of the clip. Nothing is written to internal flash.

The blob must end at or below 0x00CA0000. Above that lie the buffers, which the card loader fills
with zeros because the image holds only zeros there.

All words of Stage 3.3 stay as they are, and its presets do not include the logger. Version 1
recorded two clips on the camera, and version 2 has not run there yet. A passing composition
describes the bytes of the image only, not how the camera behaves.

The build command packages the card:
python -m opengate.gyro_stage1_patch build --out-dir DIR
"""

from __future__ import annotations

import argparse
import functools
import struct
from dataclasses import replace
from pathlib import Path
from types import MappingProxyType

from opengate.phase2_patch import (
    NOP,
    BlobEdit,
    CardBuildInputs,
    CardBuildResult,
    RamPatchPlan,
)
from opengate.phase3_patch import add_card_arguments, card_inputs, run_card_build
from opengate.stage2_lifecycle_patch import (
    GYRO_STAGE1_PARTITIONS,
    AddOn,
    StageProfile,
    build_stage_card,
    compose_stage_plan,
    edit_table,
    reserve_partitions,
    verified_blob,
)
from opengate.stage3_patch import ALL_SUBSYSTEMS, Stage3Preset, stage3_profile

STAGE_NAME = "Stage 3.3 + Gyro Stage 1"
MANIFEST_NAME = "gyro_s1_build_manifest.json"
ALL_FEATURES = ALL_SUBSYSTEMS | {AddOn.GYRO_LOGGER}

GYRO_HOOKS = (
    (0x02DB4020, 0x94001167, 0x977B9578, "clip start enters the gyro logger"),
    (0x02DB48F8, 0x940011CC, 0x977B93C1, "clip end enters the gyro logger"),
)
GYRO_LOGGER_BASE = 0x00C99600
GYRO_LOGGER_SHA256 = "ff5bf2cec288ae2a0cf56121425c0762c0c26aaf360b27002dced3fec1fcf4a6"
GYRO_LOGGER_CODE = bytes.fromhex(
    "fd7bbea9fd030091f30b00f9f30300aa4919a0d23f0500b9bf3b03d5e1288b52412aa672210100b93f0900b9"
    "e245bfd202008af2416c41b9211100b921404051210d00b93ffd05293ffd0629215940b921040011215900b9"
    "59000094201540b9600100354000805221008052620200102361009115da1f944919a0d2201d00b960000035"
    "21008052211500b9bf3b03d521008052210500b9e00313aac87b849460000034910100143f0500b9f30b40f9"
    "fd7bc2a8c0035fd64919a0d22a0540b9ea060034bf3903d52b0940b90c8085527f010c6ba2060054ed45bfd2"
    "0d008af26e008052a16d41b9a2d143b9a3d543b9a4d943b9a5317679a6357679a7397679a8d143b9afd543b9"
    "b0d943b9b16d41b95f00086b60004f7a8000507a2000517a00010054282d40b908050011282d00b9ce050071"
    "81fdff54080680521c000014280d40b92800084b1f110071a30200544a19a0d20a0088f24a512b8b42204051"
    "6320405184204051410100b942090079430d0079441100794515007946190079471d0079210d00b96b050011"
    "bf3a03d52b0900b97f01027129010054c0035fd6880680520200001408078052216968b821040011216928b8"
    "c0035fd60397a0d2035f95f2610040b9020080123f800471a2000054a36da0d203bc99f2634c218b620040b9"
    "210904296344bfd2035993f261004039212900b9c0035fd6fd7bbea9fd030091f35301a9f30300aa4919a0d2"
    "3f0500b9bf3b03d52a010094f403002a60000035e00313aa05000094e003142af35341a9fd7bc2a8c0035fd6"
    "fd7bbba9fd030091f35301a9f55b02a9f76303a9f92300f95319a0d27f4e00b9e145bfd201008af2216c41b9"
    "615200b9760a40b939008052b60e003401808552df02016bc30000545900805201687ef921284ab93f000071"
    "a00d0054016c7ef921484091225045b9218015915f0400714100005421c000917900805260820191030080d2"
    "040080d2140080d27fac00f1e20b0054226863380268233863040091c20000345f7001717400949a5fb80071"
    "6400849af6ffff179f0014eb890a0054740a00b43400148b0400048be268885262caaa72820000b99f100039"
    "99008052010080d24219a0d2020082f26ca311946000003560820191b7a411946082019121008052020080d2"
    "6302019115a41194604a00b9c00700355519a0d2150082f2e00315aac113001055000094e10314aa53000094"
    "e1160030510000946b000094211700504e000094612a40b957000094011900504a000094f40300aa5719a0d2"
    "170088f2781240b9e10240b92100184be00314aa4d000094e10ac07945000094e10ec07943000094e112c079"
    "410000944101805201140038f40300aaf7420091810215cb3f0440f1430100540100825222000094c0010035"
    "a1064091220c40a9a20e00a9220c41a9a20e01a9940640d1d6060071a1fcff54810215eb6000005416000094"
    "4000003519008052604240b9010080d22fa41194a0000034604a00b9c10080523f0300713900991a793e00b9"
    "e145bfd201008af2216c41b9615600b9f92340f9f76343a9f55b42a9f35341a9fd7bc5a8c0035fd6fd7bbea9"
    "fd030091e11300b9b90080527f4600b9e00315aa624240b9030080d264120191e9a31194604a00b9e11340b9"
    "624e40b94200010b624e00b9fd7bc2a8c0035fd6221440386200003402140038fdffff17c0035fd682058052"
    "021400388100f836a205805202140038e103014bff4300d1e2030091440180522308c41a6584041ba5c00011"
    "45140038e103032a61ffff35e303009145fc5f38051400385f0003eba1ffff54ff430091c0035fd6622640b9"
    "830400106404c128840000349f00026ba1ffff540b0000145f90017122010054a36da0d203f793f26314028b"
    "641c40b985040051e6699852bf00066b8130811a615e00b9e7031eaa44018052211400112108c41a840c8052"
    "2608c41ac884041be103062ad6ffff97c405805204140038440180520609c41ac8a0041bc6c0001108c10011"
    "0614003808140038e0005fd6"
)
GYRO_LOGGER_STOP_CODE = bytes.fromhex(
    "fd7bbea9fd030091f30b00f9f30300aa10000094e00313aad47c8494f30b40f9fd7bc2a8c0035fd6fd7bbea9"
    "fd030091e01300b94919a0d23f0500b9bf3b03d504000094e01340b9fd7bc2a868feff174919a0d2211540b9"
    "a10000343f1500b9201940b93f1900b9f1d81f14c0035fd6"
)
OTHER_ROWS = 0
READOUT_US_BY_TIMING_ROW = (
    (0x5E, 30912),
    (0x5C, 36493),
    (0x63, 36493),
    (OTHER_ROWS, 29500),
)
GCSV_HEADER_PARTS = (
    "GYROFLOW IMU LOG\n"
    "version,1.3\n"
    "id,fujifilm_x-t5_opengate\n"
    "orientation,yxZ\n"
    "fwversion,4.32\n"
    "vendor,fujifilm\n"
    "videofilename,",
    "\nframe_readout_time,",
    "\nframe_readout_direction,0\n"
    "tscale,0.0000625\n"
    "gscale,0.0000763582\n"
    "is_submode,",
    "\nt,gx,gy,gz\n",
)


def gyro_logger_bytes() -> bytes:
    """Return the logger: code, readout table, header text, padding with a NOP, and stop code.

    The code writes the clip name, the readout time and the stabilization mode between the four
    parts of the header. The last readout row is used for timing rows that the camera's own table
    does not describe. The stop code begins at 0x00C99CC0, where version 1 ended.
    """
    readout = b"".join(struct.pack("<2I", *row) for row in READOUT_US_BY_TIMING_ROW)
    header = b"".join(part.encode("ascii") + b"\x00" for part in GCSV_HEADER_PARTS)
    data = GYRO_LOGGER_CODE + readout + header
    return data + bytes(-len(data) % 4) + struct.pack("<I", NOP) + GYRO_LOGGER_STOP_CODE


def gyro_logger_blob() -> BlobEdit:
    """Return the logger, or raise ValueError when its bytes are not the audited ones."""
    return verified_blob(
        GYRO_LOGGER_BASE, gyro_logger_bytes(), GYRO_LOGGER_SHA256, "400 Hz gyro logger"
    )


def build_gyro_logger_plan() -> RamPatchPlan:
    """Return the two hooks and the logger: two words and one blob that belong together."""
    return edit_table("Gyro Stage 1 logger", code=GYRO_HOOKS, blobs=(gyro_logger_blob(),))


@functools.cache
def gyro_stage1_profile() -> StageProfile:
    """Return Stage 3.3 with the logger as a fifth table and with its two partitions.

    It raises ValueError when stock Segment 1, which Stage 3.3 needs for its icons, is missing.
    """
    base = stage3_profile(Stage3Preset.STAGE_3_3)
    plans = {**base.lifecycle_plans, AddOn.GYRO_LOGGER: build_gyro_logger_plan()}
    return replace(
        base,
        name=STAGE_NAME,
        manifest_name=MANIFEST_NAME,
        lifecycle_plans=MappingProxyType(plans),
        partitions=reserve_partitions(base.partitions, GYRO_STAGE1_PARTITIONS),
    )


def compose_gyro_stage1_plan(stock_ram: bytes) -> RamPatchPlan:
    """Return the verified plan of Stage 3.3 and the logger, or raise with every problem found."""
    return compose_stage_plan(gyro_stage1_profile(), ALL_FEATURES, stock_ram)


def build_gyro_stage1_card(inputs: CardBuildInputs, out_dir: Path) -> CardBuildResult:
    """Build the card, or raise without leaving an unverified one."""
    return build_stage_card(gyro_stage1_profile(), inputs, out_dir, ALL_FEATURES)


def _build_parser() -> argparse.ArgumentParser:
    """Create the command-line parser."""
    parser = argparse.ArgumentParser(
        prog="python -m opengate.gyro_stage1_patch",
        description="Compile the X-T5 Stage 3.3 RAM patches with the gyro logger.",
    )
    commands = parser.add_subparsers(dest="command", required=True)
    build = commands.add_parser("build", help="verify the plan and build the SD card files")
    add_card_arguments(build)
    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint returning 0 for a verified build and 1 for any failure."""
    args = _build_parser().parse_args(argv)
    return run_card_build(lambda: build_gyro_stage1_card(card_inputs(args), args.out_dir))


if __name__ == "__main__":
    raise SystemExit(main())
