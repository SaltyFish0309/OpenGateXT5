"""Gyro Stage 2: a 400 Hz gyro log for Gyroflow next to each open-gate clip, up to 131 minutes.

Each DSCFxxxx.MOV in 6.2K 3:2 or 4K 3:2 with stabilization off gets a DSCFxxxx.GCSV with raw gyro
values. This logger replaces the one of Stage 1 and uses the same two calls of the movie recorder
and the same partitions. analysis/s4_s2_long_buffer_spec.md describes the log and the writer,
analysis/s4_s2_lifecycle_and_is_guard.md the rules about stabilization, rows and old files.

Samples go to 48 MiB of DRAM that stock uses only outside movie mode, GYRO_SAMPLE_LEASE. The
logger checks that the movie pool is active at clip start, on every sample and before every write,
and it holds the DRAM channel from clip start until the last file is closed.

The clip-start routine resets the state and starts the timer, but only for the first file of a
clip. With stabilization on it starts neither the hold nor the timer.
The timer routine stores one sample every 2.5 ms and notes if stabilization is ever on.
The clip-end routine stores the paths and the time origin of each file. A split at 4 GB makes no
card call. After the last file it writes one log per file, with one second of overlap.

At the end of a clip, every old .GCSV with the name of one of its files is deleted first, also when
no new one follows. A recording to both cards gets a log on each card.

The result code in the state at 0x00CA003C is 0 if all logs were written. Otherwise it is 1 without
samples, 3 for an unusable path, 4 to 6 for a failed open, write or close, 7 or 8 if the movie pool
was not active at clip start or was lost before the end, 9 if the channel could not be held, 10 if
stabilization was on and 11 for a timing row that is not open gate.

Both hooks return the result of the stock function, so an error of the log never becomes an error
of the clip. Nothing is written to internal flash.

This logger has run in an emulator only, not on a camera. A passing composition describes the bytes
of the image and the memory map, not how the camera behaves.

The build command packages the same card as preset 3.4 of opengate.stage3_patch:
python -m opengate.gyro_stage2_patch build --out-dir DIR
"""

from __future__ import annotations

import argparse
import struct
from dataclasses import replace
from types import MappingProxyType

from opengate.memory_verifier import GYRO_SAMPLE_LEASE
from opengate.phase2_patch import BlobEdit, RamPatchPlan
from opengate.phase3_patch import add_card_arguments, card_inputs, run_card_build
from opengate.stage2_lifecycle_patch import (
    GYRO_STAGE2_PARTITIONS,
    AddOn,
    StageProfile,
    edit_table,
    reserve_partitions,
    verified_blob,
)

STAGE_NAME = "Stage 3.4"
MANIFEST_NAME = "stage3_4_build_manifest.json"

GYRO_HOOKS = (
    (0x02DB4020, 0x94001167, 0x977B9578, "clip start enters the gyro logger"),
    (0x02DB48F8, 0x940011CC, 0x977B9418, "clip end enters the gyro logger"),
)
GYRO_LOGGER_BASE = 0x00C99600
GYRO_LOGGER_ALIGNMENT = 16
GYRO_LOGGER_SHA256 = "43d186826f369b279ad6ae418bcf8cf4160b42224fc06250ed3e3b658696a3bc"
GYRO_LOGGER_CODE = bytes.fromhex(
    "fd7bbea9fd030091f35301a9f30300aa4919a0d2616e7ef921484091212045b9340080526100003514008052"
    "24000094e00313aae27b84944919a0d2200300353f6500b974030034f40300aa600a7ab94002003428798494"
    "033c001261224091222842b9213442b94200014b610a7ab9444a84528424c11a9f00007204d0875205d28752"
    "a410841a427ca49b4208c39a4919a0d2226500b90000805205000014f403002a430000940e010094e003142a"
    "f35341a9fd7bc2a8c0035fd6fd7bbfa9fd0300913b0000944919a0d2e1288b52614aa672210100b93f0900b9"
    "e245bfd202008af2416c41b9211100b921100051210d00b93ffd05293ffd06293f7d0c293f7d0d293f7d0e29"
    "215940b921040011215900b981000094618a7ab9217d122942018052223d00b9610300351c000094e1008052"
    "213d00b9e102005480008052a100805205511c944919a0d221018052213d00b9000200353f3d00b921008052"
    "217d00b940008052210080526203001023610091d5d91f944919a0d2201d00b9a000003521008052211500b9"
    "bf3b03d5210500b9fd7bc1a8c0035fd66188a0d201cc83f2210040b93f080071c0035fd64919a0d23f0500b9"
    "bf3b03d5211540b9a10000343f1500b9201940b93f1900b947da1f14c0035fd64919a0d22a0540b9ca080034"
    "6188a0d201cc83f2210040b93f08007121080054bf3903d58147a0d2215064b9229140b92100022a219100b9"
    "2b0940b96c7d10539fc1007142070054ed45bfd20d008af26e008052a16d41b9a2d143b9a3d543b9a4d943b9"
    "a5317679a6357679a7397679a8d143b9afd543b9b0d943b9b16d41b95f00086b60004f7a8000507a2000517a"
    "00010054282d40b908050011282d00b9ce05007181fdff540806805221000014280d40b92800084b1f110071"
    "430300541ff1007189000054286940b908050011286900b90a00b7d24a512b8b422040516320405184204051"
    "e803012a483c60b3683c50b38f3c4092af3c70b3cf3c60b3ef3c50b3483d00a9210d00b96b050011bf3a03d5"
    "2b0900b97f01027129010054c0035fd6880680520200001408078052216968b821040011216928b8c0035fd6"
    "0397a0d2035f95f2610040b9020080123f800471a2000054a36da0d203bc99f2634c218b620040b921090429"
    "6344bfd2035993f261004039212900b9c0035fd6fd7bbda9fd030091f35301a9f51300f9f30300aa35008052"
    "610a7ab96100003474538494f503002a550000348bffff97e00313aaa77d8494f403002ac0000035e00313aa"
    "0c000094d50000345a000094030000145500003580ffff974b000094e003142af51340f9f35341a9fd7bc3a8"
    "c0035fd6fd7bbfa9fd0300914919a0d201887ab9229540b92100022a219500b92a6140b95f81007142040054"
    "2b0110916b1d0a8b216540b9610100b97f0900b97f0d00b97f4100397f0101390d6c7ef9ad494091ae5145b9"
    "0c008052df0d0071c419407a81000054a18115916041009115000094df0d0071c419417a81000054a1411691"
    "600101910f00009461414039620141392100022a410000356c0080526c0500b94a0500112a6100b904000014"
    "217540b921040011217500b9fd7bc1a8c0035fd6030080d2040080d2050080d27fac00f1c201005422686338"
    "0268233863040091c20000345f7001716500859a5fb800716400849af6ffff179f0005eb69000054450000b4"
    "c0035fd61f0000396c008052c0035fd64919a0d2210940b9217900b93f0900b9217d40b9a10000343f7d00b9"
    "800080526100805215501c14c0035fd6fd7bb9a9fd030091f35301a9f55b02a9f76303a9f96b04a9fb7305a9"
    "5319a0d27f4e00b9e145bfd201008af2216c41b9615200b9160080527a021091616240b9df02016b42010054"
    "d60600115443009155c30191570000945403019155e30191540000945a030291f5ffff17613e40b9a1080035"
    "620e52294200032a4101805202080035740a40b921008052b4070034622640b9032a0010610180526414c128"
    "040700349f00026ba1ffff54655e00b9f8feff9701018052410600541700b7d2fc52348b160080527a021091"
    "616240b9df02016b82050054d6060011580340b91b008012df02016ba20000545b8340b902d087527b03020b"
    "7b03184b611240b91803010b430340b90400b7d2ff0204ebe0000054e2025fb84200014b5f00036b63000054"
    "f74200d1f9ffff17ff021cebe2000054e20240b94200014b5f00036b62000054f7420091f9ffff17f73300f9"
    "4043009141c3019131000094f73340f94003019141e301912d000094410740b941000034613e00b95a030291"
    "d4ffff17613e00b9e145bfd201008af2216c41b9615600b9fb7345a9f96b44a9f76343a9f55b42a9f35341a9"
    "fd7bc7a8c0035fd68102403921030034fd7bbfa9fd030091e20314aa030080d2441440389fb800714300839a"
    "a4ffff35640040f984dc4092a40200f9e268885262caaa72620000b97f100039e00314aa010080d24219a0d2"
    "020084f272a2119460000035e00314aabda31194fd7bc1a8c0035fd60200403942000035c0035fd6fd7bbda9"
    "fd030091e05f01a9e11300f939008052ff021ceba20c005493feff9719018052410c00545519a0d2150090f2"
    "e00315aa0123001080000094e10b40f9e20301aa030080d2441440389f7001714100819a9fb800714300839a"
    "64ffff3524144038041400383f0003eba3ffff54e11340f971000094812400306f000094b2000094c1240050"
    "6c000094f40300aa99008052e00b40f921008052020080d263020191f1a21194604a00b900080035e9180010"
    "eaa390526a3daa728b0c8052ac824091e00314aa8d0580524e018052e62240a9c100184b3f001b6b82030054"
    "60000094c1bc609359000094c1fc709357000094013d0013550000940e140038f74200911f000ceb82000054"
    "ff021ceb03feff540e000014f40300aa4100a05227000094e0010035a1824091220c40a9a20e00a9220c41a9"
    "a20e01a9948240d1ff021ceb63fbff54e00314aa010015eb600000541a0000944000003519008052e10f40f9"
    "e10201cb21fc44d3410f00b9604240b9010080d210a31194a0000034604a00b9c10080523f0300713900991a"
    "b9000035617240b921040011617200b903000014e00b40f94da3119459000034590700b9fd7bc3a8c0035fd6"
    "fd7bbea9fd030091e11300b928feff972000805219018052e1020054b90080527f4600b9e00315aae11340b9"
    "624240b9030080d264120191c5a21194604a00b9e11340b9624640b93f00026b00049f1a420b40b94200010b"
    "420b00b9624e40b94200010b624e00b9626e40b942040011626e00b9fd7bc2a8c0035fd62214403862000034"
    "02140038fdffff17c0035fd60d1400388100f836a205805202140038e103014b220080d23f280071a3040054"
    "420080d23f90017143040054620080d2037d80523f00036bc3030054820080d203e284523f00036b43030054"
    "a20080d203d490522300a0723f00036ba3020054c20080d203488852e301a0723f00036b03020054e20080d2"
    "03d092520313a0723f00036b63010054020180d203209c52a3bea0723f00036bc3000054220180d203409952"
    "4373a7723f00036b4234829a0000028be20300aa3f90017103010054237caa9b63fc65d364840b1b24796478"
    "44ec1f78e103032af8ffff173f280071830000542479617844e01f78c0035fd621c0001141f01f38c0035fd6"
    "615e40b921140011440180522108c41a047d80522608c41a86000034c184041bc6c0001106140038840c8052"
    "2608c41ac884041bc6c0001106140038c405805204140038440180520609c41ac8a0041bc6c0001108c10011"
    "0614003808140038c0035fd6"
)
READOUT_US_BY_TIMING_ROW = ((0x5E, 30912), (0x5C, 36493), (0x63, 36493))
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
    "is_mode,0\n"
    "t,gx,gy,gz\n",
)


def gyro_logger_bytes() -> bytes:
    """Return the logger: code, readout table with an end row, digit pairs and header text.

    The table is also the list of timing rows that get a log. The number printer takes two digits
    at a time from the pairs 00 to 99.
    """
    readout = b"".join(struct.pack("<2I", *row) for row in (*READOUT_US_BY_TIMING_ROW, (0, 0)))
    digits = "".join(f"{number:02d}" for number in range(100)).encode("ascii")
    header = b"".join(part.encode("ascii") + b"\x00" for part in GCSV_HEADER_PARTS)
    data = GYRO_LOGGER_CODE + readout + digits + header
    return data + bytes(-len(data) % GYRO_LOGGER_ALIGNMENT)


def gyro_logger_blob() -> BlobEdit:
    """Return the logger, or raise ValueError when its bytes are not the audited ones."""
    return verified_blob(
        GYRO_LOGGER_BASE, gyro_logger_bytes(), GYRO_LOGGER_SHA256, "gyro logger with long buffer"
    )


def build_gyro_logger_plan() -> RamPatchPlan:
    """Return the two hooks and the logger: two words and one blob that belong together."""
    return edit_table("Gyro Stage 2 logger", code=GYRO_HOOKS, blobs=(gyro_logger_blob(),))


def with_gyro_stage2(base: StageProfile) -> StageProfile:
    """Return the profile of Stage 3.3 with the logger, its two partitions and its lease."""
    plans = {**base.lifecycle_plans, AddOn.GYRO_LOGGER: build_gyro_logger_plan()}
    return replace(
        base,
        name=STAGE_NAME,
        manifest_name=MANIFEST_NAME,
        lifecycle_plans=MappingProxyType(plans),
        partitions=reserve_partitions(base.partitions, GYRO_STAGE2_PARTITIONS),
        runtime_leases=(*base.runtime_leases, GYRO_SAMPLE_LEASE),
    )


def _build_parser() -> argparse.ArgumentParser:
    """Create the command-line parser."""
    parser = argparse.ArgumentParser(
        prog="python -m opengate.gyro_stage2_patch",
        description="Compile the X-T5 Stage 3.3 RAM patches with the Stage 2 gyro logger.",
    )
    commands = parser.add_subparsers(dest="command", required=True)
    build = commands.add_parser("build", help="verify the plan and build the SD card files")
    add_card_arguments(build)
    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint returning 0 for a verified build and 1 for any failure.

    Stage 3 is imported here because its preset 3.4 is made with this module.
    """
    from opengate.stage3_patch import Stage3Preset, build_stage3_card

    args = _build_parser().parse_args(argv)
    preset = Stage3Preset.STAGE_3_4
    return run_card_build(lambda: build_stage3_card(card_inputs(args), args.out_dir, preset))


if __name__ == "__main__":
    raise SystemExit(main())
