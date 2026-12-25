"""Deterministic validator for Phase 1 read-only X-T5 camera memory dumps.

Three independent questions are answered from dumps taken around one stock 6.2K H.265
recording:

1. Do the RAW pool scalars match the static analysis (movie flag, slot count, RECMR
   variant, sensor mode, list 0x14 slot addresses)?
2. Is the memory needed by a 12-slot aEncYC layout untouched while recording?
3. How far into the stock a265Ref and a265Tile slots does the encoder write, and does the
   planned 4160-line slot still hold the linear extrapolation?

The source of every constant is analysis/s1_pool.md, s2_pool.md, s2_buf.md and s3_buf.md.
"""

from __future__ import annotations

import argparse
import json
import struct
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import numpy as np

PROFILE_A = "PROFILE_A_12SLOT_COMPACT"
PROFILE_B = "PROFILE_B_10SLOT_ZERO_GAP"

EXPECTED_POOL_FLAG = 1
EXPECTED_ALT_POOL_COUNT = 10
EXPECTED_RECMR_VARIANT = 9
SENSOR_MODE_FIRST = 0xCF
SENSOR_MODE_LAST = 0xD6

ARAW_SLOT_BYTES = 0x2B59000
ARAW_CH2_BASE = 0x8E3AD000
ARAW_CH3_BASE = 0x1C0081000
CROP_ORIGIN_ALIGNMENT = 0x30
CROP_ORIGIN_OFFSET = 4 * 9504
POOL_ENTRY_STRIDE = 0x30

GUARD_PAGE_BYTES = 0x1000
CTU_LINES = 64
STOCK_RECORDED_LINES = 3510
TARGET_LINES = 4160


@dataclass(frozen=True)
class CheckResult:
    """Outcome of one deterministic check."""

    name: str
    passed: bool
    detail: str

    def format_line(self) -> str:
        """Render the check as a single PASS or FAIL report line."""
        return f"[{'PASS' if self.passed else 'FAIL'}] {self.name}: {self.detail}"


@dataclass(frozen=True)
class PoolTelemetry:
    """Scalars and slot addresses read from the camera while it is recording.

    Read addresses in firmware 4.32: pool_flag 0x4BF7E28, alt_pool_count 0x4A27A78,
    recmr_variant 0x3C77E40, pool entries 0x4BA70A0 with stride 0x30.
    """

    pool_flag: int
    alt_pool_count: int
    recmr_variant: int
    sensor_mode: int
    slot_addresses: tuple[int, ...]


@dataclass(frozen=True)
class ExtensionRegion:
    """Memory above the stock aEncYC block that a 12-slot 4160-line layout would claim."""

    name: str
    start: int
    end: int

    @property
    def size(self) -> int:
        """Region length in bytes."""
        return self.end - self.start


CH0_EXTENSION = ExtensionRegion("Ch0 extension", 0x2ECAE000, 0x32C6E000)
CH1_EXTENSION = ExtensionRegion("Ch1 extension", 0x76105000, 0x7A0C5000)


@dataclass(frozen=True)
class CanaryDiff:
    """Byte comparison of one extension region before and after a recording."""

    region: ExtensionRegion
    complete: bool
    changed_bytes: int
    first_changed: int | None
    last_changed: int | None

    @property
    def clean(self) -> bool:
        """Return True only when the whole region was compared and nothing changed."""
        return self.complete and self.changed_bytes == 0

    def describe(self) -> str:
        """Summarise the diff with absolute addresses."""
        if not self.complete:
            return f"dump does not cover all {self.region.size:#x} bytes of the region"
        if self.first_changed is None or self.last_changed is None:
            return f"{self.region.size:#x} bytes unchanged"
        first = self.region.start + self.first_changed
        last = self.region.start + self.last_changed
        return f"{self.changed_bytes} bytes changed between {first:#x} and {last:#x}"


@dataclass(frozen=True)
class BufferPlan:
    """Stock slot, planned 4160-line slot and required spare bytes of an encoder buffer.

    fixed_prefix is the constant table offset in front of the payload. It does not grow
    with picture height, so it is excluded from the linear extrapolation.
    """

    name: str
    stock_size: int
    planned_size: int
    fixed_prefix: int
    min_margin: int


A265_REF = BufferPlan("a265Ref", 0x353C000, 0x3EE9000, 0xB00, 0x400)
A265_TILE = BufferPlan("a265Tile", 0x11000, 0x20000, 0, 0x4000)
BUFFER_PLANS = {plan.name: plan for plan in (A265_REF, A265_TILE)}


@dataclass(frozen=True)
class HighWaterReport:
    """Dirty high-water mark of one buffer and its 4160-line extrapolation."""

    plan: BufferPlan
    high_water: int
    extrapolated: int
    failure: str | None

    @property
    def margin(self) -> int:
        """Spare bytes left in the planned slot after extrapolation."""
        return self.plan.planned_size - self.extrapolated

    @property
    def passed(self) -> bool:
        """Return True when the measurement is usable and the margin is sufficient."""
        return self.failure is None

    def to_check(self) -> CheckResult:
        """Convert the measurement into a report line."""
        detail = (
            f"high water {self.high_water:#x} of {self.plan.stock_size:#x}, "
            f"4160-line need {self.extrapolated:#x} of {self.plan.planned_size:#x}, "
            f"margin {self.margin} (min {self.plan.min_margin})"
        )
        if self.failure is not None:
            detail = f"{self.failure}; {detail}"
        return CheckResult(f"{self.plan.name} high-water mark", self.passed, detail)


@dataclass(frozen=True)
class Phase1Report:
    """Combined verdict over all Phase 1 dumps."""

    checks: tuple[CheckResult, ...]
    canaries: tuple[CanaryDiff, ...]
    profile: str

    @property
    def passed(self) -> bool:
        """Return True when every check passed and the profile may be acted upon."""
        return all(check.passed for check in self.checks)

    def format_text(self) -> str:
        """Render the full report."""
        lines = [check.format_line() for check in self.checks]
        lines.extend(f"[INFO] {diff.region.name}: {diff.describe()}" for diff in self.canaries)
        suffix = "" if self.passed else " (NOT ACTIONABLE: checks failed)"
        lines.append(f"Recommended profile: {self.profile}{suffix}")
        return "\n".join(lines)


def stock_araw_bases() -> tuple[int, ...]:
    """Return the ten static list 0x14 addresses, alternating channel 2 and channel 3."""
    bases: list[int] = []
    for pair in range(EXPECTED_ALT_POOL_COUNT // 2):
        bases.append(ARAW_CH2_BASE + pair * ARAW_SLOT_BYTES)
        bases.append(ARAW_CH3_BASE + pair * ARAW_SLOT_BYTES)
    return tuple(bases)


def crop_origin_address(base: int) -> int:
    """Apply the firmware crop shift for mode 0xCF: align to 0x30, then skip four lines."""
    aligned = -(-base // CROP_ORIGIN_ALIGNMENT) * CROP_ORIGIN_ALIGNMENT
    return aligned + CROP_ORIGIN_OFFSET


def classify_slot_layout(addresses: Sequence[int]) -> str | None:
    """Name the stock layout matched by all slot addresses, or None when none matches.

    The static table holds the list bases. The live pool holds the same slots moved to the
    crop origin, so both forms are stock, but a mixture of the two is not.
    """
    observed = tuple(addresses)
    bases = stock_araw_bases()
    if observed == bases:
        return "list 0x14 bases"
    if observed == tuple(crop_origin_address(base) for base in bases):
        return "list 0x14 at the 0xCF crop origin"
    return None


def parse_pool_entries(dump: bytes, count: int = EXPECTED_ALT_POOL_COUNT) -> tuple[int, ...]:
    """Extract slot addresses from a raw dump of the alternate pool entry array."""
    needed = (count - 1) * POOL_ENTRY_STRIDE + 8
    if len(dump) < needed:
        raise ValueError(f"Pool dump holds {len(dump)} bytes, at least {needed} are required.")
    return tuple(
        struct.unpack_from("<Q", dump, index * POOL_ENTRY_STRIDE)[0] for index in range(count)
    )


def _check_equal(name: str, actual: int, expected: int) -> CheckResult:
    """Compare one scalar with its expected value."""
    return CheckResult(name, actual == expected, f"read {actual}, expected {expected}")


def verify_scalars(telemetry: PoolTelemetry) -> tuple[CheckResult, ...]:
    """Check every pool scalar and the slot addresses against the static analysis."""
    mode = telemetry.sensor_mode
    layout = classify_slot_layout(telemetry.slot_addresses)
    slots = ", ".join(f"{address:#x}" for address in telemetry.slot_addresses)
    return (
        _check_equal("pool_flag", telemetry.pool_flag, EXPECTED_POOL_FLAG),
        _check_equal("alt_pool_count", telemetry.alt_pool_count, EXPECTED_ALT_POOL_COUNT),
        _check_equal("recmr_variant", telemetry.recmr_variant, EXPECTED_RECMR_VARIANT),
        CheckResult(
            "sensor_mode",
            SENSOR_MODE_FIRST <= mode <= SENSOR_MODE_LAST,
            f"read {mode:#x}, expected {SENSOR_MODE_FIRST:#x}..{SENSOR_MODE_LAST:#x}",
        ),
        CheckResult(
            "aRAW slot addresses",
            layout is not None,
            f"match {layout}" if layout else f"no stock layout matches [{slots}]",
        ),
    )


def diff_canary(region: ExtensionRegion, before: bytes, after: bytes) -> CanaryDiff:
    """Compare two dumps of an extension region byte by byte."""
    if len(before) != region.size or len(after) != region.size:
        return CanaryDiff(region, False, 0, None, None)
    changed = np.frombuffer(before, np.uint8) != np.frombuffer(after, np.uint8)
    count = int(np.count_nonzero(changed))
    if count == 0:
        return CanaryDiff(region, True, 0, None, None)
    first = int(np.argmax(changed))
    last = changed.size - 1 - int(np.argmax(changed[::-1]))
    return CanaryDiff(region, True, count, first, last)


def recommend_profile(canaries: Sequence[CanaryDiff]) -> str:
    """Pick the 12-slot layout only when both extension regions are proven clean."""
    covered = {diff.region for diff in canaries if diff.clean}
    if {CH0_EXTENSION, CH1_EXTENSION} <= covered and all(diff.clean for diff in canaries):
        return PROFILE_A
    return PROFILE_B


def dirty_high_water(after: bytes, baseline: bytes | int) -> int:
    """Return the exclusive end offset of the last byte differing from the baseline.

    The baseline is either a dump taken before the recording or a constant fill byte. Bytes
    rewritten with an identical value are invisible, so the result is a lower bound.
    """
    current = np.frombuffer(after, np.uint8)
    if isinstance(baseline, int):
        changed = current != baseline
    else:
        if len(baseline) != len(after):
            raise ValueError("Baseline and recorded dumps differ in length.")
        changed = current != np.frombuffer(baseline, np.uint8)
    if not changed.any():
        return 0
    return changed.size - int(np.argmax(changed[::-1]))


def align_to_ctu(lines: int) -> int:
    """Round a line count up to whole 64-line coding tree units."""
    return -(-lines // CTU_LINES) * CTU_LINES


def extrapolate_high_water(
    high_water: int,
    fixed_prefix: int,
    recorded_lines: int = STOCK_RECORDED_LINES,
    target_lines: int = TARGET_LINES,
) -> int:
    """Scale the payload linearly from the recorded to the target CTU-aligned height."""
    if recorded_lines <= 0 or target_lines <= 0:
        raise ValueError("Line counts must be positive.")
    payload = max(0, high_water - fixed_prefix)
    scaled = -(-payload * align_to_ctu(target_lines) // align_to_ctu(recorded_lines))
    return min(high_water, fixed_prefix) + scaled


def evaluate_buffer(
    plan: BufferPlan,
    after: bytes,
    baseline: bytes | int,
    recorded_lines: int = STOCK_RECORDED_LINES,
) -> HighWaterReport:
    """Measure one encoder buffer and test the extrapolation against the planned slot.

    A write into the stock guard page means the true need may exceed the stock slot, so the
    measurement is rejected instead of being extrapolated from a truncated value.
    """
    if len(after) != plan.stock_size:
        failure = f"dump is {len(after):#x} bytes, expected the full stock slot"
        return HighWaterReport(plan, 0, 0, failure)
    high_water = dirty_high_water(after, baseline)
    extrapolated = extrapolate_high_water(high_water, plan.fixed_prefix, recorded_lines)
    failure = None
    if high_water == 0:
        failure = "no dirty bytes, the encoder did not use this buffer"
    elif high_water > plan.stock_size - GUARD_PAGE_BYTES:
        failure = "guard page written, the stock slot may be saturated"
    elif plan.planned_size - extrapolated < plan.min_margin:
        failure = "safety margin too small"
    return HighWaterReport(plan, high_water, extrapolated, failure)


def build_report(
    telemetry: PoolTelemetry,
    canaries: Sequence[CanaryDiff],
    buffers: Sequence[HighWaterReport],
) -> Phase1Report:
    """Combine scalar, canary and high-water results into one verdict."""
    checks = list(verify_scalars(telemetry))
    regions = {diff.region for diff in canaries if diff.complete}
    checks.append(
        CheckResult(
            "canary coverage",
            {CH0_EXTENSION, CH1_EXTENSION} <= regions,
            f"{len(regions)} of 2 extension regions fully compared",
        )
    )
    measured = {report.plan.name for report in buffers}
    checks.append(
        CheckResult(
            "encoder buffer coverage",
            set(BUFFER_PLANS) <= measured,
            f"measured {sorted(measured)}, expected {sorted(BUFFER_PLANS)}",
        )
    )
    checks.extend(report.to_check() for report in buffers)
    return Phase1Report(tuple(checks), tuple(canaries), recommend_profile(canaries))


def _to_int(value: int | str) -> int:
    """Accept JSON integers as well as decimal or 0x-prefixed strings."""
    return value if isinstance(value, int) else int(value, 0)


def _load_telemetry(root: Path, scalars: Mapping[str, Any]) -> PoolTelemetry:
    """Build the scalar record from the manifest, reading pool entries when dumped raw."""
    if "pool_dump" in scalars:
        slots = parse_pool_entries((root / scalars["pool_dump"]).read_bytes())
    else:
        slots = tuple(_to_int(value) for value in scalars["slot_addresses"])
    return PoolTelemetry(
        pool_flag=_to_int(scalars["pool_flag"]),
        alt_pool_count=_to_int(scalars["alt_pool_count"]),
        recmr_variant=_to_int(scalars["recmr_variant"]),
        sensor_mode=_to_int(scalars["sensor_mode"]),
        slot_addresses=slots,
    )


def _load_buffer(
    root: Path,
    plan: BufferPlan,
    entry: Mapping[str, Any],
    recorded_lines: int,
) -> HighWaterReport:
    """Read one encoder buffer dump pair, or a single dump with a known fill byte."""
    after = (root / entry["after"]).read_bytes()
    baseline: bytes | int
    if "before" in entry:
        baseline = (root / entry["before"]).read_bytes()
    else:
        baseline = _to_int(entry["fill_byte"])
    return evaluate_buffer(plan, after, baseline, recorded_lines)


def validate_manifest(manifest_path: Path) -> Phase1Report:
    """Validate the dump set described by a JSON manifest with paths relative to it."""
    root = manifest_path.parent
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    recorded_lines = _to_int(manifest.get("recorded_lines", STOCK_RECORDED_LINES))
    canaries = [
        diff_canary(
            region,
            (root / manifest["canary"][key]["before"]).read_bytes(),
            (root / manifest["canary"][key]["after"]).read_bytes(),
        )
        for key, region in (("ch0", CH0_EXTENSION), ("ch1", CH1_EXTENSION))
    ]
    buffers = [
        _load_buffer(root, plan, entry, recorded_lines)
        for name, plan in BUFFER_PLANS.items()
        for entry in manifest["buffers"][name]
    ]
    return build_report(_load_telemetry(root, manifest["scalars"]), canaries, buffers)


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint returning 0 when every Phase 1 check passes and 1 otherwise."""
    parser = argparse.ArgumentParser(description="Validate Phase 1 read-only camera dumps.")
    parser.add_argument("manifest", type=Path, help="JSON manifest describing the dump set")
    report = validate_manifest(parser.parse_args(argv).manifest)
    print(report.format_text())
    return 0 if report.passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
