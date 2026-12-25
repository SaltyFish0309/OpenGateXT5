"""Deterministic sensor timing specification for full-area movie readout on X-T5 fw 4.32.

Reads the timing table, row records, register blocks and geometry tables from FirmwareImage and
checks whether timing row 28 (full area, 12-bit) can carry 23.976p and 25p, and why it cannot
carry 29.97p. All arithmetic is exact (fractions); floats appear only in the exported report.

Scope: this module checks table data. "Impossible" at 29.97p means that the period is shorter
than the row 28 readout and that a faster 12-bit line would exceed the highest link load used by
any stock row. The electrical limit of the sensor link is not in the firmware. The derivation of
every formula is in analysis/s4_timing_and_streams.md.
"""

from __future__ import annotations

import argparse
import json
from collections.abc import Sequence
from dataclasses import dataclass
from fractions import Fraction
from pathlib import Path
from typing import Any

from opengate.firmware_image import FirmwareImage

TIMING_TABLE = 0x36D9FB8
ROW_RECORDS = 0x36DB8B8
REGISTER_BLOCKS = 0x3792040
CAPTURE_WINDOWS = 0x33819A0
GEOMETRY_SUMMARY = 0x3381C50
MODE_MAP = 0x36DCDE0
MODE_GEOMETRY = 0x378EEE0

ROW_COUNT = 99
REGISTER_PAIRS = 226
TIMING_CLOCK_HZ = 72_000_000
FULL_AREA_MODE = 0x51
MOVIE_MODE = 0xCF
FULL_AREA_ROW = 28
MOVIE_ROW = 63
EXPECTED_LINE_CLOCK = 510
EXPECTED_REGISTER_DIFF = frozenset({7, 8, 9, 10, 11})
CODE_TO_BITS = {0: 10, 3: 12, 6: 14, 7: 16}
CODE_12_BIT = 3
EIGHT_LANE_FLAG = 0
LINK_BUDGET_GBPS = Fraction(1425, 100)
SYNC_GUARD_US = 3500

RATE_23976 = Fraction(24000, 1001)
RATE_25 = Fraction(25)
RATE_2997 = Fraction(30000, 1001)
OPEN_GATE_SIZE = (6240, 4160)
STOCK_MOVIE_SIZE = (6240, 3510)


@dataclass(frozen=True)
class TimingRow:
    """One 32-byte record of the timing table at 0x36D9FB8."""

    row: int
    frame_lines: int
    base_lines: int
    line_clock: int
    second_line_clock: int
    first_segment_lines: int
    millifps: int
    blanking_adjust: int
    readout_us: int

    @property
    def readout_lines(self) -> int:
        """Lines the driver treats as busy, including its own per-frame overhead."""
        return self.base_lines - self.blanking_adjust

    @property
    def frame_clocks(self) -> int:
        """Stock frame period in timing clocks, summed over both line lengths."""
        tail = self.frame_lines - self.first_segment_lines
        return self.first_segment_lines * self.line_clock + tail * self.second_line_clock


@dataclass(frozen=True)
class RowRecord:
    """Link-related fields of one 0x34-byte row record at 0x36DB8B8."""

    row: int
    block_index: int
    receiver_code: int
    capture_code: int
    pixels_per_line: int
    lane_flag: int

    @property
    def bits_per_pixel(self) -> int:
        """Bits per pixel implied by the receiver code."""
        if self.receiver_code not in CODE_TO_BITS:
            raise ValueError(f"Row {self.row} has unknown receiver code {self.receiver_code}.")
        return CODE_TO_BITS[self.receiver_code]


@dataclass(frozen=True)
class SensorMode:
    """A sensor mode resolved to its timing row, capture window and geometry."""

    mode: int
    row: int
    geometry_index: int
    window_lines: int
    window_width: int
    active_width: int
    active_lines: int


@dataclass(frozen=True)
class FrameSolution:
    """Exact frame layout of one timing row at one frame rate."""

    rate: Fraction
    period_clocks: Fraction
    exact_lines: Fraction
    frame_lines: int
    residual_clocks: Fraction
    fits_readout: bool
    blanking_lines: int
    blanking_beyond_window: int
    blanking_us: Fraction
    sync_margin_us: Fraction
    split_first_lines: int | None
    split_second_lines: int | None

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-compatible view."""
        return {
            "fps": float(self.rate),
            "fps_exact": str(self.rate),
            "period_clocks": float(self.period_clocks),
            "exact_lines": str(self.exact_lines),
            "frame_lines": self.frame_lines,
            "residual_clocks_single_line_clock": float(self.residual_clocks),
            "fits_readout": self.fits_readout,
            "vertical_blanking_lines": self.blanking_lines,
            "vertical_blanking_beyond_capture_window": self.blanking_beyond_window,
            "vertical_blanking_us": round(float(self.blanking_us), 3),
            "driver_sync_margin_us": round(float(self.sync_margin_us), 3),
            "exact_split_first_clock_lines": self.split_first_lines,
            "exact_split_second_clock_lines": self.split_second_lines,
        }


@dataclass(frozen=True)
class CheckResult:
    """Outcome of one deterministic check."""

    name: str
    passed: bool
    detail: str


@dataclass(frozen=True)
class TimingReport:
    """All checks plus the numbers they were derived from."""

    checks: tuple[CheckResult, ...]
    data: dict[str, Any]

    @property
    def passed(self) -> bool:
        """True when every check passed."""
        return all(check.passed for check in self.checks)

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-compatible view of the whole report."""
        checks = [
            {"name": check.name, "passed": check.passed, "detail": check.detail}
            for check in self.checks
        ]
        return {"passed": self.passed, "checks": checks, **self.data}

    def to_json(self) -> str:
        """Serialize the report with stable key order."""
        return json.dumps(self.to_dict(), indent=2, sort_keys=True)


def _require_row(row: int) -> None:
    """Reject row numbers outside the timing table."""
    if not 0 <= row < ROW_COUNT:
        raise ValueError(f"Row {row} is outside 0..{ROW_COUNT - 1}.")


def read_timing_row(image: FirmwareImage, row: int) -> TimingRow:
    """Read one record of the timing table."""
    _require_row(row)
    return TimingRow(row, *image.read_u32(TIMING_TABLE + 0x20 * row, 8))


def read_row_record(image: FirmwareImage, row: int) -> RowRecord:
    """Read the link-related fields of one row record."""
    _require_row(row)
    words = image.read_u32(ROW_RECORDS + 0x34 * row, 13)
    return RowRecord(row, words[0], words[2], words[3], words[5], words[9])


def read_register_block(image: FirmwareImage, row: int) -> tuple[tuple[int, int], ...]:
    """Read the 226 (register, value) pairs that program one timing row."""
    start = REGISTER_BLOCKS + 4 * read_row_record(image, row).block_index
    words = image.read_u32(start, 2 * REGISTER_PAIRS)
    return tuple(zip(words[::2], words[1::2], strict=True))


def register_diff(image: FirmwareImage, row_a: int, row_b: int) -> frozenset[int]:
    """Return the registers whose values differ between two rows."""
    block_a = read_register_block(image, row_a)
    block_b = read_register_block(image, row_b)
    if [pair[0] for pair in block_a] != [pair[0] for pair in block_b]:
        raise ValueError(f"Rows {row_a} and {row_b} list their registers in different order.")
    return frozenset(a[0] for a, b in zip(block_a, block_b, strict=True) if a[1] != b[1])


def read_sensor_mode(image: FirmwareImage, mode: int) -> SensorMode:
    """Resolve a sensor mode through the mode map and the geometry tables."""
    row = image.read_u32(MODE_MAP + 8 * mode)[0]
    _require_row(row)
    geometry_index = image.read_u32(MODE_GEOMETRY + 0x18 * mode, 2)[1]
    _, _, lines, width = image.read_u32(CAPTURE_WINDOWS + 0x10 * geometry_index, 4)
    active_width, active_lines = image.read_u16(GEOMETRY_SUMMARY + 0x28 * geometry_index, 2)
    return SensorMode(mode, row, geometry_index, lines, width, active_width, active_lines)


def link_load_gbps(record: RowRecord, line_clock: Fraction | int) -> Fraction:
    """Return the link load of one line at the given line clock, in Gbit/s."""
    if line_clock <= 0:
        raise ValueError("Line clock must be positive.")
    bits = record.pixels_per_line * record.bits_per_pixel
    return Fraction(bits * TIMING_CLOCK_HZ, 10**9) / Fraction(line_clock)


def stock_peak_link_gbps(image: FirmwareImage) -> tuple[Fraction, int]:
    """Return the highest link load of any stock row and the first row that reaches it."""
    loads = [
        (link_load_gbps(read_row_record(image, row), read_timing_row(image, row).line_clock), -row)
        for row in range(ROW_COUNT)
    ]
    peak, negative_row = max(loads)
    return peak, -negative_row


def pixel_rate_mps(size: tuple[int, int], rate: Fraction) -> Fraction:
    """Return the encoder pixel rate in megapixels per second."""
    return Fraction(size[0] * size[1], 10**6) * rate


def _split_lines(
    timing: TimingRow,
    lines: int,
    residual: Fraction,
    second_clock: int,
) -> tuple[int | None, int | None]:
    """Return the line counts at both clocks that hit the period exactly, if they exist."""
    step = second_clock - timing.line_clock
    if residual == 0:
        return lines, 0
    if step <= 0:
        return None, None
    second_lines = residual / step
    if second_lines.denominator != 1 or second_lines > lines:
        return None, None
    return lines - int(second_lines), int(second_lines)


def solve_frame(
    timing: TimingRow,
    window_lines: int,
    rate: Fraction,
    second_clock: int,
) -> FrameSolution:
    """Compute the frame layout the way driver function 0x302D72C does, with exact arithmetic."""
    if rate <= 0:
        raise ValueError("Frame rate must be positive.")
    period = Fraction(TIMING_CLOCK_HZ) / rate
    exact_lines = period / timing.line_clock
    lines = int(exact_lines)
    residual = period - lines * timing.line_clock
    first, second = _split_lines(timing, lines, residual, second_clock)
    blanking = lines - timing.readout_lines
    period_us = Fraction(10**6) / rate
    return FrameSolution(
        rate=rate,
        period_clocks=period,
        exact_lines=exact_lines,
        frame_lines=lines,
        residual_clocks=residual,
        fits_readout=blanking >= 0,
        blanking_lines=blanking,
        blanking_beyond_window=lines - window_lines,
        blanking_us=Fraction(blanking * timing.line_clock, 72),
        sync_margin_us=period_us - SYNC_GUARD_US - timing.readout_us,
        split_first_lines=first,
        split_second_lines=second,
    )


def check_register_diff(image: FirmwareImage) -> CheckResult:
    """Verify that rows 28 and 63 differ only in the window registers."""
    difference = register_diff(image, FULL_AREA_ROW, MOVIE_ROW)
    return CheckResult(
        "register_diff_row28_row63",
        difference == EXPECTED_REGISTER_DIFF,
        f"registers {sorted(difference)}, expected {sorted(EXPECTED_REGISTER_DIFF)}",
    )


def check_mode_rows(full: SensorMode, movie: SensorMode) -> CheckResult:
    """Verify that the reference modes still map to rows 28 and 63 with the known windows."""
    seen = (full.row, full.window_lines, full.window_width, movie.row, movie.window_lines)
    expected = (FULL_AREA_ROW, 5250, 7784, MOVIE_ROW, 3614)
    return CheckResult("mode_mapping", seen == expected, f"seen {seen}, expected {expected}")


def check_link(timing: TimingRow, record: RowRecord) -> list[CheckResult]:
    """Verify 12-bit codes, the 8-lane flag, the line clock and the link budget of row 28."""
    codes = (record.receiver_code, record.capture_code)
    load = link_load_gbps(record, timing.line_clock)
    return [
        CheckResult("row28_12bit", codes == (CODE_12_BIT, CODE_12_BIT), f"codes {codes}"),
        CheckResult(
            "row28_8lane", record.lane_flag == EIGHT_LANE_FLAG, f"lane flag {record.lane_flag}"
        ),
        CheckResult(
            "row28_line_clock",
            timing.line_clock == EXPECTED_LINE_CLOCK,
            f"line clock {timing.line_clock}, expected {EXPECTED_LINE_CLOCK}",
        ),
        CheckResult(
            "row28_link_budget",
            load <= LINK_BUDGET_GBPS,
            f"{float(load):.4f} Gbit/s, budget {float(LINK_BUDGET_GBPS)} Gbit/s",
        ),
    ]


def check_frame(name: str, solution: FrameSolution) -> CheckResult:
    """Verify that a frame rate leaves room for the full readout."""
    return CheckResult(
        name,
        solution.fits_readout,
        f"{solution.frame_lines} lines, blanking {solution.blanking_lines} lines, "
        f"residual {solution.residual_clocks} clocks",
    )


def analyze_2997(
    image: FirmwareImage,
    timing: TimingRow,
    full: SensorMode,
) -> tuple[CheckResult, dict[str, Any]]:
    """Show that 29.97p needs a faster 12-bit line than any stock row drives.

    Two independent conditions are required: the row 28 readout is longer than the period, and
    the line clock that would fit even the bare capture window exceeds the stock peak load.
    """
    record = RowRecord(FULL_AREA_ROW, 0, CODE_12_BIT, CODE_12_BIT, full.active_width, 0)
    period = Fraction(TIMING_CLOCK_HZ) / RATE_2997
    readout = timing.readout_lines * timing.line_clock
    clock_readout = period / timing.readout_lines
    clock_window = period / full.window_lines
    load_readout = link_load_gbps(record, clock_readout)
    load_window = link_load_gbps(record, clock_window)
    peak, peak_row = stock_peak_link_gbps(image)
    ceiling = max(peak, LINK_BUDGET_GBPS)
    impossible = readout > period and load_window > ceiling
    data = {
        "period_clocks": float(period),
        "row28_readout_clocks": readout,
        "row28_max_fps": round(TIMING_CLOCK_HZ / readout, 4),
        "max_line_clock_with_driver_overhead": round(float(clock_readout), 3),
        "max_line_clock_bare_window": round(float(clock_window), 3),
        "required_gbps_with_driver_overhead": round(float(load_readout), 4),
        "required_gbps_bare_window": round(float(load_window), 4),
        "stock_peak_gbps": round(float(peak), 4),
        "stock_peak_row": peak_row,
        "impossible_within_stock_link_load": impossible,
    }
    detail = (
        f"readout {readout} clocks vs period {float(period):.0f}; bare window needs "
        f"{float(load_window):.3f} Gbit/s vs stock peak {float(peak):.3f}"
    )
    return CheckResult("full_area_12bit_2997p_impossible", impossible, detail), data


def analyze_encoder() -> tuple[CheckResult, dict[str, float]]:
    """Compare open gate encoder pixel rates with the stock 6.2K 29.97p rate."""
    stock = pixel_rate_mps(STOCK_MOVIE_SIZE, RATE_2997)
    rates = {
        "open_gate_23976p": pixel_rate_mps(OPEN_GATE_SIZE, RATE_23976),
        "open_gate_25p": pixel_rate_mps(OPEN_GATE_SIZE, RATE_25),
    }
    passed = all(value <= stock for value in rates.values())
    data = {name: round(float(value), 3) for name, value in rates.items()}
    data["stock_6k2_2997p"] = round(float(stock), 3)
    detail = ", ".join(f"{name} {value:.1f} MP/s" for name, value in data.items())
    return CheckResult("encoder_pixel_rate", passed, detail), data


def build_report(image: FirmwareImage) -> TimingReport:
    """Run every check against an image and collect the derived numbers."""
    timing = read_timing_row(image, FULL_AREA_ROW)
    movie_timing = read_timing_row(image, MOVIE_ROW)
    record = read_row_record(image, FULL_AREA_ROW)
    full = read_sensor_mode(image, FULL_AREA_MODE)
    movie = read_sensor_mode(image, MOVIE_MODE)
    second_clock = movie_timing.second_line_clock
    solutions = {
        "23.976p": solve_frame(timing, full.window_lines, RATE_23976, second_clock),
        "25.000p": solve_frame(timing, full.window_lines, RATE_25, second_clock),
    }
    stock_period = Fraction(TIMING_CLOCK_HZ) / RATE_2997
    proof_check, proof = analyze_2997(image, timing, full)
    encoder_check, encoder = analyze_encoder()
    checks = (
        check_mode_rows(full, movie),
        check_register_diff(image),
        *check_link(timing, record),
        CheckResult(
            "row63_stock_period_exact",
            movie_timing.frame_clocks == stock_period,
            f"{movie_timing.frame_clocks} clocks, 29.97p needs {float(stock_period):.0f}",
        ),
        *(check_frame(f"row28_{name}", solution) for name, solution in solutions.items()),
        proof_check,
        encoder_check,
    )
    data = {
        "timing_clock_hz": TIMING_CLOCK_HZ,
        "row28": {
            "line_clock": timing.line_clock,
            "stock_second_line_clock": timing.second_line_clock,
            "readout_lines": timing.readout_lines,
            "readout_us": timing.readout_us,
            "capture_window_lines": full.window_lines,
            "bits_per_pixel": record.bits_per_pixel,
            "link_gbps": round(float(link_load_gbps(record, timing.line_clock)), 4),
        },
        "split_second_line_clock": second_clock,
        "row28_frames": {name: solution.to_dict() for name, solution in solutions.items()},
        "row28_2997p": proof,
        "encoder_mps": encoder,
    }
    return TimingReport(checks, data)


def _parse_args(argv: Sequence[str] | None) -> argparse.Namespace:
    """Parse the command line."""
    parser = argparse.ArgumentParser(description="Verify X-T5 full-area movie timing.")
    parser.add_argument("--output", type=Path, help="also write the JSON report to this file")
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    """Print the JSON report; return 0 when every check passed and 1 otherwise."""
    args = _parse_args(argv)
    image = FirmwareImage()
    if args.output is not None:
        protected = image.unpacked_dir.resolve().parent
        if protected in args.output.resolve().parents:
            raise SystemExit(f"Refusing to write inside {protected}.")
    report = build_report(image)
    text = report.to_json()
    print(text)
    if args.output is not None:
        args.output.write_text(text + "\n", encoding="utf-8")
    return 0 if report.passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
