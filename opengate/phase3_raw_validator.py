"""Deterministic validator for Phase 3 full-area 12-bit packed RAW frames and cadence.

The frame checks unpack a raw slot dump, measure horizontal shear caused by a line-pitch
mismatch, and look for black bands or bad exposure. The cadence check validates capture
timestamps. Previews are written as PNG with only zlib and struct.

Geometry comes from analysis/s3_pool.md: a 7872-pixel DMA width gives 11808 bytes per line,
and the 7752x5184 window the ISP reads starts at column 32, line 66 of the DMA frame.
"""

from __future__ import annotations

import argparse
import enum
import json
import struct
import zlib
from collections.abc import Sequence
from dataclasses import dataclass
from fractions import Fraction
from pathlib import Path

import numpy as np

from opengate.phase1_telemetry import CheckResult

PROTECTED_DIR = Path(__file__).resolve().parent.parent / "firmware"

CFA_PERIOD = 6
MAX_CODE = 4095
MAX_CODE_10BIT = 1023
PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"

PERIOD_23976_MS = float(Fraction(1001, 24))
PERIOD_25000_MS = 40.0
CADENCE_PERIODS_MS = {"23.976": PERIOD_23976_MS, "25": PERIOD_25000_MS}
CADENCE_TOLERANCE_MS = 0.5
CADENCE_FRAMES = 100


class PackingOrder(enum.Enum):
    """Bit order of two 12-bit pixels inside three bytes.

    Static analysis proves 1.5 bytes per pixel but not the bit order, so it is selectable.
    """

    LITTLE_ENDIAN = "le"
    BIG_ENDIAN = "be"
    MIPI = "mipi"


@dataclass(frozen=True)
class RawGeometry:
    """Container, pitch and active window of a packed RAW frame."""

    width: int = 7872
    lines: int = 5250
    pitch: int = 11808
    active_left: int = 32
    active_top: int = 66
    active_width: int = 7752
    active_lines: int = 5184

    def __post_init__(self) -> None:
        """Reject inconsistent geometry before any data is interpreted."""
        if self.pitch * 2 < self.width * 3 or self.width % 2:
            raise ValueError("Pitch cannot hold an even number of 12-bit packed pixels.")
        if self.active_left + self.active_width > self.width:
            raise ValueError("Active window exceeds the container width.")
        if self.active_top + self.active_lines > self.lines:
            raise ValueError("Active window exceeds the container height.")

    @property
    def frame_bytes(self) -> int:
        """Bytes occupied by the whole container."""
        return self.pitch * self.lines


FULL_AREA_GEOMETRY = RawGeometry()


@dataclass(frozen=True)
class ShearLimits:
    """Decision thresholds of the shear detector.

    Three bytes hold two pixels, so a real pitch error is at least 2 px per line, while 45
    degree picture content measures 1. The limit lies halfway between them. When a straight
    reading reaches ambiguity_ratio of the best match, the texture repeats and the lag is
    not unique.
    """

    row_pairs: int = 192
    max_shear: float = 1.5
    min_coherence: float = 0.05
    ambiguity_ratio: float = 0.9


@dataclass(frozen=True)
class ShearEstimate:
    """Measured horizontal displacement per line; negative means content drifts left."""

    lag_pixels: int
    coherence: float
    straight_coherence: float
    limits: ShearLimits

    @property
    def shear_per_line(self) -> float:
        """Horizontal displacement in pixels for each line downwards."""
        return self.lag_pixels / CFA_PERIOD

    @property
    def straight(self) -> bool:
        """Return True when the measured shear stays below the limit."""
        return abs(self.shear_per_line) < self.limits.max_shear

    @property
    def failure(self) -> str | None:
        """Explain why the frame is rejected, or return None when it passes."""
        if self.coherence < self.limits.min_coherence:
            return "inconclusive, not enough texture"
        if self.straight:
            return None
        if self.straight_coherence >= self.limits.ambiguity_ratio * self.coherence:
            return "inconclusive, repeating texture"
        return "sheared"

    @property
    def passed(self) -> bool:
        """Return True only for a conclusive measurement without shear."""
        return self.failure is None

    def implied_pitch(self, read_pitch: int) -> float:
        """Return the line pitch in bytes that would straighten the picture."""
        return read_pitch + self.shear_per_line * 1.5


@dataclass(frozen=True)
class ExposureLimits:
    """Thresholds for the histogram and black-band checks, in 12-bit codes.

    black_ceiling assumes a pedestal near code 256. A row or column is black when fewer than
    lit_fraction of its pixels exceed the ceiling.
    """

    black_ceiling: int = 272
    white_floor: int = 4080
    min_mean: float = 300.0
    max_mean: float = 3500.0
    max_black_fraction: float = 0.5
    max_white_fraction: float = 0.05
    lit_fraction: float = 0.01
    max_band: int = 8


@dataclass(frozen=True)
class ExposureStats:
    """Histogram summary of the active window."""

    mean: float
    black_fraction: float
    white_fraction: float
    longest_black_rows: int
    longest_black_columns: int
    used_bits: int


@dataclass(frozen=True)
class CadenceReport:
    """Interval statistics of a timestamp sequence."""

    frames: int
    worst_error_ms: float
    out_of_tolerance: int
    dropped_frames: int
    rec_er_count: int
    checks: tuple[CheckResult, ...]

    @property
    def passed(self) -> bool:
        """Return True when every cadence check passed."""
        return all(check.passed for check in self.checks)


def unpack_raw12(
    data: bytes,
    geometry: RawGeometry = FULL_AREA_GEOMETRY,
    order: PackingOrder = PackingOrder.LITTLE_ENDIAN,
) -> np.ndarray:
    """Unpack 12-bit packed lines into a (lines, width) uint16 array."""
    if len(data) < geometry.frame_bytes:
        raise ValueError(f"Frame holds {len(data)} bytes, {geometry.frame_bytes} are required.")
    packed = np.frombuffer(data, np.uint8, count=geometry.frame_bytes)
    packed = packed.reshape(geometry.lines, geometry.pitch)[:, : geometry.width // 2 * 3]
    first = packed[:, 0::3].astype(np.uint16)
    middle = packed[:, 1::3].astype(np.uint16)
    last = packed[:, 2::3].astype(np.uint16)
    pixels = np.empty((geometry.lines, geometry.width), np.uint16)
    if order is PackingOrder.LITTLE_ENDIAN:
        pixels[:, 0::2] = first | ((middle & 0x0F) << 8)
        pixels[:, 1::2] = (middle >> 4) | (last << 4)
    elif order is PackingOrder.BIG_ENDIAN:
        pixels[:, 0::2] = (first << 4) | (middle >> 4)
        pixels[:, 1::2] = ((middle & 0x0F) << 8) | last
    else:
        pixels[:, 0::2] = (first << 4) | (last & 0x0F)
        pixels[:, 1::2] = (middle << 4) | (last >> 4)
    return pixels


def crop_active(pixels: np.ndarray, geometry: RawGeometry = FULL_AREA_GEOMETRY) -> np.ndarray:
    """Return a view of the active window."""
    bottom = geometry.active_top + geometry.active_lines
    right = geometry.active_left + geometry.active_width
    return pixels[geometry.active_top : bottom, geometry.active_left : right]


def estimate_shear(pixels: np.ndarray, limits: ShearLimits = ShearLimits()) -> ShearEstimate:
    """Measure horizontal shear by cross-correlating rows six lines apart.

    Rows y and y+6 have the same X-Trans colour phase, and a shear of s px per line moves
    them by 6s px, which keeps the column phase too. Differencing pixels six columns apart
    removes colour offsets and shading. The cross-power of all row pairs is summed before the
    peak is located, so noise and local slants average out.
    """
    lines, width = pixels.shape
    if lines <= CFA_PERIOD or width <= 2 * CFA_PERIOD:
        raise ValueError("Image is too small for period-6 row correlation.")
    count = min(limits.row_pairs, lines - CFA_PERIOD)
    rows = np.linspace(0, lines - CFA_PERIOD - 1, count).astype(np.int64)
    upper = pixels[rows].astype(np.float32)
    lower = pixels[rows + CFA_PERIOD].astype(np.float32)
    upper = upper[:, CFA_PERIOD:] - upper[:, :-CFA_PERIOD]
    lower = lower[:, CFA_PERIOD:] - lower[:, :-CFA_PERIOD]
    span = upper.shape[1]
    energy = float(np.sqrt(np.square(upper).sum() * np.square(lower).sum()))
    if energy == 0.0:
        return ShearEstimate(0, 0.0, 0.0, limits)
    cross = (np.conj(np.fft.rfft(upper, axis=1)) * np.fft.rfft(lower, axis=1)).sum(axis=0)
    correlation = np.fft.irfft(cross, n=span) / energy
    peak = int(np.argmax(correlation))
    lag = peak - span if peak > span // 2 else peak
    reach = min(int(limits.max_shear * CFA_PERIOD), span // 2)
    straight = float(np.roll(correlation, reach)[: 2 * reach].max())
    return ShearEstimate(lag, float(correlation[peak]), straight, limits)


def _longest_true_run(flags: np.ndarray) -> int:
    """Return the length of the longest consecutive run of True values."""
    padded = np.concatenate(([0], flags.astype(np.int8), [0]))
    edges = np.diff(padded)
    lengths = np.nonzero(edges == -1)[0] - np.nonzero(edges == 1)[0]
    return int(lengths.max()) if lengths.size else 0


def measure_exposure(
    active: np.ndarray,
    limits: ExposureLimits = ExposureLimits(),
) -> ExposureStats:
    """Compute the 12-bit histogram and the longest black row and column bands.

    used_bits is the OR of all codes. 0xFFF is true 12-bit data, 0xFFC is 10-bit data in the
    high bits and 0x3FF is 10-bit data in the low bits, which would be two stops too dark.
    """
    histogram = np.bincount(active.ravel(), minlength=MAX_CODE + 1)
    total = active.size
    lit = active > limits.black_ceiling
    black_rows = np.count_nonzero(lit, axis=1) < limits.lit_fraction * active.shape[1]
    black_columns = np.count_nonzero(lit, axis=0) < limits.lit_fraction * active.shape[0]
    return ExposureStats(
        mean=float(np.dot(histogram, np.arange(histogram.size)) / total),
        black_fraction=float(histogram[: limits.black_ceiling + 1].sum() / total),
        white_fraction=float(histogram[limits.white_floor :].sum() / total),
        longest_black_rows=_longest_true_run(black_rows),
        longest_black_columns=_longest_true_run(black_columns),
        used_bits=int(np.bitwise_or.reduce(active, axis=None)),
    )


def check_exposure(
    stats: ExposureStats,
    limits: ExposureLimits = ExposureLimits(),
) -> tuple[CheckResult, ...]:
    """Turn exposure statistics into pass or fail results."""
    band = max(stats.longest_black_rows, stats.longest_black_columns)
    return (
        CheckResult(
            "exposure mean",
            limits.min_mean <= stats.mean <= limits.max_mean,
            f"mean {stats.mean:.1f}, allowed {limits.min_mean:g}..{limits.max_mean:g}",
        ),
        CheckResult(
            "bit alignment",
            stats.used_bits > MAX_CODE_10BIT,
            f"used bits {stats.used_bits:#05x}, must reach above {MAX_CODE_10BIT:#05x}",
        ),
        CheckResult(
            "exposure clipping",
            stats.black_fraction <= limits.max_black_fraction
            and stats.white_fraction <= limits.max_white_fraction,
            f"black {stats.black_fraction:.2%} (max {limits.max_black_fraction:.0%}), "
            f"white {stats.white_fraction:.2%} (max {limits.max_white_fraction:.0%})",
        ),
        CheckResult(
            "black bands",
            band <= limits.max_band,
            f"longest black run {stats.longest_black_rows} rows, "
            f"{stats.longest_black_columns} columns (max {limits.max_band})",
        ),
    )


def check_shear(estimate: ShearEstimate, read_pitch: int) -> CheckResult:
    """Turn a shear estimate into a pass or fail result."""
    detail = (
        f"{estimate.shear_per_line:+.2f} px/line, coherence {estimate.coherence:.3f}, "
        f"read pitch {read_pitch}, implied pitch {estimate.implied_pitch(read_pitch):.1f}"
    )
    if estimate.failure is not None:
        detail = f"{estimate.failure}; {detail}"
    return CheckResult("horizontal shear", estimate.passed, detail)


def validate_frame(
    data: bytes,
    geometry: RawGeometry = FULL_AREA_GEOMETRY,
    order: PackingOrder = PackingOrder.LITTLE_ENDIAN,
) -> tuple[CheckResult, ...]:
    """Run every single-frame check on one packed RAW dump."""
    active = crop_active(unpack_raw12(data, geometry, order), geometry)
    shear = check_shear(estimate_shear(active), geometry.pitch)
    return (shear, *check_exposure(measure_exposure(active)))


def _png_chunk(tag: bytes, payload: bytes) -> bytes:
    """Serialise one PNG chunk with its length and CRC."""
    checksum = zlib.crc32(tag + payload) & 0xFFFFFFFF
    return struct.pack(">I", len(payload)) + tag + payload + struct.pack(">I", checksum)


def encode_png_gray8(image: np.ndarray) -> bytes:
    """Encode a 2-D uint8 array as an 8-bit greyscale PNG."""
    if image.ndim != 2 or image.dtype != np.uint8 or image.size == 0:
        raise ValueError("PNG encoder expects a non-empty 2-D uint8 array.")
    height, width = image.shape
    scanlines = np.zeros((height, width + 1), np.uint8)
    scanlines[:, 1:] = image
    header = struct.pack(">IIBBBBB", width, height, 8, 0, 0, 0, 0)
    return b"".join(
        (
            PNG_SIGNATURE,
            _png_chunk(b"IHDR", header),
            _png_chunk(b"IDAT", zlib.compress(scanlines.tobytes(), 6)),
            _png_chunk(b"IEND", b""),
        )
    )


def render_preview(active: np.ndarray, block: int = CFA_PERIOD) -> np.ndarray:
    """Average whole CFA blocks and apply a fixed 2.2 gamma for display."""
    if block < 1 or min(active.shape) < block:
        raise ValueError("Preview block does not fit the image.")
    rows = active.shape[0] // block
    columns = active.shape[1] // block
    tiles = active[: rows * block, : columns * block].reshape(rows, block, columns, block)
    mean = tiles.mean(axis=(1, 3), dtype=np.float64)
    return np.round(255.0 * (mean / MAX_CODE) ** (1 / 2.2)).astype(np.uint8)


def write_preview(path: Path, active: np.ndarray, block: int = CFA_PERIOD) -> None:
    """Write a PNG preview anywhere except the protected input directory."""
    if path.resolve().is_relative_to(PROTECTED_DIR):
        raise ValueError(f"Refusing to write into {PROTECTED_DIR}.")
    path.write_bytes(encode_png_gray8(render_preview(active, block)))


def validate_cadence(
    timestamps_ms: Sequence[float],
    period_ms: float,
    rec_er_count: int,
    frames: int = CADENCE_FRAMES,
    tolerance_ms: float = CADENCE_TOLERANCE_MS,
) -> CadenceReport:
    """Check capture timestamps for count, interval tolerance, drops and REC_ER events."""
    stamps = np.asarray(timestamps_ms, dtype=np.float64)
    if stamps.ndim != 1 or not np.isfinite(stamps).all():
        raise ValueError("Timestamps must be a flat list of finite numbers.")
    intervals = np.diff(stamps)
    errors = np.abs(intervals - period_ms)
    worst = float(errors.max()) if errors.size else float("inf")
    outliers = int(np.count_nonzero(errors > tolerance_ms))
    missing = np.maximum(np.rint(intervals / period_ms) - 1, 0)
    dropped = int(missing.sum())
    checks = (
        CheckResult("cadence length", stamps.size >= frames, f"{stamps.size} of {frames} frames"),
        CheckResult(
            "cadence interval",
            errors.size > 0 and outliers == 0,
            f"{outliers} of {errors.size} intervals outside "
            f"{period_ms:.3f} +/- {tolerance_ms:g} ms, worst error {worst:.3f} ms",
        ),
        CheckResult("dropped frames", dropped == 0, f"{dropped} dropped"),
        CheckResult("REC_ER events", rec_er_count == 0, f"{rec_er_count} reported"),
    )
    return CadenceReport(stamps.size, worst, outliers, dropped, rec_er_count, checks)


def _load_cadence(path: Path, rate: str) -> CadenceReport:
    """Read a JSON object with timestamps_ms and rec_er_count and validate it."""
    record = json.loads(path.read_text(encoding="utf-8"))
    return validate_cadence(
        record["timestamps_ms"], CADENCE_PERIODS_MS[rate], int(record["rec_er_count"])
    )


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint returning 0 when all requested checks pass and 1 otherwise."""
    parser = argparse.ArgumentParser(description="Validate Phase 3 RAW frames and cadence.")
    parser.add_argument("--frame", type=Path, help="12-bit packed RAW slot dump")
    parser.add_argument("--order", choices=[o.value for o in PackingOrder], default="le")
    parser.add_argument("--preview", type=Path, help="PNG file to write from --frame")
    parser.add_argument("--cadence", type=Path, help="JSON with timestamps_ms and rec_er_count")
    parser.add_argument("--rate", choices=sorted(CADENCE_PERIODS_MS), default="23.976")
    args = parser.parse_args(argv)
    if args.frame is None and args.cadence is None:
        parser.error("Give --frame, --cadence or both.")
    checks: list[CheckResult] = []
    if args.frame is not None:
        data = args.frame.read_bytes()
        order = PackingOrder(args.order)
        checks.extend(validate_frame(data, order=order))
        if args.preview is not None:
            write_preview(args.preview, crop_active(unpack_raw12(data, order=order)))
    if args.cadence is not None:
        checks.extend(_load_cadence(args.cadence, args.rate).checks)
    for check in checks:
        print(check.format_line())
    return 0 if all(check.passed for check in checks) else 1


if __name__ == "__main__":
    raise SystemExit(main())
