"""Deterministic validator for Phase 2 and Phase 4 H.265 camera clips.

Phase 2 checks the container and stream with ffprobe, then decodes every frame with ffmpeg.
Phase 4 measures a photographed circle for anamorphic stretch or shear and compares a grey
patch with a stock clip in F-Log2 stops.

Two further checks are optional. The motion check looks for repeated pictures. The field of
view check locates the picture of a stock 16:9 clip inside a 3:2 clip shot from the same
position, which tells a side crop of the stock readout from a true full-sensor readout.

Decode limit: ffmpeg reports broken NAL structure and, when the stream carries picture hash
SEI messages, wrong pixels. Damaged slice data without such hashes can decode silently.

Repeat limit: only a bit-exact repeat has a difference of exactly zero. A lossy encoder codes a
repeated source picture with small changes, so such pairs are listed as near repeats instead.
"""

from __future__ import annotations

import argparse
import enum
import json
import shutil
import subprocess
from collections.abc import Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from fractions import Fraction
from pathlib import Path
from typing import Any

import numpy as np

from opengate.phase1_telemetry import CheckResult

FPS_23976 = Fraction(24000, 1001)
FPS_25000 = Fraction(25, 1)
FRAME_RATES = {"23.976": FPS_23976, "25": FPS_25000}

PIXEL_FORMAT = "yuv422p10le"
LUMA_LEVELS = 1024
TOOL_TIMEOUT_SECONDS = 3600

FLOG2_A = 5.555556
FLOG2_B = 0.064829
FLOG2_C = 0.245281
FLOG2_D = 0.384316
FLOG2_E = 8.799461
FLOG2_F = 0.092864
FLOG2_CUT_SIGNAL = 0.100686685370811

MAX_AXIS_ERROR = 0.01
MIN_CIRCULARITY = 0.99
MAX_EV_DELTA = 0.1
MAX_INTERVAL_ERROR = Fraction(1, 4)
MAX_MEAN_RATE_ERROR = Fraction(1, 10000)

THUMBNAIL_COLUMNS = 390
MIN_MOTION_MAE = 1.0
NEAR_REPEAT_RATIO = 0.25

STOCK_ASPECT = 16 / 9
OPEN_GATE_ASPECT = 3 / 2
MAX_ASPECT_ERROR = 0.01
FULL_SENSOR_WIDTH_RATIO = 7752 / 6264
MAX_WIDTH_RATIO_ERROR = 0.03
MIN_VISIBLE_WIDTH = 0.98
MIN_VERTICAL_EXPANSION = 1.10
MIN_FOV_CORRELATION = 0.5
MIN_FOV_OVERLAP = 0.5
FOV_SCALES = (0.70, 1.30)
FOV_COARSE_COLUMNS = 195
FOV_FINE_COLUMNS = 390
FOV_BASE_COLUMNS = 780
FOV_DETAIL_RADIUS = 4

STREAM_FIELDS = (
    "codec_name,width,height,pix_fmt,level,r_frame_rate,avg_frame_rate,nb_frames,"
    "color_range,sample_aspect_ratio"
)


class VideoToolError(RuntimeError):
    """Raised when ffprobe or ffmpeg is missing, fails or returns unusable output."""


@dataclass(frozen=True)
class ClipSpec:
    """Expected stream properties. Levels are H.265 level_idc values, 183 is level 6.1."""

    width: int = 6240
    height: int = 4160
    fps: Fraction = FPS_23976
    codec: str = "hevc"
    pixel_format: str = PIXEL_FORMAT
    allowed_levels: tuple[int, ...] = (183, 186)


@dataclass(frozen=True)
class ClipProbe:
    """Stream properties and presentation timestamps reported by ffprobe."""

    codec: str
    width: int
    height: int
    pixel_format: str
    level: int
    fps: Fraction
    average_fps: Fraction
    declared_frames: int | None
    color_range: str
    sample_aspect_ratio: str
    frame_times: tuple[Fraction | None, ...]


@dataclass(frozen=True)
class Roi:
    """Rectangular region of interest in pixels."""

    left: int
    top: int
    width: int
    height: int

    def crop(self, image: np.ndarray) -> np.ndarray:
        """Return the region, rejecting rectangles that leave the image."""
        bottom = self.top + self.height
        right = self.left + self.width
        inside = min(self.left, self.top) >= 0 and min(self.width, self.height) > 0
        if not inside or bottom > image.shape[0] or right > image.shape[1]:
            raise ValueError(f"{self} lies outside an image of shape {image.shape}.")
        return image[self.top : bottom, self.left : right]


@dataclass(frozen=True)
class CircleMeasurement:
    """Moment-based shape of the target inside a region of interest.

    axis_ratio is horizontal over vertical extent. principal_ratio is longest over shortest
    extent in any direction, so it also reveals the diagonal stretch caused by shear.
    circularity compares area with spread: 1 for a disc, 0.955 for a square.
    """

    axis_ratio: float
    principal_ratio: float
    circularity: float
    area: int
    touches_border: bool


@dataclass(frozen=True)
class MotionStats:
    """Mean absolute luma differences of neighbouring frames, in 10-bit codes.

    Pairs are named by the index of their later frame. A near repeat differs from zero but
    stays below NEAR_REPEAT_RATIO of both neighbouring pairs.
    """

    pairs: int
    duplicates: tuple[int, ...]
    near_repeats: tuple[int, ...]
    minimum: float
    median: float
    maximum: float


class FovKind(enum.Enum):
    """How the 3:2 view relates to the stock 16:9 view."""

    SIDE_CROP = "side crop of the stock view"
    STOCK_WIDTH = "taller than stock, but not the full sensor width"
    FULL_SENSOR = "full sensor width"
    IMPLAUSIBLE = "wider than the sensor allows, so the camera or zoom moved"


@dataclass(frozen=True)
class FovComparison:
    """Placement of the stock 16:9 view inside the 3:2 view.

    scale is the number of 3:2 pixels per stock pixel for the same object. The ratios are 3:2
    over stock field of view. visible_width is the part of the stock width that the 3:2 view
    still shows, so it also reveals a crop window that is wide enough but off centre.
    """

    scale: float
    horizontal_ratio: float
    vertical_ratio: float
    visible_width: float
    correlation: float

    @property
    def kind(self) -> FovKind:
        """Classify the readout from the horizontal field of view."""
        if self.visible_width < MIN_VISIBLE_WIDTH:
            return FovKind.SIDE_CROP
        error = self.horizontal_ratio / FULL_SENSOR_WIDTH_RATIO - 1.0
        if error < -MAX_WIDTH_RATIO_ERROR:
            return FovKind.STOCK_WIDTH
        return FovKind.IMPLAUSIBLE if error > MAX_WIDTH_RATIO_ERROR else FovKind.FULL_SENSOR


@dataclass(frozen=True)
class LumaFrame:
    """One decoded 10-bit luma plane together with its signal range."""

    luma: np.ndarray
    color_range: str


def find_tool(name: str) -> str:
    """Locate an executable on PATH."""
    path = shutil.which(name)
    if path is None:
        raise VideoToolError(f"'{name}' was not found on PATH.")
    return path


def run_tool(name: str, arguments: Sequence[str]) -> subprocess.CompletedProcess[bytes]:
    """Run ffprobe or ffmpeg without a shell and capture its output."""
    command = [find_tool(name), "-hide_banner", "-v", "error", *arguments]
    try:
        return subprocess.run(
            command,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            check=False,
            timeout=TOOL_TIMEOUT_SECONDS,
        )
    except subprocess.TimeoutExpired as error:
        raise VideoToolError(f"{name} exceeded {TOOL_TIMEOUT_SECONDS} seconds.") from error


def _parse_fraction(text: str) -> Fraction:
    """Parse an ffprobe ratio, mapping undefined values such as 0/0 to zero."""
    try:
        return Fraction(text)
    except (ValueError, ZeroDivisionError):
        return Fraction(0)


def _frame_time(frame: dict[str, Any]) -> Fraction | None:
    """Read a presentation time under its current or pre-5.0 ffprobe name."""
    text = frame.get("pts_time", frame.get("pkt_pts_time", "N/A"))
    return None if text == "N/A" else Fraction(text)


def probe_clip(path: Path, with_frames: bool = True) -> ClipProbe:
    """Collect stream properties of the first video stream and, on request, frame times.

    Listing frame times makes ffprobe decode the whole clip.
    """
    entries = f"stream={STREAM_FIELDS}"
    if with_frames:
        entries = f"{entries}:frame=pts_time,pkt_pts_time"
    result = run_tool(
        "ffprobe",
        ["-select_streams", "v:0", "-show_entries", entries, "-of", "json", str(path)],
    )
    document = json.loads(result.stdout or b"{}")
    streams = document.get("streams", [])
    if result.returncode != 0 or not streams:
        message = result.stderr.decode("utf-8", errors="replace").strip()
        raise VideoToolError(f"ffprobe found no readable video stream: {message}")
    stream = streams[0]
    declared = str(stream.get("nb_frames", ""))
    return ClipProbe(
        codec=stream.get("codec_name", "unknown"),
        width=int(stream.get("width", 0)),
        height=int(stream.get("height", 0)),
        pixel_format=stream.get("pix_fmt", "unknown"),
        level=int(stream.get("level", 0)),
        fps=_parse_fraction(stream.get("r_frame_rate", "0/0")),
        average_fps=_parse_fraction(stream.get("avg_frame_rate", "0/0")),
        declared_frames=int(declared) if declared.isdigit() else None,
        color_range=stream.get("color_range", "unknown"),
        sample_aspect_ratio=stream.get("sample_aspect_ratio", "1:1"),
        frame_times=tuple(_frame_time(frame) for frame in document.get("frames", [])),
    )


def check_stream(probe: ClipProbe, spec: ClipSpec) -> tuple[CheckResult, ...]:
    """Compare the probed stream properties with the specification."""
    size = f"{probe.width}x{probe.height}"
    return (
        CheckResult("codec", probe.codec == spec.codec, f"{probe.codec}, expected {spec.codec}"),
        CheckResult(
            "resolution",
            (probe.width, probe.height) == (spec.width, spec.height),
            f"{size}, expected {spec.width}x{spec.height}",
        ),
        CheckResult(
            "square pixels",
            probe.sample_aspect_ratio == "1:1",
            f"sample aspect ratio {probe.sample_aspect_ratio}",
        ),
        CheckResult(
            "pixel format",
            probe.pixel_format == spec.pixel_format,
            f"{probe.pixel_format}, expected {spec.pixel_format}",
        ),
        CheckResult(
            "level",
            probe.level in spec.allowed_levels,
            f"level_idc {probe.level}, allowed {list(spec.allowed_levels)}",
        ),
        CheckResult(
            "frame rate",
            probe.fps == spec.fps,
            f"{probe.fps} (average {probe.average_fps}), expected {spec.fps}",
        ),
    )


def _count_missing(deltas: Sequence[Fraction], period: Fraction) -> int:
    """Count whole frame periods skipped between neighbouring timestamps."""
    return sum(max(0, round(delta / period) - 1) for delta in deltas)


def check_timeline(probe: ClipProbe, spec: ClipSpec) -> tuple[CheckResult, ...]:
    """Verify that timestamps rise by one frame period with nothing missing."""
    stamps = [stamp for stamp in probe.frame_times if stamp is not None]
    total = len(probe.frame_times)
    complete = len(stamps) == total and total >= 2
    if not complete:
        detail = f"{len(stamps)} of {total} frames carry a timestamp, at least 2 are required"
        return (CheckResult("timestamps", False, detail),)
    period = 1 / spec.fps
    deltas = [later - earlier for earlier, later in zip(stamps, stamps[1:])]
    missing = _count_missing(deltas, period)
    irregular = sum(abs(delta - period) > period * MAX_INTERVAL_ERROR for delta in deltas)
    mean_error = abs((stamps[-1] - stamps[0]) / len(deltas) / period - 1)
    declared = probe.declared_frames
    return (
        CheckResult("timestamps", True, f"{total} frames, all with a timestamp"),
        CheckResult(
            "monotonic timestamps",
            all(delta > 0 for delta in deltas),
            f"smallest step {float(min(deltas)) * 1000:.3f} ms",
        ),
        CheckResult(
            "dropped frames",
            missing == 0 and irregular == 0 and mean_error <= MAX_MEAN_RATE_ERROR,
            f"{missing} missing, {irregular} irregular intervals, "
            f"mean period error {float(mean_error):.6f}",
        ),
        CheckResult(
            "frame count",
            declared is None or declared == total,
            f"decoded {total}, container declares {declared}",
        ),
    )


def check_decode(path: Path) -> CheckResult:
    """Decode the whole stream and fail on any message, because ffmpeg may still exit 0."""
    result = run_tool(
        "ffmpeg",
        ["-err_detect", "crccheck", "-i", str(path), "-map", "0:v:0", "-f", "null", "-"],
    )
    messages = result.stderr.decode("utf-8", errors="replace").split("\n")
    lines = [line.strip() for line in messages if line.strip()]
    detail = f"exit code {result.returncode}, {len(lines)} error lines"
    if lines:
        detail = f"{detail}, first: {lines[0]}"
    return CheckResult("decode", result.returncode == 0 and not lines, detail)


def validate_clip(path: Path, spec: ClipSpec) -> tuple[CheckResult, ...]:
    """Run every Phase 2 check on one clip."""
    try:
        probe = probe_clip(path)
    except VideoToolError as error:
        return (CheckResult("readable clip", False, str(error)),)
    return (*check_stream(probe, spec), *check_timeline(probe, spec), check_decode(path))


def decode_luma(path: Path, frame_index: int = 0) -> LumaFrame:
    """Decode one frame in its native format and return the unscaled 10-bit luma plane.

    Asking ffmpeg for a grey format would run a range conversion, so the native planar frame
    is read and only its luma plane is kept.
    """
    probe = probe_clip(path, with_frames=False)
    if probe.pixel_format != PIXEL_FORMAT:
        raise VideoToolError(f"Expected {PIXEL_FORMAT}, found {probe.pixel_format}.")
    result = run_tool(
        "ffmpeg",
        [
            "-noautorotate", "-i", str(path), "-map", "0:v:0",
            "-vf", f"select=eq(n\\,{frame_index})", "-frames:v", "1",
            "-f", "rawvideo", "-pix_fmt", PIXEL_FORMAT, "-",
        ],
    )
    samples = probe.width * probe.height
    if result.returncode != 0 or len(result.stdout) != samples * 4:
        raise VideoToolError(f"Frame {frame_index} of {path.name} could not be decoded.")
    luma = np.frombuffer(result.stdout, "<u2", count=samples)
    return LumaFrame(luma.reshape(probe.height, probe.width), probe.color_range)


def decode_thumbnails(path: Path) -> np.ndarray:
    """Decode every frame to an area-averaged 10-bit luma thumbnail.

    Passing timestamps through keeps ffmpeg from repeating or dropping frames by itself.
    """
    probe = probe_clip(path, with_frames=False)
    factor = max(1, probe.width // THUMBNAIL_COLUMNS)
    width, height = probe.width // factor, probe.height // factor
    result = run_tool(
        "ffmpeg",
        [
            "-noautorotate", "-i", str(path), "-map", "0:v:0",
            "-vf", f"extractplanes=y,scale={width}:{height}:flags=area",
            "-fps_mode", "passthrough", "-f", "rawvideo", "-pix_fmt", "gray10le", "-",
        ],
    )
    samples = width * height
    if result.returncode != 0 or samples == 0 or len(result.stdout) % (samples * 2):
        raise VideoToolError(f"The frames of {path.name} could not be decoded.")
    return np.frombuffer(result.stdout, "<u2").reshape(-1, height, width)


def measure_motion(frames: np.ndarray) -> MotionStats:
    """Measure how much each frame differs from the one before it."""
    if len(frames) < 2:
        raise ValueError(f"{len(frames)} frames decoded, at least 2 are required.")
    errors = np.array(
        [
            np.abs(later.astype(np.int32) - earlier).mean()
            for earlier, later in zip(frames, frames[1:])
        ]
    )
    padded = np.pad(errors, 1, mode="reflect")
    neighbours = np.minimum(padded[:-2], padded[2:])
    near = (errors > 0.0) & (errors < NEAR_REPEAT_RATIO * neighbours)
    return MotionStats(
        pairs=errors.size,
        duplicates=tuple((np.nonzero(errors == 0.0)[0] + 1).tolist()),
        near_repeats=tuple((np.nonzero(near)[0] + 1).tolist()),
        minimum=float(errors.min()),
        median=float(np.median(errors)),
        maximum=float(errors.max()),
    )


def check_motion(stats: MotionStats) -> tuple[CheckResult, ...]:
    """Fail on bit-exact repeats, and on clips too still to prove that frames advance."""
    repeats = f"{len(stats.duplicates)} exact duplicate pairs of {stats.pairs}"
    if stats.duplicates:
        repeats = f"{repeats}, first at frame {stats.duplicates[0]}"
    near = f"{len(stats.near_repeats)} near repeats (not judged)"
    if stats.near_repeats:
        near = f"{near}, first at frame {stats.near_repeats[0]}"
    return (
        CheckResult(
            "scene motion",
            stats.median >= MIN_MOTION_MAE,
            f"frame-to-frame MAE min {stats.minimum:.3f}, median {stats.median:.3f}, "
            f"max {stats.maximum:.3f} codes, median must reach {MIN_MOTION_MAE:g}",
        ),
        CheckResult("duplicate frames", not stats.duplicates, f"{repeats}; {near}"),
    )


def check_duplicates(path: Path) -> tuple[CheckResult, ...]:
    """Decode a clip and check it for repeated frames."""
    try:
        return check_motion(measure_motion(decode_thumbnails(path)))
    except (VideoToolError, ValueError) as error:
        return (CheckResult("duplicate frames", False, str(error)),)


def otsu_threshold(luma: np.ndarray) -> int:
    """Return the 10-bit code that best separates dark from bright pixels."""
    histogram = np.bincount(luma.ravel(), minlength=LUMA_LEVELS).astype(np.float64)
    codes = np.arange(histogram.size)
    dark = np.cumsum(histogram)
    bright = dark[-1] - dark
    dark_sum = np.cumsum(histogram * codes)
    valid = (dark > 0) & (bright > 0)
    if not valid.any():
        raise ValueError("Region has a single luma value, no target can be separated.")
    dark_mean = dark_sum[valid] / dark[valid]
    bright_mean = (dark_sum[-1] - dark_sum[valid]) / bright[valid]
    variance = dark[valid] * bright[valid] * np.square(dark_mean - bright_mean)
    return int(codes[valid][int(np.argmax(variance))])


def _target_mask(luma: np.ndarray) -> np.ndarray:
    """Segment the target as the class that is in the minority along the region border."""
    dark = luma <= otsu_threshold(luma)
    border = np.concatenate((dark[0], dark[-1], dark[:, 0], dark[:, -1]))
    return ~dark if border.mean() > 0.5 else dark


def _drop_outliers(rows: np.ndarray, columns: np.ndarray) -> tuple[np.ndarray, np.ndarray]:
    """Discard specks far outside the disc that has the same area as the target."""
    for _ in range(3):
        limit = 1.5 * np.sqrt(rows.size / np.pi)
        distance = np.hypot(rows - np.median(rows), columns - np.median(columns))
        keep = distance <= limit
        rows, columns = rows[keep], columns[keep]
    return rows, columns


def measure_circle(luma: np.ndarray, roi: Roi) -> CircleMeasurement:
    """Measure stretch and circularity of a disc-shaped target from second moments."""
    region = roi.crop(luma)
    mask = _target_mask(region)
    rows, columns = _drop_outliers(*np.nonzero(mask))
    vertical = float(np.var(rows))
    horizontal = float(np.var(columns))
    if rows.size < 100 or vertical == 0.0 or horizontal == 0.0:
        raise ValueError("Target is too small to measure.")
    covariance = float(np.mean((rows - rows.mean()) * (columns - columns.mean())))
    middle = (vertical + horizontal) / 2.0
    spread = float(np.hypot((horizontal - vertical) / 2.0, covariance))
    if middle - spread <= 0.0:
        raise ValueError("Target is a line, not a disc.")
    touches = min(rows.min(), columns.min()) == 0 or (
        rows.max() == region.shape[0] - 1 or columns.max() == region.shape[1] - 1
    )
    return CircleMeasurement(
        axis_ratio=float(np.sqrt(horizontal / vertical)),
        principal_ratio=float(np.sqrt((middle + spread) / (middle - spread))),
        circularity=float(rows.size / (4.0 * np.pi * middle)),
        area=int(rows.size),
        touches_border=bool(touches),
    )


def check_geometry(luma: np.ndarray, roi: Roi) -> tuple[CheckResult, ...]:
    """Check that a photographed circle is still a circle."""
    try:
        shape = measure_circle(luma, roi)
    except ValueError as error:
        return (CheckResult("circle target", False, str(error)),)
    return (
        CheckResult(
            "circle target",
            not shape.touches_border,
            f"{shape.area} pixels, touches region border: {shape.touches_border}",
        ),
        CheckResult(
            "aspect ratio",
            abs(shape.axis_ratio - 1.0) <= MAX_AXIS_ERROR,
            f"horizontal/vertical {shape.axis_ratio:.4f}, allowed 1 +/- {MAX_AXIS_ERROR}",
        ),
        CheckResult(
            "stretch in any direction",
            shape.principal_ratio <= 1.0 + MAX_AXIS_ERROR,
            f"longest/shortest {shape.principal_ratio:.4f}, maximum {1.0 + MAX_AXIS_ERROR}",
        ),
        CheckResult(
            "circularity",
            shape.circularity >= MIN_CIRCULARITY,
            f"{shape.circularity:.4f}, minimum {MIN_CIRCULARITY}",
        ),
    )


def flog2_to_linear(signal: np.ndarray) -> np.ndarray:
    """Convert normalised F-Log2 signal to scene-linear reflection, where 0.18 is grey."""
    values = np.asarray(signal, dtype=np.float64)
    logarithmic = (np.power(10.0, (values - FLOG2_D) / FLOG2_C) - FLOG2_B) / FLOG2_A
    return np.where(values >= FLOG2_CUT_SIGNAL, logarithmic, (values - FLOG2_F) / FLOG2_E)


def linear_to_flog2(linear: np.ndarray) -> np.ndarray:
    """Convert scene-linear reflection to normalised F-Log2 signal."""
    values = np.asarray(linear, dtype=np.float64)
    cut = (FLOG2_CUT_SIGNAL - FLOG2_F) / FLOG2_E
    bent = np.maximum(values, cut)
    logarithmic = FLOG2_C * np.log10(FLOG2_A * bent + FLOG2_B) + FLOG2_D
    return np.where(values >= cut, logarithmic, FLOG2_E * values + FLOG2_F)


def normalise_luma(codes: np.ndarray, color_range: str) -> np.ndarray:
    """Scale 10-bit codes to 0..1 for full range, or for video range when tagged tv."""
    values = np.asarray(codes, dtype=np.float64)
    if color_range == "pc":
        return values / 1023.0
    if color_range == "tv":
        return (values - 64.0) / 876.0
    raise ValueError(f"Clip has no usable colour range tag ('{color_range}').")


def measure_ev_delta(test: LumaFrame, reference: LumaFrame, roi: Roi, ref_roi: Roi) -> float:
    """Return the exposure difference in stops between two F-Log2 grey patches."""
    levels: list[float] = []
    for frame, region in ((test, roi), (reference, ref_roi)):
        signal = normalise_luma(region.crop(frame.luma), frame.color_range)
        levels.append(float(flog2_to_linear(signal).mean()))
    if min(levels) <= 0.0:
        raise ValueError("Grey patch is at or below black, stops are undefined.")
    return float(np.log2(levels[0] / levels[1]))


def check_exposure_match(
    test: LumaFrame,
    reference: LumaFrame,
    roi: Roi,
    ref_roi: Roi,
) -> CheckResult:
    """Check that the open-gate clip is as bright as the stock clip."""
    try:
        delta = measure_ev_delta(test, reference, roi, ref_roi)
    except ValueError as error:
        return CheckResult("F-Log2 exposure match", False, str(error))
    return CheckResult(
        "F-Log2 exposure match",
        abs(delta) <= MAX_EV_DELTA,
        f"{delta:+.3f} EV against the reference, allowed +/- {MAX_EV_DELTA}",
    )


def _average_rows(image: np.ndarray, pitch: float) -> np.ndarray:
    """Average rows over adjoining windows of pitch rows, which need not be a whole number."""
    rows = image.shape[0]
    edges = np.arange(int(rows / pitch + 1e-6) + 1) * pitch
    lower = np.minimum(edges.astype(np.int64), rows - 1)
    part = (edges - lower)[:, np.newaxis]
    total = np.zeros((rows + 1, image.shape[1]))
    np.cumsum(image, axis=0, out=total[1:])
    return np.diff(total[lower] * (1.0 - part) + total[lower + 1] * part, axis=0) / pitch


def _resample(image: np.ndarray, pitch: float) -> np.ndarray:
    """Shrink or enlarge an image so that one output pixel covers pitch input pixels."""
    return _average_rows(_average_rows(image, pitch).T, pitch).T


def _local_detail(image: np.ndarray) -> np.ndarray:
    """Subtract the local mean, which removes exposure, shading and vignetting."""
    size = 2 * FOV_DETAIL_RADIUS + 1
    if min(image.shape) <= size:
        raise ValueError("Picture is too small to compare fields of view.")
    mean = image
    for _ in range(2):
        padded = np.pad(mean, ((FOV_DETAIL_RADIUS + 1, FOV_DETAIL_RADIUS), (0, 0)), "edge")
        total = np.cumsum(padded, axis=0)
        mean = ((total[size:] - total[:-size]) / size).T
    return image - mean


def _overlap_lengths(fixed: int, moving: int, size: int) -> np.ndarray:
    """Return the overlap of two spans for each circular shift of the moving one."""
    shifts = np.arange(size)
    shifts = np.where(shifts < fixed, shifts, shifts - size)
    return np.clip(np.minimum(fixed, shifts + moving) - np.maximum(0, shifts), 0, None)


def _locate(fixed: np.ndarray, moving: np.ndarray) -> tuple[float, int, int]:
    """Find the best normalised correlation and the row and column of the moving picture.

    The moving picture may stick out of the fixed one, so each shift is normalised by the
    energy inside its own overlap. Shifts with too little overlap are ignored.
    """
    rows, columns = (
        64 * -(-(a + b) // 64) for a, b in zip(fixed.shape, moving.shape, strict=True)
    )
    spectra = [
        np.fft.rfft2(plane, (rows, columns))
        for plane in (
            fixed, np.square(fixed), np.ones(fixed.shape),
            moving, np.square(moving), np.ones(moving.shape),
        )
    ]
    cross, fixed_energy, moving_energy = (
        np.fft.irfft2(spectra[a] * np.conj(spectra[b]), (rows, columns))
        for a, b in ((0, 3), (1, 5), (2, 4))
    )
    overlap = np.outer(
        _overlap_lengths(fixed.shape[0], moving.shape[0], rows),
        _overlap_lengths(fixed.shape[1], moving.shape[1], columns),
    )
    floor = 1e-6 * max(float(np.square(fixed).sum()), float(np.square(moving).sum()))
    usable = overlap >= MIN_FOV_OVERLAP * moving.size
    usable &= np.minimum(fixed_energy, moving_energy) > floor
    if not usable.any():
        raise ValueError("Pictures have too little detail to compare fields of view.")
    score = np.full(cross.shape, -1.0)
    score[usable] = cross[usable] / np.sqrt(fixed_energy[usable] * moving_energy[usable])
    row, column = np.unravel_index(int(np.argmax(score)), score.shape)
    top = int(row) if row < fixed.shape[0] else int(row) - rows
    left = int(column) if column < fixed.shape[1] else int(column) - columns
    return float(score[row, column]), top, left


def _search_scale(
    stock: np.ndarray, target: np.ndarray, columns: int, scales: np.ndarray
) -> tuple[float, float, float]:
    """Return the best correlation, its scale and the left edge of the stock view in pixels."""
    pitch = max(1.0, target.shape[1] / columns)
    fixed = _local_detail(_resample(target, pitch))
    best = (-1.0, 1.0, 0.0)
    for scale in scales.tolist():
        score, _, left = _locate(fixed, _local_detail(_resample(stock, pitch / scale)))
        best = max(best, (score, scale, left * pitch))
    return best


def _require_aspect(name: str, image: np.ndarray, aspect: float) -> None:
    """Reject a picture with the wrong shape, such as swapped arguments."""
    height, width = image.shape
    if abs(width / height / aspect - 1.0) > MAX_ASPECT_ERROR:
        raise ValueError(f"{name} is {width}x{height}, expected an aspect ratio of {aspect:.3f}.")


def compare_fov_expansion(
    stock_16_9_frame: np.ndarray, opengate_3_2_frame: np.ndarray
) -> FovComparison:
    """Measure how the field of view of a 3:2 luma plane differs from a stock 16:9 one.

    Both frames must show the same static scene from the same position with the same lens
    setting. The stock picture is tried at every scale and position on a coarse grid, then
    refined. Square pixels are assumed, the circle check covers stretched ones.
    """
    _require_aspect("Stock frame", stock_16_9_frame, STOCK_ASPECT)
    _require_aspect("Open gate frame", opengate_3_2_frame, OPEN_GATE_ASPECT)
    pitch = max(1.0, opengate_3_2_frame.shape[1] / FOV_BASE_COLUMNS)
    stock = _resample(stock_16_9_frame, pitch)
    target = _resample(opengate_3_2_frame, pitch)
    coarse = np.arange(FOV_SCALES[0], FOV_SCALES[1] + 0.005, 0.01)
    _, middle, _ = _search_scale(stock, target, FOV_COARSE_COLUMNS, coarse)
    fine = middle + np.arange(-6, 7) * 0.002
    correlation, scale, left = _search_scale(stock, target, FOV_FINE_COLUMNS, fine)
    height, width = opengate_3_2_frame.shape
    stock_width = stock_16_9_frame.shape[1] * scale
    visible = min(width, left * pitch + stock_width) - max(0.0, left * pitch)
    return FovComparison(
        scale=scale,
        horizontal_ratio=width / stock_width,
        vertical_ratio=height / (stock_16_9_frame.shape[0] * scale),
        visible_width=visible / stock_width,
        correlation=correlation,
    )


def check_fov_expansion(fov: FovComparison) -> tuple[CheckResult, ...]:
    """Pass only when the 3:2 view adds height and shows the full sensor width."""
    matched = CheckResult(
        "fov registration",
        fov.correlation >= MIN_FOV_CORRELATION,
        f"correlation {fov.correlation:.3f}, minimum {MIN_FOV_CORRELATION}, "
        f"scale {fov.scale:.4f}",
    )
    if not matched.passed:
        return (matched,)
    return (
        matched,
        CheckResult(
            "side edges kept",
            fov.visible_width >= MIN_VISIBLE_WIDTH,
            f"{fov.visible_width:.1%} of the stock width visible, minimum {MIN_VISIBLE_WIDTH:.0%}",
        ),
        CheckResult(
            "vertical fov expansion",
            fov.vertical_ratio >= MIN_VERTICAL_EXPANSION,
            f"{fov.vertical_ratio:.3f} x stock height, minimum {MIN_VERTICAL_EXPANSION}",
        ),
        CheckResult(
            "full sensor width",
            fov.kind is FovKind.FULL_SENSOR,
            f"{fov.horizontal_ratio:.3f} x stock width, expected {FULL_SENSOR_WIDTH_RATIO:.3f} "
            f"+/- {MAX_WIDTH_RATIO_ERROR:.0%}: {fov.kind.value}",
        ),
    )


def parse_roi(text: str) -> Roi:
    """Parse a left,top,width,height region argument."""
    parts = [int(part) for part in text.split(",")]
    if len(parts) != 4:
        raise ValueError("Region must be given as left,top,width,height.")
    return Roi(*parts)


def _build_parser() -> argparse.ArgumentParser:
    """Create the command-line parser."""
    parser = argparse.ArgumentParser(description="Validate Phase 2 and Phase 4 camera clips.")
    parser.add_argument("clip", type=Path)
    parser.add_argument("--rate", choices=sorted(FRAME_RATES), default="23.976")
    parser.add_argument("--width", type=int, default=6240)
    parser.add_argument("--height", type=int, default=4160)
    parser.add_argument("--frame", type=int, default=0, help="frame index for Phase 4 checks")
    parser.add_argument("--circle-roi", type=parse_roi, help="left,top,width,height")
    parser.add_argument("--grey-roi", type=parse_roi, help="left,top,width,height")
    parser.add_argument("--reference", type=Path, help="stock F-Log2 clip of the same scene")
    parser.add_argument("--reference-roi", type=parse_roi, help="left,top,width,height")
    parser.add_argument(
        "--check-duplicates", action="store_true", help="look for repeated frames in motion"
    )
    parser.add_argument(
        "--compare-fov-stock",
        type=Path,
        metavar="CLIP_16_9",
        help="stock 6.2K 16:9 clip shot from the same position, compared at --frame",
    )
    return parser


def _run_clip_checks(path: Path, spec: ClipSpec, with_duplicates: bool) -> list[CheckResult]:
    """Run the stream checks and, side by side, the optional search for repeated frames."""
    with ThreadPoolExecutor(max_workers=1) as pool:
        repeats = pool.submit(check_duplicates, path) if with_duplicates else None
        checks = list(validate_clip(path, spec))
        return checks if repeats is None else [*checks, *repeats.result()]


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint returning 0 when all requested checks pass and 1 otherwise."""
    parser = _build_parser()
    args = parser.parse_args(argv)
    exposure_inputs = (args.grey_roi, args.reference, args.reference_roi)
    if any(exposure_inputs) and not all(exposure_inputs):
        parser.error("--grey-roi, --reference and --reference-roi must be given together.")
    spec = ClipSpec(width=args.width, height=args.height, fps=FRAME_RATES[args.rate])
    checks = _run_clip_checks(args.clip, spec, args.check_duplicates)
    try:
        if args.circle_roi is not None:
            checks.extend(check_geometry(decode_luma(args.clip, args.frame).luma, args.circle_roi))
        if args.reference is not None:
            test = decode_luma(args.clip, args.frame)
            reference = decode_luma(args.reference, args.frame)
            checks.append(
                check_exposure_match(test, reference, args.grey_roi, args.reference_roi)
            )
        if args.compare_fov_stock is not None:
            stock = decode_luma(args.compare_fov_stock, args.frame)
            target = decode_luma(args.clip, args.frame)
            checks.extend(check_fov_expansion(compare_fov_expansion(stock.luma, target.luma)))
    except (VideoToolError, ValueError) as error:
        checks.append(CheckResult("phase 4 measurement", False, str(error)))
    for check in checks:
        print(check.format_line())
    return 0 if all(check.passed for check in checks) else 1


if __name__ == "__main__":
    raise SystemExit(main())
