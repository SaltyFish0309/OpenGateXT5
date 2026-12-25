"""Synthetic pass and fail tests for the Phase 1, Phase 2/4 and Phase 3 validators.

The clip tests encode real HEVC 10-bit 4:2:2 .MOV files with ffmpeg in a temporary
directory. They fail, rather than skip, when ffmpeg or ffprobe is missing.
"""

from __future__ import annotations

import contextlib
import dataclasses
import io
import json
import struct
import subprocess
import tempfile
import unittest
import zlib
from collections.abc import Sequence
from fractions import Fraction
from pathlib import Path
from unittest import mock

import numpy as np

from opengate import phase1_telemetry as p1
from opengate import phase2_4_video_validator as p24
from opengate import phase3_raw_validator as p3

DOCUMENTED_CROP_ORIGINS = (
    0x8E3B6480, 0x1C008A4A0, 0x90F0F480, 0x1C2BE34A0, 0x93A68480,
    0x1C573C4A0, 0x965C1480, 0x1C82954A0, 0x9911A480, 0x1CADEE4A0,
)
STOCK_AENCYC_PLANE = 0x1D39000
OPEN_GATE_AENCYC_PLANE = 0x2289000
GOOD_TELEMETRY = p1.PoolTelemetry(1, 10, 9, 0xCF, DOCUMENTED_CROP_ORIGINS)

SMALL_GEOMETRY = p3.RawGeometry(
    width=384, lines=300, pitch=592, active_left=6, active_top=12,
    active_width=360, active_lines=276,
)
XTRANS_GAIN = np.array([0.5, 1.0, 0.7])[
    np.array(
        [
            [1, 0, 2, 1, 2, 0], [1, 2, 0, 1, 0, 2], [0, 1, 1, 2, 1, 1],
            [1, 2, 0, 1, 0, 2], [1, 0, 2, 1, 2, 0], [2, 1, 1, 0, 1, 1],
        ]
    )
]

CLIP_WIDTH = 384
CLIP_HEIGHT = 256
CLIP_FRAMES = 24
CIRCLE_ROI = p24.Roi(20, 20, 216, 216)
GREY_ROI = p24.Roi(280, 40, 64, 64)
CLIP_SPEC = p24.ClipSpec(width=CLIP_WIDTH, height=CLIP_HEIGHT)


def failed_names(checks: Sequence[p1.CheckResult]) -> set[str]:
    """Return the names of all failing checks."""
    return {check.name for check in checks if not check.passed}


def run_quietly(entrypoint: object, arguments: list[str]) -> tuple[int, str]:
    """Run a module main function and capture its report."""
    output = io.StringIO()
    with contextlib.redirect_stdout(output):
        code = entrypoint.main(arguments)
    return code, output.getvalue()


def with_dirty_bytes(size: int, start: int, end: int) -> bytes:
    """Return a zeroed buffer whose bytes in [start, end) are non-zero."""
    buffer = np.zeros(size, np.uint8)
    buffer[start:end] = 0x5A
    return buffer.tobytes()


def pack_raw12(pixels: np.ndarray, order: p3.PackingOrder) -> np.ndarray:
    """Pack 12-bit pixels into three-byte pairs, one packed row per picture line."""
    even = pixels[:, 0::2].astype(np.uint16)
    odd = pixels[:, 1::2].astype(np.uint16)
    packed = np.empty((pixels.shape[0], pixels.shape[1] // 2 * 3), np.uint8)
    if order is p3.PackingOrder.LITTLE_ENDIAN:
        groups = (even & 0xFF, (even >> 8) | ((odd & 0x0F) << 4), odd >> 4)
    elif order is p3.PackingOrder.BIG_ENDIAN:
        groups = (even >> 4, ((even & 0x0F) << 4) | (odd >> 8), odd & 0xFF)
    else:
        groups = (even >> 4, odd >> 4, ((odd & 0x0F) << 4) | (even & 0x0F))
    for index, group in enumerate(groups):
        packed[:, index::3] = group
    return packed


def make_scene(lines: int, width: int, seed: int = 7) -> np.ndarray:
    """Create a noisy X-Trans mosaic of random patches with 12-bit codes."""
    rng = np.random.default_rng(seed)
    patches = rng.uniform(400.0, 2400.0, (lines // 40 + 1, width // 24 + 1)).astype(np.float32)
    scene = np.repeat(np.repeat(patches, 40, axis=0), 24, axis=1)[:lines, :width]
    gain = np.tile(XTRANS_GAIN, (lines // 6 + 1, width // 6 + 1))[:lines, :width]
    noise = rng.normal(0.0, 12.0, (lines, width)).astype(np.float32)
    return np.clip(256.0 + scene * gain + noise, 0, 4095).astype(np.uint16)


def to_frame(pixels: np.ndarray, geometry: p3.RawGeometry, source_pitch: int) -> bytes:
    """Store packed lines at source_pitch inside a frame sized for the given geometry."""
    packed = pack_raw12(pixels, p3.PackingOrder.LITTLE_ENDIAN)
    lines = np.zeros((packed.shape[0], source_pitch), np.uint8)
    lines[:, : packed.shape[1]] = packed
    return lines.tobytes().ljust(geometry.frame_bytes, b"\x00")


def read_png_gray8(data: bytes) -> np.ndarray:
    """Decode the greyscale PNG subset produced by the preview writer, checking every CRC."""
    if not data.startswith(p3.PNG_SIGNATURE):
        raise AssertionError("PNG signature is missing.")
    position = len(p3.PNG_SIGNATURE)
    chunks: dict[bytes, bytes] = {}
    while position < len(data):
        length = struct.unpack_from(">I", data, position)[0]
        body = data[position + 4 : position + 8 + length]
        checksum = struct.unpack_from(">I", data, position + 8 + length)[0]
        if zlib.crc32(body) != checksum:
            raise AssertionError("PNG chunk CRC mismatch.")
        chunks[body[:4]] = body[4:]
        position += 12 + length
    width, height = struct.unpack_from(">II", chunks[b"IHDR"])
    rows = np.frombuffer(zlib.decompress(chunks[b"IDAT"]), np.uint8).reshape(height, width + 1)
    if rows[:, 0].any() or b"IEND" not in chunks:
        raise AssertionError("Unexpected PNG filter or missing end chunk.")
    return rows[:, 1:]


def make_chart(stretch: float, shear: float, grey: float) -> np.ndarray:
    """Draw a dark disc and an F-Log2 grey patch as a 10-bit video-range luma plane."""
    rows, columns = np.mgrid[0:CLIP_HEIGHT, 0:CLIP_WIDTH].astype(np.float64)
    vertical = rows - 128.0
    horizontal = (columns - 128.0 - shear * vertical) / stretch
    luma = np.full((CLIP_HEIGHT, CLIP_WIDTH), 600.0)
    luma[np.hypot(vertical, horizontal) <= 80.0] = 200.0
    signal = float(p24.linear_to_flog2(np.array(grey)))
    luma[30:114, 270:354] = 64.0 + 876.0 * signal
    return np.round(luma).astype(np.uint16)


def encode_clip(path: Path, luma: np.ndarray, rate: str, codec_arguments: list[str]) -> None:
    """Encode a static chart with a moving texture strip through a raw video pipe."""
    rng = np.random.default_rng(3)
    chroma = np.full(luma.size, 512, "<u2").tobytes()
    frames: list[bytes] = []
    for _ in range(CLIP_FRAMES):
        frame = luma.copy()
        frame[240:, :] = rng.integers(200, 800, (CLIP_HEIGHT - 240, CLIP_WIDTH))
        frames.append(frame.astype("<u2").tobytes() + chroma)
    command = [
        p24.find_tool("ffmpeg"), "-v", "error", "-y", "-f", "rawvideo",
        "-pix_fmt", "yuv422p10le", "-s", f"{CLIP_WIDTH}x{CLIP_HEIGHT}", "-r", rate,
        "-i", "-", *codec_arguments, "-color_range", "tv", str(path),
    ]
    subprocess.run(command, input=b"".join(frames), check=True, capture_output=True, timeout=120)


def hevc_arguments(level: str = "6.1") -> list[str]:
    """Return x265 options for 10-bit 4:2:2 with picture hashes."""
    parameters = f"level-idc={level}:high-tier=1:hash=1:log-level=none"
    return [
        "-c:v", "libx265", "-preset", "ultrafast", "-crf", "12", "-pix_fmt", "yuv422p10le",
        "-tag:v", "hvc1", "-x265-params", parameters,
    ]


def render_view(sensor_width: float, shape: tuple[int, int], seed: int = 11) -> np.ndarray:
    """Photograph a random wave pattern with a centred window of the given sensor width."""
    rng = np.random.default_rng(seed)
    pitch = sensor_width / shape[1]
    rows = (np.arange(shape[0]) - shape[0] / 2 + 0.5) * pitch
    columns = (np.arange(shape[1]) - shape[1] / 2 + 0.5) * pitch
    luma = np.full(shape, 500.0)
    for _ in range(80):
        length, angle, phase = rng.uniform((150.0, 0.0, 0.0), (1500.0, np.pi, 2 * np.pi))
        across, down = np.cos(angle) * columns, np.sin(angle) * rows
        luma += 12.0 * np.sin((across + down[:, None]) * 2 * np.pi / length + phase)
    return np.clip(np.round(luma + rng.normal(0.0, 4.0, shape)), 0, 1023).astype(np.uint16)


def reencode(source: Path, target: Path, video_filter: str, codec_arguments: list[str]) -> None:
    """Filter a clip and encode the result without adding or dropping frames."""
    command = [
        p24.find_tool("ffmpeg"), "-v", "error", "-y", "-i", str(source),
        "-vf", video_filter, "-fps_mode", "passthrough", *codec_arguments, str(target),
    ]
    subprocess.run(command, check=True, capture_output=True, timeout=120)


def lossless_arguments() -> list[str]:
    """Return x265 options that keep repeated 10-bit 4:2:2 pictures bit-exact."""
    return [
        "-c:v", "libx265", "-preset", "ultrafast", "-pix_fmt", "yuv422p10le",
        "-tag:v", "hvc1", "-x265-params", "lossless=1:log-level=none",
    ]


class Phase1ScalarTests(unittest.TestCase):
    """Pool scalar and slot address checks."""

    def test_documented_crop_origins_pass(self) -> None:
        """Live pool addresses from the static report match the computed crop origins."""
        self.assertEqual(failed_names(p1.verify_scalars(GOOD_TELEMETRY)), set())

    def test_static_list_bases_pass(self) -> None:
        """Unshifted list 0x14 addresses are also stock."""
        telemetry = dataclasses.replace(GOOD_TELEMETRY, slot_addresses=p1.stock_araw_bases())
        self.assertEqual(failed_names(p1.verify_scalars(telemetry)), set())

    def test_each_wrong_scalar_fails_alone(self) -> None:
        """Every scalar is checked independently, including both sensor mode limits."""
        cases = (
            ("pool_flag", 0), ("alt_pool_count", 8), ("recmr_variant", 4),
            ("sensor_mode", 0xCE), ("sensor_mode", 0xD7),
        )
        for field, value in cases:
            with self.subTest(field=field, value=value):
                telemetry = dataclasses.replace(GOOD_TELEMETRY, **{field: value})
                self.assertEqual(failed_names(p1.verify_scalars(telemetry)), {field})
        last = dataclasses.replace(GOOD_TELEMETRY, sensor_mode=0xD6)
        self.assertEqual(failed_names(p1.verify_scalars(last)), set())

    def test_wrong_slot_lists_fail(self) -> None:
        """Shifted, reordered, mixed and short slot lists are rejected."""
        slots = DOCUMENTED_CROP_ORIGINS
        cases = (
            (slots[0] + 0x10, *slots[1:]),
            (slots[1], slots[0], *slots[2:]),
            (p1.stock_araw_bases()[0], *slots[1:]),
            slots[:8],
        )
        for candidate in cases:
            with self.subTest(first=hex(candidate[0]), count=len(candidate)):
                telemetry = dataclasses.replace(GOOD_TELEMETRY, slot_addresses=candidate)
                names = failed_names(p1.verify_scalars(telemetry))
                self.assertEqual(names, {"aRAW slot addresses"})

    def test_pool_entry_dump(self) -> None:
        """Addresses are read at stride 0x30 and truncated dumps are refused."""
        dump = b"".join(
            struct.pack("<Q", slot).ljust(p1.POOL_ENTRY_STRIDE, b"\xff")
            for slot in DOCUMENTED_CROP_ORIGINS
        )
        self.assertEqual(p1.parse_pool_entries(dump), DOCUMENTED_CROP_ORIGINS)
        with self.assertRaises(ValueError):
            p1.parse_pool_entries(dump[:-0x30])


class Phase1CanaryTests(unittest.TestCase):
    """Extension region diff and profile recommendation."""

    @classmethod
    def setUpClass(cls) -> None:
        """Create the shared unchanged dump."""
        cls.quiet = bytes(p1.CH0_EXTENSION.size)

    def test_regions_match_both_profiles(self) -> None:
        """Twelve slots need exactly these regions and ten slots stay in the stock block."""
        stock = 12 * STOCK_AENCYC_PLANE
        for region, base in ((p1.CH0_EXTENSION, 0x18E02000), (p1.CH1_EXTENSION, 0x60259000)):
            self.assertEqual(region.start, base + stock)
            self.assertEqual(region.end, base + 12 * OPEN_GATE_AENCYC_PLANE)
        self.assertLessEqual(10 * OPEN_GATE_AENCYC_PLANE, stock)
        self.assertGreater(11 * OPEN_GATE_AENCYC_PLANE, stock)

    def test_clean_regions_recommend_profile_a(self) -> None:
        """Two unchanged regions allow the 12-slot layout."""
        diffs = [
            p1.diff_canary(region, self.quiet, self.quiet)
            for region in (p1.CH0_EXTENSION, p1.CH1_EXTENSION)
        ]
        self.assertTrue(all(diff.clean for diff in diffs))
        self.assertEqual(p1.recommend_profile(diffs), p1.PROFILE_A)

    def test_single_changed_byte_recommends_profile_b(self) -> None:
        """One changed byte at either end of a region is located and blocks profile A."""
        clean = p1.diff_canary(p1.CH0_EXTENSION, self.quiet, self.quiet)
        for offset in (0, p1.CH1_EXTENSION.size - 1):
            with self.subTest(offset=offset):
                after = with_dirty_bytes(p1.CH1_EXTENSION.size, offset, offset + 1)
                dirty = p1.diff_canary(p1.CH1_EXTENSION, self.quiet, after)
                self.assertEqual((dirty.first_changed, dirty.last_changed), (offset, offset))
                self.assertIn(hex(p1.CH1_EXTENSION.start + offset), dirty.describe())
                self.assertEqual(p1.recommend_profile([clean, dirty]), p1.PROFILE_B)

    def test_incomplete_evidence_recommends_profile_b(self) -> None:
        """A truncated dump or a missing region can never count as clean."""
        clean = p1.diff_canary(p1.CH0_EXTENSION, self.quiet, self.quiet)
        short = p1.diff_canary(p1.CH1_EXTENSION, self.quiet[:-1], self.quiet[:-1])
        self.assertFalse(short.clean)
        self.assertEqual(p1.recommend_profile([clean, short]), p1.PROFILE_B)
        self.assertEqual(p1.recommend_profile([clean, clean]), p1.PROFILE_B)
        self.assertEqual(p1.recommend_profile([]), p1.PROFILE_B)


class Phase1HighWaterTests(unittest.TestCase):
    """Dirty high-water marks and the 4160-line extrapolation."""

    def test_high_water_is_last_difference(self) -> None:
        """The mark ignores clean gaps and supports both baseline types."""
        after = with_dirty_bytes(4096, 100, 200)
        self.assertEqual(p1.dirty_high_water(after, bytes(4096)), 200)
        self.assertEqual(p1.dirty_high_water(after, 0), 200)
        self.assertEqual(p1.dirty_high_water(bytes(4096), 0), 0)
        self.assertEqual(p1.dirty_high_water(b"\xaa" * 7 + b"\x00", 0xAA), 8)
        with self.assertRaises(ValueError):
            p1.dirty_high_water(after, bytes(10))

    def test_extrapolation_reproduces_reference_formula(self) -> None:
        """Scaling uses 64-line units, so 3510 lines count as 3520."""
        payload = 15856 * 3520
        self.assertEqual(p1.extrapolate_high_water(payload, 0), 15856 * 4160)
        self.assertEqual(p1.extrapolate_high_water(0xB00 + payload, 0xB00), 0xB00 + 15856 * 4160)
        self.assertEqual(p1.extrapolate_high_water(100, 0xB00), 100)
        with self.assertRaises(ValueError):
            p1.extrapolate_high_water(payload, 0, recorded_lines=0)

    def test_full_reference_payload_passes(self) -> None:
        """A fully used stock a265Ref fits the planned slot for both chroma offsets."""
        plan = p1.A265_REF
        for prefix, margin in ((0xB00, 2304), (0xC00, 2001)):
            with self.subTest(prefix=hex(prefix)):
                after = with_dirty_bytes(plan.stock_size, prefix, prefix + 15856 * 3520)
                report = p1.evaluate_buffer(plan, after, 0)
                self.assertTrue(report.passed, report.to_check().detail)
                self.assertEqual(report.margin, margin)

    def test_tile_payload_passes(self) -> None:
        """A tile buffer used up to its guard page fits the enlarged slot."""
        after = with_dirty_bytes(p1.A265_TILE.stock_size, 0, 0x10000)
        report = p1.evaluate_buffer(p1.A265_TILE, after, 0)
        self.assertTrue(report.passed)
        self.assertEqual(report.extrapolated, 77452)

    def test_unusable_measurements_fail(self) -> None:
        """Saturated, untouched and truncated buffers are never extrapolated to a pass."""
        plan = p1.A265_TILE
        cases = (
            (with_dirty_bytes(plan.stock_size, 0, plan.stock_size), "guard page"),
            (with_dirty_bytes(plan.stock_size, 0, 0x10001), "guard page"),
            (bytes(plan.stock_size), "no dirty bytes"),
            (bytes(plan.stock_size - 1), "expected the full stock slot"),
        )
        for after, reason in cases:
            with self.subTest(reason=reason, size=len(after)):
                report = p1.evaluate_buffer(plan, after, 0)
                self.assertFalse(report.passed)
                self.assertIn(reason, report.to_check().detail)

    def test_small_margin_fails(self) -> None:
        """Keeping the stock slot size at 4160 lines is rejected."""
        plan = dataclasses.replace(p1.A265_TILE, planned_size=p1.A265_TILE.stock_size)
        report = p1.evaluate_buffer(plan, with_dirty_bytes(plan.stock_size, 0, 0x10000), 0)
        self.assertLess(report.margin, 0)
        self.assertIn("safety margin", report.to_check().detail)


class Phase1ManifestTests(unittest.TestCase):
    """End-to-end validation of a dump directory."""

    def setUp(self) -> None:
        """Write a passing dump set with tiny scalars and full-size regions."""
        holder = tempfile.TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        self.root = Path(holder.name)
        quiet = bytes(p1.CH0_EXTENSION.size)
        (self.root / "quiet.bin").write_bytes(quiet)
        reference = with_dirty_bytes(p1.A265_REF.stock_size, 0xB00, 0x3000000)
        (self.root / "ref.bin").write_bytes(reference)
        (self.root / "tile.bin").write_bytes(with_dirty_bytes(p1.A265_TILE.stock_size, 0, 0x9000))
        pair = {"before": "quiet.bin", "after": "quiet.bin"}
        self.manifest = {
            "scalars": {
                "pool_flag": 1,
                "alt_pool_count": "10",
                "recmr_variant": 9,
                "sensor_mode": "0xCF",
                "slot_addresses": [hex(slot) for slot in DOCUMENTED_CROP_ORIGINS],
            },
            "canary": {"ch0": pair, "ch1": pair},
            "buffers": {
                "a265Ref": [{"after": "ref.bin", "fill_byte": 0}] * 2,
                "a265Tile": [{"after": "tile.bin", "fill_byte": "0x00"}],
            },
        }

    def run_manifest(self) -> tuple[int, str]:
        """Write the current manifest and run the command-line entrypoint."""
        path = self.root / "manifest.json"
        path.write_text(json.dumps(self.manifest), encoding="utf-8")
        return run_quietly(p1, [str(path)])

    def test_complete_dump_set(self) -> None:
        """A good set passes, and a wrong scalar makes the profile non-actionable."""
        code, text = self.run_manifest()
        self.assertEqual(code, 0, text)
        self.assertTrue(text.rstrip().endswith(p1.PROFILE_A), text)
        self.manifest["scalars"]["pool_flag"] = 0
        code, text = self.run_manifest()
        self.assertEqual(code, 1)
        self.assertIn("NOT ACTIONABLE", text)

    def test_missing_buffer_measurement_fails(self) -> None:
        """An empty buffer list cannot pass unnoticed."""
        self.manifest["buffers"]["a265Tile"] = []
        code, text = self.run_manifest()
        self.assertEqual(code, 1)
        self.assertIn("[FAIL] encoder buffer coverage", text)


class Phase3UnpackTests(unittest.TestCase):
    """12-bit unpacking and PNG output."""

    def test_known_bytes(self) -> None:
        """Each bit order decodes one hand-computed byte triple."""
        geometry = p3.RawGeometry(2, 1, 3, 0, 0, 2, 1)
        expected = {
            p3.PackingOrder.LITTLE_ENDIAN: [0x412, 0x563],
            p3.PackingOrder.BIG_ENDIAN: [0x123, 0x456],
            p3.PackingOrder.MIPI: [0x126, 0x345],
        }
        for order, pixels in expected.items():
            with self.subTest(order=order):
                decoded = p3.unpack_raw12(b"\x12\x34\x56", geometry, order)
                self.assertEqual(decoded.tolist(), [pixels])

    def test_round_trip_with_pitch_padding(self) -> None:
        """All bit orders survive a round trip and padding bytes are ignored."""
        rng = np.random.default_rng(1)
        pixels = rng.integers(0, 4096, (300, 384)).astype(np.uint16)
        for order in p3.PackingOrder:
            with self.subTest(order=order):
                lines = np.full((300, SMALL_GEOMETRY.pitch), 0xEE, np.uint8)
                lines[:, :576] = pack_raw12(pixels, order)
                decoded = p3.unpack_raw12(lines.tobytes(), SMALL_GEOMETRY, order)
                np.testing.assert_array_equal(decoded, pixels)

    def test_bad_input_is_refused(self) -> None:
        """Short frames and impossible geometries raise."""
        with self.assertRaises(ValueError):
            p3.unpack_raw12(bytes(SMALL_GEOMETRY.frame_bytes - 1), SMALL_GEOMETRY)
        for change in ({"pitch": 574}, {"active_left": 25}, {"active_top": 25}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                dataclasses.replace(SMALL_GEOMETRY, **change)

    def test_full_area_geometry(self) -> None:
        """The active window ends on the edges of the 7784x5250 DMA frame."""
        geometry = p3.FULL_AREA_GEOMETRY
        self.assertEqual(geometry.frame_bytes, 61_992_000)
        self.assertEqual(geometry.active_left + geometry.active_width, 7784)
        self.assertEqual(geometry.active_top + geometry.active_lines, 5250)

    def test_png_preview(self) -> None:
        """The preview is a valid PNG with the expected size and tone order."""
        active = np.zeros((12, 18), np.uint16)
        active[:, 6:12] = 1024
        active[:, 12:] = 4095
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "preview.png"
            p3.write_preview(path, active)
            image = read_png_gray8(path.read_bytes())
        self.assertEqual(image.tolist(), [[0, 136, 255]] * 2)

    def test_preview_refuses_protected_directory(self) -> None:
        """The writer never creates files next to the protected inputs."""
        target = p3.PROTECTED_DIR / "nested" / "preview.png"
        with self.assertRaises(ValueError):
            p3.write_preview(target, np.zeros((6, 6), np.uint16))
        self.assertFalse(target.exists())


class Phase3FullFrameTests(unittest.TestCase):
    """Full-size frames, including the documented pitch mismatch."""

    @classmethod
    def setUpClass(cls) -> None:
        """Render one 7784x5250 capture."""
        cls.capture = make_scene(5250, 7784)

    def test_matching_pitch_passes(self) -> None:
        """A capture stored at 11808 bytes per line passes every check."""
        frame = to_frame(self.capture, p3.FULL_AREA_GEOMETRY, 11808)
        checks = p3.validate_frame(frame)
        self.assertEqual(failed_names(checks), set(), [c.format_line() for c in checks])

    def test_11676_pitch_read_at_11808_is_caught(self) -> None:
        """The stock DMA pitch shears by exactly 88 pixels per line and must fail."""
        frame = to_frame(self.capture, p3.FULL_AREA_GEOMETRY, 11676)
        estimate = p3.estimate_shear(p3.crop_active(p3.unpack_raw12(frame)))
        self.assertEqual(estimate.shear_per_line, -88.0)
        self.assertEqual(estimate.implied_pitch(11808), 11676.0)
        self.assertEqual(estimate.failure, "sheared")
        self.assertIn("horizontal shear", failed_names(p3.validate_frame(frame)))

    def test_command_line_with_preview(self) -> None:
        """The CLI validates a frame file and writes a readable preview."""
        with tempfile.TemporaryDirectory() as folder:
            frame = Path(folder) / "frame.bin"
            preview = Path(folder) / "preview.png"
            frame.write_bytes(to_frame(self.capture, p3.FULL_AREA_GEOMETRY, 11808))
            arguments = ["--frame", str(frame), "--preview", str(preview)]
            code, text = run_quietly(p3, arguments)
            image = read_png_gray8(preview.read_bytes())
        self.assertEqual(code, 0, text)
        self.assertEqual(image.shape, (864, 1292))
        self.assertGreater(float(image.std()), 5.0)


class Phase3ShearTests(unittest.TestCase):
    """Shear detector behaviour on small images."""

    def test_smallest_real_pitch_error_fails(self) -> None:
        """One three-byte group per line, in either direction, is detected."""
        scene = make_scene(300, 1200)
        for shift in (-2, 2):
            with self.subTest(shift=shift):
                rows = [np.roll(row, shift * index) for index, row in enumerate(scene)]
                estimate = p3.estimate_shear(np.stack(rows))
                self.assertEqual(estimate.shear_per_line, float(shift))
                self.assertFalse(estimate.passed)

    def test_diagonal_content_passes(self) -> None:
        """An unrepeated 45 degree edge pattern is content, not a pitch error."""
        source = make_scene(1, 2000)[0]
        rows = [source[index : index + 1200] for index in range(300)]
        estimate = p3.estimate_shear(np.stack(rows))
        self.assertEqual(estimate.shear_per_line, -1.0)
        self.assertTrue(estimate.passed)

    def test_featureless_frames_are_inconclusive(self) -> None:
        """Constant and pure-noise frames fail instead of passing silently."""
        noise = np.random.default_rng(5).integers(800, 900, (300, 1200)).astype(np.uint16)
        for image in (np.full((300, 1200), 900, np.uint16), noise):
            estimate = p3.estimate_shear(image)
            self.assertFalse(estimate.passed)
            self.assertEqual(estimate.failure, "inconclusive, not enough texture")

    def test_repeating_texture_is_ambiguous(self) -> None:
        """A shear of one whole texture period cannot be told from a straight frame."""
        limits = p3.ShearLimits()
        estimate = p3.ShearEstimate(-252, 0.90, 0.89, limits)
        self.assertEqual(estimate.failure, "inconclusive, repeating texture")
        with self.assertRaises(ValueError):
            p3.estimate_shear(np.zeros((6, 1200), np.uint16))


class Phase3ExposureTests(unittest.TestCase):
    """Histogram and black-band checks."""

    def setUp(self) -> None:
        """Create a well-exposed active window."""
        self.active = make_scene(276, 360)

    def exposure_failures(self, image: np.ndarray) -> set[str]:
        """Return the failing exposure checks of an image."""
        return failed_names(p3.check_exposure(p3.measure_exposure(image)))

    def test_normal_exposure_passes(self) -> None:
        """A normal frame passes and uses all twelve bits."""
        self.assertEqual(self.exposure_failures(self.active), set())
        self.assertEqual(p3.measure_exposure(self.active).used_bits, 0xFFF)

    def test_black_bands_fail(self) -> None:
        """Unwritten rows and pedestal-level columns are found, short runs are tolerated."""
        rows = self.active.copy()
        rows[-9:] = 0
        columns = self.active.copy()
        columns[:, 100:120] = 256
        short = self.active.copy()
        short[:8] = 0
        self.assertEqual(p3.measure_exposure(rows).longest_black_rows, 9)
        self.assertEqual(p3.measure_exposure(columns).longest_black_columns, 20)
        self.assertEqual(self.exposure_failures(rows), {"black bands"})
        self.assertEqual(self.exposure_failures(columns), {"black bands"})
        self.assertEqual(self.exposure_failures(short), set())

    def test_bad_exposure_fails(self) -> None:
        """Low-aligned 10-bit data and blown highlights are rejected."""
        dark = self.active >> 2
        self.assertEqual(self.exposure_failures(dark), {"bit alignment"})
        self.assertEqual(p3.measure_exposure(dark).used_bits, 0x3FF)
        self.assertEqual(p3.measure_exposure(self.active & 0xFFC).used_bits, 0xFFC)
        blown = np.full_like(self.active, 4095)
        self.assertEqual(self.exposure_failures(blown), {"exposure mean", "exposure clipping"})


class Phase3CadenceTests(unittest.TestCase):
    """100-frame timestamp cadence checks."""

    def test_both_rates_pass_with_jitter(self) -> None:
        """Jitter below the tolerance passes at 23.976p and 25p."""
        for period in (p3.PERIOD_23976_MS, p3.PERIOD_25000_MS):
            stamps = np.arange(100) * period + np.tile([0.0, 0.49], 50)
            with self.subTest(period=period):
                report = p3.validate_cadence(stamps.tolist(), period, 0)
                self.assertTrue(report.passed, report)
                self.assertAlmostEqual(report.worst_error_ms, 0.49, places=6)

    def test_each_fault_is_reported(self) -> None:
        """Jitter, a drop, REC_ER, a short run and the wrong rate each fail."""
        period = p3.PERIOD_23976_MS
        good = np.arange(100) * period
        jitter = good.copy()
        jitter[50] += 0.51
        dropped = np.delete(np.arange(101) * period, 40)
        cases = (
            (jitter, 0, {"cadence interval"}),
            (dropped, 0, {"cadence interval", "dropped frames"}),
            (good, 1, {"REC_ER events"}),
            (good[:99], 0, {"cadence length"}),
            (np.arange(100) * p3.PERIOD_25000_MS, 0, {"cadence interval"}),
            (good[:1], 0, {"cadence length", "cadence interval"}),
        )
        for stamps, errors, expected in cases:
            with self.subTest(expected=expected, frames=stamps.size):
                report = p3.validate_cadence(stamps.tolist(), period, errors)
                self.assertEqual(failed_names(report.checks), expected)
        self.assertEqual(p3.validate_cadence(dropped.tolist(), period, 0).dropped_frames, 1)
        with self.assertRaises(ValueError):
            p3.validate_cadence([0.0, float("nan")], period, 0)

    def test_command_line(self) -> None:
        """The CLI validates a cadence file against the requested rate."""
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "cadence.json"
            record = {"timestamps_ms": [40.0 * n for n in range(100)], "rec_er_count": 0}
            path.write_text(json.dumps(record), encoding="utf-8")
            self.assertEqual(run_quietly(p3, ["--cadence", str(path), "--rate", "25"])[0], 0)
            self.assertEqual(run_quietly(p3, ["--cadence", str(path)])[0], 1)


class Phase2LogicTests(unittest.TestCase):
    """Timeline and tool handling without real clips."""

    def make_probe(self, times: Sequence[Fraction | None]) -> p24.ClipProbe:
        """Build a probe that matches CLIP_SPEC apart from its timestamps."""
        return p24.ClipProbe(
            codec="hevc", width=CLIP_WIDTH, height=CLIP_HEIGHT, pixel_format="yuv422p10le",
            level=183, fps=p24.FPS_23976, average_fps=p24.FPS_23976,
            declared_frames=len(times), color_range="tv", sample_aspect_ratio="1:1",
            frame_times=tuple(times),
        )

    def test_timeline_faults(self) -> None:
        """Repeated, reversed, missing, absent and slowly drifting timestamps fail."""
        period = 1 / p24.FPS_23976
        good = [index * period for index in range(100)]
        self.assertEqual(failed_names(p24.check_timeline(self.make_probe(good), CLIP_SPEC)), set())
        repeated = [*good[:50], good[49], *good[50:]]
        reversed_pair = [*good[:10], good[11], good[10], *good[12:]]
        drift = [stamp * Fraction(1001, 1000) for stamp in good]
        cases = (
            (repeated, {"monotonic timestamps", "dropped frames"}),
            (reversed_pair, {"monotonic timestamps", "dropped frames"}),
            (good[:20] + good[21:], {"dropped frames"}),
            (drift, {"dropped frames"}),
            ([*good[:5], None], {"timestamps"}),
            ([], {"timestamps"}),
        )
        for times, expected in cases:
            with self.subTest(expected=expected, frames=len(times)):
                checks = p24.check_timeline(self.make_probe(times), CLIP_SPEC)
                self.assertEqual(failed_names(checks), expected)

    def test_frame_count_mismatch(self) -> None:
        """Fewer decoded frames than the container declares is a failure."""
        times = [index / p24.FPS_23976 for index in range(10)]
        probe = dataclasses.replace(self.make_probe(times), declared_frames=11)
        self.assertEqual(failed_names(p24.check_timeline(probe, CLIP_SPEC)), {"frame count"})

    def test_missing_tool(self) -> None:
        """A missing executable becomes a failing check, not a crash."""
        with mock.patch.object(p24.shutil, "which", return_value=None):
            checks = p24.validate_clip(Path("clip.mov"), CLIP_SPEC)
        self.assertEqual(failed_names(checks), {"readable clip"})


class Phase4MeasurementTests(unittest.TestCase):
    """Circle geometry and F-Log2 maths on synthetic luma planes."""

    def test_circle_passes_with_specks(self) -> None:
        """A disc passes, even with a few isolated dark pixels in the region."""
        chart = make_chart(1.0, 0.0, 0.18)
        chart[22:26, 22:26] = 100
        checks = p24.check_geometry(chart, CIRCLE_ROI)
        self.assertEqual(failed_names(checks), set(), checks)

    def test_distorted_targets_fail(self) -> None:
        """Horizontal stretch, diagonal shear, squares and cut-off discs are rejected."""
        stretched = p24.check_geometry(make_chart(1.03, 0.0, 0.18), CIRCLE_ROI)
        self.assertEqual(failed_names(stretched), {"aspect ratio", "stretch in any direction"})
        sheared = p24.check_geometry(make_chart(1.0, 0.05, 0.18), CIRCLE_ROI)
        self.assertIn("stretch in any direction", failed_names(sheared))
        square = np.full((256, 256), 600, np.uint16)
        square[60:180, 60:180] = 200
        names = failed_names(p24.check_geometry(square, p24.Roi(0, 0, 256, 256)))
        self.assertEqual(names, {"circularity"})
        cut = p24.check_geometry(make_chart(1.0, 0.0, 0.18), p24.Roi(60, 20, 176, 216))
        self.assertIn("circle target", failed_names(cut))
        blank = p24.check_geometry(np.full((256, 256), 500, np.uint16), p24.Roi(0, 0, 256, 256))
        self.assertEqual(failed_names(blank), {"circle target"})

    def test_flog2_reference_points(self) -> None:
        """The curve reproduces the published 10-bit codes for 0, 18 and 90 percent."""
        codes = np.round(p24.linear_to_flog2(np.array([0.0, 0.18, 0.9])) * 1023)
        self.assertEqual(codes.tolist(), [95.0, 400.0, 570.0])
        linear = np.geomspace(1e-4, 7.0, 200)
        round_trip = p24.flog2_to_linear(p24.linear_to_flog2(linear))
        np.testing.assert_allclose(round_trip, linear, rtol=1e-4, atol=1e-7)

    def test_exposure_match_limits(self) -> None:
        """Small differences pass, larger ones and unknown colour ranges fail."""
        reference = p24.LumaFrame(make_chart(1.0, 0.0, 0.18), "tv")
        cases = ((0.18 * 2**0.05, "tv", True), (0.18 * 2**0.2, "tv", False), (0.18, "?", False))
        for grey, color_range, expected in cases:
            with self.subTest(grey=grey, color_range=color_range):
                frame = p24.LumaFrame(make_chart(1.0, 0.0, grey), color_range)
                check = p24.check_exposure_match(frame, reference, GREY_ROI, GREY_ROI)
                self.assertEqual(check.passed, expected, check.detail)

    def test_region_parsing(self) -> None:
        """Malformed and out-of-frame regions raise."""
        self.assertEqual(p24.parse_roi("1,2,3,4"), p24.Roi(1, 2, 3, 4))
        with self.assertRaises(ValueError):
            p24.parse_roi("1,2,3")
        for roi in (p24.Roi(-1, 0, 5, 5), p24.Roi(0, 0, 0, 5), p24.Roi(6, 0, 5, 5)):
            with self.subTest(roi=roi), self.assertRaises(ValueError):
                roi.crop(np.zeros((10, 10), np.uint16))


class MotionTests(unittest.TestCase):
    """Repeated-frame detection on synthetic thumbnails."""

    def setUp(self) -> None:
        """Create twelve unrelated frames, so every pair shows strong motion."""
        self.frames = np.random.default_rng(2).integers(0, 1024, (12, 20, 30)).astype(np.uint16)

    def test_moving_frames_pass(self) -> None:
        """Statistics match hand-computed differences and nothing is flagged."""
        ramp = np.array([0, 4, 10, 13], np.uint16)[:, None, None] * np.ones((1, 4, 6), np.uint16)
        stats = p24.measure_motion(ramp)
        self.assertEqual((stats.minimum, stats.median, stats.maximum), (3.0, 4.0, 6.0))
        self.assertEqual((stats.pairs, stats.duplicates, stats.near_repeats), (3, (), ()))
        self.assertEqual(failed_names(p24.check_motion(p24.measure_motion(self.frames))), set())

    def test_exact_repeats_fail(self) -> None:
        """Every bit-exact repeat is counted and located, also at both ends of the clip."""
        repeats = np.repeat(self.frames, [2, 1, 1, 1, 1, 3, 1, 1, 1, 1, 1, 2], axis=0)
        stats = p24.measure_motion(repeats)
        self.assertEqual(stats.duplicates, (1, 7, 8, 15))
        self.assertEqual(stats.near_repeats, ())
        checks = p24.check_motion(stats)
        self.assertEqual(failed_names(checks), {"duplicate frames"})
        self.assertIn("4 exact duplicate pairs of 15, first at frame 1", checks[1].detail)

    def test_one_changed_pixel_is_only_a_near_repeat(self) -> None:
        """The smallest possible change is not an exact repeat, but it is still listed."""
        frames = np.insert(self.frames, 6, self.frames[5], axis=0)
        frames[6, 0, 0] ^= 1
        stats = p24.measure_motion(frames)
        self.assertEqual((stats.duplicates, stats.near_repeats), ((), (6,)))
        self.assertEqual(failed_names(p24.check_motion(stats)), set())

    def test_still_scene_is_inconclusive(self) -> None:
        """A clip without motion never passes, whether or not its frames are identical."""
        frozen = np.full((8, 20, 30), 500, np.uint16)
        names = failed_names(p24.check_motion(p24.measure_motion(frozen)))
        self.assertEqual(names, {"scene motion", "duplicate frames"})
        frozen[1::2, :10] += 1
        names = failed_names(p24.check_motion(p24.measure_motion(frozen)))
        self.assertEqual(names, {"scene motion"})

    def test_short_or_unreadable_clips_fail(self) -> None:
        """A single frame and a missing tool are failures, not crashes."""
        with self.assertRaises(ValueError):
            p24.measure_motion(self.frames[:1])
        with mock.patch.object(p24.shutil, "which", return_value=None):
            checks = p24.check_duplicates(Path("clip.mov"))
        self.assertEqual(failed_names(checks), {"duplicate frames"})


class FovExpansionTests(unittest.TestCase):
    """Side crop, taller crop and full sensor told apart on synthetic views."""

    STOCK_SHAPE = (162, 288)
    OPEN_SHAPE = (192, 288)

    @classmethod
    def setUpClass(cls) -> None:
        """Photograph the scene with the stock 6.2K 16:9 readout."""
        cls.stock = render_view(6264, cls.STOCK_SHAPE)

    def test_known_readouts(self) -> None:
        """Each readout gives its geometric ratios and fails exactly its own checks."""
        cases = (
            (7752, p24.FovKind.FULL_SENSOR, set()),
            (6264, p24.FovKind.STOCK_WIDTH, {"full sensor width"}),
            (
                5292,
                p24.FovKind.SIDE_CROP,
                {"side edges kept", "vertical fov expansion", "full sensor width"},
            ),
            (8400, p24.FovKind.IMPLAUSIBLE, {"full sensor width"}),
        )
        for sensor_width, kind, expected in cases:
            with self.subTest(sensor_width=sensor_width):
                view = render_view(sensor_width, self.OPEN_SHAPE)
                fov = p24.compare_fov_expansion(self.stock, view)
                ratio = sensor_width / 6264
                self.assertAlmostEqual(fov.horizontal_ratio, ratio, delta=0.01 * ratio)
                self.assertAlmostEqual(fov.vertical_ratio, ratio * 32 / 27, delta=0.02 * ratio)
                self.assertAlmostEqual(fov.visible_width, min(1.0, ratio), delta=0.015)
                self.assertIs(fov.kind, kind)
                self.assertEqual(failed_names(p24.check_fov_expansion(fov)), expected)

    def test_exposure_change_and_off_centre_window(self) -> None:
        """Brightness does not matter, but a shifted window that loses one edge fails."""
        view = render_view(7752, self.OPEN_SHAPE)
        brighter = (view * 0.8 + 150.0).astype(np.uint16)
        fov = p24.compare_fov_expansion(self.stock, brighter)
        self.assertEqual(failed_names(p24.check_fov_expansion(fov)), set())
        wide = render_view(7752 * 1.25, (240, 360))
        fov = p24.compare_fov_expansion(self.stock, wide[24:216, 72:])
        self.assertAlmostEqual(fov.horizontal_ratio, p24.FULL_SENSOR_WIDTH_RATIO, delta=0.015)
        self.assertIs(fov.kind, p24.FovKind.SIDE_CROP)
        names = failed_names(p24.check_fov_expansion(fov))
        self.assertEqual(names, {"side edges kept", "full sensor width"})

    def test_unusable_pictures(self) -> None:
        """Other scenes are inconclusive, flat or swapped pictures raise."""
        other = render_view(7752, self.OPEN_SHAPE, seed=12)
        checks = p24.check_fov_expansion(p24.compare_fov_expansion(self.stock, other))
        self.assertEqual([check.name for check in checks], ["fov registration"])
        self.assertFalse(checks[0].passed)
        with self.assertRaises(ValueError):
            p24.compare_fov_expansion(self.stock, np.full(self.OPEN_SHAPE, 500, np.uint16))
        with self.assertRaises(ValueError):
            p24.compare_fov_expansion(other, self.stock)
        with self.assertRaises(ValueError):
            p24.compare_fov_expansion(self.stock[:9, :16], other[:8, :12])


class VideoIntegrationTests(unittest.TestCase):
    """Real HEVC 10-bit 4:2:2 .MOV clips encoded, probed and decoded with ffmpeg."""

    @classmethod
    def setUpClass(cls) -> None:
        """Encode one correct clip and one stretched, two stops darker clip."""
        holder = tempfile.TemporaryDirectory()
        cls.addClassCleanup(holder.cleanup)
        cls.root = Path(holder.name)
        cls.good = cls.root / "good.mov"
        cls.bad = cls.root / "bad.mov"
        encode_clip(cls.good, make_chart(1.0, 0.0, 0.18), "24000/1001", hevc_arguments())
        encode_clip(cls.bad, make_chart(1.08, 0.0, 0.045), "25", hevc_arguments("4.0"))

    def damage(self, name: str, fraction: float, size: int, value: int) -> Path:
        """Overwrite part of the media data of the good clip and save a copy."""
        data = bytearray(self.good.read_bytes())
        marker = data.index(b"mdat")
        length = struct.unpack_from(">I", data, marker - 4)[0]
        start = marker + 4 + int(length * fraction)
        data[start : start + size] = bytes([value]) * size
        path = self.root / name
        path.write_bytes(data)
        return path

    def test_correct_clip_passes(self) -> None:
        """The matching specification passes every check."""
        checks = p24.validate_clip(self.good, CLIP_SPEC)
        self.assertEqual(failed_names(checks), set(), [c.format_line() for c in checks])
        self.assertIn("decode", {check.name for check in checks})

    def test_wrong_specifications_fail(self) -> None:
        """Each wrong expectation about the good clip fails on its own check."""
        cases = (
            ({"width": 6240, "height": 4160}, {"resolution"}),
            ({"codec": "h264"}, {"codec"}),
            ({"pixel_format": "yuv420p10le"}, {"pixel format"}),
            ({"allowed_levels": (186,)}, {"level"}),
            ({"fps": p24.FPS_25000}, {"frame rate", "dropped frames"}),
        )
        for change, expected in cases:
            with self.subTest(change=change):
                spec = dataclasses.replace(CLIP_SPEC, **change)
                self.assertEqual(failed_names(p24.validate_clip(self.good, spec)), expected)

    def test_other_clip_formats(self) -> None:
        """The 25p clip passes its own rate and level, and an H.264 4:2:0 clip fails."""
        spec = dataclasses.replace(CLIP_SPEC, fps=p24.FPS_25000, allowed_levels=(120,))
        self.assertEqual(failed_names(p24.validate_clip(self.bad, spec)), set())
        self.assertIn("level", failed_names(p24.validate_clip(self.bad, CLIP_SPEC)))
        path = self.root / "h264.mov"
        arguments = ["-c:v", "libx264", "-preset", "ultrafast", "-pix_fmt", "yuv420p"]
        encode_clip(path, make_chart(1.0, 0.0, 0.18), "24000/1001", arguments)
        names = failed_names(p24.validate_clip(path, CLIP_SPEC))
        self.assertEqual(names, {"codec", "pixel format", "level"})

    def test_dropped_frame_is_found(self) -> None:
        """Removing one frame while keeping the other timestamps is detected."""
        path = self.root / "dropped.mov"
        command = [
            p24.find_tool("ffmpeg"), "-v", "error", "-y", "-i", str(self.good),
            "-vf", "select=not(eq(n\\,10))", "-fps_mode", "passthrough",
            *hevc_arguments(), str(path),
        ]
        subprocess.run(command, check=True, capture_output=True, timeout=120)
        self.assertEqual(failed_names(p24.validate_clip(path, CLIP_SPEC)), {"dropped frames"})

    def test_damaged_clips_fail(self) -> None:
        """Broken NAL structure, silent pixel damage and a missing index are all caught."""
        broken = self.damage("broken.mov", 0.25, 20000, 0xFF)
        self.assertIn("decode", failed_names(p24.validate_clip(broken, CLIP_SPEC)))
        silent = self.damage("silent.mov", 0.5, 64, 0xA5)
        self.assertFalse(p24.check_decode(silent).passed)
        truncated = self.root / "truncated.mov"
        truncated.write_bytes(self.good.read_bytes()[:2000])
        self.assertEqual(
            failed_names(p24.validate_clip(truncated, CLIP_SPEC)), {"readable clip"}
        )

    def test_phase4_on_decoded_frames(self) -> None:
        """Decoded luma passes for the good chart and shows stretch and minus two stops."""
        good = p24.decode_luma(self.good, 5)
        bad = p24.decode_luma(self.bad, 5)
        self.assertEqual(good.color_range, "tv")
        self.assertEqual(failed_names(p24.check_geometry(good.luma, CIRCLE_ROI)), set())
        self.assertIn("aspect ratio", failed_names(p24.check_geometry(bad.luma, CIRCLE_ROI)))
        self.assertTrue(p24.check_exposure_match(good, good, GREY_ROI, GREY_ROI).passed)
        self.assertAlmostEqual(p24.measure_ev_delta(bad, good, GREY_ROI, GREY_ROI), -2.0, 1)
        self.assertFalse(p24.check_exposure_match(bad, good, GREY_ROI, GREY_ROI).passed)
        with self.assertRaises(p24.VideoToolError):
            p24.decode_luma(self.good, CLIP_FRAMES)

    def test_command_line(self) -> None:
        """The CLI combines stream, geometry and exposure checks into one exit code."""
        size = ["--width", str(CLIP_WIDTH), "--height", str(CLIP_HEIGHT)]
        grey = ["--grey-roi", "280,40,64,64", "--reference-roi", "280,40,64,64"]
        phase4 = ["--circle-roi", "20,20,216,216", *grey, "--reference", str(self.good)]
        code, text = run_quietly(p24, [str(self.good), *size, *phase4])
        self.assertEqual(code, 0, text)
        code, text = run_quietly(p24, [str(self.bad), *size, *phase4, "--rate", "25"])
        self.assertEqual(code, 1)
        for name in ("level", "aspect ratio", "F-Log2 exposure match"):
            self.assertIn(f"[FAIL] {name}", text)

    def test_repeated_frame(self) -> None:
        """A repeat fails when it survives bit-exactly and is only listed after lossy coding."""
        self.assertEqual(failed_names(p24.check_duplicates(self.good)), set())
        repeat = (
            "split[a][b];[a]trim=end_frame=11[x];"
            "[b]trim=start_frame=10,setpts=PTS-STARTPTS[y];[x][y]concat"
        )
        exact, lossy = self.root / "exact.mov", self.root / "lossy.mov"
        reencode(self.good, exact, repeat, lossless_arguments())
        reencode(self.good, lossy, repeat, hevc_arguments())
        stats = p24.measure_motion(p24.decode_thumbnails(exact))
        self.assertEqual((stats.pairs, stats.duplicates), (CLIP_FRAMES, (11,)))
        stats = p24.measure_motion(p24.decode_thumbnails(lossy))
        self.assertEqual((stats.duplicates, stats.near_repeats), ((), (11,)))
        size = ["--width", str(CLIP_WIDTH), "--height", str(CLIP_HEIGHT)]
        self.assertNotIn("duplicate frames", run_quietly(p24, [str(exact), *size])[1])
        code, text = run_quietly(p24, [str(exact), *size, "--check-duplicates"])
        self.assertEqual(code, 1)
        self.assertIn("[FAIL] duplicate frames: 1 exact duplicate pairs of 24", text)

    def test_fov_command_line(self) -> None:
        """The CLI passes a full-sensor clip and fails a side crop and a missing stock clip."""
        clips = {
            "stock": render_view(6264, (216, CLIP_WIDTH)),
            "full": render_view(7752, (CLIP_HEIGHT, CLIP_WIDTH)),
            "crop": render_view(5292, (CLIP_HEIGHT, CLIP_WIDTH)),
        }
        for name, luma in clips.items():
            source = self.root / f"{name}.yuv"
            source.write_bytes(luma.tobytes() + np.full(luma.size, 512, "<u2").tobytes())
            command = [
                p24.find_tool("ffmpeg"), "-v", "error", "-y", "-f", "rawvideo",
                "-pix_fmt", "yuv422p10le", "-s", f"{luma.shape[1]}x{luma.shape[0]}",
                "-i", str(source), *lossless_arguments(), str(self.root / f"{name}.mov"),
            ]
            subprocess.run(command, check=True, capture_output=True, timeout=120)
        stock = ["--compare-fov-stock", str(self.root / "stock.mov")]
        _, text = run_quietly(p24, [str(self.root / "full.mov"), *stock])
        self.assertIn("[PASS] full sensor width", text)
        self.assertIn("[PASS] vertical fov expansion", text)
        code, text = run_quietly(p24, [str(self.root / "crop.mov"), *stock])
        self.assertEqual(code, 1)
        self.assertIn("[FAIL] side edges kept", text)
        missing = ["--compare-fov-stock", str(self.root / "missing.mov")]
        code, text = run_quietly(p24, [str(self.root / "full.mov"), *missing])
        self.assertEqual(code, 1)
        self.assertIn("[FAIL] phase 4 measurement", text)


if __name__ == "__main__":
    unittest.main()
