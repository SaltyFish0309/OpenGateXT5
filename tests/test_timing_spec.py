"""Tests for opengate.timing_spec against real fw 4.32 data and deliberately broken copies.

Broken copies exist only in memory: PatchedImage overlays bytes on the loaded segments, so the
files under the firmware directory are never opened for writing.
"""

from __future__ import annotations

import contextlib
import io
import json
import struct
import tempfile
import unittest
from fractions import Fraction
from pathlib import Path

from opengate import timing_spec as spec
from opengate.firmware_image import DEFAULT_UNPACKED_DIR, FirmwareImage
from tests.firmware_guard import require_firmware

require_firmware()

REAL_IMAGE = FirmwareImage()
ROW28_TIMING = spec.TIMING_TABLE + 0x20 * 28
ROW28_RECORD = spec.ROW_RECORDS + 0x34 * 28


class PatchedImage(FirmwareImage):
    """FirmwareImage view with 32-bit words replaced in memory."""

    def __init__(self, words: dict[int, int]) -> None:
        """Share the real segments and remember the replacement words by address."""
        self.unpacked_dir = REAL_IMAGE.unpacked_dir
        self.segments = REAL_IMAGE.segments
        self.unmapped_streams = REAL_IMAGE.unmapped_streams
        self._words = words

    def read_bytes(self, address: int, size: int) -> bytes:
        """Read from the real segments and overlay the replacement words."""
        data = bytearray(super().read_bytes(address, size))
        for target, value in self._words.items():
            for index, byte in enumerate(struct.pack("<I", value)):
                position = target + index - address
                if 0 <= position < size:
                    data[position] = byte
        return bytes(data)


def failed_checks(words: dict[int, int]) -> set[str]:
    """Return the names of the checks that fail for a patched image."""
    report = spec.build_report(PatchedImage(words))
    return {check.name for check in report.checks if not check.passed}


def register_value_address(row: int, register: int) -> int:
    """Return the address of one register value inside a row's register block."""
    block = spec.read_register_block(REAL_IMAGE, row)
    position = [pair[0] for pair in block].index(register)
    start = spec.REGISTER_BLOCKS + 4 * spec.read_row_record(REAL_IMAGE, row).block_index
    return start + 8 * position + 4


class RealFirmwareTests(unittest.TestCase):
    """Values read from fw 4.32."""

    def test_image_is_fw_432(self) -> None:
        """The segments under test must be the known fw 4.32 ones."""
        self.assertEqual(len(REAL_IMAGE.verify_expected_integrity()), 2)

    def test_every_check_passes(self) -> None:
        """The full report passes on the stock image."""
        report = spec.build_report(REAL_IMAGE)
        self.assertTrue(report.passed, report.to_json())
        self.assertEqual(len(report.checks), 11)

    def test_row_records(self) -> None:
        """Rows 28 and 63 carry the documented timing words."""
        full = spec.read_timing_row(REAL_IMAGE, 28)
        movie = spec.read_timing_row(REAL_IMAGE, 63)
        self.assertEqual(full, spec.TimingRow(28, 5308, 5308, 510, 510, 5308, 26597, 0, 37599))
        self.assertEqual(movie, spec.TimingRow(63, 4708, 4708, 510, 512, 4048, 29970, 1036, 26010))
        self.assertEqual(movie.frame_clocks, 2_402_400)
        self.assertEqual(movie.readout_lines, 3672)

    def test_register_diff_is_exactly_the_window(self) -> None:
        """Rows 28 and 63 differ in registers 7 to 11 and nowhere else."""
        self.assertEqual(spec.register_diff(REAL_IMAGE, 28, 63), frozenset({7, 8, 9, 10, 11}))
        self.assertEqual(spec.register_diff(REAL_IMAGE, 28, 28), frozenset())
        self.assertEqual(len(spec.register_diff(REAL_IMAGE, 63, 49)), 55)

    def test_modes_resolve_to_rows_and_windows(self) -> None:
        """All eight 6.2K modes use row 63; both full-area modes use row 28."""
        for mode in range(0xCF, 0xD7):
            resolved = spec.read_sensor_mode(REAL_IMAGE, mode)
            self.assertEqual((resolved.row, resolved.window_lines), (63, 3614))
        for mode in (0x51, 0x52):
            resolved = spec.read_sensor_mode(REAL_IMAGE, mode)
            self.assertEqual((resolved.row, resolved.window_lines), (28, 5250))
            self.assertEqual((resolved.active_width, resolved.active_lines), (7776, 5250))

    def test_link_loads(self) -> None:
        """Row 28 stays under the budget and the stock peak is row 2 at 14.2513 Gbit/s."""
        load = spec.link_load_gbps(spec.read_row_record(REAL_IMAGE, 28), 510)
        self.assertAlmostEqual(float(load), 13.1735, places=4)
        peak, row = spec.stock_peak_link_gbps(REAL_IMAGE)
        self.assertEqual(row, 2)
        self.assertAlmostEqual(float(peak), 14.2513, places=4)


class FrameSolutionTests(unittest.TestCase):
    """Exact frame layouts of row 28."""

    def solve(self, rate: Fraction, second_clock: int = 512) -> spec.FrameSolution:
        """Solve row 28 at one rate."""
        timing = spec.read_timing_row(REAL_IMAGE, 28)
        return spec.solve_frame(timing, 5250, rate, second_clock)

    def test_23976p(self) -> None:
        """23.976p needs 5888 lines, 60 of them at 512 clocks."""
        solution = self.solve(spec.RATE_23976)
        self.assertEqual(solution.exact_lines, Fraction(3_003_000, 510))
        self.assertEqual((solution.frame_lines, solution.residual_clocks), (5888, 120))
        self.assertEqual((solution.blanking_lines, solution.blanking_beyond_window), (580, 638))
        self.assertEqual((solution.split_first_lines, solution.split_second_lines), (5828, 60))
        self.assertEqual(5828 * 510 + 60 * 512, solution.period_clocks)
        self.assertGreater(solution.sync_margin_us, 0)

    def test_25p(self) -> None:
        """25p needs 5647 lines, 15 of them at 512 clocks, and misses the sync guard."""
        solution = self.solve(spec.RATE_25)
        self.assertEqual((solution.frame_lines, solution.residual_clocks), (5647, 30))
        self.assertEqual((solution.blanking_lines, solution.blanking_beyond_window), (339, 397))
        self.assertEqual((solution.split_first_lines, solution.split_second_lines), (5632, 15))
        self.assertEqual(solution.sync_margin_us, -1099)

    def test_stock_line_clock_cannot_hit_the_period(self) -> None:
        """With the stock second clock of 510 neither rate is exact."""
        for rate in (spec.RATE_23976, spec.RATE_25):
            self.assertIsNone(self.solve(rate, second_clock=510).split_second_lines)

    def test_odd_residual_has_no_split(self) -> None:
        """A residual that the 2-clock step cannot reach gives no split."""
        self.assertIsNone(self.solve(Fraction(72_000_000, 510 * 5400 + 7)).split_first_lines)

    def test_exact_period_needs_no_split(self) -> None:
        """A period of whole lines uses the first clock only."""
        solution = self.solve(Fraction(72_000_000, 510 * 5400))
        self.assertEqual((solution.split_first_lines, solution.split_second_lines), (5400, 0))

    def test_2997p_does_not_fit(self) -> None:
        """29.97p leaves 4710 lines, 598 short of the readout."""
        solution = self.solve(spec.RATE_2997)
        self.assertFalse(solution.fits_readout)
        self.assertEqual((solution.frame_lines, solution.blanking_lines), (4710, -598))


class ProofAndRateTests(unittest.TestCase):
    """The 29.97p proof and the encoder pixel rates."""

    def test_2997p_proof_numbers(self) -> None:
        """Even the bare 5250-line window needs more than the stock peak link load."""
        proof = spec.build_report(REAL_IMAGE).data["row28_2997p"]
        self.assertTrue(proof["impossible_within_stock_link_load"])
        self.assertEqual(proof["max_line_clock_bare_window"], 457.6)
        self.assertGreater(proof["required_gbps_bare_window"], proof["stock_peak_gbps"])

    def test_encoder_rates(self) -> None:
        """23.976p and 25p stay under stock 6.2K; 29.97p open gate does not."""
        check, rates = spec.analyze_encoder()
        self.assertTrue(check.passed)
        self.assertAlmostEqual(rates["open_gate_23976p"], 622.4, places=1)
        self.assertAlmostEqual(rates["open_gate_25p"], 649.0, places=1)
        self.assertAlmostEqual(rates["stock_6k2_2997p"], 656.4, places=1)
        too_fast = spec.pixel_rate_mps(spec.OPEN_GATE_SIZE, spec.RATE_2997)
        self.assertGreater(float(too_fast), rates["stock_6k2_2997p"])


class NegativeTests(unittest.TestCase):
    """Every check must fail when the data it guards is changed."""

    def test_unpatched_copy_passes(self) -> None:
        """The overlay itself must not break any check."""
        self.assertEqual(failed_checks({}), set())

    def test_extra_register_difference_fails(self) -> None:
        """One more differing register breaks the diff check only."""
        address = register_value_address(28, 0x366)
        self.assertEqual(failed_checks({address: 0xC}), {"register_diff_row28_row63"})

    def test_missing_register_difference_fails(self) -> None:
        """Copying one window register from row 63 also breaks the exact set."""
        value = REAL_IMAGE.read_u32(register_value_address(63, 8))[0]
        address = register_value_address(28, 8)
        self.assertEqual(failed_checks({address: value}), {"register_diff_row28_row63"})

    def test_ten_bit_codes_fail(self) -> None:
        """A 10-bit receiver or capture code breaks the 12-bit check."""
        self.assertEqual(failed_checks({ROW28_RECORD + 0x8: 0}), {"row28_12bit"})
        self.assertEqual(failed_checks({ROW28_RECORD + 0xC: 0}), {"row28_12bit"})

    def test_lane_flag_fails(self) -> None:
        """A set dual-port flag breaks the 8-lane check."""
        self.assertEqual(failed_checks({ROW28_RECORD + 0x24: 1}), {"row28_8lane"})

    def test_faster_line_breaks_link_budget_and_proof(self) -> None:
        """A 432-clock 12-bit line overloads the link and voids the 29.97p proof."""
        expected = {
            "row28_line_clock",
            "row28_link_budget",
            "full_area_12bit_2997p_impossible",
        }
        self.assertEqual(failed_checks({ROW28_TIMING + 0x8: 432}), expected)

    def test_longer_readout_breaks_both_rates(self) -> None:
        """A readout longer than the 23.976p period fails both frame checks."""
        self.assertEqual(
            failed_checks({ROW28_TIMING + 0x4: 5900}), {"row28_23.976p", "row28_25.000p"}
        )
        self.assertEqual(failed_checks({ROW28_TIMING + 0x4: 5700}), {"row28_25.000p"})

    def test_shorter_readout_voids_the_proof(self) -> None:
        """If the readout fitted the period, 29.97p must not be called impossible."""
        self.assertEqual(
            failed_checks({ROW28_TIMING + 0x4: 4700}), {"full_area_12bit_2997p_impossible"}
        )

    def test_changed_movie_split_fails(self) -> None:
        """Row 63 must still add up to exactly 29.97p."""
        address = spec.TIMING_TABLE + 0x20 * 63 + 0x10
        self.assertEqual(failed_checks({address: 4047}), {"row63_stock_period_exact"})

    def test_remapped_mode_fails(self) -> None:
        """Mode 0x51 pointing to another row must be noticed."""
        address = spec.MODE_MAP + 8 * spec.FULL_AREA_MODE
        self.assertEqual(failed_checks({address: 29}), {"mode_mapping"})

    def test_reordered_registers_raise(self) -> None:
        """Blocks with a different register order cannot be compared."""
        address = register_value_address(28, 0x366) - 4
        with self.assertRaises(ValueError):
            spec.register_diff(PatchedImage({address: 0x999}), 28, 63)

    def test_unknown_receiver_code_raises(self) -> None:
        """An undocumented receiver code must not be given a bit depth."""
        with self.assertRaises(ValueError):
            spec.build_report(PatchedImage({ROW28_RECORD + 0x8: 5}))

    def test_invalid_arguments_raise(self) -> None:
        """Rows, rates and line clocks outside their domain are rejected."""
        timing = spec.read_timing_row(REAL_IMAGE, 28)
        record = spec.read_row_record(REAL_IMAGE, 28)
        for row in (-1, 99):
            with self.assertRaises(ValueError):
                spec.read_timing_row(REAL_IMAGE, row)
            with self.assertRaises(ValueError):
                spec.read_row_record(REAL_IMAGE, row)
        with self.assertRaises(ValueError):
            spec.solve_frame(timing, 5250, Fraction(0), 512)
        with self.assertRaises(ValueError):
            spec.link_load_gbps(record, 0)


class ReportExportTests(unittest.TestCase):
    """JSON export and command line."""

    def run_main(self, arguments: list[str]) -> tuple[int, str]:
        """Run the command line and capture its output."""
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            code = spec.main(arguments)
        return code, buffer.getvalue()

    def test_json_round_trip(self) -> None:
        """The JSON text parses back to the dictionary view."""
        report = spec.build_report(REAL_IMAGE)
        self.assertEqual(json.loads(report.to_json()), report.to_dict())

    def test_failed_report_is_exported_as_failed(self) -> None:
        """A failing check must be visible in the exported data."""
        exported = spec.build_report(PatchedImage({ROW28_RECORD + 0x24: 1})).to_dict()
        self.assertFalse(exported["passed"])
        failed = [check["name"] for check in exported["checks"] if not check["passed"]]
        self.assertEqual(failed, ["row28_8lane"])

    def test_command_line_writes_the_same_json(self) -> None:
        """The file and the printed report are identical."""
        with tempfile.TemporaryDirectory() as folder:
            target = Path(folder) / "report.json"
            code, printed = self.run_main(["--output", str(target)])
            self.assertEqual(code, 0)
            self.assertEqual(target.read_text(encoding="utf-8"), printed)

    def test_command_line_refuses_the_firmware_folder(self) -> None:
        """No report may be written next to the firmware."""
        target = DEFAULT_UNPACKED_DIR / "timing_report.json"
        with self.assertRaises(SystemExit):
            self.run_main(["--output", str(target)])
        self.assertFalse(target.exists())


if __name__ == "__main__":
    unittest.main()
