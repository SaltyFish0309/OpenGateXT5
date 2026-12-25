"""Tests proving unique, position-independent and fail-closed firmware symbol resolution.

All mutations act on in-memory copies. The unpacked firmware files are only read.
"""

from __future__ import annotations

import ast
import contextlib
import copy
import io
import json
import struct
import tempfile
import unittest
from collections.abc import Callable
from dataclasses import replace
from functools import cache
from pathlib import Path

import numpy as np

from opengate import address_resolver as resolver
from opengate.firmware_image import FirmwareImage
from tests.firmware_guard import require_firmware

require_firmware()

BASELINE = resolver.FW432_BASELINE_ADDRESSES
NOP = struct.pack("<I", 0xD503201F)


@cache
def stock_image() -> FirmwareImage:
    """Load the stock fw 4.32 image once."""
    return FirmwareImage()


@cache
def stock_report() -> resolver.ResolutionReport:
    """Resolve the stock image once."""
    return resolver.resolve_symbols(stock_image())


def with_segment_data(transform: Callable[[int, bytes], bytes]) -> FirmwareImage:
    """Return an image copy whose segment data is transform(base_address, data)."""
    image = copy.copy(stock_image())
    image.segments = tuple(
        replace(segment, data=transform(segment.base_address, segment.data))
        for segment in image.segments
    )
    return image


def with_patches(patches: dict[int, bytes]) -> FirmwareImage:
    """Return an image copy with bytes replaced at the given virtual addresses."""

    def patch(base: int, data: bytes) -> bytes:
        """Apply the patches that fall inside this segment."""
        inside = {a - base: raw for a, raw in patches.items() if 0 <= a - base < len(data)}
        if not inside:
            return data
        mutable = bytearray(data)
        for offset, raw in inside.items():
            mutable[offset : offset + len(raw)] = raw
        return bytes(mutable)

    return with_segment_data(patch)


def move_adrp(word: int, old_address: int, new_address: int) -> int:
    """Re-encode an ADRP so that it still forms the same page from a new address."""
    if (word & 0x9F000000) != 0x90000000:
        return word
    page = resolver._decode_adrp_page(word, old_address)
    immediate = ((page - (new_address & ~0xFFF)) >> 12) & 0x1FFFFF
    return (word & 0x9F00001F) | ((immediate & 3) << 29) | ((immediate >> 2) << 5)


def with_duplicated_code(address: int, size: int) -> FirmwareImage:
    """Return an image copy with a working second copy of a code range appended."""

    def append_copy(base: int, data: bytes) -> bytes:
        """Append a RET and the relocated code to the segment that holds it."""
        if not base <= address < base + len(data):
            return data
        padded = data + struct.pack("<I", 0xD65F03C0)
        words = struct.unpack_from(f"<{size // 4}I", data, address - base)
        target = base + len(padded)
        moved = [move_adrp(w, address + i * 4, target + i * 4) for i, w in enumerate(words)]
        return padded + struct.pack(f"<{len(moved)}I", *moved)

    return with_segment_data(append_copy)


def with_shifted_addresses(delta: int) -> FirmwareImage:
    """Return an image copy loaded delta bytes higher, with stored pointers rebased."""
    segments = stock_image().segments

    def rebase(_base: int, data: bytes) -> bytes:
        """Add delta to each aligned 64-bit value that points into a mapped segment."""
        qwords = np.frombuffer(data[: len(data) // 8 * 8], "<u8").copy()
        pointers = np.zeros(len(qwords), dtype=bool)
        for segment in segments:
            pointers |= (qwords >= segment.base_address) & (qwords < segment.end_address)
        qwords[pointers] += np.uint64(delta)
        return qwords.tobytes() + data[len(data) // 8 * 8 :]

    image = with_segment_data(rebase)
    image.segments = tuple(
        replace(segment, base_address=segment.base_address + delta) for segment in image.segments
    )
    return image


def failure_reasons(report: resolver.ResolutionReport) -> dict[str, str]:
    """Return the first failure reason of each failed symbol."""
    reasons: dict[str, str] = {}
    for failure in report.failures:
        reasons.setdefault(failure.name, failure.reason)
    return reasons


class StockResolutionTests(unittest.TestCase):
    """Positive checks on the unmodified fw 4.32 image."""

    def test_input_is_fw432(self) -> None:
        """The baseline comparison is only meaningful on the known fw 4.32 streams."""
        stock_image().verify_expected_integrity()

    def test_every_symbol_resolves_uniquely(self) -> None:
        """All known symbols resolve with one match per piece of evidence."""
        report = stock_report()
        self.assertEqual(report.failures, ())
        self.assertTrue(report.is_complete)
        self.assertEqual(set(report.addresses()), set(resolver.SYMBOL_KINDS))
        self.assertEqual({symbol.match_count for symbol in report.symbols}, {1})

    def test_every_signature_matches_once(self) -> None:
        """Each code signature and string anchor has exactly one match on its own."""
        for signature in resolver.CODE_SIGNATURES:
            with self.subTest(signature=signature.name):
                matches = resolver.find_code_matches(stock_image(), signature)
                self.assertEqual(len(matches), 1)
        for anchor in resolver.STRING_ANCHORS:
            with self.subTest(anchor=anchor.name):
                functions = resolver.find_string_anchor_functions(stock_image(), anchor)
                self.assertEqual(len(functions), 1)
        self.assertEqual(len(resolver.find_movie_pixel_menu_lists(stock_image())), 1)

    def test_addresses_equal_baseline(self) -> None:
        """Every resolved address equals the separately stored fw 4.32 address."""
        self.assertEqual(stock_report().addresses(), BASELINE)
        verified = resolver.verify_against_fw432_baseline(stock_report())
        self.assertEqual(verified, len(BASELINE))

    def test_baseline_mismatch_is_reported(self) -> None:
        """A wrong or absent address makes baseline verification raise."""
        first, *rest = stock_report().symbols
        wrong = replace(stock_report(), symbols=(replace(first, address=0x1234), *rest))
        absent = replace(stock_report(), symbols=tuple(rest))
        for report in (wrong, absent):
            with self.assertRaisesRegex(resolver.BaselineMismatchError, first.name):
                resolver.verify_against_fw432_baseline(report)


class PositionIndependenceTests(unittest.TestCase):
    """Checks that no rule depends on fw 4.32 addresses or tunable values."""

    def test_shifted_image_resolves_to_shifted_addresses(self) -> None:
        """Loading the same code elsewhere moves every result by the same distance."""
        delta = 0x123000
        report = resolver.resolve_all(with_shifted_addresses(delta))
        expected = {name: address + delta for name, address in BASELINE.items()}
        self.assertEqual(report.addresses(), expected)

    def test_source_has_no_address_outside_baseline(self) -> None:
        """Integer constants outside the baseline never fall in the firmware address range."""
        tree = ast.parse(Path(resolver.__file__).read_text(encoding="utf-8"))
        rules = [
            node
            for node in tree.body
            if not (
                isinstance(node, ast.AnnAssign)
                and isinstance(node.target, ast.Name)
                and node.target.id == "FW432_BASELINE_ADDRESSES"
            )
        ]
        self.assertEqual(len(rules), len(tree.body) - 1)
        lowest = min(segment.base_address for segment in stock_image().segments)
        constants = {
            node.value
            for rule in rules
            for node in ast.walk(rule)
            if isinstance(node, ast.Constant) and isinstance(node.value, int)
        }
        self.assertEqual({c for c in constants if lowest <= c <= max(BASELINE.values())}, set())

    def test_address_operands_are_wildcards(self) -> None:
        """Signatures leave every bit that encodes a data address unconstrained."""
        page_bits = 0x60FFFFE0
        for signature in resolver.CODE_SIGNATURES:
            for name, label in signature.data.items():
                with self.subTest(signature=signature.name, label=name):
                    self.assertEqual(signature.words[label.adrp_index].mask & page_bits, 0)
                    low_mask = signature.words[label.low_index].mask
                    self.assertEqual(low_mask & label.low_field.mask, 0)

    def test_patched_raw_slot_values_still_resolve(self) -> None:
        """Changing the RAW slot size and count leaves their sites resolvable."""
        size_site = BASELINE["araw_slot_size_mov_site"]
        count_site = BASELINE["araw_slot_count_mov_site"]
        patches = {}
        for site, immediate in ((size_site, 0x1000), (size_site + 4, 0x3C0), (count_site, 6)):
            word = stock_image().read_u32(site)[0]
            patches[site] = struct.pack("<I", (word & ~(0xFFFF << 5)) | (immediate << 5))
        signature = next(s for s in resolver.CODE_SIGNATURES if s.name == "araw_list_copy_loop")
        (match,) = resolver.find_code_matches(with_patches(patches), signature)
        self.assertEqual(match.labels["araw_slot_size_mov_site"], size_site)
        self.assertEqual(match.labels["araw_slot_count_mov_site"], count_site)

    def test_renumbered_menu_id_still_resolves(self) -> None:
        """Menu matching follows the firmware's own enumerator table, not fixed ids."""
        image = stock_image()
        menu = BASELINE["ui_movie_pixel_menu_list"]
        old_id = image.read_u32(menu)[0]
        patches = {menu: struct.pack("<I", 0x55)}
        for string_address in image.find_ascii_addresses("UI_MOVIE_PIXEL_6K"):
            row = struct.pack("<QQ", string_address, old_id)
            for segment in image.segments:
                offset = segment.data.find(row)
                if offset >= 0:
                    patches[segment.base_address + offset + 8] = struct.pack("<Q", 0x55)
        self.assertEqual(len(patches), 2)
        (match,) = resolver.find_movie_pixel_menu_lists(with_patches(patches))
        self.assertEqual(match.labels["ui_movie_pixel_menu_list"], menu)


class NegativeResolutionTests(unittest.TestCase):
    """Checks that damaged or ambiguous images fail instead of returning a guess."""

    def assert_rejected(self, image: FirmwareImage, expected: dict[str, str]) -> None:
        """Require the expected failure reasons, unchanged survivors and a strict raise."""
        report = resolver.resolve_symbols(image)
        reasons = failure_reasons(report)
        self.assertEqual(reasons, expected)
        survivors = {n: a for n, a in BASELINE.items() if n not in expected}
        self.assertEqual(report.addresses(), survivors)
        with self.assertRaises(resolver.SymbolResolutionError) as caught:
            report.require_complete()
        for name in expected:
            self.assertIn(name, str(caught.exception))

    def test_each_signature_rejects_mutated_code(self) -> None:
        """Overwriting any constrained instruction removes the match."""
        for signature in resolver.CODE_SIGNATURES:
            (match,) = resolver.find_code_matches(stock_image(), signature)
            for index, word in enumerate(signature.words):
                if not word.mask:
                    continue
                with self.subTest(signature=signature.name, instruction=index):
                    image = with_patches({match.address + index * 4: NOP})
                    self.assertEqual(resolver.find_code_matches(image, signature), [])

    def test_each_signature_detects_duplicated_code(self) -> None:
        """A second working copy of the code is counted, never ignored."""
        for signature in resolver.CODE_SIGNATURES:
            with self.subTest(signature=signature.name):
                (match,) = resolver.find_code_matches(stock_image(), signature)
                image = with_duplicated_code(match.address, len(signature.words) * 4)
                self.assertEqual(len(resolver.find_code_matches(image, signature)), 2)

    def test_missing_signature_is_reported(self) -> None:
        """A broken predicate is reported as missing and leaves other symbols intact."""
        image = with_patches({BASELINE["h265_6k_tile_predicate"]: NOP})
        self.assert_rejected(image, {"h265_6k_tile_predicate": "missing"})

    def test_duplicated_function_is_ambiguous(self) -> None:
        """Two functions with the same shape or log string are both rejected."""
        image = with_duplicated_code(BASELINE["h265_6k_tile_predicate"], 9 * 4)
        self.assert_rejected(image, {"h265_6k_tile_predicate": "ambiguous"})
        image = with_duplicated_code(BASELINE["rifp_strip_flag_setup"], 0x200)
        self.assert_rejected(image, {"rifp_strip_flag_setup": "ambiguous"})

    def test_mutated_log_strings_are_missing(self) -> None:
        """Renaming a log string removes the function that relied on it."""
        (raw_name,) = stock_image().find_ascii_addresses("recmvGetMovieMemAdr")
        (yc_name,) = stock_image().find_ascii_addresses("recmvGetYcLineOffset")
        image = with_patches({raw_name: b"X", yc_name: b"X"})
        expected = {
            "recmv_get_movie_mem_adr": "missing",
            "recmv_get_yc_line_offset": "missing",
            "araw_slot_size_mov_site": "structure",
            "araw_slot_count_mov_site": "structure",
        }
        self.assert_rejected(image, expected)

    def test_disagreeing_evidence_is_a_conflict(self) -> None:
        """Two unique signatures that decode different addresses reject the symbol."""
        store = BASELINE["recmr_set_mode"] + 0x14
        word = stock_image().read_u32(store)[0]
        image = with_patches({store: struct.pack("<I", word + (1 << 10))})
        self.assert_rejected(image, {"recmr_variant_global": "conflict"})

    def test_corrupt_tables_fail_structure_checks(self) -> None:
        """Intact code pointing at implausible table data is rejected."""
        patches = {
            BASELINE["dram_channel_table"]: b"\x01",
            BASELINE["movie_buffer_list_table"]: bytes(4),
            BASELINE["h265_ref_offset_table"]: b"\xff" * 4,
            BASELINE["movie_height_table"]: b"\xff" * 4,
            BASELINE["sensor_timing_table"]: bytes(0x800),
            BASELINE["sensor_reg_block_base"]: b"\xff" * 4,
            BASELINE["sensor_capture_window_table"]: bytes(16),
            BASELINE["movie_sensor_chooser_table"]: bytes(4),
        }
        affected = {name for names, _ in resolver.STRUCTURE_CHECKS for name in names}
        self.assert_rejected(with_patches(patches), dict.fromkeys(affected, "structure"))

    def test_near_identical_menu_is_not_accepted(self) -> None:
        """Without its third sibling row the real menu is missing, not replaced by a twin."""
        (match,) = resolver.find_movie_pixel_menu_lists(stock_image())
        row_size = resolver.MENU_DESCRIPTOR_QWORDS * 8
        image = with_patches({match.address + 3 * row_size: bytes(8)})
        self.assertEqual(resolver.find_movie_pixel_menu_lists(image), [])

    def test_truncated_images_fail_cleanly(self) -> None:
        """Cut segments raise the resolver error and never yield a wrong address."""
        for keep in (0, 6, 0x1000, 0x500003):
            with self.subTest(bytes_kept=keep):

                def cut(_base: int, data: bytes, size: int = keep) -> bytes:
                    """Keep only the leading bytes of a segment."""
                    return data[:size]

                image = with_segment_data(cut)
                report = resolver.resolve_symbols(image)
                self.assertFalse(report.is_complete)
                for name, address in report.addresses().items():
                    self.assertEqual(address, BASELINE[name])
                with self.assertRaises(resolver.SymbolResolutionError):
                    resolver.resolve_all(image)

    def test_image_without_segments_fails(self) -> None:
        """An image with no mapped segment reports every symbol as missing."""
        image = copy.copy(stock_image())
        image.segments = ()
        reasons = failure_reasons(resolver.resolve_symbols(image))
        self.assertEqual(reasons, dict.fromkeys(BASELINE, "missing"))


class SignatureCompilerTests(unittest.TestCase):
    """Checks on malformed signature text."""

    def test_invalid_signatures_are_rejected(self) -> None:
        """Unknown labels, impossible operands and unbacked data labels raise."""
        invalid = ("ret @not_a_symbol", "ldr_w imm=2", "cmp_w imm=0x1000",
                   "add_x rd=0 rn=t &dram_channel_table")
        for text in invalid:
            with self.subTest(text=text), self.assertRaises(ValueError):
                resolver.compile_signature("invalid", text)


class ReportExportTests(unittest.TestCase):
    """Checks on JSON output and the command line."""

    def test_json_round_trip(self) -> None:
        """The JSON file holds every address and the hash of each input segment."""
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "symbols.json"
            stock_report().write_json(output)
            payload = json.loads(output.read_text(encoding="utf-8"))
        addresses = {name: int(s["address"], 16) for name, s in payload["symbols"].items()}
        self.assertTrue(payload["complete"])
        self.assertEqual(addresses, BASELINE)
        self.assertEqual(
            payload["segment_sha256"], {s.name: s.sha256_hex for s in stock_image().segments}
        )

    def test_export_refuses_firmware_directory(self) -> None:
        """The report can never be written next to the firmware streams."""
        output = stock_image().unpacked_dir / "symbols.json"
        with self.assertRaises(ValueError):
            stock_report().write_json(output)
        self.assertFalse(output.exists())

    def test_command_line_verifies_baseline(self) -> None:
        """The command line exits with 0 and prints a complete report."""
        captured = io.StringIO()
        with contextlib.redirect_stdout(captured):
            exit_code = resolver.main(["--verify-fw432"])
        self.assertEqual(exit_code, 0)
        self.assertTrue(json.loads(captured.getvalue())["complete"])


if __name__ == "__main__":
    unittest.main()
