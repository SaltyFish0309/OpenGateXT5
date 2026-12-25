"""Unit tests verifying that opengate.lint_gate and firmware_image enforce all constraints."""

from __future__ import annotations

import struct
import tempfile
import unittest
from pathlib import Path

from opengate.firmware_image import (
    INVERT_TABLE,
    METHOD4_ID,
    METHOD4_PAGE_SIZE,
    SEGMENT_MAGIC,
    FirmwareImage,
    unpack_update_streams,
)
from opengate.lint_gate import (
    check_ast_rules,
    check_line_hygiene,
    check_no_hash_comments,
    lint_file,
)
from tests.firmware_guard import skip_without_firmware


class LintGateRuleTests(unittest.TestCase):
    """Verify every lint rule fires deterministically on non-compliant source."""

    def test_hash_comment_is_rejected_while_docstring_passes(self) -> None:
        """Inline hash comments must fail with NO_HASH_COMMENT; docstrings must pass."""
        bad_source = (
            '"""Module."""\n\n'
            "def ok() -> int:\n"
            '    """Return one."""\n'
            "    return 1  # nope\n"
        )
        violations = check_no_hash_comments(Path("sample.py"), bad_source)
        self.assertEqual([v.code for v in violations], ["NO_HASH_COMMENT"])

        good_source = '"""Module."""\n\ndef ok() -> int:\n    """Return one."""\n    return 1\n'
        self.assertEqual(check_no_hash_comments(Path("sample.py"), good_source), [])

    def test_missing_docstring_and_missing_type_annotations_fail(self) -> None:
        """Functions without docstrings or type annotations must be flagged."""
        source = "def add(a, b):\n    return a + b\n"
        codes = {v.code for v in check_ast_rules(Path("sample.py"), source)}
        self.assertIn("MISSING_DOCSTRING", codes)
        self.assertIn("MISSING_TYPE_ANNOTATION", codes)

    def test_bare_except_and_dynamic_exec_fail(self) -> None:
        """Bare except clauses and eval/exec calls must be rejected."""
        source = (
            '"""Module."""\n\n'
            "def risky(text: str) -> int:\n"
            '    """Run unsafe code."""\n'
            "    try:\n"
            "        return int(eval(text))\n"
            "    except:\n"
            "        return 0\n"
        )
        codes = {v.code for v in check_ast_rules(Path("sample.py"), source)}
        self.assertIn("BARE_EXCEPT", codes)
        self.assertIn("DYNAMIC_EXEC", codes)

    def test_firmware_write_is_rejected(self) -> None:
        """Writing to any firmware path must trigger FIRMWARE_WRITE_RISK."""
        source = (
            '"""Module."""\n\n'
            "from pathlib import Path\n\n"
            "def bad_write() -> None:\n"
            '    """Attempt to mutate firmware."""\n'
            '    Path("firmware/unpacked/stream-00300274.bin").write_bytes(b"x")\n'
        )
        codes = {v.code for v in check_ast_rules(Path("sample.py"), source)}
        self.assertIn("FIRMWARE_WRITE_RISK", codes)

    def test_unused_import_and_line_hygiene_fail(self) -> None:
        """Unused imports, trailing spaces, and overlong lines must fail."""
        source = '"""Module."""\n\nimport math\n\nVALUE = "' + ("a" * 100) + '" \n'
        ast_codes = {v.code for v in check_ast_rules(Path("sample.py"), source)}
        hygiene_codes = {v.code for v in check_line_hygiene(Path("sample.py"), source)}
        self.assertIn("UNUSED_IMPORT", ast_codes)
        self.assertIn("TRAILING_WHITESPACE", hygiene_codes)
        self.assertIn("LINE_TOO_LONG", hygiene_codes)

    def test_clean_temporary_file_passes_full_lint(self) -> None:
        """A self-explaining typed module with docstrings and no hash comments passes."""
        clean_source = (
            '"""Clean module."""\n\n'
            "def square(value: int) -> int:\n"
            '    """Compute the square of value."""\n'
            "    return value * value\n"
        )
        with tempfile.TemporaryDirectory() as tmp_dir:
            target = Path(tmp_dir) / "clean.py"
            target.write_text(clean_source, encoding="utf-8")
            self.assertEqual(lint_file(target), [])


class Method4UnpackTests(unittest.TestCase):
    """Verify synthetic method-4 stream unpacking and overwrite refusal without real firmware."""

    def test_unpacks_inverted_method4_stream_and_refuses_overwrite(self) -> None:
        """A synthetic mapped segment compressed with literals and overlap backrefs unpacks."""
        header = struct.pack("<8I", 0, 0x01000000, 36, 0x01000020, 0, 0, 0, SEGMENT_MAGIC)
        literal_cmd = bytes([len(header)]) + header
        backref_cmd = bytes([0x80, (4 << 4) | 4])
        body = literal_cmd + backref_cmd
        packed_len = 20 + len(body)
        stream_header = struct.pack(
            "<5I", len(header) + 4, packed_len, 1, METHOD4_PAGE_SIZE, METHOD4_ID
        )
        raw_image = (b"\x00" * 16 + stream_header + body).translate(INVERT_TABLE)
        with tempfile.TemporaryDirectory() as tmp_dir:
            dat_file = Path(tmp_dir) / "synthetic.bin"
            out_dir = Path(tmp_dir) / "unpacked"
            dat_file.write_bytes(raw_image)
            manifest = unpack_update_streams(dat_file, out_dir)
            self.assertEqual(len(manifest), 1)
            self.assertEqual(manifest[0]["size"], 36)
            self.assertIsNotNone(manifest[0]["header"])
            self.assertEqual(manifest[0]["header"]["base"], 0x01000000)
            with self.assertRaises(FileExistsError):
                unpack_update_streams(dat_file, out_dir)


@skip_without_firmware
class FirmwareImageIntegrityTests(unittest.TestCase):
    """Verify read-only firmware image loading and stream classification."""

    def test_loads_fw432_segments_and_classifies_companion_streams(self) -> None:
        """Mapped ARM64 segments must pass SHA-256 checks and unmapped streams classify."""
        image = FirmwareImage()
        digests = image.verify_expected_integrity()
        self.assertEqual(len(digests), 2)
        self.assertEqual(len(image.segments), 2)
        self.assertEqual(len(image.unmapped_streams), 2)
        classes = {stream.name: stream.classification for stream in image.unmapped_streams}
        self.assertEqual(classes["stream-00f20274.bin"], "arm64_code_with_16byte_header")
        self.assertEqual(classes["stream-024a0274.bin"], "structured_data_or_tables")


if __name__ == "__main__":
    unittest.main()
