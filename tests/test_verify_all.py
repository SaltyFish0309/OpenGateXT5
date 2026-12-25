"""Integration tests for the unified deterministic CI gate and spec exporter."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from opengate.verify_all import (
    FIRMWARE_GATE_NAMES,
    render_spec_markdown,
    run_all_gates,
    write_spec_artifacts,
)
from tests.firmware_guard import skip_without_firmware


def make_empty_repo(root: Path) -> Path:
    """Create a repository skeleton with empty source folders and no firmware."""
    (root / "opengate").mkdir()
    (root / "tests").mkdir()
    return root


class VerifyAllIntegrationTests(unittest.TestCase):
    """Verify end-to-end gate orchestration, spec export, and safety guards."""

    @skip_without_firmware
    def test_all_core_gates_pass_and_export_complete_spec(self) -> None:
        """All non-recursive gates must pass and produce valid JSON and Markdown specs."""
        repo_root = Path(__file__).resolve().parent.parent
        result = run_all_gates(repo_root=repo_root, include_tests=False)
        self.assertTrue(result.passed, msg=str(result.steps))
        payload = result.spec_payload
        self.assertEqual(payload["resolved_symbols"]["symbol_count"], 29)
        self.assertTrue(payload["memory_profiles"]["profile_a"]["passed"])
        self.assertTrue(payload["memory_profiles"]["profile_b"]["passed"])
        self.assertGreater(len(payload["memory_profiles"]["stock_rejected_codes"]), 0)
        self.assertTrue(payload["timing_verification"]["passed"])

        with tempfile.TemporaryDirectory() as tmp_dir:
            json_path, md_path = write_spec_artifacts(payload, Path(tmp_dir))
            parsed = json.loads(json_path.read_text(encoding="utf-8"))
            self.assertEqual(parsed["track"], "3A_TRUE_12BIT_FULL_SENSOR_OPENGATE")
            markdown = md_path.read_text(encoding="utf-8")
            self.assertIn("PROFILE_A_12SLOT_COMPACT", markdown)
            self.assertIn("PROFILE_B_10SLOT_ZERO_GAP", markdown)
            self.assertIn("0x00C90000", markdown)
            self.assertEqual(markdown, render_spec_markdown(payload))

    def test_export_refuses_firmware_directory(self) -> None:
        """Spec export must refuse writing inside the read-only firmware directory."""
        repo_root = Path(__file__).resolve().parent.parent
        with self.assertRaises(ValueError):
            write_spec_artifacts({}, repo_root / "firmware" / "blocked_out")

    def test_missing_firmware_fails_every_firmware_gate_by_default(self) -> None:
        """Without firmware/unpacked/ the run fails unless skipping is allowed explicitly."""
        with tempfile.TemporaryDirectory() as tmp_dir:
            result = run_all_gates(make_empty_repo(Path(tmp_dir)), include_tests=False)
        self.assertFalse(result.passed)
        failed = [step.name for step in result.steps if not step.passed]
        self.assertEqual(tuple(failed), FIRMWARE_GATE_NAMES)
        self.assertFalse(any(step.skipped for step in result.steps))

    def test_missing_firmware_is_skipped_when_allowed(self) -> None:
        """With skipping allowed the firmware gates are skipped and leave the spec without them."""
        with tempfile.TemporaryDirectory() as tmp_dir:
            result = run_all_gates(
                make_empty_repo(Path(tmp_dir)), include_tests=False, allow_missing_firmware=True
            )
        self.assertTrue(result.passed)
        self.assertFalse(result.firmware_verified)
        skipped = tuple(step.name for step in result.steps if step.skipped)
        self.assertEqual(skipped, FIRMWARE_GATE_NAMES)
        self.assertEqual([step.label for step in result.steps], ["PASS"] + ["SKIP"] * 4)
        self.assertNotIn("firmware", result.spec_payload)
        self.assertNotIn("memory_profiles", result.spec_payload)


if __name__ == "__main__":
    unittest.main()
