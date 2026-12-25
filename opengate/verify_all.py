"""Single-command deterministic CI gate and Track 3A specification generator.

Executes lint enforcement, read-only firmware integrity verification,
cross-version symbol resolution, formal 4-channel DRAM proofs, sensor timing
checks, and the complete unittest suite, exiting non-zero on any failure.

The firmware gates need the proprietary fw 4.32 streams under firmware/unpacked/. Without them
the run fails, unless --allow-missing-firmware is given, as in public CI, where those gates are
reported as skipped and a spec export is refused.
"""

from __future__ import annotations

import argparse
import io
import json
import sys
import unittest
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from opengate import address_resolver, lint_gate, memory_verifier, timing_spec
from opengate.firmware_image import FirmwareImage, firmware_available

PROTECTED_DIR_NAME = "firmware"
FIRMWARE_GATE_NAMES = ("firmware_integrity", "address_resolver", "memory_verifier", "timing_spec")
UPSTREAM_FUJIMOD_FACTS = {
    "checked_date": "2026-12-23",
    "xt5_432_sd_boot_v2_issue": 1690,
    "xt5_432_resident_region": {
        "start_hex": "0x00c90000",
        "end_hex": "0x00cd0000",
        "size_bytes": 262144,
    },
    "xp5_silicon_traps_issue": 1687,
    "xp5_silicon_guardrails": [
        "Never use A53 STP/LDP/NEON writes to 0xFxxxxxxx (DEVICE-nGnRE); use scalar beats.",
        "Never poll clock-gated LCDC0 (0xFF990000) or IBUF (0xFF974410) during OSD convert.",
        "Never use Cortex-M4 LDM/STM bursts across the 0x60000000+ companion bridge.",
    ],
}


@dataclass(frozen=True)
class GateStepResult:
    """Outcome of a single deterministic CI gate stage."""

    name: str
    passed: bool
    summary: str
    skipped: bool = False

    @property
    def label(self) -> str:
        """Return SKIP, PASS or FAIL for console and Markdown output."""
        if self.skipped:
            return "SKIP"
        return "PASS" if self.passed else "FAIL"


@dataclass(frozen=True)
class CiRunResult:
    """Aggregate result of all deterministic pre-hardware verification gates."""

    steps: tuple[GateStepResult, ...]
    spec_payload: dict[str, Any]

    @property
    def passed(self) -> bool:
        """Return True only when every single gate stage succeeded."""
        return all(step.passed for step in self.steps)

    @property
    def firmware_verified(self) -> bool:
        """Return True when no gate was skipped, so the spec payload is complete."""
        return not any(step.skipped for step in self.steps)


def _assert_safe_output_dir(output_dir: Path) -> None:
    """Reject any output directory located inside the read-only firmware folder."""
    resolved = output_dir.resolve()
    if any(part.lower() == PROTECTED_DIR_NAME for part in resolved.parts):
        raise ValueError(f"Refusing to write output inside protected path: {resolved}")


def _run_lint_stage(repo_root: Path) -> GateStepResult:
    """Execute opengate.lint_gate over opengate/ and tests/."""
    targets = [repo_root / "opengate", repo_root / "tests"]
    files = lint_gate.discover_python_files(targets)
    violations = lint_gate.lint_targets(targets)
    if violations:
        preview = "; ".join(v.format_line() for v in violations[:5])
        return GateStepResult(
            name="lint_gate",
            passed=False,
            summary=f"{len(violations)} violation(s) across {len(files)} files: {preview}",
        )
    return GateStepResult(
        name="lint_gate",
        passed=True,
        summary=f"0 violations across {len(files)} files (0 hash comments, 100% typed).",
    )


def _run_integrity_stage(image: FirmwareImage) -> tuple[GateStepResult, dict[str, Any]]:
    """Verify SHA-256 hashes of mapped fw 4.32 segments and companion stream types."""
    digests = image.verify_expected_integrity()
    unmapped = [
        {
            "name": stream.name,
            "size_bytes": stream.size_bytes,
            "sha256": stream.sha256_hex,
            "classification": stream.classification,
        }
        for stream in image.unmapped_streams
    ]
    payload = {"mapped_sha256": digests, "unmapped_streams": unmapped}
    summary = (
        f"{len(digests)} mapped segments verified; "
        f"{len(unmapped)} companion streams classified."
    )
    return GateStepResult(name="firmware_integrity", passed=True, summary=summary), payload


def _run_resolver_stage(image: FirmwareImage) -> tuple[GateStepResult, dict[str, Any]]:
    """Resolve all Track 3A symbols position-independently and verify against fw 4.32."""
    report = address_resolver.resolve_all(image)
    matched = address_resolver.verify_against_fw432_baseline(report)
    resolved_map = report.addresses()
    payload = {
        "symbol_count": matched,
        "addresses": {name: f"{addr:#x}" for name, addr in sorted(resolved_map.items())},
    }
    return (
        GateStepResult(
            name="address_resolver",
            passed=report.is_complete,
            summary=f"{matched}/{matched} symbols uniquely resolved and matched against fw 4.32.",
        ),
        payload,
    )


def _serialize_memory_plan(
    verifier: memory_verifier.MemoryVerifier,
    plan: memory_verifier.MemoryPlan,
) -> tuple[memory_verifier.VerificationReport, dict[str, Any]]:
    """Verify one DRAM plan and serialize its exact interval summary."""
    report = verifier.verify(plan)
    lists_out: dict[str, list[dict[str, Any]]] = {}
    for list_id in (
        memory_verifier.ListId.ARAW,
        memory_verifier.ListId.AENCYC,
        memory_verifier.ListId.A265REF,
        memory_verifier.ListId.A265TILE,
    ):
        records = plan.list_records(list_id)
        lists_out[list_id.name] = [
            {
                "kind": rec.kind,
                "plane_a_start": f"{rec.address_a:#x}",
                "plane_a_end": f"{rec.address_a + rec.size_a:#x}",
                "plane_a_size": f"{rec.size_a:#x}",
                "plane_b_start": f"{rec.address_b:#x}" if rec.size_b else None,
                "plane_b_end": f"{rec.address_b + rec.size_b:#x}" if rec.size_b else None,
            }
            for rec in records
        ]
    return report, {
        "plan_name": report.plan_name,
        "passed": report.passed,
        "check_count": len(report.checks),
        "violation_count": len(report.violations),
        "lists": lists_out,
    }


def _run_memory_stage(image: FirmwareImage) -> tuple[GateStepResult, dict[str, Any]]:
    """Run formal DRAM proofs on Profile A, Profile B, and stock negative control."""
    verifier = memory_verifier.MemoryVerifier(image)
    report_a, data_a = _serialize_memory_plan(verifier, verifier.profile_a())
    report_b, data_b = _serialize_memory_plan(verifier, verifier.profile_b())
    stock_report = verifier.verify(verifier.stock_plan())
    all_ok = report_a.passed and report_b.passed and not stock_report.passed
    summary = (
        f"Profile A passed={report_a.passed} ({len(report_a.checks)} checks); "
        f"Profile B passed={report_b.passed} ({len(report_b.checks)} checks); "
        f"stock rejected={not stock_report.passed}."
    )
    payload = {
        "profile_a": data_a,
        "profile_b": data_b,
        "stock_rejected_codes": sorted(code.value for code in stock_report.codes),
    }
    return GateStepResult(name="memory_verifier", passed=all_ok, summary=summary), payload


def _run_timing_stage(image: FirmwareImage) -> tuple[GateStepResult, dict[str, Any]]:
    """Verify Row 28 12-bit timing proofs, register diffs, and encoder pixel rates."""
    report = timing_spec.build_report(image)
    passed_count = sum(1 for item in report.checks if item.passed)
    summary = f"{passed_count}/{len(report.checks)} Track 3A timing and sensor checks passed."
    return (
        GateStepResult(name="timing_spec", passed=report.passed, summary=summary),
        report.to_dict(),
    )


def _run_unittest_stage(repo_root: Path) -> GateStepResult:
    """Discover and execute every unittest module under tests/."""
    loader = unittest.TestLoader()
    suite = loader.discover(start_dir=str(repo_root / "tests"), top_level_dir=str(repo_root))
    stream = io.StringIO()
    runner = unittest.TextTestRunner(stream=stream, verbosity=1)
    result = runner.run(suite)
    total = result.testsRun
    failures = len(result.failures) + len(result.errors)
    skipped = len(result.skipped)
    if not result.wasSuccessful():
        return GateStepResult(
            name="unittest_suite",
            passed=False,
            summary=f"{total - failures}/{total} tests passed ({failures} failed).",
        )
    if skipped:
        return GateStepResult(
            name="unittest_suite",
            passed=True,
            summary=f"{total - skipped}/{total} tests passed, {skipped} skipped.",
        )
    return GateStepResult(
        name="unittest_suite",
        passed=True,
        summary=f"{total}/{total} unit and integration tests passed.",
    )


def _run_firmware_stages(image: FirmwareImage) -> tuple[list[GateStepResult], dict[str, Any]]:
    """Run every gate that reads the fw 4.32 image and collect their spec sections."""
    integrity_result, integrity_data = _run_integrity_stage(image)
    resolver_result, resolver_data = _run_resolver_stage(image)
    memory_result, memory_data = _run_memory_stage(image)
    timing_result, timing_data = _run_timing_stage(image)
    steps = [integrity_result, resolver_result, memory_result, timing_result]
    payload = {
        "firmware": integrity_data,
        "resolved_symbols": resolver_data,
        "memory_profiles": memory_data,
        "timing_verification": timing_data,
    }
    return steps, payload


def _missing_firmware_steps(unpacked_dir: Path, allow_missing: bool) -> list[GateStepResult]:
    """Report every firmware gate as skipped when allowed, otherwise as failed."""
    reason = f"fw 4.32 streams not found under {unpacked_dir}"
    if allow_missing:
        return [
            GateStepResult(name=name, passed=True, summary=f"skipped: {reason}.", skipped=True)
            for name in FIRMWARE_GATE_NAMES
        ]
    return [
        GateStepResult(
            name=name,
            passed=False,
            summary=f"{reason}; pass --allow-missing-firmware to skip this gate.",
        )
        for name in FIRMWARE_GATE_NAMES
    ]


def run_all_gates(
    repo_root: Path, include_tests: bool = True, allow_missing_firmware: bool = False
) -> CiRunResult:
    """Execute every pre-hardware verification gate and build the Track 3A spec.

    Without the fw 4.32 streams the firmware gates fail, or are skipped when
    allow_missing_firmware is True. The spec payload then has no firmware sections.
    """
    unpacked_dir = repo_root / "firmware" / "unpacked"
    steps: list[GateStepResult] = [_run_lint_stage(repo_root)]
    firmware_payload: dict[str, Any] = {}
    if firmware_available(unpacked_dir):
        firmware_steps, firmware_payload = _run_firmware_stages(FirmwareImage(unpacked_dir))
    else:
        firmware_steps = _missing_firmware_steps(unpacked_dir, allow_missing_firmware)
    steps.extend(firmware_steps)
    if include_tests:
        steps.append(_run_unittest_stage(repo_root))
    spec_payload: dict[str, Any] = {
        "track": "3A_TRUE_12BIT_FULL_SENSOR_OPENGATE",
        "target_output": {
            "width": 6240,
            "height": 4160,
            "codec": "H.265",
            "chroma": "4:2:2",
            "bit_depth": 10,
            "bitrate_mbps": 360,
            "color_profile": "F-Log2",
            "frame_rates_fps": ["23.976p (primary)", "25.000p (secondary)"],
            "level_idc": 183,
            "h265_tiles_px": [2112, 4128],
        },
        "upstream_fujimod": UPSTREAM_FUJIMOD_FACTS,
        **firmware_payload,
        "ci_gates": [
            {"name": step.name, "passed": step.passed, "summary": step.summary}
            for step in steps
        ],
    }
    return CiRunResult(steps=tuple(steps), spec_payload=spec_payload)


def _channel_for_address(address: int) -> int:
    """Map a physical DRAM address to its 1 GiB XP5 channel number (0..3)."""
    if address < 0x40000000:
        return 0
    if address < 0x80000000:
        return 1
    if address < 0xC0000000:
        return 2
    return 3


def _format_channel_spans(entries: list[dict[str, Any]], start_key: str, end_key: str) -> str:
    """Group record address spans by physical DRAM channel so multi-channel lists read clearly."""
    grouped: dict[int, list[tuple[int, int]]] = {}
    for entry in entries:
        start_hex = entry[start_key]
        end_hex = entry[end_key]
        if start_hex is None or end_hex is None:
            continue
        start_addr = int(start_hex, 16)
        end_addr = int(end_hex, 16)
        grouped.setdefault(_channel_for_address(start_addr), []).append((start_addr, end_addr))
    if not grouped:
        return "-"
    parts = [
        f"Ch{ch}: `{min(s for s, _ in spans):#x}`..`{max(e for _, e in spans):#x}`"
        for ch, spans in sorted(grouped.items())
    ]
    return "; ".join(parts)


def _format_profile_table(profile_data: dict[str, Any]) -> list[str]:
    """Render one verified memory profile as a compact Markdown table."""
    lines = [
        f"### {profile_data['plan_name']} (checks: {profile_data['check_count']}, "
        f"violations: {profile_data['violation_count']})",
        "",
        "| List | Slots | Channel(s) | Plane A Range(s) | Plane B Range(s) | Slot Size |",
        "|---|---:|---|---|---|---|",
    ]
    for list_name, entries in profile_data["lists"].items():
        if not entries:
            continue
        channels = sorted({str(entry["kind"]) for entry in entries})
        first = entries[0]
        plane_a = _format_channel_spans(entries, "plane_a_start", "plane_a_end")
        plane_b = _format_channel_spans(entries, "plane_b_start", "plane_b_end")
        lines.append(
            f"| `{list_name}` | {len(entries)} | {','.join(channels)} | "
            f"{plane_a} | {plane_b} | `{first['plane_a_size']}` |"
        )
    lines.append("")
    return lines


def _format_timing_section(timing_data: dict[str, Any]) -> list[str]:
    """Render verified Row 28 timing solutions and encoder pixel rates."""
    f23 = timing_data["row28_frames"]["23.976p"]
    f25 = timing_data["row28_frames"]["25.000p"]
    enc = timing_data["encoder_mps"]
    return [
        "## 3. Verified Row 28 Timing Solutions (72 MHz, clk1=510, clk2=512)",
        "",
        "| Rate | Total Lines | clk1 (510) | clk2 (512) | Blanking Lines | "
        "Sync Margin (us) | Encoder (MP/s) |",
        "|---|---:|---:|---:|---:|---:|---:|",
        f"| **23.976p** (primary) | {f23['frame_lines']} | "
        f"{f23['exact_split_first_clock_lines']} | {f23['exact_split_second_clock_lines']} | "
        f"{f23['vertical_blanking_lines']} | {f23['driver_sync_margin_us']} | "
        f"{enc['open_gate_23976p']} |",
        f"| **25.000p** (secondary) | {f25['frame_lines']} | "
        f"{f25['exact_split_first_clock_lines']} | {f25['exact_split_second_clock_lines']} | "
        f"{f25['vertical_blanking_lines']} | {f25['driver_sync_margin_us']} | "
        f"{enc['open_gate_25p']} |",
        "",
        f"Stock 6.2K 29.97p reference encoder rate: `{enc['stock_6k2_2997p']} MP/s`.",
        "",
    ]


def _format_symbols_and_gates(spec: dict[str, Any]) -> list[str]:
    """Render the resolved symbol table and CI gate results."""
    lines = [
        "## 5. Cross-Version Resolved Symbols (fw 4.32 Baseline Verified 100% Unique)",
        "",
        "| Symbol | Resolved Address (fw 4.32) |",
        "|---|---|",
    ]
    for name, hex_addr in spec["resolved_symbols"]["addresses"].items():
        lines.append(f"| `{name}` | `{hex_addr}` |")
    lines.extend(
        [
            "",
            "## 6. Deterministic CI Gate Summary",
            "",
            "| Gate | Status | Summary |",
            "|---|---|---|",
        ]
    )
    for gate in spec["ci_gates"]:
        status = "PASS" if gate["passed"] else "FAIL"
        lines.append(f"| `{gate['name']}` | **{status}** | {gate['summary']} |")
    lines.append("")
    return lines


def render_spec_markdown(spec: dict[str, Any]) -> str:
    """Render the machine-verified Track 3A specification into Markdown."""
    target = spec["target_output"]
    fujimod = spec["upstream_fujimod"]
    lines: list[str] = [
        "# Fujifilm X-T5 Track 3A Pre-Hardware Specification (Machine-Generated)",
        "",
        "Generated directly by `python -m opengate.verify_all`.",
        "Every address, memory interval, and timing figure is verified deterministically.",
        "",
        "## 1. Locked Target Scope (Track 3A)",
        "",
        f"- **Output**: `{target['width']}x{target['height']}` {target['codec']} "
        f"{target['chroma']} {target['bit_depth']}-bit, {target['bitrate_mbps']} Mbps, "
        f"{target['color_profile']}, Level 6.1 (`level_idc={target['level_idc']}`), "
        f"2-tile `{target['h265_tiles_px'][0]}+{target['h265_tiles_px'][1]}`.",
        f"- **Frame Rates**: {', '.join(target['frame_rates_fps'])}.",
        "- **Sensor Source**: Row 28 full-area 7784x5250, 12-bit 8-lane @ 510 line_clk, "
        "DMA pitch aligned to 7872 px (11,808 B/line).",
        "",
        "## 2. Upstream FujiMod Baseline (2026-12-23)",
        "",
        f"- **X-T5 4.32 SD Boot v2 (`#{fujimod['xt5_432_sd_boot_v2_issue']}`)**: "
        "RAM-only, zero flash writes, 256 KiB resident loader at `0x00C90000`..`0x00CD0000`.",
        f"- **XP5 Real-Silicon Guardrails (`#{fujimod['xp5_silicon_traps_issue']}`)**:",
    ]
    for rule in fujimod["xp5_silicon_guardrails"]:
        lines.append(f"  - {rule}")
    lines.append("")
    lines.extend(_format_timing_section(spec["timing_verification"]))
    lines.append("## 4. Formally Verified 4-Channel DRAM Profiles (Zero Collisions + 0x13CF638)")
    lines.append("")
    lines.extend(_format_profile_table(spec["memory_profiles"]["profile_a"]))
    lines.extend(_format_profile_table(spec["memory_profiles"]["profile_b"]))
    lines.extend(_format_symbols_and_gates(spec))
    return "\n".join(lines)


def write_spec_artifacts(spec: dict[str, Any], output_dir: Path) -> tuple[Path, Path]:
    """Write machine-verified JSON and Markdown Track 3A specs to output_dir."""
    _assert_safe_output_dir(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    json_path = output_dir / "TRACK_3A_SPEC.json"
    md_path = output_dir / "TRACK_3A_SPEC.md"
    json_path.write_text(json.dumps(spec, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    md_path.write_text(render_spec_markdown(spec), encoding="utf-8")
    return json_path, md_path


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint running every deterministic verification gate."""
    parser = argparse.ArgumentParser(
        description="Run all pre-hardware deterministic verification gates for X-T5 Track 3A."
    )
    parser.add_argument(
        "--export-spec",
        type=Path,
        default=None,
        help="Optional directory to write TRACK_3A_SPEC.json and TRACK_3A_SPEC.md.",
    )
    parser.add_argument(
        "--skip-tests",
        action="store_true",
        help="Skip unittest discovery (used when invoked from inside a unit test).",
    )
    parser.add_argument(
        "--allow-missing-firmware",
        action="store_true",
        help="Skip the firmware gates instead of failing when firmware/unpacked/ is absent.",
    )
    args = parser.parse_args(argv)
    repo_root = Path(__file__).resolve().parent.parent
    result = run_all_gates(
        repo_root=repo_root,
        include_tests=not args.skip_tests,
        allow_missing_firmware=args.allow_missing_firmware,
    )
    for step in result.steps:
        print(f"[{step.label}] {step.name}: {step.summary}")
    if not result.passed:
        print("VERIFICATION FAILED.")
        return 1
    if not result.firmware_verified:
        if args.export_spec is not None:
            print("[EXPORT] Refused: the firmware gates were skipped, so the spec is incomplete.")
            return 1
        print("ALL AVAILABLE GATES PASSED (firmware gates skipped: no fw 4.32 streams).")
        return 0
    if args.export_spec is not None:
        json_path, md_path = write_spec_artifacts(result.spec_payload, args.export_spec)
        print(f"[EXPORT] Wrote {json_path} and {md_path}")
    print("ALL DETERMINISTIC PRE-HARDWARE GATES PASSED.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
