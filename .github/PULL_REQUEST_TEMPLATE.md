## Summary

<!-- What does this change do, and which stage/subsystem does it touch? -->

- Target branch: `dev` / `main` (only `dev` -> `main` release merges go to `main`)
- Stage / subsystem:

## Deterministic engineering checklist

- [ ] `python -m opengate.lint_gate opengate tests` reports **0 violations** (no `#` comments, full type annotations, docstrings)
- [ ] `python -m unittest discover -s tests -v` passes **locally with the fw 4.32 streams present** (`OPENGATE_REQUIRE_FIRMWARE=1`, no firmware skips)
- [ ] `python -m opengate.verify_all` passes **locally with firmware** (all 6 gates PASS, none SKIP)
- [ ] GitHub Actions CI is green (firmware-free run)
- [ ] DRAM proof: the card build reports `0 violations` for every DRAM check (paste the `DRAM:` line of the build output below)
- [ ] Card build is reproducible: `marble_init.bin` / `ffboot.bin` SHA-256 listed below and recorded in the build manifest

## Hardware verification status

- [ ] Not hardware-verified (static analysis / emulation only)
- [ ] Hardware-verified on a physical X-T5 v4.32 (attach clip metadata, `phase2_4_video_validator` results and probe output)
- [ ] Stock recovery verified (boot card removed -> stock firmware boots cleanly, no `0x901C`)

```
DRAM: ...
marble_init.bin: ...
ffboot.bin: ...
```

## Zero proprietary binaries

- [ ] No Fujifilm firmware (`*.DAT`, `*.bin`, unpacked streams), no `.tools/` content, no clips/images and no agent scratch files are added (`git ls-files` checked)
