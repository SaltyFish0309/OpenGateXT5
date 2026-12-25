# Contributing to OpenGateXT5

Thank you for your interest in **OpenGateXT5**.

## Current Status: External Contributions Closed

**External pull requests and code contributions are currently closed** while the core RAM-patch compiler architecture, formal X-Processor 5 DRAM verification model, and **Stage 3** specification matrix ([`ROADMAP.md`](ROADMAP.md)) are under active development and physical hardware validation.

Because every firmware edit directly governs sensor timing, 4-channel physical DRAM allocation, and NVRAM persistence safety on real camera hardware, changes must go through closed-loop AArch64 emulation and physical X-T5 USB-PTP / SD-boot telemetry verification before landing. Unsolicited pull requests will be closed without review during this phase.

Contribution guidelines will be opened once Stage 3 reaches hardware-verified stability on `main`.

## Reporting Hardware Issues (`main` Stage 2 Builds)

If you encounter a reproducible bug on a **physical Fujifilm X-T5 running official firmware Ver. 4.32** with an unmodified `main` Stage 2 build:

1. Confirm your camera body firmware is **`Ver. 4.32`** (`DISP/BACK` + Power On) and that both `marble_init.bin` and `ffboot.bin` on your Slot 1 FAT32 card match the exact SHA-256 hashes in [`README.md`](README.md) / [`analysis/STAGE2_HARDWARE_REPORT.md`](analysis/STAGE2_HARDWARE_REPORT.md).
2. Check [`README.md` — Known Limitations](README.md#known-limitations--shooting-constraints) and [`ROADMAP.md` — Explicitly Infeasible Specifications](ROADMAP.md#3-explicitly-infeasible--out-of-scope-specifications-hardware--firmware-proven) before opening an issue.
3. **Never attach or paste proprietary Fujifilm firmware binaries** (`*.DAT`, `ffboot.bin`, `marble_init.bin`, or unpacked firmware streams) in GitHub issues or discussions.
