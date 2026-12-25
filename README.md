# OpenGateXT5

[![CI](https://github.com/SaltyFish0309/OpenGateXT5/actions/workflows/ci.yml/badge.svg)](https://github.com/SaltyFish0309/OpenGateXT5/actions/workflows/ci.yml)
[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](LICENSE)
[![Target Firmware](https://img.shields.io/badge/Fujifilm%20X--T5-Ver.%204.32-darkgreen.svg)](analysis/STAGE2_HARDWARE_REPORT.md)

**RAM-only full-sensor 3:2 Open Gate video mod (`6240 x 4160`) for the Fujifilm X-T5 (official firmware Ver. 4.32).**

`OpenGateXT5` unlocks the X-T5's uncropped 40 MP 3:2 BSI CMOS sensor (`7728 x 5152` active area) for true 12-bit Open Gate `6240 x 4160` H.265 10-bit video recording, complete with a dedicated 8th Movie Mode menu entry (`6.2K 3:2`), jump-free 3:2 LCD/EVF live view, aligned AF/face coordinates, in-camera playback, and automatic NVRAM stock-boot safety.

- **Hardware Verification Report (`main` — Stage 2)**: [`analysis/STAGE2_HARDWARE_REPORT.md`](analysis/STAGE2_HARDWARE_REPORT.md)
- **Target Specifications & Hardware Limits Roadmap**: [`ROADMAP.md`](ROADMAP.md)
- **Contribution Policy**: [`CONTRIBUTING.md`](CONTRIBUTING.md)

> [!WARNING]
> **Experimental Firmware Research — Use Entirely at Your Own Risk**
>
> - **Educational & research purposes only**: `OpenGateXT5` is an experimental reverse-engineering and firmware research project.
> - **Level-1 RAM-only execution**: Patches execute exclusively in volatile DRAM via SD Boot v1 (`marble_init.bin` + `ffboot.bin`) with **zero writes to internal flash**. Removing the boot SD card and power-cycling returns the camera to unmodified stock firmware.
> - **Inherent hardware risk**: Running modified firmware on camera hardware always carries inherent risk (including unexpected hangs, corrupted recordings, thermal stress, or hardware damage). By building or booting `OpenGateXT5`, you accept full responsibility for any consequences.
> - **Non-affiliation & zero proprietary binaries**: `OpenGateXT5` is an independent community project and is **not affiliated with, sponsored by, or endorsed by FUJIFILM Corporation**. **Zero proprietary Fujifilm firmware binaries** (`*.DAT`, `*.bin`, or unpacked streams) are included in or distributed by this repository; you must supply your own official Fujifilm firmware update file.

---

## Credits, License & Relationship to `fujimod`

Prominent credit goes to **[`justjake/fujimod`](https://github.com/justjake/fujimod)** (by Jake Teton-Landis / `@justjake`, licensed under `GPL-2.0`) for pioneering X-Processor 5 hardware research, the **SD Boot v1** RAM startup loader (`fujimod-sd-card` in `fujimod-recovery`), and the USB PTP diagnostic tooling used during hardware bring-up.

- **`OpenGateXT5` License**: Licensed under the **GNU General Public License v3.0 (`GPL-3.0-only`)** — see [`LICENSE`](LICENSE).
- **Clean Toolchain Boundary**: `OpenGateXT5` is an independent Python RAM-patch compiler, formal 4-channel XP5 DRAM/timing verifier, and video/RAW validation suite. It contains **zero `fujimod` source code** and does not link against `fujimod`; instead, it emits declarative JSON/binary RAM patch bundles (`patches.json` + resident payload blobs) and invokes `fujimod-sd-card` solely as an external CLI toolchain against your own official Fujifilm X-T5 v4.32 update file.

---

## Hardware-Verified Capabilities (`main` — Stage 2)

Every capability on `main` has been verified on a physical Fujifilm X-T5 (`Ver. 4.32`, `InternalVersion: 2.18`). See [`analysis/STAGE2_HARDWARE_REPORT.md`](analysis/STAGE2_HARDWARE_REPORT.md) for deterministic stream diagnostics and live recorder telemetry.

- **`6.2K 3:2` Full-Sensor Open Gate (`6240 x 4160`)**:
  - 100% uncropped full-sensor **12-bit** readout (`7728 x 5152` active sensor area downsampled in hardware to `6240 x 4160` — `1.250x` wider horizontal FOV and `1.481x` taller vertical FOV than stock cropped `6.2K 16:9`).
  - **`H.265 4:2:2 10-bit Long GOP`** (`hevc` Rext, `yuv422p10le`, HEVC Level 6.1, 2-tile `2112 + 4128`) at **`23.98p` (`24000/1001`)** with selectable **`100 / 200 / 360 Mbps`** bitrates and 24-bit linear PCM audio (~13 ms A/V clap sync).
- **Dedicated 8th Movie Mode Menu Entry**:
  - Adds `6.2K 3:2` (`6240 x 4160`) as an 8th row in both the main Movie Mode screen and the Q Menu while **preserving all 7 stock movie sizes** (including stock `6.2K 16:9` across `29.97p / 25p / 24p / 23.98p`, 4 codecs, and `50–360 Mbps`, plus isolated stock `4K HQ`).
- **Full 3:2 Live View & AF Alignment**:
  - Native 3:2 live-view geometry on the **LCD (`960 x 640`, full screen, no letterbox bars)**, **EVF (`1280 x 852`)**, and **HDMI preview (`1620 x 1080`)**, with **zero FOV jump on REC** and aligned phase-detect AF / face-tracking boxes.
- **In-Camera Thumbnail & Playback**:
  - Extends the playback overlay resolution table (`0x057DBEE0`) so recorded `6240 x 4160` `.MOV` clips render thumbnails and play back directly on the camera.
- **Automatic NVRAM Stock-Boot Safety**:
  - Hooks settings save, load, and backup paths so NVRAM **always stores stock `6.2K 16:9` (`0B 00`)**. Booting stock firmware without the SD card never hits Fujifilm's invalid-setting system error `0x901C`.
- **Formally Verified 4-Channel DRAM Layout**:
  - `139` checked 32-bit word edits + `14` resident blobs inside `0x00C90000..0x00CD0000`, passing `13/13` formal DRAM collision and firmware validator (`0x013CF638`) checks (`DROP_FRM = 0`, `CWAIT_max = 0`, `H265_max = 23–26 ms` vs `41.71 ms` frame budget, `5m21s` / `14.14 GB` continuous 360 Mbps stress test with 0 errors).

---

## Known Limitations & Shooting Constraints

1. **Rolling Shutter (~37.6 ms)**: True 12-bit full-sensor readout (`Row 28` registers, `510` clocks/line at `72 MHz` across `5,308` lines) takes **37.60 ms** (~15% slower than 10-bit full-sensor `31.85 ms`, and slower than stock cropped `6.2K 16:9` at ~26.0 ms). Fast camera pans or whip movements produce noticeably stronger rolling shutter ("jello").
2. **PC GPU Hardware Decoding (`H.265 4:2:2 10-bit`)**: NVIDIA GeForce RTX 40-series (and older) GPUs and most AMD GPUs lack hardware decode acceleration for 10-bit 4:2:2 HEVC, requiring CPU software decoding or proxies in NLEs (Apple Silicon and Intel Quick Sync / Arc decode 4:2:2 10-bit in hardware). Native GPU-accelerated **`H.265 4:2:0 10-bit`** is scheduled in **Stage 3.1** on `dev`.
3. **Power-Cycle Reset to `6.2K 16:9`**: By design (for NVRAM stock-boot safety), rebooting the camera resets the active movie size to `6.2K 16:9` even when the boot SD card remains inserted. Re-select `6.2K 3:2` after powering on.
4. **Movie Custom Banks (`C1–C7`)**: Avoid storing `6.2K 3:2` into Movie Custom Banks `C1–C7` on Stage 2 until physical camera verification is completed in Stage 3.1.
5. **RAW Buffer Slot Count**: Enlarged `60 MiB` (`0x3C00000`) full-sensor RAW slots allocate **6 slots** (3 on DRAM Ch2 + 3 on DRAM Ch3) across `6.2K` and `4K HQ` (compared to 10 smaller cropped slots in stock firmware).
6. **Standby Power & Heat**: Standby live view while `6.2K 3:2` is selected reads the full 40 MP sensor continuously in mode `0xD2`, drawing more idle power than cropped standby.

---

## Quick Start Guide

### 1. Prerequisites & Camera Firmware Check

`OpenGateXT5` targets **Fujifilm X-T5 official firmware `Ver. 4.32` (`InternalVersion: 2.18`) only**. Every patch word is verified against exact v4.32 byte expectations and fails closed on any other version.

1. Turn the camera **OFF**.
2. Hold down **`DISP/BACK`** and switch the power lever **ON**.
3. Confirm **`Body Firmware: Ver. 4.32`** on screen. If your camera is on an earlier version, update normally to official Fujifilm X-T5 Ver. 4.32 first.

### 2. Recommended Dual-SD-Card Setup

| Slot | Role | Recommended Card & Format | Why |
|---|---|---|---|
| **Slot 1** | **SD Boot Card** | Dedicated **32–64 GB** SDXC/SDHC (UHS-I V30 is sufficient), formatted **MBR + FAT32** (`<= 32 GB` FAT32 partition) | The X-Processor 5 boot ROM reads `marble_init.bin` and `ffboot.bin` from a **FAT32 (MBR)** root directory in **Slot 1**. |
| **Slot 2** | **Recording Card** | **UHS-II V60 or faster** (128–512 GB), formatted **exFAT** in-camera, set as **Movie Save Destination** | Sustains `360 Mbps` (`45 MB/s`) continuous writes with headroom and avoids FAT32 4 GB segment splits on long takes. |

### 3. Building & Preparing the Boot Card

1. **Set up Python (`>= 3.10`) and install dependencies**:
   ```bash
   python -m venv .venv
   # Windows PowerShell:
   .\.venv\Scripts\Activate.ps1
   # Linux / macOS:
   # source .venv/bin/activate
   python -m pip install -e .
   ```
2. **Obtain official Fujifilm X-T5 Ver. 4.32 firmware (`FWUP0030.DAT`)**:
   Download the official X-T5 Ver. 4.32 firmware update (`FWUP0030.DAT`, sometimes referred to generically as `XT5UPDAT.DAT`, SHA-256 `99b8b71607b5cc94435447b704427c780669b94758e8cc8ffbc136f0ced885f9`) from Fujifilm's support page, place it at `firmware/FWUP0030.DAT`, and unpack the read-only verification streams:
   ```bash
   python -m opengate.firmware_image --fw-dat firmware/FWUP0030.DAT --out-dir firmware/unpacked
   ```
3. **Build `fujimod-sd-card` from [`justjake/fujimod`](https://github.com/justjake/fujimod) and generate the stock RAM baseline**:
   Clone `justjake/fujimod` into `.tools/fujimod`, build `cargo build --release -p fujimod-recovery --bin fujimod-sd-card`, and extract the stock v4.32 SD Boot v1 baseline into `.tools/sd-boot-v1-stock`:
   ```bash
   fujimod-sd-card sd-boot-v1-startup xt5-432 firmware/FWUP0030.DAT .tools/sd-boot-v1-stock
   ```
   *(Expected stock `ffboot.bin` SHA-256: `776150e1368ad7ed5f7dc3bf180e3bc99f6adbd4d0e65070d9da0ac9d3b25987`.)*
4. **Compile and formally verify the full Stage 2 SD Boot bundle**:
   ```bash
   python -m opengate.stage2_lifecycle_patch build \
     --out-dir .tools/sd-boot-v1-stage2 \
     --stock-ffboot .tools/sd-boot-v1-stock/ffboot.bin \
     --fw-dat firmware/FWUP0030.DAT \
     --sd-card-exe .tools/fujimod/target/release/fujimod-sd-card \
     --subsystems core_recording menu liveview playback
   ```
   *(On Windows, pass `.tools/fujimod/target/release/fujimod-sd-card.exe` or omit `--stock-ffboot`, `--fw-dat`, and `--sd-card-exe` to use those exact default paths.)*
5. **Copy BOTH files together to the root of the Slot 1 FAT32 Boot Card and verify SHA-256**:
   Copy **both** `marble_init.bin` and `ffboot.bin` from `.tools/sd-boot-v1-stage2/sd_card/` to the root directory (`\`) of your Slot 1 FAT32 card (never mix files across different builds), eject cleanly, and verify their hashes match `.tools/sd-boot-v1-stage2/stage2_build_manifest.json`:

   | Slot 1 Root File | Size (bytes) | Expected Stage 2 SHA-256 |
   |---|---:|---|
   | `marble_init.bin` | `145,408` | `08676ed9cdb064a67a8c0584ddb97090bc6a06dc334a4bda9c8d38ebfd08cd65` |
   | `ffboot.bin` | `96,747,520` | `d4f15df86c2f558bd25b772087ec03bb22c2583b2d6c6fd5cbf62dfc248eea7b` |

### 4. Booting into OpenGateXT5 (Battery Re-Insert SD Boot Procedure)

SD Boot v1 runs from the X-Processor 5 cold-reset ROM sequence, which only triggers on a **fresh battery insertion**:

1. Switch the camera power lever **OFF**.
2. **Unplug any USB-C or HDMI cables** from the camera body.
3. Open the battery door and **remove the NP-W235 battery** (wait ~2 seconds).
4. Insert your **Slot 1 FAT32 Boot Card** (containing `marble_init.bin` + `ffboot.bin`) and your **Slot 2 exFAT V60+ Recording Card**.
5. **Re-insert the battery**, close the battery door, and switch the power lever **ON**.
6. The rear **indicator LED lights solid green** while the loader streams the 96.7 MB patched RAM image from Slot 1 into DRAM (**~5–15 seconds** while the screen remains dark), then extinguishes as the normal Fujifilm UI appears.

*(Note: A normal power-off / power-on without pulling the battery boots stock internal flash firmware. Always pull and re-insert the battery when you want to boot from the Slot 1 SD card.)*

### 5. First Verification Checklist & Safe Recovery

- **First-boot checklist**:
  1. Switch to **Movie** mode and set movie destination to **Slot 2**.
  2. Open **Movie Setting -> Movie Mode** (or press **Q**) and select the **8th entry: `6.2K 3:2` (`6240 x 4160`)** (`23.98p`, `100 / 200 / 360 Mbps`).
  3. Confirm the LCD fills the entire 3:2 panel (`960 x 640`) with no 16:9 letterbox bars.
  4. Record a 10-second test clip to Slot 2 — confirm zero framing jump when pressing REC and smooth timecode progression.
  5. Press **Playback** and confirm the `6240 x 4160` clip displays its thumbnail and plays back cleanly with audio.
- **Safe 100% Stock Recovery**:
  - If the camera ever fails to boot or hangs: switch **OFF**, **remove the battery**, **remove the Slot 1 Boot Card**, **re-insert the battery**, and switch **ON**. Because zero bytes are ever written to internal flash and NVRAM always holds stock `6.2K 16:9`, the camera immediately boots unmodified stock Ver. 4.32 firmware.

---

## Roadmap Summary

See **[`ROADMAP.md`](ROADMAP.md)** for the complete technical roadmap, frame-timing budgets, and hardware/firmware proofs of infeasible specifications.

| Stage | Branch | Status | Scope |
|---|---|---|---|
| **Stage 1** | `main` | **Done (Hardware Verified)** | True 12-bit full-sensor `6240 x 4160` H.265 4:2:2 10-bit `23.98p` (`360 Mbps`), ~13 ms clap A/V sync, `5m21s` / `14.14 GB` zero-drop endurance test. |
| **Stage 2** | `main` | **Done (Hardware Verified)** | Complete `6.2K 3:2` lifecycle: 8th Movie Mode menu entry, stock `6.2K 16:9` & `4K HQ` preserved, 3:2 LCD/EVF live view + AF alignment, `100/200/360 Mbps`, in-camera playback, NVRAM stock-boot safety. |
| **Stage 3.1** | `dev` | **In Progress** | `6.2K 3:2` **`H.265 4:2:0 10-bit Long GOP`** (native NVIDIA RTX 40-series GPU decode, -25% YC DRAM bandwidth), `50 / 100 / 200 / 360 Mbps`, **`24.00p` & `25.00p`** (12-bit full-sensor), C1–C7 bank hardware verification. |
| **Stage 3.2** | `dev` | **Planned** | `6.2K 3:2` **`29.97p`** via 10-bit full-sensor readout (`Row 49` / spare `Row 94`, `31.85 ms` rolling shutter = `15.3%` faster than 12-bit), gated on hardware RAW-to-YC timing (`< 33.37 ms`). |
| **Stage 3.3** | `dev` | **Planned** | Oversampled **`4K 3:2` (`3840 x 2560`)** from full sensor (exact 3:2, single-tile, 32x32 CTB aligned) with `H.265 4:2:2 / 4:2:0 10-bit` in **Long GOP (`50–360 Mbps`)** and **`All-Intra` (`360 Mbps`)**, `23.98p–29.97p`, 9th menu row + custom `4K 3:2` icon. |
| **Out of Scope** | — | **Proven Infeasible** | `50p / 59.94p` full-sensor Open Gate (31.40 fps sensor ceiling), `H.264` at `6.2K 3:2` or `3840 x 2560` (2160px H.264 height cap), `6.2K 3:2 All-Intra`, `4096 x 2730/2736`, `400 Mbps`, internal `ProRes` 3:2 — full proofs in [`ROADMAP.md`](ROADMAP.md). |

---

## Deterministic Verification Suite

*(Note: `test_validators.py` encodes and probes real 10-bit 4:2:2 HEVC `.MOV` test clips, so `ffmpeg` and `ffprobe` must be available on `PATH`.)*

```bash
# Strict AST & style gate (0 '#' comments, 100% type annotations, docstrings, firmware write-safety)
python -m opengate.lint_gate opengate tests

# Complete unit & AArch64 emulation test suite
python -m unittest discover -s tests -v

# Unified 6-stage deterministic gate (runs full firmware/DRAM/timing proofs locally when firmware/unpacked/ is present)
python -m opengate.verify_all
```

---

## Contributing

External code contributions and pull requests are **currently closed** while the core patch compiler architecture and Stage 3 specification matrix are under active development and physical hardware validation. Contribution guidelines will open once Stage 3 stabilizes. See [`CONTRIBUTING.md`](CONTRIBUTING.md) for details.
