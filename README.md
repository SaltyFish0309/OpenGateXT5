# OpenGateXT5

[![CI](https://github.com/SaltyFish0309/OpenGateXT5/actions/workflows/ci.yml/badge.svg)](https://github.com/SaltyFish0309/OpenGateXT5/actions/workflows/ci.yml)
[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](LICENSE)
[![Target Firmware](https://img.shields.io/badge/Fujifilm%20X--T5-Ver.%204.32-darkgreen.svg)](analysis/STAGE3_4_HARDWARE_REPORT.md)

**RAM-only full-sensor 3:2 Open Gate video mod (`6240 x 4160` and oversampled `3840 x 2560`) with automatic 400 Hz Gyroflow `.GCSV` logging for the Fujifilm X-T5 (official firmware Ver. 4.32).**

`OpenGateXT5` unlocks the X-T5's uncropped 40 MP 3:2 BSI CMOS sensor (`7728 x 5152` active area) for Open Gate H.265 10-bit video in two sizes: **`6.2K 3:2` (`6240 x 4160`)** and oversampled **`4K 3:2` (`3840 x 2560`)**, at `23.98p`, `24p`, `25p` and `29.97p` — complete with dedicated Movie Mode menu entries, jump-free 3:2 LCD/EVF live view, aligned AF/face coordinates, in-camera playback, automatic NVRAM stock-boot safety, and **`400 Hz` Gyroflow `.GCSV` sidecar logging** for post-production rolling-shutter removal and stabilization.

- **Latest Hardware Verification Report (`v0.4.0` — Stage 3.4 Gyroflow Logger)**: [`analysis/STAGE3_4_HARDWARE_REPORT.md`](analysis/STAGE3_4_HARDWARE_REPORT.md)
- **Open Gate Matrix Hardware Verification Report (`v0.3.0` — Stage 3.3)**: [`analysis/STAGE3_HARDWARE_REPORT.md`](analysis/STAGE3_HARDWARE_REPORT.md)
- **Earlier Hardware Verification Report (Stage 2)**: [`analysis/STAGE2_HARDWARE_REPORT.md`](analysis/STAGE2_HARDWARE_REPORT.md)
- **Milestones & Hardware Limits Roadmap**: [`ROADMAP.md`](ROADMAP.md)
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

## Hardware-Verified Capabilities (`v0.4.0` — Stage 3.4)

Stage 3 was verified on a physical Fujifilm X-T5 (`Ver. 4.32`, `InternalVersion: 2.18`). [`analysis/STAGE3_HARDWARE_REPORT.md`](analysis/STAGE3_HARDWARE_REPORT.md) holds the stream diagnostics and live recorder telemetry. Not every combination below has its own test clip: [section 5 of the report](analysis/STAGE3_HARDWARE_REPORT.md#5-what-the-recorded-clips-cover) lists which were recorded on the camera and which passed emulated checks only.

| | `6.2K 3:2` (8th menu entry) | `4K 3:2` (9th menu entry) |
|---|---|---|
| **Recorded size** | `6240 x 4160` | `3840 x 2560`, oversampled from the full sensor |
| **Sensor area** | full `7728 x 5152`, no crop | full `7728 x 5152`, no crop |
| **Frame rates** | `23.98p` / `24p` / `25p` / `29.97p` | `23.98p` / `24p` / `25p` / `29.97p` |
| **Sensor readout** | 12-bit; 10-bit at `29.97p` | 12-bit; 10-bit at `29.97p` |
| **H.265 10-bit** | `4:2:2` and `4:2:0` | `4:2:2` and `4:2:0` |
| **Long GOP** | `50 / 100 / 200 / 360 Mbps` | `50 / 100 / 200 / 360 Mbps` |
| **All-Intra** | not available | `360 Mbps` |
| **Size after power-off** | `6.2K 16:9` | `4K HQ 16:9` |

- **Full-Sensor Open Gate Field of View**:
  - `1.250x` wider and `1.481x` taller than stock cropped `6.2K 16:9`. HEVC Level 6.1 with 24-bit linear PCM audio.
- **GPU-Friendly `4:2:0 10-bit`**:
  - `Main 10` clips decode in hardware on NVIDIA GeForce RTX 40-series cards. All nine Stage 3 `4:2:0` clips, in both sizes, decoded on an RTX 4070 Ti (NVDEC) with 0 errors.
- **`29.97p` Through a 10-Bit Full-Sensor Readout**:
  - A `76 s` / `2,280`-frame `4:2:2` clip at `6240 x 4160` and `349 Mbps` recorded with 0 decode errors and no irregular frame intervals. The 10-bit picture matches the 12-bit one in brightness to within `1.4%`.
- **Two Dedicated Movie Mode Menu Entries**:
  - `6.2K 3:2` and `4K 3:2` follow the **7 stock movie sizes** in the main Movie Mode screen and the Q Menu. The stock sizes keep all their options. Unsupported codecs, rates and bitrates are not offered for them.
  - `4K 3:2` has its own vector icons (GVFF) and the label `3840 x 2560`. The icons are composed at build time from outlines in your own firmware file, so this repository contains no Fujifilm artwork.
- **Full 3:2 Live View & AF Alignment**:
  - Native 3:2 live-view geometry on the **LCD (`960 x 640`, full screen, no letterbox bars)**, **EVF (`1280 x 852`)**, and **HDMI preview (`1620 x 1080`)**, with aligned phase-detect AF / face-tracking boxes.
  - **Touch-AF fix**: the picture no longer zooms in while autofocus is hunting.
- **In-Camera Thumbnail & Playback**:
  - Recorded `6240 x 4160` and `3840 x 2560` `.MOV` clips play back full-screen on the camera, including `6240 x 4160` at `29.97p`.
- **Automatic NVRAM Stock-Boot Safety, Including `C1–C7`**:
  - The saved settings and the Movie Custom Banks `C1–C7` **always hold a stock 16:9 size** in place of a 3:2 one. Booting stock firmware without the SD card therefore never hits Fujifilm's invalid-setting system error `0x901C`.
- **Formally Verified 4-Channel DRAM Layout**:
  - `220` checked 32-bit word edits + `26` resident blobs inside `0x00C90000..0x00CD0000` + `1` movie-only `48 MiB` sample lease (`0xB8000000..0xBB000000`), passing `13/13` formal DRAM collision checks, `3,040` movie-lease comparisons, and firmware validator (`0x013CF638`) checks. Recorder telemetry at `29.97p`: `DROP_FRM = 0`, `H265_max = 24–26 ms` and RAW conversion `31–32 ms` vs a `33.37 ms` frame budget. The endurance test (`5m21s` / `14.14 GB` at `23.98p`, 0 errors) was run on an earlier build.
- **400 Hz Gyroflow `.GCSV` Sidecar Logging for Rolling-Shutter Removal (`Stage 3.4`)**:
  - Whenever **`IS Mode = OFF`** in **`6.2K 3:2` or `4K 3:2`**, the camera records a `400.0 Hz` raw gyroscope log (`DSCFxxxx.GCSV`, **Gyroflow IMU Log v1.3**) alongside `DSCFxxxx.MOV` with hardware-calibrated **`orientation,yxZ`** and active-picture **`frame_readout_time`** (`30.91 ms` at `29.97p`, `36.49 ms` at `23.98p / 24p / 25p`).
  - **Up to 131 minutes per take with zero mid-clip SD writes**: samples accumulate in `48 MiB` of non-cached DRAM Channel 2 during recording and flush in `128 KiB` chunks when the clip stops (supporting single-slot, dual-card backup, and FAT32 4 GB splits in emulation; hardware-tested past the 28 s Stage 1 limit at `61.4 s` / `24,568` samples).
  - **Foolproof IS-ON & stock-mode guard**: the camera's **IS Mode menu is the toggle**. Turning `IBIS/OIS` or `DIS` **ON**, or recording in a stock 16:9 / high-speed mode, automatically suppresses `.GCSV` output (and deletes any stale same-name `.GCSV`) so Gyroflow never double-stabilizes footage.
  - **Using `.GCSV` clips in [Gyroflow](https://gyroflow.xyz/) (`v1.7+`)**:
    1. Drag `DSCFxxxx.MOV` into Gyroflow — it automatically loads `DSCFxxxx.GCSV` (`yxZ`, readout time and direction pre-filled).
    2. Because Fujifilm's `.MOV` metadata does not record the active zoom focal length, load a rectilinear (`"distortion_model": "opencv_standard"`, `"distortion_coeffs": [0.0, 0.0, 0.0, 0.0]`) lens preset with `fx = fy = (focal_mm / 23.5) * width` (`width = 6240` or `3840`, principal point `[width / 2, height / 2]`).
    3. Click **Auto sync** once per clip (initial offset is around `-150` to `-195 ms`).
    4. Set Smoothing to **`No smoothing`** (`~6%` static crop, or `Dynamic zoom` for `0–1%` crop during gentle motion) for pure rolling-shutter ("jello") straightening (`97–99%` rotational lean removed), or **`Default`** smoothing for full handheld stabilization.

---

## Known Limitations & Shooting Constraints

1. **Rolling Shutter (`36.49 ms` active / `37.60 ms` total in 12-bit; `30.91 ms` active / `31.85 ms` total in 10-bit) & IMU `±143°/s` Ceiling**: Full-sensor 3:2 readout is slower than stock cropped `6.2K 16:9` (~24.9 ms active), so fast pans show stronger rolling shutter ("jello"). In **Stage 3.4** (`--preset 3.4`), shooting with **`IS Mode = OFF`** writes a `400 Hz` `.GCSV` sidecar that straightens rotational rolling shutter in Gyroflow — keep pan speed below **`~140°/s`**, as the X-T5 IMU hardware clips above `±143°/s`.
2. **PC GPU Hardware Decoding**: **`H.265 4:2:0 10-bit`** decodes natively on NVIDIA GeForce RTX 40-series cards and is the best choice for editing there. **`H.265 4:2:2 10-bit`** still has no hardware decoding on GeForce RTX 40-series (and older) and most AMD GPUs, so it needs CPU decoding or proxies in NLEs. Apple Silicon and Intel Quick Sync / Arc decode 4:2:2 10-bit in hardware.
3. **Power-Cycle Reset to 16:9**: By design (for NVRAM stock-boot safety), restarting the camera changes `6.2K 3:2` to `6.2K 16:9` and `4K 3:2` to `4K HQ 16:9`, even when the boot SD card remains inserted. The same applies to 3:2 sizes stored in `C1–C7`. Re-select the 3:2 size after powering on.
4. **RAW Buffer Slot Count**: Enlarged `60 MiB` (`0x3C00000`) full-sensor RAW slots allocate **6 slots** (3 on DRAM Ch2 + 3 on DRAM Ch3) across `6.2K` and `4K HQ` (compared to 10 smaller cropped slots in stock firmware).
5. **Standby Power & Heat**: Standby live view in either 3:2 size reads the full 40 MP sensor continuously. This draws more power and produces more heat than cropped standby.
6. **Long Takes at `29.97p`**: The longest clip recorded so far at `29.97p` is `76 s`, and the longest in `4K 3:2` is `12 s`. Run a full-length test before relying on longer takes.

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
4. **Compile and formally verify the full Stage 3.4 SD Boot bundle**:
   ```bash
   python -m opengate.stage3_patch build --preset 3.4 \
     --out-dir .tools/sd-boot-v1-stage3-4 \
     --stock-ffboot .tools/sd-boot-v1-stock/ffboot.bin \
     --fw-dat firmware/FWUP0030.DAT \
     --sd-card-exe .tools/fujimod/target/release/fujimod-sd-card
   ```
   *(On Windows, pass `.tools/fujimod/target/release/fujimod-sd-card.exe` or omit `--stock-ffboot`, `--fw-dat`, and `--sd-card-exe` to use those exact default paths. Pass `--preset 3.3` if you want the `v0.3.0` Open Gate matrix without the Gyroflow `.GCSV` logger.)*

   - **Always pass `--preset 3.4` (or `--preset 3.3`).** Without `--preset`, the command builds preset `3.1`, which has neither `29.97p`, `4K 3:2`, nor the Gyroflow logger.
   - **The unpacked streams from step 2 are required.** The two `4K 3:2` icons are composed during the build from outlines in your own firmware (`firmware/unpacked`), and their SHA-256 is checked. The build stops with an error if the streams are missing or belong to another version.
5. **Copy BOTH files together to the root of the Slot 1 FAT32 Boot Card and verify SHA-256**:
   Copy **both** `marble_init.bin` and `ffboot.bin` from `.tools/sd-boot-v1-stage3-4/sd_card/` to the root directory (`\`) of your Slot 1 FAT32 card (never mix files across different builds), eject cleanly, and verify their hashes match `.tools/sd-boot-v1-stage3-4/stage3_4_build_manifest.json`:

   | Slot 1 Root File | Size (bytes) | Expected Stage 3.4 (`v0.4.0`) SHA-256 |
   |---|---:|---|
   | `marble_init.bin` | `145,408` | `94a3bc3d0628bb3e642323d7f4a707c882f4a2e9ddbed998bba378b0bb5703a4` |
   | `ffboot.bin` | `96,747,520` | `85555a3ffde04138599adaf8f257715c0ab4fb31a92bed08b8daa8687ebf7e4c` |

### 4. Booting into OpenGateXT5 (Battery Re-Insert SD Boot Procedure)

SD Boot v1 runs from the X-Processor 5 cold-reset ROM sequence, which only triggers on a **fresh battery insertion**:

1. Switch the camera power lever **OFF**.
2. **Unplug any USB-C or HDMI cables** from the camera body.
3. Open the battery door and **remove the NP-W235 battery** (wait ~2 seconds).
4. Insert your **Slot 1 FAT32 Boot Card** (containing `marble_init.bin` + `ffboot.bin`) and your **Slot 2 exFAT V60+ Recording Card**.
5. **Re-insert the battery** and close the battery door. **Press in and hold both the front and rear command dials** while you switch the power lever **ON**, then release them.
6. The rear **indicator LED lights solid green** while the loader streams the 96.7 MB patched RAM image from Slot 1 into DRAM (**~5–15 seconds** while the screen remains dark), then extinguishes as the normal Fujifilm UI appears.

*(Note: A normal power-off / power-on without pulling the battery boots stock internal flash firmware. Always pull and re-insert the battery when you want to boot from the Slot 1 SD card.)*

### 5. First Verification Checklist & Safe Recovery

- **First-boot checklist**:
  1. Switch to **Movie** mode and set movie destination to **Slot 2**.
  2. Open **Movie Setting -> Movie Mode** (or press **Q**) and select the **8th entry: `6.2K 3:2` (`6240 x 4160`)** or the **9th entry: `4K 3:2` (`3840 x 2560`)**.
  3. Confirm the LCD fills the entire 3:2 panel (`960 x 640`) with no 16:9 letterbox bars.
  4. Record a 10-second test clip to Slot 2 — confirm zero framing jump when pressing REC and smooth timecode progression.
  5. Press **Playback** and confirm the 3:2 clip displays its thumbnail and plays back cleanly with audio.
- **Safe 100% Stock Recovery**:
  - If the camera ever fails to boot or hangs: switch **OFF**, **remove the battery**, **remove the Slot 1 Boot Card**, **re-insert the battery**, and switch **ON**. Because zero bytes are ever written to internal flash and NVRAM always holds a stock 16:9 size, the camera immediately boots unmodified stock Ver. 4.32 firmware.

---

## Roadmap Summary

See **[`ROADMAP.md`](ROADMAP.md)** for the complete technical roadmap, frame-timing budgets, and hardware/firmware proofs of infeasible specifications.

| Stage | Branch | Status | Scope |
|---|---|---|---|
| **Stage 1** | `main` | **Done (Hardware Verified)** | True 12-bit full-sensor `6240 x 4160` H.265 4:2:2 10-bit `23.98p` (`360 Mbps`), ~13 ms clap A/V sync, `5m21s` / `14.14 GB` zero-drop endurance test. |
| **Stage 2** | `main` | **Done (Hardware Verified)** | Complete `6.2K 3:2` lifecycle: 8th Movie Mode menu entry, stock `6.2K 16:9` & `4K HQ` preserved, 3:2 LCD/EVF live view + AF alignment, `100/200/360 Mbps`, in-camera playback, NVRAM stock-boot safety. |
| **Stage 3.1** | `main` | **Done (Hardware Verified)** | `6.2K 3:2` **`H.265 4:2:0 10-bit Long GOP`** (native NVIDIA RTX 40-series GPU decode, -25% YC DRAM bandwidth), `50 / 100 / 200 / 360 Mbps`, **`24.00p` & `25.00p`** (12-bit full-sensor), C1–C7 custom bank safety. |
| **Stage 3.2** | `main` | **Done (Hardware Verified)** | `6.2K 3:2` **`29.97p`** via 10-bit full-sensor readout (spare `Row 94` with `Row 49` registers, `31.85 ms` rolling shutter = `15.3%` less than 12-bit), measured RAW-to-YC time `32 ms` (`< 33.37 ms`). |
| **Stage 3.3** | `main` | **Done (Hardware Verified)** | Oversampled **`4K 3:2` (`3840 x 2560`)** from the full sensor with `H.265 4:2:2 / 4:2:0 10-bit` in **Long GOP (`50–360 Mbps`)** and **`All-Intra` (`360 Mbps`)**, `23.98p–29.97p`, 9th menu row + custom `4K 3:2` icons, Touch-AF fix. |
| **Stage 3.4** | `main` | **Done (Hardware Verified)** | **`400 Hz` Gyroflow `.GCSV` sidecar logger** (`orientation,yxZ`, `30.91 / 36.49 ms` active readout, `48 MiB` / `131-min` movie DRAM lease, `128 KiB` chunked writer, automatic IS-ON & stock-mode suppression, clean Movie-to-Still lease release). |
| **Out of Scope** | — | **Proven Infeasible** | `50p / 59.94p` full-sensor Open Gate (31.40 fps sensor ceiling), `H.264` at `6.2K 3:2` or `3840 x 2560` (2160px H.264 height cap), `6.2K 3:2 All-Intra`, un-oversampled `7.7K` / 40 MP, `4096 x 2730/2736`, `400 Mbps`, internal `ProRes` 3:2, simultaneous lens OIS + Gyroflow reverse-compensation — full proofs in [`ROADMAP.md`](ROADMAP.md). |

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

External code contributions and pull requests are **currently closed** while the core patch compiler architecture and hardware verification suite continue evolving. See [`CONTRIBUTING.md`](CONTRIBUTING.md) for details.
