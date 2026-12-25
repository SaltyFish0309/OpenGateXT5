# OpenGateXT5 Roadmap & Hardware Feasibility Matrix

This document tracks hardware-verified milestones on `main`, active Stage 3 target specifications on `dev`, and specifications that are **proven physically or architecturally infeasible** on the Fujifilm X-T5 (X-Processor 5, official firmware `Ver. 4.32`).

---

## 1. Completed Milestones (Hardware Verified on Physical X-T5 v4.32)

### Stage 1 — Core 12-Bit Full-Sensor Open Gate Recording (**Done**)

- **True 12-bit full-sensor uncropped capture**: Full 3:2 active sensor readout (`7728 x 5152` inside `7784 x 5250` Row 28 capture window, `11,808 B/line` DMA stride) downsampled in hardware to **`6240 x 4160`** (`1.250x` horizontal and `1.481x` vertical FOV expansion over stock cropped `6.2K 16:9`).
- **Codec & cadence**: `H.265 4:2:2 10-bit Long GOP` (`yuv422p10le`, HEVC Level 6.1 `level_idc=183`, 2-tile `2112 + 4128`) at exact `23.98p` (`24000/1001`, `5,888` lines at `72 MHz`, `360 Mbps`) with 24-bit PCM audio and inter-frame sensor sleep disabled (`readout_us` threshold raised to `41,000 us` so the 8-lane sensor link never drops VSYNC edges).
- **Physical verification highlights**:
  - Dual-card workflow (FAT32 V30 boot card + exFAT V60 recording card) and single-card FAT32 segmented recording verified.
  - Dynamic motion validation: `13/13` deterministic checks passed in `opengate.phase2_4_video_validator --check-duplicates` (`0` decode errors, `0` dropped frames, `0` duplicate frame pairs).
  - Clap A/V sync verified within **`~13 ms`** (`< 0.5` frame at `23.976 fps`).
  - Continuous **`5m 21s` (`7,704` frames, `14.14 GB`)** stress test at 26 °C: `DROP_FRM = 0`, `CWAIT_max = 0`, `SEC_max = 3 / 7`, `H265_max = 26 ms` (vs `41.71 ms` frame budget), `0` hardware error flags, and `0` thermal warnings.

### Stage 2 — Full `6.2K 3:2` Open Gate Camera Lifecycle (**Done — Current `main`**)

Full hardware report: [`analysis/STAGE2_HARDWARE_REPORT.md`](analysis/STAGE2_HARDWARE_REPORT.md).

- **Dedicated 8th Movie Size menu entry (`6.2K 3:2`)**: Added to both main Movie Mode screens (`0x360`, `0x2DA`) and the Q Menu (`0xCD`) without replacing any stock row.
- **100% stock mode preservation**: Stock `6.2K 16:9` (`29.97p / 25p / 24p / 23.98p`, 4 codecs, `50–360 Mbps`) and stock `4K HQ` (`0xD6` isolated) remain completely intact; mode `0xD2` dynamically switches to Open Gate geometry only while `6.2K 3:2` is selected.
- **Selectable Long GOP bitrates**: `100 / 200 / 360 Mbps` at `23.98p`.
- **Jump-free 3:2 Live View & AF alignment**: Native 3:2 display layout on LCD (`960 x 640`, full panel), EVF (`1280 x 852`), and HDMI preview (`1620 x 1080`) in both standby and recording, with aligned AF and face/eye detection boxes.
- **In-camera playback**: Patched playback overlay resolution and aspect tables (`0x057DBEE0`) so `6240 x 4160` `.MOV` clips display thumbnails and play back natively on the camera.
- **NVRAM stock-boot safety**: Settings `save` / `load` / `export` hooks ensure NVRAM always stores stock `6.2K 16:9` (`0B 00`), guaranteeing error-free stock booting (`0x901C` prevented) whenever the boot SD card is removed.

---

## 2. Target Specifications (Stage 3 Roadmap — Active on `dev`)

### Stage 3.1 — PC-Friendly `4:2:0 10-bit`, Full Bitrate Ladder & `24p / 25p` (**In Progress on `dev`**)

- **`H.265 4:2:0 10-bit Long GOP` at `6240 x 4160`** (codec row `4`):
  - Enables **native hardware GPU decoding on NVIDIA GeForce RTX 40-series** (verified on RTX 4070 Ti, Main 10 Level 6.1) as well as AMD, Intel, and Apple GPUs.
  - Reduces uncompressed `aEncYC` frame traffic by **25%** (`54.31 MB` vs `72.42 MB` per frame; `1,302 MB/s` vs `1,736 MB/s` per pass at `23.976 fps`).
- **Complete Long GOP bitrate ladder**: Unlock `50 Mbps` alongside `100 / 200 / 360 Mbps` for both `4:2:0` and `4:2:2` at `6240 x 4160` (`0.080` to `0.578` bpp at `23.98p`).
- **`24.00p` & `25.00p` true 12-bit full-sensor frame rates**:
  - `24.00p` (`41.67 ms` period, `5,882` lines on Row 99, `623.0 MP/s` encoder rate).
  - `25.00p` (`40.00 ms` period, `5,647` lines via spare Row 92 with Row 28 12-bit registers and `readout_us = 41,000` sleep lock, `649.0 MP/s` encoder rate — below stock `6.2K 16:9 29.97p` at `656.4 MP/s`).
- **Movie Custom Banks `C1–C7` physical camera verification**: Verify end-to-end save/recall/power-cycle behavior across all 7 custom banks (`+0x7C8A + 0x400*n`) on physical hardware.

### Stage 3.2 — `6.2K 3:2` at `29.97p` via 10-Bit Full-Sensor Readout (**Planned**)

- **`29.97p` (`30000/1001`, `33.367 ms` frame budget)** using **10-bit full-sensor readout** (`Row 49` registers on spare `Row 94`, `432` clocks/line at `72 MHz` = `6.000 us/line` across `5,308` lines):
  - Reduces full-sensor active readout / rolling shutter from **`37.60 ms` (12-bit)** to **`31.85 ms` (10-bit)** — **`15.3%` less rolling shutter**, leaving `1.52 ms` sensor vertical blanking margin at `29.97p`.
  - **Hardware gate**: Subject to physical camera verification that the ISP `RAW -> YC` strip pipeline completes full-area `7728 x 5152` conversion (`1,193 MP/s`) within the `33.367 ms` frame period without encoder queue stall (`CWAIT_max = 0`, `DROP_FRM = 0`).

### Stage 3.3 — Oversampled `4K 3:2` (`3840 x 2560`) incl. `All-Intra` (**Planned**)

- **Exact 3:2 full-sensor oversampled `3840 x 2560`**:
  - Downsampled in one hardware resizer pass (`2.0125x` via 2:1 pre-reduction + `4121/4096` fine step) from the full `7728 x 5152` 3:2 active sensor area.
  - Exact multiple of `32 x 32` HEVC CTBs (`120 x 80` blocks, zero conformance crop flags) and **single-tile encoding** (`<= 4096` width — zero vertical tile seam).
  - Fits cleanly inside stock `4K HQ` buffer variant `9` (`73%` of `aEncYC`, `45%` of `a265Ref`).
- **Codec & GOP matrix**:
  - `H.265 4:2:2 10-bit` and `H.265 4:2:0 10-bit` in **both Long GOP (`50 / 100 / 200 / 360 Mbps`)** and **`All-Intra` (`360 Mbps`, `1.53 bpp`)**.
  - Frame rates: `23.98p`, `24.00p`, `25.00p` (12-bit full-sensor), plus `29.97p` (10-bit Row 49, subject to Stage 3.2 RAW-to-YC hardware timing gate).
- **Full UI lifecycle**: Dedicated 9th Movie Mode menu entry (unused size ID `10`, class `9` + aspect `3:2`), in-place custom `4K 3:2` bitmap icon (`66 x 32` main menu / `80 x 48` Q menu), jump-free 3:2 live view, in-camera playback, and NVRAM stock-boot safety.

---

## 3. Explicitly Infeasible / Out-of-Scope Specifications (Hardware & Firmware Proven)

Each item below has been ruled out by direct sensor register timing analysis, AArch64 firmware emulation, or X-Processor 5 hardware register limits — not by software preference.

| Requested Specification | Verdict | Hardware / Firmware Proof |
|---|---|---|
| **`50p / 59.94p` Full-Sensor Open Gate** (`6.2K 3:2` or oversampled `4K 3:2`) | **Physically Impossible** | The fastest full-width (`7,776 px`) full-height (`5,308` lines) sensor readout mode in the X-T5 is **10-bit Row 49** (`432` clocks/line at `72 MHz` = `6.000 us/line`), which takes **`31.848 ms/frame` (`31.40 fps` hard physical ceiling)** vs `20.000 ms` (`50p`) and `16.683 ms` (`59.94p`). Reaching `50p` at 10-bit would also require `~20.7 Gbit/s` across the sensor link (above the `14.25 Gbit/s` peak of any stock row), and the H.265 hardware encoder takes `23–26 ms/frame` at `6240 x 4160`. Stock 60p rows use `228`-clock half-width (`3,888 px`) subsampled/cropped readouts, not full-sensor oversampling. |
| **`H.264` (`AVC`, Long GOP or All-Intra) at `6.2K 3:2` or `4K 3:2` (`3840 x 2560`)** | **Hardware / Library Hard Limit** | Emulating the X-T5 H.264 encoder library confirms width setter `0x013CC338` caps width at **`4096`** and height setter `0x013CC3CC` caps height at **`2160`** (returning error `-30` / `0x100` for `2560`, `3510`, and `4160`). Furthermore, hardware height register `0xFFD15304` uses a 12-bit field (`<= 4095`), making `4160` unrepresentable in silicon, and `3840 x 2560` (`38,400` macroblocks) exceeds H.264 Level 5.2 (`36,864`). **Use `H.265 4:2:0 10-bit` (Stage 3.1 / 3.3) for universal PC GPU hardware decoding instead.** |
| **`6.2K 3:2 All-Intra`** (`6240 x 4160`) | **Dropped / Out of Scope** | Matching stock `4K HQ` All-Intra quality density at `6240 x 4160` (`3.12x` pixel count of `3840 x 2160`) requires **`~720 Mbps` (`90 MB/s` sustained)**, sitting right at the absolute write ceiling of V90 SD cards and near the `800 Mbps` bitstream ring limit with minimal thermal or media safety margin. **`All-Intra 360 Mbps` is instead supported on oversampled `4K 3:2` (`3840 x 2560`) in Stage 3.3 (`1.53 bpp`).** |
| **`4096 x 2730` or `4096 x 2736` (`4K 3:2` DCI-width variants)** | **Invalid Geometry** | `2730` is not divisible by `32`, `16`, or `8` (violating resizer block alignment and HEVC CTB boundaries). `4096 x 2736` requires `5,162` active sensor lines at 3:2 aspect, exceeding the sensor's **`5,152` active lines**. **`3840 x 2560`** is exact `3:2` (`1.5000`) and an exact multiple of `32` in both dimensions (`120 x 80` CTBs). |
| **`400 Mbps` Bitrate** | **Unsupported in Firmware** | `400 Mbps` has no entry in the firmware's record-mode table (`0x014E6D98`) or encoder bitrate table (`0x03787B90`); selecting it causes table search loops to hang. Stock XP5 H.265 hardware tiers top out at **`360 Mbps`** (`50 / 100 / 200 / 360 Mbps`). |
| **Internal `Apple ProRes` at `3:2`** | **Unsupported in Firmware** | Fujifilm X-T5 firmware contains no internal ProRes record-mode or codec UI entries (`ProRes` rows `7..9` are absent from X-T5 movie codec menus and have zero `3:2` entries in `0x014E6DAC`, hanging mode lookup). |
