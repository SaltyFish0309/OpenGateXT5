# OpenGateXT5 Roadmap & Hardware Feasibility Matrix

This document tracks the hardware-verified milestones on `main` (Stages 1 to 3.4, current release `v0.4.0`) and the specifications that are **proven physically or architecturally infeasible** on the Fujifilm X-T5 (X-Processor 5, official firmware `Ver. 4.32`).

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

### Stage 2 — Full `6.2K 3:2` Open Gate Camera Lifecycle (**Done**)

Full hardware report: [`analysis/STAGE2_HARDWARE_REPORT.md`](analysis/STAGE2_HARDWARE_REPORT.md).

- **Dedicated 8th Movie Size menu entry (`6.2K 3:2`)**: Added to both main Movie Mode screens (`0x360`, `0x2DA`) and the Q Menu (`0xCD`) without replacing any stock row.
- **100% stock mode preservation**: Stock `6.2K 16:9` (`29.97p / 25p / 24p / 23.98p`, 4 codecs, `50–360 Mbps`) and stock `4K HQ` (`0xD6` isolated) remain completely intact; mode `0xD2` dynamically switches to Open Gate geometry only while `6.2K 3:2` is selected.
- **Selectable Long GOP bitrates**: `100 / 200 / 360 Mbps` at `23.98p`.
- **Jump-free 3:2 Live View & AF alignment**: Native 3:2 display layout on LCD (`960 x 640`, full panel), EVF (`1280 x 852`), and HDMI preview (`1620 x 1080`) in both standby and recording, with aligned AF and face/eye detection boxes.
- **In-camera playback**: Patched playback overlay resolution and aspect tables (`0x057DBEE0`) so `6240 x 4160` `.MOV` clips display thumbnails and play back natively on the camera.
- **NVRAM stock-boot safety**: Settings `save` / `load` / `export` hooks ensure NVRAM always stores stock `6.2K 16:9` (`0B 00`), guaranteeing error-free stock booting (`0x901C` prevented) whenever the boot SD card is removed.

---

## 2. Stage 3 — Full Open Gate Matrix (Hardware Verified, `v0.3.0`)

Full hardware report: [`analysis/STAGE3_HARDWARE_REPORT.md`](analysis/STAGE3_HARDWARE_REPORT.md). Its section 5 lists which combinations have a recorded clip and which passed emulated checks only.

### Stage 3.1 — PC-Friendly `4:2:0 10-bit`, Full Bitrate Ladder & `24p / 25p` (**Hardware Verified — Done**)

- **`H.265 4:2:0 10-bit Long GOP` at `6240 x 4160`** (codec row `4`):
  - **Native hardware GPU decoding on NVIDIA GeForce RTX 40-series**: all nine `4:2:0` camera clips decoded on an RTX 4070 Ti (NVDEC, Main 10 Level 6.1) with 0 errors.
  - Reduces uncompressed `aEncYC` frame traffic by **25%** (`54.31 MB` vs `72.42 MB` per frame; `1,302 MB/s` vs `1,736 MB/s` per pass at `23.976 fps`).
- **Complete Long GOP bitrate ladder**: `50 / 100 / 200 / 360 Mbps` for both `4:2:0` and `4:2:2` at `6240 x 4160`. Camera clips measured `48.1`, `96.8`, `194.1` and `348.7 Mbps`.
- **`24.00p` & `25.00p` true 12-bit full-sensor frame rates**:
  - `24.00p` (`41.67 ms` period, `5,882` lines on Row 99, `623.0 MP/s` encoder rate).
  - `25.00p` (`40.00 ms` period, `5,647` lines on spare Row 92 with Row 28 12-bit registers, `649.0 MP/s` encoder rate — below stock `6.2K 16:9 29.97p` at `656.4 MP/s`).
- **Movie Custom Banks `C1–C7` safety**: The settings backup never holds a 3:2 size in any bank. A C1 bank saved in `6.2K 3:2` came up as `6.2K 16:9` on stock firmware without error `0x901C`.

### Stage 3.2 — `6.2K 3:2` at `29.97p` via 10-Bit Full-Sensor Readout (**Hardware Verified — Done**)

- **`29.97p` (`30000/1001`, `33.367 ms` frame budget)** using **10-bit full-sensor readout** (`Row 49` registers on spare `Row 94`, `432` clocks/line at `72 MHz` = `6.000 us/line` across `5,308` lines):
  - Reduces full-sensor active readout / rolling shutter from **`37.60 ms` (12-bit)** to **`31.85 ms` (10-bit)** — **`15.3%` less rolling shutter**, leaving `1.52 ms` sensor vertical blanking margin at `29.97p`.
  - **Hardware gate passed**: the ISP `RAW -> YC` strip pipeline converts the full `7728 x 5152` area in at most `32 ms` (0 conversions over a frame period), with `H265_max = 26 ms` and `DROP_FRM = 0`.
  - **Brightness check passed**: the 10-bit picture is within `1.4%` of the 12-bit one in mean luma code value.
  - Longest clip: `76.076 s` / `2,280` frames in `4:2:2` at `349.4 Mbps` with 0 decode errors.

### Stage 3.3 — Oversampled `4K 3:2` (`3840 x 2560`) incl. `All-Intra` (**Hardware Verified — Done**)

- **Exact 3:2 full-sensor oversampled `3840 x 2560`**:
  - Downsampled in one hardware resizer pass (`2.0125x` via 2:1 pre-reduction + `4121/4096` fine step) from the full `7728 x 5152` 3:2 active sensor area.
  - Exact multiple of `32 x 32` HEVC CTBs (`120 x 80` blocks, zero conformance crop flags) and **single-tile encoding** (`<= 4096` width — zero vertical tile seam).
  - Fits cleanly inside stock `4K HQ` buffer variant `9` (`73%` of `aEncYC`, `45%` of `a265Ref`).
- **Codec & GOP matrix**:
  - `H.265 4:2:2 10-bit` and `H.265 4:2:0 10-bit` in **both Long GOP (`50 / 100 / 200 / 360 Mbps`)** and **`All-Intra` (`360 Mbps`)**.
  - Frame rates: `23.98p`, `24.00p`, `25.00p` (12-bit full-sensor), plus `29.97p` (10-bit full-sensor).
  - At `29.97p` `All-Intra 360 Mbps` the camera measured RAW-to-YC `31 ms`, `H265_max = 24 ms` and `DROP_FRM = 0`.
- **Full UI lifecycle**: Dedicated 9th Movie Mode menu entry (unused size ID `10`, class `9` + aspect `3:2`), custom `4K 3:2` vector icons (GVFF, `66 x 32` main menu / `80 x 48` Q menu, composed at build time from the user's own firmware file), the label `3840 x 2560`, 3:2 live view, full-screen in-camera playback, and stock boot from `4K 3:2` into `4K HQ 16:9`.
- **Touch-AF fix for both 3:2 sizes**: AF scan modes no longer apply the 16:9 crop, which had zoomed the live view in by `1.235x` until focus locked.

### Stage 3.4 — 400 Hz Gyroflow `.GCSV` Sidecar Logger for Rolling-Shutter Correction (**Hardware Verified — Done**, `v0.4.0`)

Full hardware report: [`analysis/STAGE3_4_HARDWARE_REPORT.md`](analysis/STAGE3_4_HARDWARE_REPORT.md).

- **Automatic `400.0 Hz` raw gyroscope `.GCSV` sidecars (`DSCFxxxx.GCSV`)**:
  - Polls the X-T5 Cortex-M4's `4 kHz` raw IMU registers (`0xFA2F53D0/D4/D8`, `gscale = 0.0000763582` rad/s/LSB, `±143°/s` range) and `16,000 Hz` hardware tick clock (`0xFA2F516C`, `tscale = 0.0000625`) via a `2.5 ms` per-clip timer, writing standard **Gyroflow IMU Log v1.3** `.GCSV` sidecars directly next to `DSCFxxxx.MOV` for `Gyroflow` v1.7+ automatic pickup.
  - Empirically calibrated **`orientation,yxZ`** and active-picture **`frame_readout_time`**: **`30.91 ms`** (`30,912 us`, 10-bit `29.97p` Row `0x5E`) and **`36.49 ms`** (`36,493 us`, 12-bit `23.98p / 24p / 25p` Rows `0x63` / `0x5C`), removing **`97%–99%`** of rotational rolling-shutter lean in `Gyroflow.exe` v1.7.1 with `~5.8%–6.2%` crop (`1.06x` zoom) in `No smoothing` de-jello mode.
- **131-minute zero-mid-clip-I/O `MovieLease` & `128 KiB` chunked writer**:
  - Borrows `48 MiB` of DRAM Channel 2 (`0xB8000000..0xBB000000`, `3,145,728` samples = `131 minutes` continuous `400 Hz`), formally verified against `3,040` movie-mode buffers (`0` overlaps) and guarded by live movie-pool checks (`[0x04431E60] == 2`) plus DRAM power client 4 hold (`0x013ADB58`).
  - Flushes `.GCSV` text only at clip end in `128 KiB` sequential writes (`0` SD card calls during recording, including across FAT32 4 GB multi-file splits and dual-slot backup).
- **Foolproof stabilization & stock-mode guards**:
  - The camera's **IS Mode menu acts as the switch**: `6.2K 3:2` and `4K 3:2` clips with `IS Mode = OFF` (`eModeBlurringCorrect == 0`) emit `.GCSV`; enabling `IBIS/OIS` or `DIS`, or shooting a stock 16:9 / high-speed mode, automatically suppresses `.GCSV` generation and deletes any stale same-name `.GCSV` so Gyroflow never double-stabilizes footage.

---

## 3. Explicitly Infeasible / Out-of-Scope Specifications (Hardware & Firmware Proven)

Each item below has been ruled out by direct sensor register timing analysis, AArch64 firmware emulation, or X-Processor 5 hardware register limits — not by software preference.

| Requested Specification | Verdict | Hardware / Firmware Proof |
|---|---|---|
| **`50p / 59.94p` Full-Sensor Open Gate** (`6.2K 3:2` or oversampled `4K 3:2`) | **Physically Impossible** | The fastest full-width (`7,776 px`) full-height (`5,308` lines) sensor readout mode in the X-T5 is **10-bit Row 49** (`432` clocks/line at `72 MHz` = `6.000 us/line`), which takes **`31.848 ms/frame` (`31.40 fps` hard physical ceiling)** vs `20.000 ms` (`50p`) and `16.683 ms` (`59.94p`). Reaching `50p` at 10-bit would also require `~20.7 Gbit/s` across the sensor link (above the `14.25 Gbit/s` peak of any stock row), and the H.265 hardware encoder takes `23–26 ms/frame` at `6240 x 4160`. Stock 60p rows use `228`-clock half-width (`3,888 px`) subsampled/cropped readouts, not full-sensor oversampling. |
| **`H.264` (`AVC`, Long GOP or All-Intra) at `6.2K 3:2` or `4K 3:2` (`3840 x 2560`)** | **Hardware / Library Hard Limit** | Emulating the X-T5 H.264 encoder library confirms width setter `0x013CC338` caps width at **`4096`** and height setter `0x013CC3CC` caps height at **`2160`** (returning error `-30` / `0x100` for `2560`, `3510`, and `4160`). Furthermore, hardware height register `0xFFD15304` uses a 12-bit field (`<= 4095`), making `4160` unrepresentable in silicon, and `3840 x 2560` (`38,400` macroblocks) exceeds H.264 Level 5.2 (`36,864`). **Use `H.265 4:2:0 10-bit` (Stage 3.1 / 3.3) for universal PC GPU hardware decoding instead.** |
| **`6.2K 3:2 All-Intra`** (`6240 x 4160`) | **Dropped / Out of Scope** | Matching stock `4K HQ` All-Intra quality density at `6240 x 4160` (`3.12x` pixel count of `3840 x 2160`) requires **`~720 Mbps` (`90 MB/s` sustained)**, sitting right at the absolute write ceiling of V90 SD cards and near the `800 Mbps` bitstream ring limit with minimal thermal or media safety margin. **`All-Intra 360 Mbps` is instead supported on oversampled `4K 3:2` (`3840 x 2560`) since Stage 3.3 (`1.53 bpp`).** |
| **`7.7K` / 40 MP un-oversampled** (`7728 x 5152`) | **Unsupported in Firmware / Above HEVC Level 6.2** | The firmware has no recording size above the 6.2K class. The next class up, 8K (class `11`, `7680 x 4320`), has no recording buffer table, is refused by the movie-mode allow-list, and stops the encoder clock setup in an endless loop (`RMVF_CLK`, `0x02DB7DD0`); `6.2K` already uses the fastest encoder clock setting in the firmware. `7728 x 5152` is also `39,814,656` luma samples per picture, above the `35,651,584` limit of HEVC Levels 6 to 6.2. **Both 3:2 sizes read the full `7728 x 5152` area and downsample it instead.** |
| **`4096 x 2730` or `4096 x 2736` (`4K 3:2` DCI-width variants)** | **Invalid Geometry** | `2730` is not divisible by `32`, `16`, or `8` (violating resizer block alignment and HEVC CTB boundaries). `4096 x 2736` requires `5,162` active sensor lines at 3:2 aspect, exceeding the sensor's **`5,152` active lines**. **`3840 x 2560`** is exact `3:2` (`1.5000`) and an exact multiple of `32` in both dimensions (`120 x 80` CTBs). |
| **`400 Mbps` Bitrate** | **Unsupported in Firmware** | `400 Mbps` has no entry in the firmware's record-mode table (`0x014E6D98`) or encoder bitrate table (`0x03787B90`); selecting it causes table search loops to hang. Stock XP5 H.265 hardware tiers top out at **`360 Mbps`** (`50 / 100 / 200 / 360 Mbps`). |
| **Internal `Apple ProRes` at `3:2`** | **Unsupported in Firmware** | Fujifilm X-T5 firmware contains no internal ProRes record-mode or codec UI entries (`ProRes` rows `7..9` are absent from X-T5 movie codec menus and have zero `3:2` entries in `0x014E6DAC`, hanging mode lookup). |
| **Simultaneous Optical OIS + Post-Production Gyroflow Reverse-Compensation** | **Protocol / Hardware Limit** | Disassembling `TSK_LENSCOM` (`0x013EA058`) and Cortex-M4 (`0xBCC0`) confirms the body pre-divides pitch/yaw demand to OIS XF lenses with **zero real-time lens OIS element position feedback** back to the body. Leaving optical IS/OIS ON while applying raw-gyro stabilization in post causes unrecoverable double-compensation; Stage 3.4 therefore enforces `IS Mode = OFF` whenever `.GCSV` sidecars are written. |
