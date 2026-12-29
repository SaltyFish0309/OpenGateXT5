# Stage 3.4 Physical Hardware Verification Report — 400 Hz Gyroflow `.GCSV` Sidecar Logger (X-T5 fw 4.32)

- **Date**: 2026-12-29
- **Camera**: Physical Fujifilm X-T5, `Ver. 4.32` (`InternalVersion: 2.18`), 17–70 mm f/2.8 OIS lens, RAM-only SD Boot v1 (`marble_init.bin` + `ffboot.bin`, zero internal flash writes)
- **Release build**: Stage 3.4 (`python -m opengate.stage3_patch build --preset 3.4`), `stage3_4_build_manifest.json` (`220` word edits + `26` blobs + `GYRO_SAMPLE_LEASE` `0xB8000000..0xBB000000`, `13/13` DRAM checks, `3,040` lease overlap checks, `0` violations)
- **Hardware test files**: `DSCF1100`..`DSCF1103` (Gyro Stage 1 calibration & v2 headers) and `DSCF1104`..`DSCF1107` (Stage 3.4 release build)
- **Baseline**: [`STAGE3_HARDWARE_REPORT.md`](STAGE3_HARDWARE_REPORT.md)

**Evidence labels.** Every claim below is marked **Hardware-measured** (from files recorded on the physical X-T5 or processed by `Gyroflow.exe` v1.7.1), **Emulated** (full firmware or AArch64 Unicorn execution), **Read** (disassembly or firmware tables), or **Inferred**.

---

## 1. Build Provenance & Memory Architecture

Stage 3.4 adds `AddOn.GYRO_LOGGER` (`opengate/gyro_stage2_patch.py`) on top of Stage 3.3 without modifying any word or blob of Stages 3.1–3.3.

| Preset | Scope | Edits | `marble_init.bin` SHA-256 | `ffboot.bin` SHA-256 |
|---|---|---|---|---|
| **3.3** (`v0.3.0`) | Full 6.2K 3:2 & 4K 3:2 Open Gate matrix | 218 words, 25 blobs | `1bac663a94bcca12c6b18ca417bb0df4a6369ede0842d516e18163913a3a1dc8` | `53b38f9c056752fead1e116149d0890ac11c7f49c23c8c623c3589fb0e07b550` |
| **3.4** (`v0.4.0`) | Stage 3.3 + 400 Hz Gyroflow `.GCSV` logger (131-min buffer, IS/mode guards, 128 KiB writer) | **220 words, 26 blobs, 1 `MovieLease`** | `94a3bc3d0628bb3e642323d7f4a707c882f4a2e9ddbed998bba378b0bb5703a4` | `85555a3ffde04138599adaf8f257715c0ab4fb31a92bed08b8daa8687ebf7e4c` |

| Memory Region | Range | Size | Role & Verification |
|---|---|---:|---|
| `gyro_stage2_logger` | `0x00C99600..0x00CA0000` | 26.5 KiB (blob uses `3,248 B`) | Resident code, active readout table, digit pairs, GCSV 1.3 header template (`SHA-256 43d18682...`, **Read**) |
| `gyro_stage2_buffers` | `0x00CA0000..0x00CD0000` | 192 KiB | Zero-filled at boot: state (`0x00CA0000`), 32-segment split table (`0x00CA0400`), stat scratch (`0x00CA2000`), `128 KiB` text flush buffer (`0x00CA8000..0x00CC8040`) (**Emulated**) |
| `GYRO_SAMPLE_LEASE` | `0xB8000000..0xBB000000` | **48 MiB** | `3,145,728` × 16-byte samples (**131.07 minutes** at `400 Hz`) in DRAM Channel 2, 83.5 MiB above the highest movie buffer (`0xB2C80000`). `0` overlaps across `3,040` formal movie-mode comparisons; guarded by movie-pool check `[0x04431E60] == 2` and DRAM power client 4 hold `0x013ADB58(4, 5)` / `(4, 3)` (**Read + Emulated + Hardware-measured handoff**) |

---

## 2. Physical Hardware Recordings & Lifecycle Checks

### 2.1 Stage 3.4 Release Build (`DSCF1104`..`DSCF1107`, **Hardware-measured**)

All four Stage 3.4 camera checks were executed in a single boot session on Slot 2 (256 GB UHS-II V60 exFAT), followed by a clean power-lever `OFF` shutdown:

| File | Test Case | Format & `MVTG 0x1422` | Size (bytes) | SHA-256 | Outcome |
|---|---|---|---:|---|---|
| `DSCF1104.MOV` | **1. Long Open Gate take (> 28 s), IS OFF** | `6240x4160` (`6.2K 3:2`), Main 10 (`4:2:0`), `29.97p`, `1,830` frames (`61.061 s`), `197.0 Mbps`, `(3, 0, 0)` | `1,503,931,904` | `2e1eb42ddebc94c0e0f381107ae423680754f27a414a969f63b47051b0fd25ea` | Full CUDA & SW decode `0` errors |
| `DSCF1104.GCSV` | Paired sidecar for `DSCF1104.MOV` | GCSV 1.3, `yxZ`, `30.91 ms`, `is_mode,0`, **`24,568` samples (`61.418 s`)**, `400.0000 Hz` | `483,303` | `36daef94b417167d568896ce971a782dc65d6c34e3acb14528e60923973aa0ea` | `0` gaps (`> 60` ticks), `0` non-monotonic rows; parsed automatically by `Gyroflow.exe` v1.7.1 (`rc = 0`) |
| `DSCF1105.MOV` | **2. Stabilization ON guard (`IBIS/OIS`)** | `6240x4160` (`6.2K 3:2`), Main 10, `29.97p`, `240` frames (`8.008 s`), **`(3, 1, 0)` (IS ON)** | `201,446,400` | `472e7a1238a565a3de760c00144fad4df4a27ca288e781d885f6fd35798ddbd7` | Full decode `0` errors; **no `DSCF1105.GCSV` written** (prevents Gyroflow double-stabilization) |
| `DSCF1106.MOV` | **3. Stock 16:9 mode guard, IS OFF** | `6240x3510` (**stock `6.2K 16:9`**), Main 10, `29.97p`, `240` frames (`8.008 s`), `357.9 Mbps`, `(3, 0, 0)` | `358,243,840` | `a72c91cb0500243ed9a5ffa755fdbd42b1f8a17de0c4d55cafced417a9975cf1` | Full decode `0` errors; **no `DSCF1106.GCSV` written** (stock Row `0x3F` rejected as designed) |
| `DSCF1107.JPG` | **4. Movie-to-Still DRAM lease release** | `5152x5152` JPEG (`yuvj422p`), shot immediately after switching dial to STILL | `15,165,879` | `7bc3e5675a284ae736374f6d3d1bf5e9bb3af1f11607b7c34d6d7d6a2d0967ee` | Full decode `0` errors; visually inspected clean with `0` corrupted scanlines |
| `DSCF1107.RAF` | Paired uncompressed RAW still | `FUJIFILMCCD-RAW ` X-T5 container (`81,807,872 B` CFA + `5,498,175 B` JPEG preview) | `87,328,768` | `4bf5456af082c2db950d7667940e63afaadfb7a5f8bb886fc35cfaf770e65ee0` | Valid `FFD8..FFD9` preview & full CFA payload |

### 2.2 Earlier Stage 4 Calibration & Mode-Coverage Clips (**Hardware-measured**)

| Clip Pair | Mode & Readout | Samples & Rate | Key Hardware Measurement |
|---|---|---|---|
| `DSCF1100.MOV` + `.GCSV` | `6.2K 3:2`, `29.97p` (10-bit Row `0x5E`) | `6,585` (`16.46 s`), `400.0 Hz` | 3-axis Pitch / Yaw / Roll calibration across 479 frame pairs (`r = +0.9990, -0.9996, -0.9997` -> **`orientation,yxZ`**; Roll scale `0.994 ± 0.002` of nominal `0.0000763582`) |
| `DSCF1101.MOV` + `.GCSV` | `6.2K 3:2`, `29.97p` (10-bit Row `0x5E`) | `5,693` (`14.23 s`), `400.0 Hz` | Fast vertical-edge pans: unclipped frames (`<= 143°/s`) reduced from `2.49°` to **`0.21°` RMS** edge tilt (`92%` RMS reduction); whip pans `> 143°/s` confirmed IMU full-scale ceiling |
| `DSCF1102.MOV` + `.GCSV` | `6.2K 3:2`, **`23.98p` (12-bit Row `0x63`)** | `3,424` (`8.56 s`), `400.0000 Hz` | Firmware-written `yxZ` & **`36.49 ms`** loaded directly by `Gyroflow.exe` v1.7.1; 3D bundle adjustment measured **`36.43 ± 0.07 ms`** (edge tilt **`36.67 ± 0.10 ms`**), ruling out total-frame `37.60 ms` |
| `DSCF1103.MOV` + `.GCSV` | **`4K 3:2` (`3840x2560`), `29.97p`** (10-bit Row `0x5E`) | `3,899` (`9.75 s`), `400.0000 Hz` | Firmware-written `yxZ` & **`30.91 ms`** loaded directly by `Gyroflow.exe` v1.7.1; 3D bundle adjustment measured **`30.89 ± 0.03 ms`** (edge tilt **`31.03 ± 0.08 ms`**) |

---

## 3. Calibrated IMU & Rolling-Shutter Parameters

| Parameter | Value | Basis & Evidence Label |
|---|---|---|
| IMU source & tick clock | Cortex-M4 shared SRAM `0xFA2F53D0/D4/D8` (`4 kHz` raw IMU), `0xFA2F516C` (`16,000 Hz` tick) | **Read + Hardware-measured** over live USB & SD `.GCSV` |
| Sampling timer | `400.0000 Hz` (`2.5 ms` = `40.0` ticks mean; jitter `34..46` ticks) | **Hardware-measured** across `DSCF1100`..`DSCF1104` (`44,169` total hardware samples, `0` dropped intervals) |
| Gyroflow `orientation` | **`yxZ`** (`gx` = Pitch up, `gy` = Yaw right, `gz` = Roll CCW) | **Hardware-measured** (all 48 axis permutations scored; `yxZ` median error `2.4–3.1 px` vs `35.9 px` second-best) |
| `tscale` / `gscale` | `0.0000625` s/tick / `0.0000763582` rad/s/LSB (`4.375 mdps/LSB`, `±143.2°/s` ceiling) | **Read + Hardware-measured** (`-0.6%` roll-axis deviation) |
| `frame_readout_time` (10-bit `29.97p`, Row `0x5E`) | **`30.91 ms`** (`30,912 µs` = `5,152 active lines × 432 / 72 MHz`), top-to-bottom (`0`) | **Read + Hardware-measured** (`30.89 ± 0.03 ms` on `4K 3:2`, `31.01–31.17 ms` on `6.2K 3:2`) |
| `frame_readout_time` (12-bit `23.98p / 24p / 25p`, Rows `0x63`, `0x5C`) | **`36.49 ms`** (`36,493 µs` = `5,152 active lines × 510 / 72 MHz`), top-to-bottom (`0`) | **Read + Hardware-measured** at `23.98p` (`36.43 ± 0.07 ms`); **Inferred** for `24p` (Row `0x63`) and `25p` (Row `0x5C`, identical `510`-clock line period) |
| Rotational rolling-shutter removal in `Gyroflow.exe` v1.7.1 | **`97%–99%`** of rotational pan tilt removed (`5.8%–6.2%` linear crop / `1.062x–1.066x` zoom in `No smoothing` de-jello mode; `16%–20%` crop with `0.5` default smoothing) | **Hardware-measured** on `DSCF1102` and `DSCF1103` |

---

## 4. What Passed on Physical Hardware vs Emulation Only

| Capability | Verification Level | Details |
|---|---|---|
| Open Gate `6.2K 3:2` (`23.98p`, `29.97p`) & `4K 3:2` (`29.97p`) `.GCSV` logging + `Gyroflow.exe` v1.7.1 auto-pickup & unwarp | **Hardware-measured** | `DSCF1102`, `DSCF1103`, `DSCF1104` |
| Continuous logging past Stage 1's 28.16 s limit (`61.42 s` / `24,568` rows) | **Hardware-measured** | `DSCF1104` (`0` gaps, `128 KiB` chunked save) |
| Stabilization-ON suppression (`IBIS/OIS` -> no `.GCSV`) | **Hardware-measured** | `DSCF1105` (`MVTG 0x1422 = (3, 1, 0)`) |
| Stock 16:9 mode suppression (`6.2K 16:9` -> no `.GCSV`) | **Hardware-measured** | `DSCF1106` (`6240x3510`, Row `0x3F`) |
| Movie-to-Still `48 MiB` DRAM Channel 2 lease handoff + clean power-OFF | **Hardware-measured** | `DSCF1107.JPG` + `DSCF1107.RAF` + normal `OFF` switch shutdown |
| 30-minute (`720,000`-row, `19.5 MB`, `149 × 128 KiB` writes) & full 131-minute (`0xBB000000`) boundary | **Emulated** | Full-firmware FAT32 & exFAT card runs + Unicorn boundary tests |
| Multi-file 4 GB FAT32 split (`0` mid-clip card writes, exact `16,016` NTSC / `16,000` PAL tick origin, 1 s overlap) | **Emulated** | Full-firmware 3-segment split runs + Unicorn tests against real firmware `0x02DAE748` / `0x02DB7AF4` |
| Dual-card simultaneous backup (`slot_mode == 3`) & stale `.GCSV` deletion on reused filenames | **Emulated** | Unicorn `CardSlotTests` and `GateTests` (single-slot, dual-slot, split, and refused cases) |

---

## 5. Known Constraints

1. **Stabilization must be OFF (`IS Mode = OFF`) for `.GCSV` logging**: By design, enabling IBIS, OIS, or Movie DIS suppresses `.GCSV` generation so Gyroflow never double-stabilizes optically or digitally compensated footage. The XF lens mount provides no real-time lens OIS position feedback to the body, so simultaneous OIS + post-production Gyroflow reverse-compensation is not possible.
2. **IMU full-scale ceiling (`±143°/s`)**: The X-T5's Cortex-M4 configures the IMU gyro range to approximately `±143°/s`. Normal pans and handheld motion (`<= 140°/s`) are captured cleanly; violent whip-pans exceeding `143°/s` clip at the rail and cannot be reconstructed in those frames.
3. **Per-clip Gyroflow Auto-Sync & Lens Focal Length**:
   - The gyro-to-frame-0 offset varies by tens of milliseconds per clip (`-143` to `-195 ms` across `DSCF1100`..`DSCF1103`), so click **Auto sync** once per clip in Gyroflow.
   - Fujifilm's `.MOV` `MVTG` metadata records the lens zoom range (e.g. `17-70mm`) rather than the active focal length. Load a rectilinear (`opencv_standard`) lens profile matching your shooting focal length in Gyroflow.
4. **Close-range handheld translation**: A gyroscope measures rotation only; sideways lens translation very close to foreground objects leaves minor parallax shear that rotational unwarping cannot sense.
5. **Orphan `.GCSV` after in-camera frame erase**: Deleting a `.MOV` inside the camera's playback menu leaves its tiny `.GCSV` sidecar ignored on the card (the logger automatically deletes any stale same-name `.GCSV` if a file number is ever reused; in-camera card formatting clears all files).

---

## 6. Deterministic CI Gates

Executed on `2026-12-29` with `analysis\.venv\Scripts\python.exe` (`capstone`, `numpy`, `unicorn`) and unpacked v4.32 firmware streams present:

| Command | Result |
|---|---|
| `python -m opengate.lint_gate opengate tests` | **PASS**: `0` violations across `31` files (`0` `#` comments, `100%` type annotations) |
| `python -m unittest discover -s tests` | **PASS**: `614/614` unit & Unicorn AArch64 emulation tests |
| `python -m opengate.verify_all` | **PASS**: `6/6` deterministic pre-hardware gates |
