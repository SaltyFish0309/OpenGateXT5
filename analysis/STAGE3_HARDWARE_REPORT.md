# Stage 3 Physical Hardware Verification Report — 6.2K 3:2 and Oversampled 4K 3:2 Open Gate Matrix (X-T5 fw 4.32)

- **Date**: 2026-12-25
- **Camera**: Physical Fujifilm X-T5, `Ver. 4.32` (`InternalVersion: 2.18`), RAM-only SD Boot v1 (`marble_init.bin` + `ffboot.bin`, zero internal flash writes)
- **Release build**: Stage 3.3, `.tools/sd-boot-v1-stage3-3/stage3_3_build_manifest.json` (`218` word edits + `25` blobs, 13/13 DRAM formal checks, 0 violations)
- **Clips**: `DSCF1089.MOV`..`DSCF1099.MOV` in `.tools/stage3_1_clips/`, `.tools/stage3_2_clips/` and `.tools/stage3_3_clips/`
- **Baseline**: [`STAGE2_HARDWARE_REPORT.md`](STAGE2_HARDWARE_REPORT.md)

**Evidence.** Sections 1, 2 and 7 were re-run for this report: card hashes, clip metadata, full decodes, the brightness comparison and the CI commands. Sections 3 and 4 are probe readings and observations from the camera sessions; the raw probe output was not archived in the repository. Audit results in section 1 are emulated, not measured on a camera.

## 1. Builds

Each stage contains the one before it.

| Stage | Adds | Edits | Independent audit (emulated) |
|---|---|---|---|
| **3.1** | 6.2K 3:2 in 4:2:0 10-bit, 50 Mbps, 24p, 25p, C1-C7 safety | 160 words, 15 blobs | 88/88 PASS |
| **3.2** | 6.2K 3:2 at 29.97p, 10-bit sensor readout (Row 94 with the Row 49 registers) | 179 words, 15 blobs | 119/119 PASS |
| **3.3** | 4K 3:2 (`3840x2560`) with All-Intra, Touch-AF fix, icons and label | **218 words, 25 blobs** | 243/243 PASS, plus 86/86 rerun author checks |

| Stage | Card file | SHA-256 |
|---|---|---|
| 3.1 | `marble_init.bin` | `08f1ae021e2f5df3a6bcdef6ace1822b3e41503040cfe1020315ada464565cac` |
| 3.1 | `ffboot.bin` | `2a5f6cadd676d2164376d244984e50230660da66d6ea3122c655f9630c7b3902` |
| 3.2 | `marble_init.bin` | `009b21e8c04831b8c764938919a694991c50472420cdf1f279dcbfad0c5318a0` |
| 3.2 | `ffboot.bin` | `992b85575261529f0e56b0143d2ef2f5b8268568508bef9a716d723164cd83e9` |
| **3.3** | `marble_init.bin` | `1bac663a94bcca12c6b18ca417bb0df4a6369ede0842d516e18163913a3a1dc8` |
| **3.3** | `ffboot.bin` | `53b38f9c056752fead1e116149d0890ac11c7f49c23c8c623c3589fb0e07b550` |

All hashes were recomputed from the card files and match the manifests. Stage 3.3 was also rebuilt with the command in [`README.md`](../README.md); card files and manifest came out byte-identical.

## 2. Deterministic Video Verification

All clips are `hevc`, 10-bit, Level 6.1 (`183`), with 24-bit PCM audio of the same duration as the video. `Main 10` clips are `yuv420p10le` (4:2:0), `Rext` clips are `yuv422p10le` (4:2:2).

| Clip | Build | Resolution | Profile | Frame rate | GOP | Frames | Duration | Video bitrate | Size (bytes) |
|---|---|---|---|---|---|---:|---:|---:|---:|
| `DSCF1089.MOV` | 3.1 | `6240x4160` | Main 10 | `24000/1001` | Long GOP | 384 | 16.016 s | 194.1 Mbps | 398,586,368 |
| `DSCF1090.MOV` | 3.1 | `6240x4160` | Main 10 | `25/1` | Long GOP | 450 | 18.000 s | 348.7 Mbps | 795,304,448 |
| `DSCF1091.MOV` | 3.1 | `6240x4160` | Main 10 | `24/1` | Long GOP | 288 | 12.000 s | 96.8 Mbps | 154,100,224 |
| `DSCF1092.MOV` | 3.1 | `6240x4160` | Main 10 | `24000/1001` | Long GOP | 360 | 15.015 s | 48.1 Mbps | 100,049,920 |
| `DSCF1093.MOV` | 3.2 | `6240x4160` | Main 10 | `25/1` | Long GOP | 150 | 6.000 s | 342.2 Mbps | 263,835,136 |
| `DSCF1094.MOV` | 3.2 | `6240x4160` | Main 10 | **`30000/1001`** | Long GOP | 600 | 20.020 s | 350.4 Mbps | 888,120,832 |
| `DSCF1095.MOV` | 3.2 | `6240x4160` | Rext | **`30000/1001`** | Long GOP | **2,280** | **76.076 s** | 349.4 Mbps | 3,349,545,984 |
| `DSCF1096.MOV` | 3.3 | **`3840x2560`** | Main 10 | `24000/1001` | Long GOP | 264 | 11.011 s | 194.1 Mbps | 275,846,656 |
| `DSCF1097.MOV` | 3.3 | **`3840x2560`** | Rext | `24000/1001` | **All-Intra** | 288 | 12.012 s | 347.3 Mbps | 530,449,920 |
| `DSCF1098.MOV` | 3.3 | **`3840x2560`** | Main 10 | `24000/1001` | **All-Intra** | 168 | 7.007 s | 343.2 Mbps | 308,092,416 |
| `DSCF1099.MOV` | 3.3 | **`3840x2560`** | Main 10 | `30000/1001` | **All-Intra** | 360 | 12.012 s | 349.8 Mbps | 534,156,800 |

| Check | Clips | Result |
|---|---|---|
| Full software decode (`ffmpeg`) | all 11 | exit `0`, `0` error lines |
| Full CUDA NVDEC decode, RTX 4070 Ti | the nine 4:2:0 clips | exit `0`, `0` error lines |
| Irregular frame intervals (over 2 ms off) | all 11 | `0` |
| All-Intra | `DSCF1097`, `1098`, `1099` | all 288, 168 and 360 frames are I-frames |

**10-bit readout brightness.** 29.97p reads the sensor in 10 bit. If those bits sat at the wrong end of the 12-bit container, the picture would be four times too dark. Frame 30 of two clips of the same scene:

| Clip | Readout | Y mean | Y median | U mean | V mean |
|---|---|---:|---:|---:|---:|
| `DSCF1093.MOV` (25p, control) | 12-bit | 349.5 | 341.0 | 507.1 | 516.9 |
| `DSCF1094.MOV` (29.97p) | 10-bit | 354.3 | 344.0 | 509.6 | 519.5 |

The difference is +1.4% in mean luma code value (about 0.02 EV), so the 10-bit data is aligned to the top bits as intended.

## 3. Live Camera Diagnostics (`xt5_phase1_probe stage3-diag`)

| Reading | Stage 3.1 | Stage 3.2, 29.97p | Stage 3.3, 4K 3:2 29.97p All-Intra 360 Mbps |
|---|---:|---:|---:|
| Longest RAW-to-YC conversion (`0x03B423EC`) | 31 ms | 32 ms | 31 ms |
| Conversions of a full frame or longer (`0x03B4243C`) | `0` | `0` | `0` |
| `H265_max` (`0x03AF48F0`) | 24 ms | 26 ms | 24 ms |
| `DMA_max` (`0x03AF48F4`) | 2 ms | 3 ms | 2 ms |
| `DROP_FRM` (`0x03AF48E8`) | `0` | `0` | `0` |
| Six error flags (`0x03AF4908..1C`) | all `0` | all `0` | all `0` |

One frame at 29.97p lasts 33.37 ms. The 31 ms of Stage 3.1 cleared the way for 29.97p in Stage 3.2. The conversion time is stored in whole milliseconds, so the margin at 29.97p is about 1 ms.

| Check | Build | Result |
|---|---|---|
| `rec_id` bytes `0x07028E41..44` = `98 97 96 95` (modes `0xD2 / 0xD1 / 0xD0 / 0xCF`) | 3.1 | 4/4 PASS |
| 29.97p uses mode `0xCF` on Row 94 (`0x5E`), `readout_us` = `33000`, sensor sleep disabled | 3.2 | PASS |
| 4K 3:2 selected: modes `0xD3..0xD6` open gate, `0xCF..0xD2` stock; 29.97p uses mode `0xD3` on Row 94 | 3.3 | 8/8 PASS |
| Icons and label: `menu_icon` = `0x00C98000`, `quick_menu_icon` = `0x00C98A00`, text `3840 x 2560` | 3.3 | 5/5 PASS |
| Playback overlay with both 3:2 sizes | 3.3 | 15/15 PASS |
| Touch-AF hook at `0x02E8B3C4` | 3.3 | PASS |
| Saved settings: main block and C1-C7 hold no 3:2 size | 3.3 | PASS |

`readout_us` = `33000` is the value that keeps the sensor from sleeping between frames, not the readout time. The readout takes 31.85 ms in 10 bit and 37.60 ms in 12 bit, calculated from the sensor line timing.

## 4. Menu, Live View, Playback and Stock Recovery (Physical Camera)

- **Menu and Q menu**: `4K 3:2` shows its own sharp vector icons and the label `3840 x 2560`. The icons are composed at build time from outlines in the user's own firmware file.
- **Touch-AF**: the live view no longer jumps while AF is hunting, in 6.2K 3:2 and in 4K 3:2. In earlier builds the firmware applied its 16:9 crop during the AF scan, which zoomed the picture in by 1.235x until focus locked.
- **Playback**: 4:2:0 clips play in the camera. `6240x4160` at 29.97p (778 M samples/s) plays smoothly. `3840x2560` clips play full-screen in 3:2.
- **C1 custom bank**: a C1 bank saved in 6.2K 3:2 came up as 6.2K 16:9 on stock firmware, without error `0x901C`.
- **Stock recovery**: with 4K 3:2 selected, the camera returned to 4K HQ 16:9 on stock firmware without an error.

## 5. What the Recorded Clips Cover

| Size | Recorded on the camera | Offered in the menu, no Stage 3 clip |
|---|---|---|
| 6.2K 3:2 | 4:2:0 at 23.98p, 24p, 25p and 29.97p; 4:2:2 at 29.97p | 4:2:2 at 23.98p (recorded in Stage 2), 24p and 25p |
| 4K 3:2 | 4:2:0 Long GOP at 23.98p; 4:2:0 All-Intra at 23.98p and 29.97p; 4:2:2 All-Intra at 23.98p | 4:2:2 Long GOP; every format at 24p and 25p; 4:2:0 Long GOP and 4:2:2 at 29.97p |

- 50, 100, 200 and 360 Mbps were all recorded in 6.2K 3:2, and 200 and 360 Mbps in 4K 3:2.
- The 6.2K 3:2 clips come from the Stage 3.1 and 3.2 builds. The Stage 3.3 audit found the 6.2K 3:2 rules, rates and codecs unchanged from Stage 3.2 (emulated).
- The combinations without a clip passed the emulated menu, timing and encoder checks of the audits.

## 6. Known Limits

1. **Neither 3:2 size is remembered after power-off**, also with the boot card in. 6.2K 3:2 returns to 6.2K 16:9 and 4K 3:2 to 4K HQ 16:9. C1-C7 follow the same rule. This is the cost of never saving a size that stock firmware rejects.
2. **Rolling shutter** is 37.60 ms at 23.98p, 24p and 25p (12-bit), and 31.85 ms at 29.97p (10-bit), in both 3:2 sizes.
3. **4:2:2 10-bit has no hardware decoding on GeForce RTX 40-series cards.** Use 4:2:0 there, or proxies.
4. **6.2K and 4K HQ use 6 RAW slots instead of 10**, as in Stage 2.
5. **Standby in a 3:2 size reads the full sensor continuously.** Its effect on heat and battery life was not measured.
6. **Not covered by this session's records**: clips longer than 76 s on a Stage 3 build (the 5m21s run in the Phase 4 report used an earlier build at 23.98p), a check for duplicate frames, HDMI output, a stock-size recording on a Stage 3 build, and custom banks C2-C7 saved by hand in a 3:2 size.

## 7. Deterministic CI

Run with `analysis\.venv\Scripts\python.exe` on 2026-12-26, with the firmware streams present. All three commands returned exit code 0.

| Command | Result |
|---|---|
| `-m opengate.lint_gate opengate tests` | **PASS**: 0 violations across 27 files |
| `-m unittest discover -s tests` | **PASS**: 512/512 tests |
| `-m opengate.verify_all` | **PASS**: 6/6 gates |

`verify_all` gates: `lint_gate` (0 violations, 27 files), `firmware_integrity` (2 mapped segments, 2 companion streams), `address_resolver` (29/29 symbols), `memory_verifier` (profiles A and B, 12 checks each; stock rejected as expected), `timing_spec` (11/11 checks), `unittest_suite` (512/512).

## 8. Remaining Scope

Stage 3 completes the planned open-gate matrix. Formats that the sensor, the encoder or the firmware rules out (50p and 59.94p, H.264, 6.2K All-Intra, un-oversampled 7.7K, `4096x2730` and `4096x2736`, 400 Mbps, ProRes 3:2) are listed with their reasons in [`ROADMAP.md`](../ROADMAP.md).
