# Stage 2 Physical Hardware Verification Report — 6.2K 3:2 Open Gate Full Life Cycle (X-T5 fw 4.32)

- **Date**: 2026-12-25
- **Camera**: Physical Fujifilm X-T5, `Ver. 4.32` (`InternalVersion: 2.18`), RAM-only SD Boot v1 (`marble_init.bin` + `ffboot.bin`, zero internal flash writes)
- **Cards**: Slot 1 = 64 GB V30, FAT32, `XT5BOOT` (boot card); Slot 2 = 256 GB V60, exFAT
- **Build**: `.tools/sd-boot-v1-stage2/stage2_build_manifest.json` (`139` word edits + `14` blobs, 13/13 DRAM formal checks, 0 violations)
- **Subsystems**: `core_recording` (102 words, 3 blobs), `menu` (31, 9), `liveview` (5, 1), `playback` (1, 1)
- **Clips**: `.tools/stage2_clips/DSCF1085.MOV`..`DSCF1088.MOV`

| Card file | SHA-256 |
|---|---|
| `marble_init.bin` | `08676ed9cdb064a67a8c0584ddb97090bc6a06dc334a4bda9c8d38ebfd08cd65` |
| `ffboot.bin` | `d4f15df86c2f558bd25b772087ec03bb22c2583b2d6c6fd5cbf62dfc248eea7b` |

Both hashes were recomputed from the card files and match the manifest.

**Evidence.** Sections 2 and 7 were re-run for this report. Sections 3 to 5 are observations and probe readings from the camera session; the raw probe output was not archived in the repository.

## 1. Defects Found on the Camera and Fixed

| | Boot hang | 6.2K 16:9 limited to 23.98p and one codec |
|---|---|---|
| Symptom | Green LED, then no LCD or UI response | 29.97p, 25p, 24p and three codecs missing in 6.2K 16:9 |
| Cause | Section 5 start-up code maps `0x030D7000..0x03717000` read-only. The menu stub `conv` then stores to `0x036DD470`, takes a data abort and ends in the endless loop at `0x00058750` | The size lookup `0x013256D0` returns id 5 for both 6.2K sizes, so 16:9 was checked against the rules edited for 3:2 |
| Fix | 1 word: `0x0292FFDC`: `0x52800022` -> `0x52800062` (`mov w2, #1` -> `#3`, read-write) | 1 word: `0x013256FC`: `0xA9BF7BFD` -> `0x17E5AE95`, plus a 32-byte stub at `0x00C91150`. 16:9 now reports id 7 |
| Result on camera | Boots cleanly | All stock choices are back (section 3) |
| Analysis | `.tools/scratch/debug_s2_menu.md` | `.tools/scratch/debug_s2_menu_rules.md` |

Neither edit is in `s2_lc_menu.md`, which lists 29 words and 8 blobs. The boot fix removes write protection from 6.25 MiB of firmware constants, so a stray write there would no longer be caught.

## 2. Deterministic Video Verification

All clips are `hevc (Rext)`, `yuv422p10le` (4:2:2 10-bit), Level 6.1 (`183`), `24000/1001`, with 24-bit PCM audio of the same duration as the video.

| Clip | Mode | Resolution | Frames | Duration | Video bitrate | Size (bytes) |
|---|---|---|---:|---:|---:|---:|
| `DSCF1085.MOV` | 6.2K 3:2 | **`6240x4160`** | 384 | 16.016 s | 348.9 Mbps | 708,604,928 |
| `DSCF1086.MOV` | 6.2K 3:2 | **`6240x4160`** | 312 | 13.013 s | 349.0 Mbps | 576,947,712 |
| `DSCF1087.MOV` | stock 6.2K 16:9 23.98p | `6240x3510` | 168 | 7.007 s | 350.9 Mbps | 314,810,880 |
| `DSCF1088.MOV` | stock 4K HQ 23.98p | `3840x2160` | 216 | 9.009 s | 343.8 Mbps | 395,267,072 |

Full-stream validation (`opengate.phase2_4_video_validator --check-duplicates`):

| Clip | Decode | Dropped | Exact duplicate pairs | Scene motion (median MAE, needs 1) | Checks |
|---|---|---:|---:|---|---|
| `DSCF1085.MOV` | exit `0`, `0` error lines | 0 | 0 of 383 | `0.931`, FAIL | 12/13 |
| `DSCF1086.MOV` | exit `0`, `0` error lines | 0 | 0 of 311 | `0.927`, FAIL | 12/13 |
| `DSCF1087.MOV` | exit `0`, `0` error lines | 0 | 0 of 167 | `18.887`, PASS | **13/13** |
| `DSCF1088.MOV` | exit `0`, `0` error lines | 0 | 0 of 215 | `12.378`, PASS | **13/13** |

The two 3:2 clips fail only the scene motion check, which measures how much the picture changes, not clip integrity. Both had too little movement to make the duplicate check conclusive. The dynamic-motion clip of the Phase 4 report (`DSCF1079.MOV`, earlier build) remains the reference for that check at `6240x4160`.

**Build used for each clip (inferred from file times).** The final build was written at 14:12. `DSCF1085`/`1086` carry camera times of 13:58, so they come from the previous Stage 2 build (`ffboot.bin` `c44b430d...`), which had the boot fix but not the 16:9 fix. `DSCF1087`/`1088` (14:27) come from the final build. The 16:9 fix changes no menu result for 3:2 in emulation, so the 3:2 clips still apply to the final build.

## 3. Menu and Settings (Physical Camera)

- **Eighth row**: `6.2K 3:2` (`6240 x 4160`) appears as its own entry in the Movie Mode menu and the Q menu.
- **6.2K 3:2** offers `23.98p` and `H.265 4:2:2 Long GOP` only, as designed. Bitrates are 360, 200 and 100 Mbps by design.
- **Stock 6.2K 16:9** offers `29.97p / 25p / 24p / 23.98p`, 4 codecs and `50-360 Mbps`.
- **Switching** `6.2K 16:9 -> 6.2K 3:2 -> 6.2K 16:9 (29.97p)`: 29.97p holds and live view returns cleanly. Static analysis expects the shared rate to stay at 23.98p after 3:2 until it is changed (`debug_s2_menu_rules.md`, section 7). The session notes do not say whether 29.97p was selected again by hand.

`xt5_phase1_probe stage2-verify`, with 6.2K 3:2 selected in standby: **all checks PASS**.

| Check | Address | Live value |
|---|---|---|
| `movie_size_list` | `0x0185F8F8` | `0x00C90300` |
| `mode_d2` row / geometry / kind | `0x036DD470` / `0x03790294` / `0x032F7FCC` | `0x63` / `0x08` / `0x22220E22` |
| Live size + aspect | `0x0257CCD9` | `05 02` (6.2K 3:2) |
| Saved size + aspect | `0x024C9F91` | `0B 00` (6.2K 16:9, stock-safe) |
| `lv_sensor_mode` | `0x04BA0F78` | `0xD2` |
| `lv_crop_index` | `0x0498C010` | `0x13` |
| `buffer_variant` | `0x03C77E40` | `9` |
| `raw_slot_count` | `0x04A27A78` | `6` |
| `playback_hook` | `0x014D901C` | `0x97DEE7F9` |
| Playback overlay, 5 words | `0x057DBF20/24`, `0x057DB054/58/5C` | all active |

## 4. Live Recorder Telemetry (`xt5_phase1_probe phase3-diag`)

| Counter | Address | Measured | Interpretation |
|---|---|---:|---|
| `clip_count` | `0x03AF4904` | `2` | Clips since the last restart |
| `SEC_max` | `0x03AF48E0` | `3` (of 7) | Same as Phase 4 |
| `CWAIT_max` | `0x03AF48E4` | `0` | Zero encoder queue backlog |
| `DROP_FRM` | `0x03AF48E8` | `0` | Zero dropped frames |
| `H265_max` | `0x03AF48F0` | `25` | 25 ms worst-case encode vs 41.708 ms budget |
| `DMA_max` | `0x03AF48F4` | `2` | 2 ms max DMA |
| `ERR_media` / `BUF_OVR` / `DRP_E` / `SEC_FL` / `CMP_E` / `MDA_E` | `0x03AF4908..1C` | `0` / `0` / `0` / `0` / `0` / `0` | Zero errors of any kind |

- **Standby RAW slots**: `[24125, 24126, 24127, 24122, 24123, 24124]`. The six slots hold six consecutive sync numbers (`+1` steps, 0 stalls), so standby in mode `0xD2` returns every RAW frame.
- The session notes do not say which two clips the counters cover.

## 5. Live View, Playback and Stock Recovery (Physical Camera)

- **Live view**: the 3:2 framing and AF alignment are correct in 6.2K 3:2.
- **Playback**: `6240 x 4160` clips play in the camera. Before Stage 2 they showed a read error, because the size was missing from the playback table at `0x057DBEE0`.
- **Stock recovery**: the camera was switched off in 6.2K 3:2, the boot card was removed, and stock firmware was started. It came up in stock 6.2K 16:9 with zero errors. This matches the saved value `0B 00` in section 3.

## 6. Known Limits

1. **Do not store 6.2K 3:2 in C1-C7.** The `save` and `load` stubs do not cover the movie custom banks at settings `+0x9A42 + 0x288*n` (`n = 0..6`). A 3:2 entry there could reach stock firmware, which rejects a saved 3:2 size with system error `0x901C` (static analysis, `s2_lc_menu.md` section 6.2). Planned for Stage 3A.
2. **6.2K 3:2 is not remembered after power-off**, also with the boot card in. The camera returns to 6.2K 16:9. This is the cost of never saving the 3:2 size.
3. **6.2K 3:2 is limited to 23.98p, H.265 4:2:2 Long GOP.** Other rates and codecs are Stage 3 work.
4. **6.2K and 4K HQ use 6 RAW slots instead of 10.** `DSCF1087` and `DSCF1088` show clean recordings of 7 s and 9 s at 23.98p. Longer stock clips and 4K HQ 29.97p were not tested on this build.
5. **Not covered by this session's records**: HDMI output, playback after sleep and wake, endurance on the Stage 2 build (the 5m21s run in the Phase 4 report used the earlier build), and heat or battery use in 3:2 standby, which reads the full sensor continuously.

## 7. Deterministic CI

Run with `analysis\.venv\Scripts\python.exe` on 2026-12-25. All three commands returned exit code 0.

| Command | Result |
|---|---|
| `-m opengate.lint_gate opengate tests` | **PASS**: 0 violations across 23 files |
| `-m unittest discover -s tests` | **PASS**: 322/322 tests |
| `-m opengate.verify_all` | **PASS**: 6/6 gates |

`verify_all` gates: `lint_gate` (0 violations, 23 files), `firmware_integrity` (2 mapped segments, 2 companion streams), `address_resolver` (29/29 symbols), `memory_verifier` (profiles A and B, 12 checks each; stock rejected as expected), `timing_spec` (11/11 checks), `unittest_suite` (322/322).

## 8. Remaining Scope (Stage 3)

1. **Stage 3A**: C1-C7 custom bank safeguard, `H.265 4:2:0 10-bit`, and 50 Mbps for 6.2K 3:2.
2. **Stage 3B**: `24p`, `25p` and `29.97p` for 6.2K 3:2 (10-bit full-sensor Row 49).
3. **Stage 3C**: full-sensor 4K 3:2, oversampled.
