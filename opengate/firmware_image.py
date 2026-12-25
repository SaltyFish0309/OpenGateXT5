"""Read-only Fujifilm X-T5 unpacked firmware image loader and stream inspector."""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from capstone import CS_ARCH_ARM64, CS_MODE_ARM, Cs
import numpy as np

DEFAULT_UNPACKED_DIR = Path(__file__).resolve().parent.parent / "firmware" / "unpacked"
EXPECTED_FW432_ARM64_SHA256 = {
    "stream-00300274.bin": "5b2efc49",
    "stream-00820274.bin": "17d9daed",
}


def firmware_available(unpacked_dir: Path = DEFAULT_UNPACKED_DIR) -> bool:
    """Return True when the manifest of the unpacked fw 4.32 streams is present.

    The streams are proprietary and never distributed with this repository, so public CI runs
    without them and every check that reads them is skipped there.
    """
    return (unpacked_dir / "manifest.json").is_file()


@dataclass(frozen=True)
class FirmwareSegment:
    """Contiguous virtual-address-mapped ARM64 firmware segment."""

    name: str
    base_address: int
    entry_address: int
    data: bytes
    sha256_hex: str

    @property
    def end_address(self) -> int:
        """Exclusive upper virtual address of this segment."""
        return self.base_address + len(self.data)

    def contains(self, address: int, size: int = 1) -> bool:
        """Return True when the entire range [address, address + size) lies in this segment."""
        return self.base_address <= address and address + size <= self.end_address


@dataclass(frozen=True)
class UnmappedStreamSummary:
    """Metadata and header classification for an unpacked non-headered stream."""

    name: str
    size_bytes: int
    sha256_hex: str
    first_words: tuple[int, int, int, int]
    classification: str


def _classify_unmapped_stream(data: bytes) -> str:
    """Heuristically classify an unheadered stream by inspecting early ARM64 instructions."""
    if len(data) < 64:
        return "small_blob"
    disassembler = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    sample = data[16:80]
    instructions = list(disassembler.disasm(sample, 0x10))
    mnemonics = {ins.mnemonic for ins in instructions}
    prologue_markers = {"stp", "sub", "add", "mov", "ldr", "cbz"}
    if len(instructions) >= 12 and len(mnemonics & prologue_markers) >= 3:
        return "arm64_code_with_16byte_header"
    return "structured_data_or_tables"


class FirmwareImage:
    """Read-only container over all unpacked X-T5 firmware segments."""

    def __init__(self, unpacked_dir: Path = DEFAULT_UNPACKED_DIR) -> None:
        """Load manifest-described ARM64 segments and classify companion streams."""
        self.unpacked_dir = unpacked_dir
        manifest_path = unpacked_dir / "manifest.json"
        manifest_entries = json.loads(manifest_path.read_text(encoding="utf-8"))
        segments: list[FirmwareSegment] = []
        unmapped: list[UnmappedStreamSummary] = []
        for entry in manifest_entries:
            stream_path = unpacked_dir / entry["file"]
            raw_bytes = stream_path.read_bytes()
            digest = hashlib.sha256(raw_bytes).hexdigest()
            header = entry.get("header")
            if header is not None:
                segments.append(
                    FirmwareSegment(
                        name=entry["file"],
                        base_address=int(header["base"]),
                        entry_address=int(header["entry"]),
                        data=raw_bytes,
                        sha256_hex=digest,
                    )
                )
            else:
                first_words = struct.unpack_from("<4I", raw_bytes, 0)
                unmapped.append(
                    UnmappedStreamSummary(
                        name=entry["file"],
                        size_bytes=len(raw_bytes),
                        sha256_hex=digest,
                        first_words=first_words,
                        classification=_classify_unmapped_stream(raw_bytes),
                    )
                )
        self.segments = tuple(sorted(segments, key=lambda s: s.base_address))
        self.unmapped_streams = tuple(unmapped)

    def read_bytes(self, address: int, size: int) -> bytes:
        """Read size bytes starting at virtual address from the matching ARM64 segment."""
        for segment in self.segments:
            if segment.contains(address, size):
                offset = address - segment.base_address
                return segment.data[offset : offset + size]
        raise ValueError(f"Address range {address:#x}+{size:#x} is outside mapped segments.")

    def read_u16(self, address: int, count: int = 1) -> tuple[int, ...]:
        """Read count little-endian unsigned 16-bit integers from address."""
        return struct.unpack(f"<{count}H", self.read_bytes(address, count * 2))

    def read_u32(self, address: int, count: int = 1) -> tuple[int, ...]:
        """Read count little-endian unsigned 32-bit integers from address."""
        return struct.unpack(f"<{count}I", self.read_bytes(address, count * 4))

    def read_u64(self, address: int, count: int = 1) -> tuple[int, ...]:
        """Read count little-endian unsigned 64-bit integers from address."""
        return struct.unpack(f"<{count}Q", self.read_bytes(address, count * 8))

    def read_c_string(self, address: int, max_length: int = 256) -> str:
        """Read a NUL-terminated ASCII string starting at virtual address."""
        for segment in self.segments:
            if segment.contains(address, 1):
                offset = address - segment.base_address
                chunk = segment.data[offset : offset + max_length]
                nul_index = chunk.find(b"\x00")
                raw = chunk if nul_index < 0 else chunk[:nul_index]
                return raw.decode("ascii", errors="replace")
        raise ValueError(f"String address {address:#x} is outside mapped segments.")

    def find_ascii_addresses(self, literal: str, require_nul: bool = True) -> list[int]:
        """Return every virtual address matching the ASCII literal across all mapped segments."""
        needle = literal.encode("ascii") + (b"\x00" if require_nul else b"")
        hits: list[int] = []
        for segment in self.segments:
            position = 0
            while True:
                found = segment.data.find(needle, position)
                if found < 0:
                    break
                hits.append(segment.base_address + found)
                position = found + 1
        return hits

    def find_adrp_refs(self, target_address: int, span: int = 1) -> list[tuple[int, int]]:
        """Find all ADRP + ADD/LDR/STR references targeting [target_address, target+span)."""
        upper_bound = target_address + span
        target_pages = {
            (addr & ~0xFFF) for addr in range(target_address & ~0xFFF, upper_bound + 0x1000, 0x1000)
        }
        matches: list[tuple[int, int]] = []
        for segment in self.segments:
            words = np.frombuffer(segment.data[: (len(segment.data) // 4) * 4], "<u4")
            adrp_indices = np.nonzero((words & 0x9F000000) == 0x90000000)[0]
            for index_raw in adrp_indices:
                index = int(index_raw)
                word = int(words[index])
                imm = ((word >> 29) & 3) | (((word >> 5) & 0x7FFFF) << 2)
                if imm & (1 << 20):
                    imm -= 1 << 21
                pc = segment.base_address + index * 4
                page = (pc & ~0xFFF) + (imm << 12)
                if page not in target_pages:
                    continue
                rd = word & 31
                resolved = _resolve_adrp_follow_up(words, index, rd, page)
                if resolved is not None:
                    follow_idx, resolved_target = resolved
                    if target_address <= resolved_target < upper_bound:
                        matches.append((segment.base_address + follow_idx * 4, resolved_target))
        return matches

    def find_bl_callers(self, target_address: int) -> list[int]:
        """Find every AArch64 BL/B instruction targeting target_address."""
        callers: list[int] = []
        for segment in self.segments:
            words = np.frombuffer(segment.data[: (len(segment.data) // 4) * 4], "<u4")
            branch_indices = np.nonzero((words & 0x7C000000) == 0x14000000)[0]
            immediates = (words[branch_indices] & 0x3FFFFFF).astype(np.int64)
            immediates[immediates >= (1 << 25)] -= 1 << 26
            targets = segment.base_address + branch_indices * 4 + immediates * 4
            for hit in branch_indices[targets == target_address]:
                callers.append(segment.base_address + int(hit) * 4)
        return callers

    def verify_expected_integrity(self) -> dict[str, str]:
        """Confirm mapped segments match known SHA-256 prefixes and return full hashes."""
        digests = {segment.name: segment.sha256_hex for segment in self.segments}
        for name, expected_prefix in EXPECTED_FW432_ARM64_SHA256.items():
            actual = digests.get(name)
            if actual is None or not actual.startswith(expected_prefix):
                raise ValueError(
                    f"Integrity mismatch for {name}: "
                    f"expected prefix {expected_prefix}, got {actual}."
                )
        return digests


def _resolve_adrp_follow_up(
    words: np.ndarray,
    adrp_index: int,
    register: int,
    page: int,
) -> tuple[int, int] | None:
    """Resolve the first ADD or unsigned LDR/STR consuming the ADRP destination register."""
    limit = min(adrp_index + 9, len(words))
    for next_index in range(adrp_index + 1, limit):
        instruction = int(words[next_index])
        if ((instruction >> 5) & 31) != register:
            continue
        if (instruction & 0xFF800000) == 0x91000000:
            return next_index, page + ((instruction >> 10) & 0xFFF)
        if (instruction & 0x3B000000) == 0x39000000:
            shift = instruction >> 30
            return next_index, page + (((instruction >> 10) & 0xFFF) << shift)
    return None


METHOD4_PAGE_SIZE = 0x4000
METHOD4_ID = 4
SEGMENT_MAGIC = 0xAAAAFFFF
INVERT_TABLE = bytes(255 - index for index in range(256))


def _append_backref(output: bytearray, distance: int, length: int) -> bool:
    """Append length bytes copied from distance bytes back in output, allowing overlap."""
    if distance <= 0 or distance > len(output) or length <= 0:
        return False
    start = len(output) - distance
    chunk = bytes(output[start : start + length])
    while len(chunk) < length:
        chunk += chunk
    output.extend(chunk[:length])
    return True


def _parse_method4_header(source: bytes, offset: int) -> tuple[int, int] | None:
    """Validate a 20-byte method-4 stream header and return (unpacked_size, packed_size)."""
    if offset < 0 or offset + 20 > len(source):
        return None
    unpacked, packed, pages, page_size, method = struct.unpack_from("<5I", source, offset)
    expected_pages = (packed + METHOD4_PAGE_SIZE - 1) // METHOD4_PAGE_SIZE
    if page_size != METHOD4_PAGE_SIZE or method != METHOD4_ID:
        return None
    if not 20 <= packed <= len(source) - offset or pages != expected_pages:
        return None
    return (unpacked, packed) if unpacked <= packed * 15 else None


def decompress_method4_stream(source: bytes, offset: int) -> tuple[bytes, int] | None:
    """Decompress one method-4 stream starting at offset in an inverted update image."""
    sizes = _parse_method4_header(source, offset)
    if sizes is None:
        return None
    unpacked, packed = sizes
    body = source[offset + 20 : offset + packed]
    output = bytearray()
    cursor = 0
    limit = len(body)
    while cursor < limit:
        command = body[cursor]
        cursor += 1
        if command < 0x80:
            if command == 0 or cursor + command > limit:
                return None
            output.extend(body[cursor : cursor + command])
            cursor += command
        else:
            if cursor >= limit:
                return None
            second = body[cursor]
            cursor += 1
            distance = ((command & 0x7F) << 4) | (second >> 4)
            if not _append_backref(output, distance, second & 0x0F):
                return None
    return (bytes(output), packed) if len(output) == unpacked else None


def parse_segment_header(data: bytes) -> dict[str, int] | None:
    """Extract base, size and entry fields when data begins with a mapped segment header."""
    for word_bytes, fmt in ((4, "<8I"), (8, "<8Q")):
        if len(data) >= word_bytes * 8:
            values = struct.unpack_from(fmt, data)
            if values[0] == 0 and values[7] == SEGMENT_MAGIC:
                return {
                    "bits": word_bytes * 8,
                    "base": int(values[1]),
                    "size": int(values[2]),
                    "entry": int(values[3]),
                }
    return None


def unpack_update_streams(update_path: Path, out_dir: Path) -> list[dict[str, Any]]:
    """Unpack all method-4 streams from an official update image into a fresh directory."""
    manifest_file = out_dir / "manifest.json"
    if manifest_file.exists():
        raise FileExistsError(f"Refusing to overwrite existing unpacked manifest: {manifest_file}")
    inverted = update_path.read_bytes().translate(INVERT_TABLE)
    out_dir.mkdir(parents=True, exist_ok=True)
    marker = struct.pack("<II", METHOD4_PAGE_SIZE, METHOD4_ID)
    manifest: list[dict[str, Any]] = []
    search_pos = 12
    while True:
        hit = inverted.find(marker, search_pos)
        if hit < 0:
            break
        offset = hit - 12
        search_pos = hit + 1
        decoded = decompress_method4_stream(inverted, offset)
        if decoded is None:
            continue
        blob, packed_len = decoded
        stream_name = f"stream-{offset:08x}.bin"
        (out_dir / stream_name).write_bytes(blob)
        manifest.append(
            {"file": stream_name, "size": len(blob), "header": parse_segment_header(blob)}
        )
        search_pos = offset + packed_len + 12
    if not manifest:
        raise ValueError(f"No method-4 streams were found in {update_path}")
    manifest_file.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint to unpack read-only verification streams from an official update file."""
    parser = argparse.ArgumentParser(
        prog="python -m opengate.firmware_image",
        description="Unpack read-only verification streams from an official X-T5 update file.",
    )
    parser.add_argument(
        "--fw-dat",
        type=Path,
        required=True,
        help="Path to the official Fujifilm X-T5 v4.32 update file (FWUP0030.DAT).",
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=DEFAULT_UNPACKED_DIR,
        help="Output directory for unpacked verification streams (default: firmware/unpacked).",
    )
    args = parser.parse_args(argv)
    entries = unpack_update_streams(args.fw_dat, args.out_dir)
    for entry in entries:
        print(f"{entry['file']}: {entry['size']} bytes (header={entry['header'] is not None})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
