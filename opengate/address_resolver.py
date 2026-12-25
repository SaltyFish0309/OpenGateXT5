"""Version-independent symbol resolver for unpacked X-T5 firmware images.

Every rule describes code shape, log-string cross-references, or table structure. No rule
stores a firmware address: ADRP, B and BL operands are always wildcards, registers are
matched as consistent variables, and data addresses are decoded from the matched code.

Signature text holds one instruction per line as ``template field=value ...``:

* ``field=7`` requires that exact value, ``field=name`` binds a variable that must stay
  consistent across the signature, and an omitted field is a wildcard.
* ``@symbol`` exports the address of the instruction itself.
* ``&symbol`` exports the data address formed by that instruction and its earlier ADRP.

A symbol resolves only when each piece of its evidence matches exactly once, all evidence
agrees, and the target passes its structural check. ``FW432_BASELINE_ADDRESSES`` is used
only by ``verify_against_fw432_baseline`` and never takes part in resolution.
"""

from __future__ import annotations

import argparse
import json
from collections.abc import Callable, Mapping
from dataclasses import asdict, dataclass, field
from enum import Enum
from pathlib import Path

import numpy as np

from opengate.firmware_image import DEFAULT_UNPACKED_DIR, FirmwareImage, FirmwareSegment

MAX_FUNCTION_SCAN_WORDS = 4096
SENSOR_CLOCK_MILLIHERTZ = 72_000_000_000
MENU_ENTRY_SIZE = 16
MENU_END_SENTINEL = 0x7FFFFFFE
MENU_DESCRIPTOR_QWORDS = 7
MENU_SIBLING_COUNT = 3
MAX_ENUM_ID = 0x100
MOVIE_PIXEL_MENU_NAMES = (
    "UI_MOVIE_PIXEL_6K",
    "UI_MOVIE_PIXEL_4KHQ",
    "UI_MOVIE_PIXEL_4K",
    "UI_MOVIE_PIXEL_4KHQ_17_9",
    "UI_MOVIE_PIXEL_4K_17_9",
    "UI_MOVIE_PIXEL_FULLHD",
    "UI_MOVIE_PIXEL_FULLHD_17_9",
)


class SymbolKind(str, Enum):
    """Category of a resolved firmware symbol."""

    FUNCTION = "function"
    SITE = "instruction_site"
    TABLE = "table"
    GLOBAL = "global"


SYMBOL_KINDS: dict[str, SymbolKind] = {
    "dram_channel_table": SymbolKind.TABLE,
    "movie_buffer_list_table": SymbolKind.TABLE,
    "recmv_get_movie_mem_adr": SymbolKind.FUNCTION,
    "araw_slot_size_mov_site": SymbolKind.SITE,
    "araw_slot_count_mov_site": SymbolKind.SITE,
    "recmv_get_yc_line_offset": SymbolKind.FUNCTION,
    "recmr_set_mode": SymbolKind.FUNCTION,
    "recmr_variant_global": SymbolKind.GLOBAL,
    "rifp_strip_flag_setup": SymbolKind.FUNCTION,
    "raw_crop_ref_setup": SymbolKind.FUNCTION,
    "h265_6k_tile_predicate": SymbolKind.FUNCTION,
    "h265_encoder_config": SymbolKind.FUNCTION,
    "h265_buffer_validator": SymbolKind.FUNCTION,
    "h265_ref_offset_table": SymbolKind.TABLE,
    "movie_width_table": SymbolKind.TABLE,
    "movie_height_table": SymbolKind.TABLE,
    "ui_movie_pixel_menu_list": SymbolKind.TABLE,
    "sensor_timing_table": SymbolKind.TABLE,
    "sensor_reg_block_index": SymbolKind.TABLE,
    "sensor_reg_block_base": SymbolKind.TABLE,
    "sensor_mode_map": SymbolKind.TABLE,
    "sensor_capture_window_table": SymbolKind.TABLE,
    "sensor_geometry_summary_table": SymbolKind.TABLE,
    "movie_sensor_chooser_table": SymbolKind.TABLE,
    "movie_frame_sync": SymbolKind.FUNCTION,
    "pool_selector_flag_global": SymbolKind.GLOBAL,
    "alt_pool_count_global": SymbolKind.GLOBAL,
    "alt_pool_entries_global": SymbolKind.GLOBAL,
    "active_sensor_mode_global": SymbolKind.GLOBAL,
}

SITE_OWNERS: dict[str, str] = {
    "araw_slot_size_mov_site": "recmv_get_movie_mem_adr",
    "araw_slot_count_mov_site": "recmv_get_movie_mem_adr",
}


class SymbolResolutionError(RuntimeError):
    """Raised when any symbol fails to resolve to exactly one validated address."""


class BaselineMismatchError(RuntimeError):
    """Raised when resolved addresses differ from the verification baseline."""


@dataclass(frozen=True)
class Evidence:
    """One signature match supporting a resolved address."""

    signature: str
    match_address: int


@dataclass(frozen=True)
class ResolvedSymbol:
    """Symbol resolved to exactly one address by unanimous unique evidence."""

    name: str
    kind: SymbolKind
    address: int
    match_count: int
    evidence: tuple[Evidence, ...]


@dataclass(frozen=True)
class ResolutionFailure:
    """Reason why one symbol could not be resolved safely."""

    name: str
    reason: str
    detail: str


@dataclass(frozen=True)
class ResolutionReport:
    """Outcome of resolving every known symbol against one firmware image."""

    segment_sha256: dict[str, str]
    symbols: tuple[ResolvedSymbol, ...]
    failures: tuple[ResolutionFailure, ...]

    @property
    def is_complete(self) -> bool:
        """Return True when every known symbol resolved without failure."""
        return not self.failures and {s.name for s in self.symbols} == set(SYMBOL_KINDS)

    def addresses(self) -> dict[str, int]:
        """Return the resolved address of each symbol by name."""
        return {symbol.name: symbol.address for symbol in self.symbols}

    def require_complete(self) -> None:
        """Raise SymbolResolutionError listing every failure unless the report is complete."""
        if self.is_complete:
            return
        lines = [f"{f.name}: {f.reason} ({f.detail})" for f in self.failures]
        raise SymbolResolutionError("Unresolved symbols:\n" + "\n".join(lines))

    def to_json(self) -> str:
        """Serialize the report with hexadecimal addresses."""
        symbols = {
            symbol.name: {
                "kind": symbol.kind.value,
                "address": f"{symbol.address:#x}",
                "match_count": symbol.match_count,
                "evidence": [
                    {"signature": e.signature, "match_address": f"{e.match_address:#x}"}
                    for e in symbol.evidence
                ],
            }
            for symbol in self.symbols
        }
        payload = {
            "complete": self.is_complete,
            "segment_sha256": self.segment_sha256,
            "symbols": symbols,
            "failures": [asdict(failure) for failure in self.failures],
        }
        return json.dumps(payload, indent=2)

    def write_json(self, output_path: Path) -> None:
        """Write the JSON report, refusing any destination inside a firmware directory."""
        if "firmware" in {part.lower() for part in output_path.resolve().parts}:
            raise ValueError(f"Refusing to write inside a firmware directory: {output_path}")
        output_path.write_text(self.to_json() + "\n", encoding="utf-8")


@dataclass(frozen=True)
class BitField:
    """Position of one operand inside an instruction word."""

    shift: int
    width: int
    scale: int = 1

    @property
    def mask(self) -> int:
        """Mask covering this field in the instruction word."""
        return ((1 << self.width) - 1) << self.shift

    def extract(self, word: int) -> int:
        """Decode the unsigned scaled operand from an instruction word."""
        return ((word & self.mask) >> self.shift) * self.scale


@dataclass(frozen=True)
class InstructionTemplate:
    """Fixed opcode bits plus the operands a signature may constrain."""

    value: int
    mask: int
    fields: Mapping[str, BitField] = field(default_factory=dict)


_LOW5 = BitField(0, 5)
_MID5 = BitField(5, 5)
_HIGH5 = BitField(16, 5)
_COND_SELECT = BitField(12, 4)
_ALU_IMM = {"rd": _LOW5, "rn": _MID5, "imm": BitField(10, 12)}
_ALU_REG = {"rd": _LOW5, "rn": _MID5, "rm": _HIGH5}
_WIDE_IMM = {"rd": _LOW5, "imm": BitField(5, 16)}
_MOVE = {"rd": _LOW5, "rm": _HIGH5}
_PAIR = {"rt": _LOW5, "rn": _MID5, "rt2": BitField(10, 5)}
_MEM_REG = {"rt": _LOW5, "rn": _MID5, "rm": _HIGH5}
_MEM_POST = {"rt": _LOW5, "rn": _MID5, "imm": BitField(12, 9)}
_TEST = {"rt": _LOW5}


def _memory_fields(scale: int) -> dict[str, BitField]:
    """Return operand fields of an unsigned-offset load or store."""
    return {"rt": _LOW5, "rn": _MID5, "imm": BitField(10, 12, scale)}


INSTRUCTION_TEMPLATES: dict[str, InstructionTemplate] = {
    "any": InstructionTemplate(0, 0),
    "adrp": InstructionTemplate(0x90000000, 0x9F000000, {"rd": _LOW5}),
    "add_x": InstructionTemplate(0x91000000, 0xFFC00000, _ALU_IMM),
    "add_x_lsl12": InstructionTemplate(0x91400000, 0xFFC00000, _ALU_IMM),
    "add_w": InstructionTemplate(0x11000000, 0xFFC00000, _ALU_IMM),
    "sub_w": InstructionTemplate(0x51000000, 0xFFC00000, _ALU_IMM),
    "cmp_w": InstructionTemplate(0x7100001F, 0xFFC0001F, {"rn": _MID5, "imm": BitField(10, 12)}),
    "sub_w_reg": InstructionTemplate(0x4B000000, 0xFFE0FC00, _ALU_REG),
    "sub_x_reg": InstructionTemplate(0xCB000000, 0xFFE0FC00, _ALU_REG),
    "cmp_w_reg": InstructionTemplate(0x6B00001F, 0xFFE0FC1F, {"rn": _MID5, "rm": _HIGH5}),
    "cmp_x_reg": InstructionTemplate(0xEB00001F, 0xFFE0FC1F, {"rn": _MID5, "rm": _HIGH5}),
    "movz_w": InstructionTemplate(0x52800000, 0xFFE00000, _WIDE_IMM),
    "movk_w_lsl16": InstructionTemplate(0x72A00000, 0xFFE00000, _WIDE_IMM),
    "movz_x": InstructionTemplate(0xD2800000, 0xFFE00000, _WIDE_IMM),
    "mov_w": InstructionTemplate(0x2A0003E0, 0xFFE0FFE0, _MOVE),
    "mov_x": InstructionTemplate(0xAA0003E0, 0xFFE0FFE0, _MOVE),
    "stp_x_pre": InstructionTemplate(0xA9800000, 0xFFC00000, _PAIR),
    "stp_x": InstructionTemplate(0xA9000000, 0xFFC00000, _PAIR),
    "ldp_x": InstructionTemplate(0xA9400000, 0xFFC00000, _PAIR),
    "ldp_x_post": InstructionTemplate(0xA8C00000, 0xFFC00000, _PAIR),
    "ldrb": InstructionTemplate(0x39400000, 0xFFC00000, _memory_fields(1)),
    "ldrh": InstructionTemplate(0x79400000, 0xFFC00000, _memory_fields(2)),
    "ldr_w": InstructionTemplate(0xB9400000, 0xFFC00000, _memory_fields(4)),
    "str_w": InstructionTemplate(0xB9000000, 0xFFC00000, _memory_fields(4)),
    "ldr_x": InstructionTemplate(0xF9400000, 0xFFC00000, _memory_fields(8)),
    "str_x": InstructionTemplate(0xF9000000, 0xFFC00000, _memory_fields(8)),
    "ldr_x_post": InstructionTemplate(0xF8400400, 0xFFE00C00, _MEM_POST),
    "str_x_post": InstructionTemplate(0xF8000400, 0xFFE00C00, _MEM_POST),
    "ldrh_reg": InstructionTemplate(0x78606800, 0xFFE0FC00, _MEM_REG),
    "ldr_w_reg": InstructionTemplate(0xB8606800, 0xFFE0FC00, _MEM_REG),
    "ldr_w_reg_lsl2": InstructionTemplate(0xB8607800, 0xFFE0FC00, _MEM_REG),
    "bl": InstructionTemplate(0x94000000, 0xFC000000),
    "b": InstructionTemplate(0x14000000, 0xFC000000),
    "b_cond": InstructionTemplate(0x54000000, 0xFF000010, {"cond": BitField(0, 4)}),
    "cbz_w": InstructionTemplate(0x34000000, 0xFF000000, _TEST),
    "cbnz_w": InstructionTemplate(0x35000000, 0xFF000000, _TEST),
    "ret": InstructionTemplate(0xD65F03C0, 0xFFFFFFFF),
    "cset_w": InstructionTemplate(
        0x1A9F07E0, 0xFFFF0FE0, {"rd": _LOW5, "inverse_cond": _COND_SELECT}
    ),
    "csel_x": InstructionTemplate(0x9A800000, 0xFFE00C00, {**_ALU_REG, "cond": _COND_SELECT}),
    "madd_x": InstructionTemplate(0x9B000000, 0xFFE08000, {**_ALU_REG, "ra": BitField(10, 5)}),
    "add_x_uxtw": InstructionTemplate(
        0x8B204000, 0xFFE0E000, {**_ALU_REG, "amount": BitField(10, 3)}
    ),
    "add_x_reg": InstructionTemplate(
        0x8B000000, 0xFFE00000, {**_ALU_REG, "amount": BitField(10, 6)}
    ),
    "ubfm_x": InstructionTemplate(
        0xD3400000,
        0xFFC00000,
        {"rd": _LOW5, "rn": _MID5, "immr": BitField(16, 6), "imms": BitField(10, 6)},
    ),
    "sxtw": InstructionTemplate(0x93407C00, 0xFFFFFC00, {"rd": _LOW5, "rn": _MID5}),
    "and_w": InstructionTemplate(0x12000000, 0xFFC00000, {"rd": _LOW5, "rn": _MID5}),
}

CONDITION_CODES = {"eq": 0, "ne": 1, "lo": 3, "hi": 8, "ls": 9}


@dataclass(frozen=True)
class PatternWord:
    """One compiled instruction constraint."""

    value: int
    mask: int
    variables: tuple[tuple[str, BitField], ...]


@dataclass(frozen=True)
class DataLabel:
    """Exported data address formed by an ADRP and a later low-part instruction."""

    adrp_index: int
    low_index: int
    low_field: BitField


@dataclass(frozen=True)
class CodeSignature:
    """Compiled fixed-length instruction pattern exporting one or more labels."""

    name: str
    words: tuple[PatternWord, ...]
    sites: dict[str, int]
    data: dict[str, DataLabel]
    literals: dict[str, str]


@dataclass(frozen=True)
class StringAnchor:
    """Function identified by the log string that only its own code references."""

    symbol: str
    literal: str
    whole_string: bool = True

    @property
    def name(self) -> str:
        """Readable evidence name for this anchor."""
        return f"string_xref:{self.literal.strip()}"


@dataclass(frozen=True)
class CodeMatch:
    """Location of one signature match with every exported label decoded."""

    address: int
    labels: dict[str, int]


def _parse_operand(field_name: str, text: str) -> int | None:
    """Return a literal operand value, or None when the operand is a variable name."""
    if field_name.endswith("cond"):
        return CONDITION_CODES[text]
    return int(text, 0) if text[0].isdigit() else None


def _compile_instruction(line: str) -> tuple[PatternWord, list[str]]:
    """Compile one signature line and return its constraint and label tokens."""
    template_name, *tokens = line.split()
    template = INSTRUCTION_TEMPLATES[template_name]
    value, mask = template.value, template.mask
    variables: list[tuple[str, BitField]] = []
    labels = [token for token in tokens if token[0] in "@&"]
    for token in tokens:
        if token in labels:
            continue
        field_name, operand_text = token.split("=")
        bits = template.fields[field_name]
        operand = _parse_operand(field_name, operand_text)
        if operand is None:
            variables.append((operand_text, bits))
            continue
        encoded = operand // bits.scale
        if encoded * bits.scale != operand or encoded >= 1 << bits.width:
            raise ValueError(f"Operand {token} does not fit template {template_name}.")
        value |= encoded << bits.shift
        mask |= bits.mask
    return PatternWord(value, mask, tuple(variables)), labels


def _find_adrp_line(lines: list[str], low_index: int) -> int:
    """Return the nearest earlier ADRP defining the base register of a data label."""
    base = next(t[3:] for t in lines[low_index].split() if t.startswith("rn="))
    for index in range(low_index - 1, -1, -1):
        tokens = lines[index].split()
        if tokens[0] == "adrp" and f"rd={base}" in tokens:
            return index
    raise ValueError(f"No ADRP defines the base register in: {lines[low_index]}")


def compile_signature(
    name: str, text: str, literals: Mapping[str, str] | None = None
) -> CodeSignature:
    """Compile signature text, resolving labels to instruction indices."""
    lines = [line.strip() for line in text.strip().splitlines()]
    words: list[PatternWord] = []
    sites: dict[str, int] = {}
    data: dict[str, DataLabel] = {}
    for index, line in enumerate(lines):
        word, labels = _compile_instruction(line)
        words.append(word)
        for label in labels:
            if label[0] == "@":
                sites[label[1:]] = index
                continue
            low_field = INSTRUCTION_TEMPLATES[line.split()[0]].fields["imm"]
            data[label[1:]] = DataLabel(_find_adrp_line(lines, index), index, low_field)
    known = set(SYMBOL_KINDS) | set(literals or {})
    unknown = (set(sites) | set(data)) - known
    if unknown:
        raise ValueError(f"Signature {name} exports unknown labels: {sorted(unknown)}")
    return CodeSignature(name, tuple(words), sites, data, dict(literals or {}))


_DIMENSION_GETTER_TAIL = """
sxtw rd=a rn=a
add_x_uxtw rd=i rn=a rm=0 amount=3
adrp rd=t
add_x rd=t rn=t &{symbol}
ldr_w_reg_lsl2 rt=0 rn=t rm=i
ret
movz_w rd=0 imm=0
b
"""

_DIMENSION_WRAPPER = """
stp_x_pre rt=29 rn=31 rt2=30
add_x rd=29 rn=31 imm=0
ldr_w rn=0
cmp_w
any
add_x
ldr_w rt=1 rn=0
ldr_w_reg_lsl2 rt=0 rn=0
bl
ldp_x_post rt=29 rn=31 rt2=30
ret
"""

_DIMENSION_ASPECT_CASES = "sub_w rn=0\ncmp_w\nb_cond cond=ls\n" + "any\n" * 20

CODE_SIGNATURES: tuple[CodeSignature, ...] = (
    compile_signature(
        "dram_channel_walk",
        """
        adrp rd=t
        add_x rd=t rn=t &dram_channel_table
        movz_x imm=1
        adrp rd=b
        add_x rd=b rn=b
        adrp rd=m
        ldr_w rn=m
        movz_w
        b
        """,
    ),
    compile_signature(
        "movie_buffer_list_count_getter",
        """
        adrp rd=p
        ldr_w rt=v rn=p &recmr_variant_global
        movz_x rd=s
        madd_x rd=r rn=v rm=s ra=31
        add_x_uxtw rd=i rn=r rm=0 amount=0
        ubfm_x rd=o rn=i immr=60 imms=59
        adrp rd=t
        add_x rd=t rn=t &movie_buffer_list_table
        ldrh_reg rt=0 rn=t rm=o
        ret
        """,
    ),
    compile_signature(
        "araw_list_copy_loop",
        """
        movz_w rd=z @araw_slot_size_mov_site
        movk_w_lsl16 rd=z
        ldr_x_post rt=a rn=l
        str_x rt=a rn=31
        str_x rt=a rn=d
        add_x rn=31
        ldr_w rn=31
        bl
        ldr_x rt=n rn=31
        ldr_x rt=o rn=d
        sub_x_reg rd=o rn=n rm=o
        str_x rt=n rn=d
        sub_w_reg rn=z
        str_w rn=d
        add_w rd=i rn=i imm=1
        add_x rd=d rn=d
        cmp_w_reg rn=i
        b_cond cond=lo
        movz_w rd=c @araw_slot_count_mov_site
        str_w rt=c
        """,
    ),
    compile_signature(
        "yc_line_offset_switch",
        """
        mov_w rd=k rm=0 @recmv_get_yc_line_offset
        cmp_w rn=0
        b_cond cond=hi
        movz_w rd=0
        cmp_w rn=k
        b_cond cond=hi
        sub_w rd=k rn=k
        movz_w rd=0
        cmp_w rn=k
        b_cond cond=ls
        stp_x_pre rt=29 rn=31 rt2=30
        add_x rd=29 rn=31 imm=0
        movz_x rd=2 imm=0
        movz_w rd=1 imm=0
        adrp rd=p
        add_x rd=0 rn=p &log_tag
        bl
        """,
        {"log_tag": "recmvGetYcLineOffset"},
    ),
    compile_signature(
        "recmr_set_mode_prologue",
        """
        stp_x_pre rt=29 rn=31 rt2=30 @recmr_set_mode
        add_x rd=29 rn=31 imm=0
        str_x rt=m rn=31
        mov_w rd=m rm=0
        adrp rd=p
        str_w rt=m rn=p &recmr_variant_global
        movz_w rd=2
        movz_w rd=1 imm=0
        adrp rd=q
        add_x rd=0 rn=q
        bl
        bl
        bl
        """,
    ),
    compile_signature(
        "raw_crop_ref_prologue",
        """
        stp_x_pre rt=29 rn=31 rt2=30 @raw_crop_ref_setup
        add_x rd=29 rn=31 imm=0
        stp_x
        stp_x
        str_x
        mov_x rd=c rm=0
        bl
        movz_w rd=k
        cbz_w rt=0
        str_w rt=k rn=31
        str_w rt=31 rn=31
        add_x rd=1 rn=31
        add_x rd=0 rn=31
        bl
        ldr_w rt=w rn=31
        str_w rt=w rn=c
        ldr_w rt=h rn=31
        str_w rt=h rn=c
        """,
    ),
    compile_signature(
        "movie_mode_and_6k_class_test",
        """
        ldr_w rt=m rn=0 @h265_6k_tile_predicate
        cmp_w rn=m imm=0x2d
        b_cond cond=eq
        movz_w rd=0 imm=0
        ret
        ldr_w rt=0 rn=0
        cmp_w rn=0 imm=10
        cset_w rd=0 inverse_cond=ne
        b
        """,
    ),
    compile_signature(
        "h265_ref_offset_row_search",
        """
        adrp rd=t
        add_x rd=t rn=t &h265_ref_offset_table
        add_x rd=e rn=t
        movz_w rd=0 imm=0
        movz_w imm=0
        movz_w imm=1
        b
        add_x rd=t rn=t
        cmp_x_reg rn=t rm=e
        b_cond cond=eq
        ldr_w rt=x rn=t imm=0
        cmp_w_reg rn=x
        b_cond cond=ne
        ldr_w rt=x rn=t imm=4
        cmp_w_reg rn=x
        b_cond cond=ne
        ldr_w rt=x rn=t imm=8
        cmp_w_reg rn=x
        b_cond cond=ne
        ldr_w rt=0 rn=t imm=12
        """,
    ),
    compile_signature(
        "movie_dimension_getter_pair",
        _DIMENSION_GETTER_TAIL.format(symbol="movie_width_table").strip()
        + _DIMENSION_WRAPPER
        + _DIMENSION_ASPECT_CASES
        + _DIMENSION_GETTER_TAIL.format(symbol="movie_height_table").strip(),
    ),
    compile_signature(
        "sensor_frame_lines_getter",
        """
        bl
        cbnz_w rt=0
        ubfm_x rd=r rn=r immr=59 imms=31
        adrp rd=t
        add_x rd=t rn=t &sensor_timing_table
        ldr_w_reg rt=0 rn=t rm=r
        bl
        """,
    ),
    compile_signature(
        "sensor_lane_flag_getter",
        """
        bl
        mov_w rd=0 rm=0
        adrp rd=t
        add_x rd=t rn=t &sensor_reg_block_index
        movz_x rd=s
        madd_x rd=0 rn=0 rm=s ra=t
        ldr_w rt=0 rn=0 imm=0x24
        ldp_x_post rt=29 rn=31 rt2=30
        ret
        """,
    ),
    compile_signature(
        "sensor_mode_register_block_copy",
        """
        adrp rd=g
        str_w rt=m rn=g &active_sensor_mode_global
        mov_w rd=0 rm=m
        bl
        movz_w rd=l
        cmp_w_reg rn=0 rm=l
        b_cond cond=hi
        ubfm_x rd=o rn=0 immr=62 imms=31
        add_x rd=o rn=o imm=4
        adrp rd=b
        add_x rd=b rn=b &sensor_reg_block_base
        add_x_reg rd=o rn=o rm=b amount=0
        """,
    ),
    compile_signature(
        "sensor_mode_to_row_getter",
        """
        ubfm_x rd=i rn=0 immr=61 imms=31
        adrp rd=t
        add_x rd=t rn=t &sensor_mode_map
        ldr_w_reg rt=0 rn=t rm=i
        ret
        """,
    ),
    compile_signature(
        "sensor_capture_window_getter",
        """
        adrp rd=g
        add_x rd=g rn=g
        movz_x rd=s
        madd_x rd=0 rn=0 rm=s ra=g
        ldr_w rt=0 rn=0 imm=4
        adrp rd=t
        add_x rd=t rn=t &sensor_capture_window_table
        add_x_reg rd=0 rn=t rm=0 amount=4
        ldp_x rt=a rn=0 rt2=b
        stp_x rt=a rn=1 rt2=b
        ret
        """,
    ),
    compile_signature(
        "sensor_geometry_getter",
        """
        mov_w rd=m rm=0
        adrp rd=g
        add_x rd=g rn=g
        movz_x rd=s
        madd_x rd=m rn=m rm=s ra=g
        ldr_w rt=m rn=m imm=4
        adrp rd=t
        add_x rd=t rn=t &sensor_geometry_summary_table
        movz_x rd=z
        madd_x rd=m rn=m rm=z ra=t
        ldrh rt=v rn=m
        str_w rt=v rn=1
        """,
    ),
    compile_signature(
        "movie_sensor_pair_base_read",
        """
        ubfm_x rd=p rn=0 immr=61 imms=7
        adrp rd=t
        add_x rd=t rn=t &movie_sensor_chooser_table
        ldr_w_reg rn=t rm=p
        """,
    ),
    compile_signature(
        "movie_sensor_pair_indexed_read",
        """
        ubfm_x rd=0 rn=0 immr=63 imms=7
        add_x_uxtw rd=i rn=0 amount=0
        adrp rd=t
        add_x rd=t rn=t &movie_sensor_chooser_table
        ldr_w_reg_lsl2 rn=t rm=i
        ldrb
        cbz_w
        """,
    ),
    compile_signature(
        "movie_frame_sync_prologue",
        """
        stp_x_pre rt=29 rn=31 rt2=30 @movie_frame_sync
        add_x rd=29 rn=31 imm=0
        stp_x
        stp_x
        stp_x
        mov_w rm=0
        mov_w rm=1
        mov_x rm=2
        mov_x rm=3
        adrp rd=g
        ldr_w rt=0 rn=g &active_sensor_mode_global
        bl
        and_w rd=y rn=0
        cmp_w rn=y imm=2
        b_cond cond=eq
        cmp_w rn=y imm=3
        b_cond cond=ne
        """,
    ),
    compile_signature(
        "raw_pool_selector",
        """
        adrp rd=f
        ldr_w rt=v rn=f &pool_selector_flag_global
        adrp rd=n
        add_x rd=q rn=n
        adrp rd=a
        add_x rd=a rn=a &alt_pool_count_global
        cmp_w rn=v imm=1
        csel_x rd=a rn=a rm=q cond=eq
        str_x rt=a rn=0 imm=0
        ret
        """,
    ),
    compile_signature(
        "alt_pool_entry_copy_loop",
        """
        adrp rd=e
        add_x rd=e rn=e &alt_pool_entries_global
        add_x_lsl12 rd=z rn=e
        add_x rd=z rn=z
        movz_w
        ldr_x rt=0 rn=s imm=0
        str_x_post rt=0 rn=e
        """,
    ),
    compile_signature(
        "alt_pool_header_store",
        """
        adrp rd=c
        adrp rd=e
        add_x rd=e rn=e &alt_pool_entries_global
        str_x rt=e rn=c
        ldr_w rt=n
        cmp_w rn=n
        b_cond cond=hi
        adrp rd=d
        str_w rt=n rn=d &alt_pool_count_global
        """,
    ),
)

STRING_ANCHORS: tuple[StringAnchor, ...] = (
    StringAnchor("recmv_get_movie_mem_adr", "recmvGetMovieMemAdr"),
    StringAnchor("recmr_set_mode", "RECMR:SetMode ", whole_string=False),
    StringAnchor("rifp_strip_flag_setup", "recfSetRecif"),
    StringAnchor("h265_encoder_config", "CLIB_I_S"),
    StringAnchor("h265_encoder_config", "CLIB_I_E"),
    StringAnchor("h265_buffer_validator", "h265SetExOADDR1Reg"),
)


@dataclass(frozen=True)
class _SegmentWords:
    """Firmware segment viewed as aligned 32-bit and 64-bit little-endian words."""

    segment: FirmwareSegment
    words: np.ndarray
    qwords: np.ndarray


def _view_segments(image: FirmwareImage) -> tuple[_SegmentWords, ...]:
    """Build aligned word views, ignoring an incomplete trailing word."""
    return tuple(
        _SegmentWords(
            segment=segment,
            words=np.frombuffer(segment.data[: len(segment.data) // 4 * 4], "<u4"),
            qwords=np.frombuffer(segment.data[: len(segment.data) // 8 * 8], "<u8"),
        )
        for segment in image.segments
    )


def _matches_template(word: int, template_name: str) -> bool:
    """Return True when an instruction word has the opcode of the named template."""
    template = INSTRUCTION_TEMPLATES[template_name]
    return (word & template.mask) == template.value


def _decode_adrp_page(word: int, address: int) -> int:
    """Return the 4 KiB page produced by an ADRP instruction at address."""
    immediate = ((word >> 29) & 3) | (((word >> 5) & 0x7FFFF) << 2)
    if immediate & (1 << 20):
        immediate -= 1 << 21
    return (address & ~0xFFF) + (immediate << 12)


def _filter_candidates(words: np.ndarray, signature: CodeSignature) -> np.ndarray:
    """Return word indices satisfying every fixed bit of the signature."""
    limit = len(words) - len(signature.words) + 1
    if limit <= 0:
        return np.empty(0, dtype=np.int64)
    ranked = sorted(
        range(len(signature.words)),
        key=lambda index: signature.words[index].mask.bit_count(),
        reverse=True,
    )
    lead = signature.words[ranked[0]]
    window = words[ranked[0] : ranked[0] + limit]
    candidates = np.nonzero((window & lead.mask) == lead.value)[0]
    for index in ranked[1:]:
        pattern = signature.words[index]
        candidates = candidates[(words[candidates + index] & pattern.mask) == pattern.value]
    return candidates


def _variables_consistent(words: list[int], signature: CodeSignature) -> bool:
    """Return True when every named variable has one value across the match."""
    bound: dict[str, int] = {}
    for word, pattern in zip(words, signature.words, strict=True):
        for name, bits in pattern.variables:
            value = bits.extract(word)
            if bound.setdefault(name, value) != value:
                return False
    return True


def _decode_labels(address: int, words: list[int], signature: CodeSignature) -> dict[str, int]:
    """Decode every exported site and data address for one match."""
    labels = {name: address + index * 4 for name, index in signature.sites.items()}
    for name, label in signature.data.items():
        page = _decode_adrp_page(words[label.adrp_index], address + label.adrp_index * 4)
        labels[name] = page + label.low_field.extract(words[label.low_index])
    return labels


def _literals_match(
    image: FirmwareImage, labels: Mapping[str, int], literals: Mapping[str, str]
) -> bool:
    """Return True when each string label points at its expected NUL-terminated literal."""
    for name, literal in literals.items():
        try:
            if image.read_c_string(labels[name]) != literal:
                return False
        except ValueError:
            return False
    return True


def find_code_matches(image: FirmwareImage, signature: CodeSignature) -> list[CodeMatch]:
    """Return every location in the image that satisfies the signature."""
    matches: list[CodeMatch] = []
    for view in _view_segments(image):
        for start in _filter_candidates(view.words, signature).tolist():
            words = view.words[start : start + len(signature.words)].tolist()
            address = view.segment.base_address + start * 4
            if not _variables_consistent(words, signature):
                continue
            labels = _decode_labels(address, words, signature)
            if _literals_match(image, labels, signature.literals):
                matches.append(CodeMatch(address, labels))
    return matches


def _follows_function_end(view: _SegmentWords, index: int) -> bool:
    """Return True when the word before index ends a function or is padding."""
    if index == 0:
        return True
    previous = int(view.words[index - 1])
    is_padding = previous in (0, 0xD503201F)
    return is_padding or _matches_template(previous, "ret") or _matches_template(previous, "b")


def find_containing_function(image: FirmwareImage, address: int) -> int | None:
    """Return the start of the framed function holding address, or None when unclear."""
    frame_setup = INSTRUCTION_TEMPLATES["add_x"].value | (31 << 5) | 29
    for view in _view_segments(image):
        if not view.segment.contains(address, 4):
            continue
        last = min((address - view.segment.base_address) // 4, len(view.words) - 2)
        for index in range(last, max(-1, last - MAX_FUNCTION_SCAN_WORDS), -1):
            word = int(view.words[index])
            saves_frame = _matches_template(word, "stp_x_pre") and (word & 0x7FFF) == 0x7BFD
            if saves_frame and int(view.words[index + 1]) == frame_setup:
                if _follows_function_end(view, index):
                    return view.segment.base_address + index * 4
                return None
    return None


def _find_string_starts(image: FirmwareImage, literal: str, whole_string: bool) -> list[int]:
    """Return addresses where literal begins a string rather than ending a longer one."""
    starts: list[int] = []
    for address in image.find_ascii_addresses(literal, require_nul=whole_string):
        for segment in image.segments:
            if segment.contains(address):
                offset = address - segment.base_address
                if offset == 0 or segment.data[offset - 1] == 0:
                    starts.append(address)
    return starts


def find_string_anchor_functions(image: FirmwareImage, anchor: StringAnchor) -> list[int]:
    """Return every function that references the anchor string.

    One reference without a clear function start voids the anchor, so that a possible
    second owner is never hidden.
    """
    starts = _find_string_starts(image, anchor.literal, anchor.whole_string)
    if not starts:
        return []
    functions: set[int] = set()
    span = max(starts) - min(starts) + 1
    for reference, target in image.find_adrp_refs(min(starts), span):
        if target not in starts:
            continue
        function = find_containing_function(image, reference)
        if function is None:
            return []
        functions.add(function)
    return sorted(functions)


def _read_enum_id(image: FirmwareImage, name: str) -> int | None:
    """Return the id paired with an enumerator name in the firmware's name table."""
    ids: set[int] = set()
    for string_address in _find_string_starts(image, name, whole_string=True):
        for view in _view_segments(image):
            for index in np.nonzero(view.qwords[:-1] == string_address)[0].tolist():
                value = int(view.qwords[index + 1])
                if value < MAX_ENUM_ID:
                    ids.add(value)
    return ids.pop() if len(ids) == 1 else None


def _menu_descriptor_candidates(view: _SegmentWords) -> list[int]:
    """Return qword indices of menu descriptors whose parent is the next descriptor."""
    span = MENU_DESCRIPTOR_QWORDS * (MENU_SIBLING_COUNT + 2)
    count = len(view.qwords) - span
    if count <= 0:
        return []
    own_address = view.segment.base_address + np.arange(count, dtype=np.uint64) * np.uint64(8)
    next_address = own_address + np.uint64(MENU_DESCRIPTOR_QWORDS * 8)
    linked = view.qwords[3 : 3 + count] == next_address
    padded = view.qwords[2 : 2 + count] == 0
    return np.nonzero(linked & padded)[0].tolist()


def _count_menu_siblings(view: _SegmentWords, index: int) -> int:
    """Count following descriptors of the same widget that share one value list."""
    widget = view.qwords[index]
    shared_list = view.qwords[index + MENU_DESCRIPTOR_QWORDS + 4]
    count = 0
    position = index + MENU_DESCRIPTOR_QWORDS
    while position + MENU_DESCRIPTOR_QWORDS <= len(view.qwords):
        if view.qwords[position] != widget or view.qwords[position + 4] != shared_list:
            break
        count += 1
        position += MENU_DESCRIPTOR_QWORDS
    return count


def find_movie_pixel_menu_lists(image: FirmwareImage) -> list[CodeMatch]:
    """Find the movie-size value list owned by a menu descriptor with three sibling rows.

    The expected list content is rebuilt from enumerator names, so ids may be renumbered.
    """
    ids = [_read_enum_id(image, name) for name in MOVIE_PIXEL_MENU_NAMES]
    known_ids = [value for value in ids if value is not None]
    if len(known_ids) != len(ids):
        return []
    entries = np.zeros((len(known_ids) + 1, MENU_ENTRY_SIZE // 4), dtype="<u4")
    entries[:, 0] = [*known_ids, MENU_END_SENTINEL]
    expected = entries.tobytes()
    matches: list[CodeMatch] = []
    for view in _view_segments(image):
        for index in _menu_descriptor_candidates(view):
            list_address = int(view.qwords[index + 4])
            if not view.segment.contains(list_address, len(expected)):
                continue
            if image.read_bytes(list_address, len(expected)) != expected:
                continue
            if _count_menu_siblings(view, index) == MENU_SIBLING_COUNT:
                descriptor = view.segment.base_address + index * 8
                matches.append(CodeMatch(descriptor, {"ui_movie_pixel_menu_list": list_address}))
    return matches


def _check_dram_channels(image: FirmwareImage, addresses: Mapping[str, int]) -> bool:
    """Require four ascending, size-aligned channels of one power-of-two size."""
    values = image.read_u64(addresses["dram_channel_table"], 8)
    bases, sizes = values[0::2], values[1::2]
    size = sizes[0]
    uniform = size.bit_count() == 1 and set(sizes) == {size}
    return uniform and sorted(set(bases)) == list(bases) and not any(b % size for b in bases)


def _check_movie_buffer_lists(image: FirmwareImage, addresses: Mapping[str, int]) -> bool:
    """Require 16-byte slots whose count and mapped list pointer are both set or both zero."""
    populated = 0
    for slot in range(16):
        address = addresses["movie_buffer_list_table"] + slot * 16
        count, pointer = image.read_u64(address, 2)
        if (count == 0) != (pointer == 0) or count >= 0x1000:
            return False
        if pointer:
            image.read_bytes(pointer, 0x30)
            populated += 1
    return populated > 0


def _check_ref_offsets(image: FirmwareImage, addresses: Mapping[str, int]) -> bool:
    """Require small class, aspect and chroma keys with page-fraction offsets."""
    rows = np.array(image.read_u32(addresses["h265_ref_offset_table"], 16 * 5)).reshape(16, 5)
    keys_valid = bool((rows[:, :3] < np.array([32, 8, 4])).all())
    offsets = rows[:, 3:]
    return keys_valid and bool((offsets <= 0x10000).all()) and not bool((offsets % 256).any())


def _check_movie_dimensions(image: FirmwareImage, addresses: Mapping[str, int]) -> bool:
    """Require paired landscape widths and heights with identical empty cells."""
    widths = np.array(image.read_u32(addresses["movie_width_table"], 96))
    heights = np.array(image.read_u32(addresses["movie_height_table"], 96))
    paired = bool(((widths == 0) == (heights == 0)).all())
    landscape = bool((widths >= heights).all()) and bool((widths > heights).any())
    return paired and landscape and int(widths.max()) < 0x4000


def _check_sensor_timing(image: FirmwareImage, addresses: Mapping[str, int]) -> bool:
    """Require most rows to satisfy lines x line clocks x milli-fps = sensor clock."""
    rows = np.array(image.read_u32(addresses["sensor_timing_table"], 64 * 8), dtype=np.float64)
    rows = rows.reshape(64, 8)
    if not bool((rows[:, [0, 1, 2, 5]] > 0).all()):
        return False
    predicted = SENSOR_CLOCK_MILLIHERTZ / (rows[:, 0] * rows[:, 2])
    return int((np.abs(predicted - rows[:, 5]) <= 2).sum()) >= 32


def _check_register_blocks(image: FirmwareImage, addresses: Mapping[str, int]) -> bool:
    """Require the first index row to select a block of ascending register numbers."""
    word_offset = image.read_u32(addresses["sensor_reg_block_index"])[0]
    block = image.read_u32(addresses["sensor_reg_block_base"] + word_offset * 4, 16)
    registers = block[0::2]
    return registers[-1] < 0x10000 and sorted(set(registers)) == list(registers)


def _check_mode_map(image: FirmwareImage, addresses: Mapping[str, int]) -> bool:
    """Require each early sensor mode to select a populated timing row."""
    for row in set(image.read_u32(addresses["sensor_mode_map"], 128)[0::2]):
        if row >= 0x100 or not image.read_u32(addresses["sensor_timing_table"] + row * 32)[0]:
            return False
    return True


def _check_sensor_windows(image: FirmwareImage, addresses: Mapping[str, int]) -> bool:
    """Require capture windows and geometry rows that describe the same line counts."""
    for row in range(16):
        capture = image.read_u32(addresses["sensor_capture_window_table"] + row * 16, 4)
        geometry = image.read_u16(addresses["sensor_geometry_summary_table"] + row * 40, 2)
        if not 0 < geometry[0] <= capture[3] < 0x4000:
            return False
        if not capture[2] or abs(geometry[1] - capture[2]) > 16:
            return False
    return True


def _check_movie_sensor_pairs(image: FirmwareImage, addresses: Mapping[str, int]) -> bool:
    """Require non-zero sensor mode ids in the leading chooser pairs."""
    modes = image.read_u32(addresses["movie_sensor_chooser_table"], 128)
    return all(0 < mode < 0x1000 for mode in modes)


Validator = Callable[[FirmwareImage, Mapping[str, int]], bool]

STRUCTURE_CHECKS: tuple[tuple[tuple[str, ...], Validator], ...] = (
    (("dram_channel_table",), _check_dram_channels),
    (("movie_buffer_list_table",), _check_movie_buffer_lists),
    (("h265_ref_offset_table",), _check_ref_offsets),
    (("movie_width_table", "movie_height_table"), _check_movie_dimensions),
    (("sensor_timing_table",), _check_sensor_timing),
    (("sensor_reg_block_index", "sensor_reg_block_base"), _check_register_blocks),
    (("sensor_mode_map", "sensor_timing_table"), _check_mode_map),
    (
        ("sensor_capture_window_table", "sensor_geometry_summary_table"),
        _check_sensor_windows,
    ),
    (("movie_sensor_chooser_table",), _check_movie_sensor_pairs),
)


@dataclass(frozen=True)
class _EvidenceResult:
    """All candidate addresses that one signature produced for one symbol."""

    signature: str
    candidates: tuple[tuple[int, int], ...]


def _collect_evidence(image: FirmwareImage) -> dict[str, list[_EvidenceResult]]:
    """Run every signature and group (match, target) candidates by symbol."""
    evidence: dict[str, list[_EvidenceResult]] = {name: [] for name in SYMBOL_KINDS}
    for signature in CODE_SIGNATURES:
        matches = find_code_matches(image, signature)
        for symbol in (set(signature.sites) | set(signature.data)) & set(SYMBOL_KINDS):
            candidates = tuple((match.address, match.labels[symbol]) for match in matches)
            evidence[symbol].append(_EvidenceResult(signature.name, candidates))
    for anchor in STRING_ANCHORS:
        functions = find_string_anchor_functions(image, anchor)
        candidates = tuple((function, function) for function in functions)
        evidence[anchor.symbol].append(_EvidenceResult(anchor.name, candidates))
    menu_symbol = "ui_movie_pixel_menu_list"
    menus = find_movie_pixel_menu_lists(image)
    candidates = tuple((menu.address, menu.labels[menu_symbol]) for menu in menus)
    evidence[menu_symbol].append(_EvidenceResult("menu_descriptor", candidates))
    return evidence


def _judge_symbol(
    name: str, results: list[_EvidenceResult]
) -> ResolvedSymbol | ResolutionFailure:
    """Accept a symbol only when each signature matched once and all targets agree."""
    for result in results:
        count = len(result.candidates)
        if count != 1:
            shown = ", ".join(f"{target:#x}" for _, target in result.candidates[:8])
            reason = "missing" if count == 0 else "ambiguous"
            detail = f"{result.signature} matched {count} times [{shown}]"
            return ResolutionFailure(name, reason, detail)
    targets = {result.candidates[0][1] for result in results}
    if len(targets) != 1:
        shown = ", ".join(f"{r.signature}={r.candidates[0][1]:#x}" for r in results)
        return ResolutionFailure(name, "conflict", f"evidence disagrees: {shown}")
    return ResolvedSymbol(
        name=name,
        kind=SYMBOL_KINDS[name],
        address=targets.pop(),
        match_count=1,
        evidence=tuple(Evidence(r.signature, r.candidates[0][0]) for r in results),
    )


def _check_code_placement(
    image: FirmwareImage, addresses: Mapping[str, int]
) -> list[ResolutionFailure]:
    """Verify function boundaries and that each site lies inside its owning function."""
    failures: list[ResolutionFailure] = []
    for name, address in addresses.items():
        if SYMBOL_KINDS[name] is SymbolKind.FUNCTION:
            view = next(v for v in _view_segments(image) if v.segment.contains(address))
            index = (address - view.segment.base_address) // 4
            if not _follows_function_end(view, index):
                detail = f"{address:#x} does not follow a function end"
                failures.append(ResolutionFailure(name, "structure", detail))
        owner = SITE_OWNERS.get(name)
        if owner is not None and find_containing_function(image, address) != addresses.get(owner):
            detail = f"{address:#x} is not inside {owner}"
            failures.append(ResolutionFailure(name, "structure", detail))
    return failures


def _check_table_structure(
    image: FirmwareImage, addresses: Mapping[str, int]
) -> list[ResolutionFailure]:
    """Run each table check, failing all of its symbols on bad or unreadable data."""
    failures: list[ResolutionFailure] = []
    for names, validator in STRUCTURE_CHECKS:
        absent = [name for name in names if name not in addresses]
        if absent:
            detail = f"{validator.__name__} needs {', '.join(absent)}"
            present = [name for name in names if name in addresses]
            failures.extend(ResolutionFailure(n, "unverified", detail) for n in present)
            continue
        try:
            detail = "" if validator(image, addresses) else f"{validator.__name__} rejected data"
        except ValueError as error:
            detail = f"{validator.__name__}: {error}"
        if detail:
            failures.extend(ResolutionFailure(name, "structure", detail) for name in names)
    return failures


def resolve_symbols(image: FirmwareImage) -> ResolutionReport:
    """Resolve every symbol and report failures without raising."""
    resolved: dict[str, ResolvedSymbol] = {}
    failures: list[ResolutionFailure] = []
    for name, results in _collect_evidence(image).items():
        outcome = _judge_symbol(name, results)
        if isinstance(outcome, ResolvedSymbol):
            resolved[name] = outcome
        else:
            failures.append(outcome)
    addresses = {name: symbol.address for name, symbol in resolved.items()}
    failures.extend(_check_code_placement(image, addresses))
    failures.extend(_check_table_structure(image, addresses))
    rejected = {failure.name for failure in failures}
    return ResolutionReport(
        segment_sha256={segment.name: segment.sha256_hex for segment in image.segments},
        symbols=tuple(symbol for name, symbol in resolved.items() if name not in rejected),
        failures=tuple(failures),
    )


def resolve_all(image: FirmwareImage) -> ResolutionReport:
    """Resolve every symbol, raising SymbolResolutionError on any missing or unclear match."""
    report = resolve_symbols(image)
    report.require_complete()
    return report


FW432_BASELINE_ADDRESSES: dict[str, int] = {
    "dram_channel_table": 0x18F24F8,
    "movie_buffer_list_table": 0x331E5E8,
    "recmv_get_movie_mem_adr": 0x2DA7708,
    "araw_slot_size_mov_site": 0x2DA77B0,
    "araw_slot_count_mov_site": 0x2DA77F8,
    "recmv_get_yc_line_offset": 0x2DA7944,
    "recmr_set_mode": 0x2D0CE90,
    "recmr_variant_global": 0x3C77E40,
    "rifp_strip_flag_setup": 0x2D0F82C,
    "raw_crop_ref_setup": 0x2D12A3C,
    "h265_6k_tile_predicate": 0x2D12540,
    "h265_encoder_config": 0x2DB7B94,
    "h265_buffer_validator": 0x13CF638,
    "h265_ref_offset_table": 0x3787F70,
    "movie_width_table": 0x1ACEE28,
    "movie_height_table": 0x1ACF188,
    "ui_movie_pixel_menu_list": 0x185F558,
    "sensor_timing_table": 0x36D9FB8,
    "sensor_reg_block_index": 0x36DB8B8,
    "sensor_reg_block_base": 0x3792040,
    "sensor_mode_map": 0x36DCDE0,
    "sensor_capture_window_table": 0x33819A0,
    "sensor_geometry_summary_table": 0x3381C50,
    "movie_sensor_chooser_table": 0x3393200,
    "movie_frame_sync": 0x30430D0,
    "pool_selector_flag_global": 0x4BF7E28,
    "alt_pool_count_global": 0x4A27A78,
    "alt_pool_entries_global": 0x4BA70A0,
    "active_sensor_mode_global": 0x4B8AAF8,
}


def verify_against_fw432_baseline(report: ResolutionReport) -> int:
    """Return the number of verified symbols, raising unless all equal the fw 4.32 baseline."""
    actual = report.addresses()
    problems: list[str] = []
    for name in sorted(set(actual) | set(FW432_BASELINE_ADDRESSES)):
        expected_address = FW432_BASELINE_ADDRESSES.get(name)
        actual_address = actual.get(name)
        if actual_address is None or expected_address != actual_address:
            shown = "unresolved" if actual_address is None else f"{actual_address:#x}"
            wanted = "no baseline" if expected_address is None else f"{expected_address:#x}"
            problems.append(f"{name}: expected {wanted}, got {shown}")
    if problems:
        raise BaselineMismatchError("fw 4.32 baseline mismatch:\n" + "\n".join(problems))
    return len(actual)


def main(argv: list[str] | None = None) -> int:
    """Resolve an unpacked image, print or save JSON, and return a process exit code."""
    parser = argparse.ArgumentParser(description="Resolve X-T5 firmware symbols by signature.")
    parser.add_argument("--unpacked-dir", type=Path, default=DEFAULT_UNPACKED_DIR)
    parser.add_argument("--json", type=Path, help="write the report here instead of stdout")
    parser.add_argument("--verify-fw432", action="store_true", help="compare with fw 4.32")
    args = parser.parse_args(argv)
    report = resolve_symbols(FirmwareImage(args.unpacked_dir))
    if args.json is None:
        print(report.to_json())
    else:
        report.write_json(args.json)
    try:
        report.require_complete()
        if args.verify_fw432:
            verify_against_fw432_baseline(report)
    except (SymbolResolutionError, BaselineMismatchError) as error:
        parser.exit(1, f"{error}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
