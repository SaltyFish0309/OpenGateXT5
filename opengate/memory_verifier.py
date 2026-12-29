"""Deterministic four-channel DRAM invariant verifier for X-T5 Track 3A buffer plans.

Track 3A is 6240x4160 H.265 4:2:2 10-bit fed by a 7872x5262 full-area 12-bit packed RAW
frame at 11808 bytes per line. The verifier is read-only: it loads the channel windows, the
stock RECMR variant 9 lists, the RECR mode 2 pools and the frame geometry from the firmware
image, builds two complete buffer plans, and checks every plan against named invariants.

Evidence levels used in this module:

* Read from the image: channel windows, stock lists, RECR pools, management areas, protection
  list, picture size, reference offsets, line pitch, and the emulated driver instructions.
* Documented constants: fixed movie-mode areas from analysis/s2_buf.md and analysis/s3_buf.md.
* Assumed: the upper ends of the capture buffer and of the management area, the a265Ref size
  formula (a fit to three stock sizes), the a265Tile need (height-proportional guess), and the
  resident loader range, which is an external input that the firmware images cannot confirm.

A passing report proves the absence of conflicts inside this model only. Runtime allocations,
other bus masters, encoder overrun behaviour and DRAM bandwidth are outside it.
"""

from __future__ import annotations

import operator
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, replace
from enum import IntEnum, StrEnum
from itertools import combinations

from capstone import CS_ARCH_ARM64, CS_MODE_ARM, Cs, CsInsn
from capstone.arm64 import (
    ARM64_EXT_INVALID,
    ARM64_EXT_UXTW,
    ARM64_OP_IMM,
    ARM64_OP_MEM,
    ARM64_OP_REG,
    ARM64_SFT_INVALID,
    ARM64_SFT_LSL,
    Arm64Op,
)

from opengate.firmware_image import FirmwareImage

MASK32 = 0xFFFFFFFF
MASK64 = 0xFFFFFFFFFFFFFFFF
PAGE = 0x1000
GUARD_PAGE = 0x1000

CHANNEL_TABLE = 0x18F24F8
CHANNEL_COUNT = 4
RECMR_LIST_TABLE = 0x331E5E8
RECMR_LISTS_PER_VARIANT = 0x1C
RECMR_NAME_TABLE = 0x3322348
RECORD_STRIDE = 0x30
STOCK_VARIANT = 9
RECR_HEAP_TABLE = 0x3321F88
RECR_SLOT_TABLE = 0x3310230
RECR_SLOT_MODE_STRIDE = 0x5B8
RECR_SLOT_TYPES = range(0x19, 0x56)
RECR_MOVIE_MODE = 2
RECR_OTHER_MODES = (0, 1, 3)
MOVIE_VARIANTS = range(19)
MANAGEMENT_TABLE = 0x3326AB8
MANAGEMENT_END = 0x3FE00000
PROTECTION_TABLE = 0x333A8F0

WIDTH_TABLE = 0x1ACEE28
HEIGHT_TABLE = 0x1ACF188
SIZE_CLASS_6K = 10
ASPECT_3_2 = 1
FORMAT_10BIT_422 = 2

RAW_WIDTH = 7872
RAW_LINES = 5262
RAW_PITCH = 11808
RAW_ORIGIN_ALIGNMENT = 48
CODEC_ALIGNMENT = 16
ENCODER_BANK_RECORDS = 8
STOCK_TILE_PAYLOAD = 0x10000
STOCK_TILE_LINES = 3520

ARAW_SLOT = 0x3C00000
AENCYC_SLOT = 0x2289000
A265REF_SLOT = 0x3EE9000
A265TILE_SLOT = 0x20000

MMIO_CEILING = 0xF7FFFFF8
DEVICE_NGNRE_BASE = 0xF0000000

PROFILE_A_NAME = "PROFILE_A_12SLOT_COMPACT"
PROFILE_B_NAME = "PROFILE_B_10SLOT_ZERO_GAP"


class ListId(IntEnum):
    """RECMR buffer list ids that the verifier refers to by name."""

    O_FRM = 0x00
    O_HEAD = 0x01
    O_PRM = 0x02
    O_IFP_WK = 0x04
    A265E = 0x06
    A265REF = 0x07
    AJPGE = 0x0A
    A265NAL = 0x0B
    A265TILE = 0x0C
    AAACE = 0x0E
    ARAW = 0x14
    AENCYC = 0x16


class InvariantCode(StrEnum):
    """Stable identifier of each invariant a plan can violate."""

    PROFILE_SHAPE = "PROFILE_SHAPE"
    PAIRWISE_OVERLAP = "PAIRWISE_OVERLAP"
    RESERVATION_OVERLAP = "RESERVATION_OVERLAP"
    RESIDENT_LOADER_COLLISION = "RESIDENT_LOADER_COLLISION"
    CHANNEL_CONTAINMENT = "CHANNEL_CONTAINMENT"
    CHANNEL_KIND = "CHANNEL_KIND"
    STOCK_BOUNDS = "STOCK_BOUNDS"
    ALIGNMENT_4K = "ALIGNMENT_4K"
    ALIGNMENT_16B = "ALIGNMENT_16B"
    ALIGNMENT_48B = "ALIGNMENT_48B"
    CAPACITY_ARAW = "CAPACITY_ARAW"
    CAPACITY_AENCYC = "CAPACITY_AENCYC"
    CAPACITY_A265REF = "CAPACITY_A265REF"
    CAPACITY_A265TILE = "CAPACITY_A265TILE"
    LOW32_ALIAS = "LOW32_ALIAS"
    MMIO_CEILING = "MMIO_CEILING"
    DEVICE_NGNRE_TARGET = "DEVICE_NGNRE_TARGET"
    AENCYC_HIGH_WORD = "AENCYC_HIGH_WORD"
    EMULATION_RETURN_CODE = "EMULATION_RETURN_CODE"
    EMULATION_REGISTERS = "EMULATION_REGISTERS"


CODEC_LISTS = frozenset(
    {ListId.A265E, ListId.A265REF, ListId.A265NAL, ListId.A265TILE, ListId.AENCYC}
)
RECUT_LISTS = frozenset({ListId.ARAW, ListId.AENCYC, ListId.A265REF, ListId.A265TILE})
COMPACT_LISTS = frozenset({ListId.ARAW, ListId.A265REF, ListId.A265TILE})
STOCK_EXCLUSIVE_PAIR = frozenset({ListId.A265E, ListId.AJPGE})
PROTECTED_LISTS = frozenset(
    {ListId.O_FRM, ListId.O_HEAD, ListId.O_PRM, ListId.O_IFP_WK, ListId.AAACE}
)


def align_up(value: int, alignment: int) -> int:
    """Round value up to the next multiple of alignment."""
    return -(-value // alignment) * alignment


@dataclass(frozen=True)
class Span:
    """Labelled half-open physical address range [start, end)."""

    label: str
    start: int
    end: int

    @property
    def size(self) -> int:
        """Length of the range in bytes."""
        return self.end - self.start

    @property
    def low_start(self) -> int:
        """Start address after the encoder clears the upper 32 address bits."""
        return self.start & MASK32

    @property
    def low_end(self) -> int:
        """Exclusive end that follows from the truncated start address."""
        return self.low_start + self.size

    def overlaps(self, other: Span) -> bool:
        """Return True when both ranges share at least one byte."""
        return self.start < other.end and other.start < self.end

    def contains(self, other: Span) -> bool:
        """Return True when the other range lies completely inside this one."""
        return self.start <= other.start and other.end <= self.end

    def low_words_overlap(self, other: Span) -> bool:
        """Return True when both ranges share a truncated 32-bit address."""
        return self.low_start < other.low_end and other.low_start < self.low_end

    def describe(self) -> str:
        """Render the label and the exact range."""
        return f"{self.label} {self.start:#x}..{self.end:#x}"


@dataclass(frozen=True)
class Reservation(Span):
    """Movie-mode range that no recut buffer may touch.

    stock_aliases names the lists whose unmodified stock records already share this memory by
    design. Changed records never benefit from that waiver.
    """

    stock_aliases: frozenset[ListId] = frozenset()


@dataclass(frozen=True)
class MovieLease(Reservation):
    """RAM without an owner in movie mode that a movie-only feature borrows for one clip.

    Still capture and USB RAW use the same memory. The borrower must therefore check that the
    movie pool is active and hold the DRAM channel while it uses the range.
    """


@dataclass(frozen=True)
class BufferRecord:
    """One RECMR record: up to two planes and the DRAM channel number of plane A."""

    list_id: int
    list_name: str
    index: int
    kind: int
    address_a: int
    address_b: int
    size_a: int
    size_b: int

    def planes(self) -> tuple[Plane, ...]:
        """Return the non-empty planes of this record."""
        parts = (("A", self.address_a, self.size_a), ("B", self.address_b, self.size_b))
        return tuple(
            Plane(f"{self.list_name}[{self.index}].{letter}", start, start + size, letter, self)
            for letter, start, size in parts
            if size
        )


@dataclass(frozen=True)
class Plane(Span):
    """Contiguous plane of a buffer record."""

    letter: str
    record: BufferRecord


@dataclass(frozen=True)
class FrameGeometry:
    """Track 3A picture parameters read or evaluated from the firmware image."""

    width: int
    height: int
    yc_pitch: int
    reference_offset: int
    reference_row_size: int

    @property
    def aencyc_need(self) -> int:
        """Bytes per aEncYC plane: pitch times lines plus the stock guard page."""
        return align_up(self.yc_pitch * self.height, PAGE) + GUARD_PAGE

    @property
    def a265ref_need(self) -> int:
        """Bytes per reference buffer by the formula fitted to three stock sizes."""
        line_bytes = self.width * 5 // 2 + 256
        return align_up(line_bytes * align_up(self.height, 64), PAGE) + GUARD_PAGE

    @property
    def a265tile_need(self) -> int:
        """Bytes per tile buffer if the stock payload grows in proportion to the height."""
        payload = -(-STOCK_TILE_PAYLOAD * self.height // STOCK_TILE_LINES)
        return align_up(payload, PAGE) + GUARD_PAGE


@dataclass(frozen=True)
class MemoryPlan:
    """Complete movie-mode buffer plan: unchanged stock records plus recut lists."""

    name: str
    records: tuple[BufferRecord, ...]
    aencyc_slots: int
    bounded_lists: frozenset[ListId]

    def list_records(self, list_id: int) -> tuple[BufferRecord, ...]:
        """Return the records of one list in index order."""
        chosen = [record for record in self.records if record.list_id == list_id]
        return tuple(sorted(chosen, key=lambda record: record.index))

    def planes(self) -> tuple[Plane, ...]:
        """Return every non-empty plane of the plan."""
        return tuple(plane for record in self.records for plane in record.planes())

    def with_record(self, changed: BufferRecord) -> MemoryPlan:
        """Return a copy in which the record with the same list and index is replaced."""
        key = (changed.list_id, changed.index)
        if key not in {(record.list_id, record.index) for record in self.records}:
            raise ValueError(f"Plan {self.name} has no record {key}.")
        updated = tuple(
            changed if (record.list_id, record.index) == key else record
            for record in self.records
        )
        return replace(self, records=updated)


@dataclass(frozen=True)
class Violation:
    """Single invariant failure with the offending range or value."""

    code: InvariantCode
    detail: str


@dataclass(frozen=True)
class CheckResult:
    """Outcome of one invariant family and the number of comparisons it made."""

    name: str
    comparisons: int
    violations: tuple[Violation, ...]


@dataclass(frozen=True)
class EmulationResult:
    """Return code, ordered register writes and step count of the emulated driver."""

    return_code: int
    writes: tuple[tuple[int, int], ...]
    steps: int


@dataclass(frozen=True)
class VerificationReport:
    """All check results for one plan."""

    plan_name: str
    checks: tuple[CheckResult, ...]

    @property
    def violations(self) -> tuple[Violation, ...]:
        """Flat tuple of all violations in check order."""
        return tuple(violation for check in self.checks for violation in check.violations)

    @property
    def codes(self) -> frozenset[InvariantCode]:
        """Set of distinct invariant codes that failed."""
        return frozenset(violation.code for violation in self.violations)

    @property
    def passed(self) -> bool:
        """Return True when no invariant failed."""
        return not self.violations

    def format_lines(self) -> list[str]:
        """Render one line per check followed by one line per violation."""
        status = "PASS" if self.passed else "FAIL"
        lines = [f"{self.plan_name}: {status}"]
        for check in self.checks:
            lines.append(
                f"  {check.name:<22} {check.comparisons:>6} comparisons, "
                f"{len(check.violations)} violation(s)"
            )
        lines.extend(f"  [{item.code}] {item.detail}" for item in self.violations)
        return lines


class EmulationError(RuntimeError):
    """Raised when emulated code leaves the supported instruction or memory model."""


class MiniAArch64:
    """Strict interpreter for the integer instructions used by the encoder address setup.

    Unknown instructions, conditions, operand forms and unwritten memory raise EmulationError
    instead of being guessed, so a completed run used only modelled behaviour.
    """

    STACK_TOP = 1 << 40
    RETURN_ADDRESS = 0xDEAD0000
    MAX_STEPS = 20000

    def __init__(
        self,
        image: FirmwareImage,
        stubs: dict[int, Callable[[MiniAArch64], None]],
    ) -> None:
        """Bind the firmware image and the external calls that are replaced by Python."""
        self.image = image
        self.stubs = stubs
        self.registers = [0] * 32
        self.memory: dict[int, int] = {}
        self.zero_flag = False
        self.carry_flag = False
        self.next_pc = 0
        self.steps = 0
        self._decoder = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
        self._decoder.detail = True
        self._decoded: dict[int, CsInsn] = {}
        self._handlers: dict[str, Callable[[CsInsn], None]] = {
            "mov": self._move,
            "movk": self._move_keep,
            "adrp": self._move,
            "add": self._arithmetic,
            "sub": self._arithmetic,
            "and": self._arithmetic,
            "cmp": self._compare,
            "tst": self._compare,
            "bfi": self._bit_field,
            "bfxil": self._bit_field,
            "b": self._branch,
            "bl": self._branch,
            "ret": self._branch,
            "cbz": self._compare_branch,
            "cbnz": self._compare_branch,
        }
        for mnemonic in ("ldr", "ldrb", "ldrh", "ldp", "str", "strb", "strh", "stp"):
            self._handlers[mnemonic] = self._transfer
        for mnemonic in ("b.eq", "b.ne", "b.hi", "b.ls"):
            self._handlers[mnemonic] = self._conditional_branch

    def store(self, address: int, value: int, size: int) -> None:
        """Write a little-endian integer to the sparse overlay memory."""
        for offset, byte in enumerate((value & ((1 << 8 * size) - 1)).to_bytes(size, "little")):
            self.memory[address + offset] = byte

    def load(self, address: int, size: int) -> int:
        """Read overlay memory first and the firmware image second."""
        data = bytearray()
        for position in range(address, address + size):
            if position in self.memory:
                data.append(self.memory[position])
                continue
            try:
                data += self.image.read_bytes(position, 1)
            except ValueError as error:
                raise EmulationError(f"Load of unwritten address {position:#x}.") from error
        return int.from_bytes(data, "little")

    def run(self, entry: int, registers: dict[int, int], stop: int | None = None) -> int:
        """Execute from entry until stop or the function return and give back X0."""
        self.registers = [0] * 32
        self.registers[30] = self.RETURN_ADDRESS
        self.registers[31] = self.STACK_TOP
        for number, value in registers.items():
            self.registers[number] = value & MASK64
        end = self.RETURN_ADDRESS if stop is None else stop
        program_counter = entry
        for _ in range(self.MAX_STEPS):
            if program_counter == end:
                return self.registers[0]
            stub = self.stubs.get(program_counter)
            if stub is not None:
                stub(self)
                program_counter = self.registers[30]
                continue
            instruction = self._decode(program_counter)
            handler = self._handlers.get(instruction.mnemonic)
            if handler is None:
                raise self._unsupported(instruction)
            self.next_pc = program_counter + 4
            handler(instruction)
            self.steps += 1
            program_counter = self.next_pc
        raise EmulationError(f"No return from {entry:#x} within {self.MAX_STEPS} steps.")

    def _decode(self, address: int) -> CsInsn:
        """Decode and cache one instruction of the firmware image."""
        if address not in self._decoded:
            try:
                word = self.image.read_bytes(address, 4)
            except ValueError as error:
                raise EmulationError(f"Execution left the image at {address:#x}.") from error
            decoded = next(self._decoder.disasm(word, address), None)
            if decoded is None:
                raise EmulationError(f"Undecodable word at {address:#x}.")
            self._decoded[address] = decoded
        return self._decoded[address]

    @staticmethod
    def _unsupported(instruction: CsInsn) -> EmulationError:
        """Build the error for an instruction form outside the model."""
        text = f"{instruction.mnemonic} {instruction.op_str}"
        return EmulationError(f"Unsupported instruction at {instruction.address:#x}: {text}")

    @staticmethod
    def _register(instruction: CsInsn, register: int) -> tuple[int | None, int]:
        """Return the register number, or None for zero registers, and its width in bytes."""
        name = instruction.reg_name(register)
        width = 4 if name.startswith("w") else 8
        if name in {"wzr", "xzr"}:
            return None, width
        special = {"sp": 31, "wsp": 31, "fp": 29, "lr": 30}
        if name in special:
            return special[name], width
        if name[0] not in "wx":
            raise MiniAArch64._unsupported(instruction)
        return int(name[1:]), width

    def _value(self, instruction: CsInsn, operand: Arm64Op) -> int:
        """Evaluate an immediate or register operand with optional UXTW and LSL."""
        if operand.type == ARM64_OP_IMM:
            value = operand.imm
        elif operand.type == ARM64_OP_REG:
            number, width = self._register(instruction, operand.reg)
            value = 0 if number is None else self.registers[number] & ((1 << 8 * width) - 1)
        else:
            raise self._unsupported(instruction)
        if operand.ext == ARM64_EXT_UXTW:
            value &= MASK32
        elif operand.ext != ARM64_EXT_INVALID:
            raise self._unsupported(instruction)
        if operand.shift.type == ARM64_SFT_LSL:
            value <<= operand.shift.value
        elif operand.shift.type != ARM64_SFT_INVALID:
            raise self._unsupported(instruction)
        return value

    def _assign(self, instruction: CsInsn, operand: Arm64Op, value: int) -> None:
        """Write a register operand; 32-bit writes clear the upper half."""
        number, width = self._register(instruction, operand.reg)
        if number is not None:
            self.registers[number] = value & ((1 << 8 * width) - 1)

    def _move(self, instruction: CsInsn) -> None:
        """Execute MOV and ADRP, whose page address capstone has already resolved."""
        target, source = instruction.operands
        self._assign(instruction, target, self._value(instruction, source))

    def _move_keep(self, instruction: CsInsn) -> None:
        """Execute MOVK."""
        target, source = instruction.operands
        field = 0xFFFF << source.shift.value
        kept = self._value(instruction, target) & ~field
        self._assign(instruction, target, kept | self._value(instruction, source))

    def _arithmetic(self, instruction: CsInsn) -> None:
        """Execute ADD, SUB and AND without flag updates."""
        function = {"add": operator.add, "sub": operator.sub, "and": operator.and_}
        target, left, right = instruction.operands
        result = function[instruction.mnemonic](
            self._value(instruction, left), self._value(instruction, right)
        )
        self._assign(instruction, target, result)

    def _compare(self, instruction: CsInsn) -> None:
        """Execute CMP and TST, tracking only the flags used by EQ, NE, HI and LS."""
        left_operand, right_operand = instruction.operands
        width = self._register(instruction, left_operand.reg)[1]
        mask = (1 << 8 * width) - 1
        left = self._value(instruction, left_operand) & mask
        right = self._value(instruction, right_operand) & mask
        if instruction.mnemonic == "cmp":
            self.zero_flag = left == right
            self.carry_flag = left >= right
        else:
            self.zero_flag = (left & right) == 0
            self.carry_flag = False

    def _bit_field(self, instruction: CsInsn) -> None:
        """Execute BFI and BFXIL."""
        target, source, lsb, width = instruction.operands
        mask = (1 << width.imm) - 1
        old = self._value(instruction, target)
        value = self._value(instruction, source)
        if instruction.mnemonic == "bfi":
            result = (old & ~(mask << lsb.imm)) | ((value & mask) << lsb.imm)
        else:
            result = (old & ~mask) | ((value >> lsb.imm) & mask)
        self._assign(instruction, target, result)

    def _branch(self, instruction: CsInsn) -> None:
        """Execute B, BL and RET through the link register."""
        if instruction.mnemonic == "ret":
            self.next_pc = self.registers[30]
            return
        if instruction.mnemonic == "bl":
            self.registers[30] = instruction.address + 4
        self.next_pc = instruction.operands[0].imm

    def _compare_branch(self, instruction: CsInsn) -> None:
        """Execute CBZ and CBNZ."""
        is_zero = self._value(instruction, instruction.operands[0]) == 0
        if is_zero == (instruction.mnemonic == "cbz"):
            self.next_pc = instruction.operands[1].imm

    def _conditional_branch(self, instruction: CsInsn) -> None:
        """Execute B.EQ, B.NE, B.HI and B.LS."""
        higher = self.carry_flag and not self.zero_flag
        taken = {
            "b.eq": self.zero_flag,
            "b.ne": not self.zero_flag,
            "b.hi": higher,
            "b.ls": not higher,
        }
        if taken[instruction.mnemonic]:
            self.next_pc = instruction.operands[0].imm

    def _transfer(self, instruction: CsInsn) -> None:
        """Execute single and paired loads and stores with immediate addressing."""
        registers = [item for item in instruction.operands if item.type == ARM64_OP_REG]
        memory = [item.mem for item in instruction.operands if item.type == ARM64_OP_MEM]
        if len(memory) != 1 or memory[0].index:
            raise self._unsupported(instruction)
        base = self._register(instruction, memory[0].base)[0]
        if base is None:
            raise self._unsupported(instruction)
        last = instruction.operands[-1]
        post_offset = last.imm if last.type == ARM64_OP_IMM else 0
        address = self.registers[base] + memory[0].disp
        narrow = {"b": 1, "h": 2}.get(instruction.mnemonic[-1])
        updated = address + post_offset
        for operand in registers:
            size = narrow or self._register(instruction, operand.reg)[1]
            if instruction.mnemonic.startswith("st"):
                self.store(address & MASK64, self._value(instruction, operand), size)
            else:
                self._assign(instruction, operand, self.load(address & MASK64, size))
            address += size
        if post_offset or instruction.op_str.endswith("!"):
            self.registers[base] = updated & MASK64


class EncoderDriver:
    """Runs the firmware's own H.265 address setup on the buffers of a plan.

    Real code: plane fill and reference offsets 0x2DB7C4C, tile fill 0x2DB801C, upper-word
    clear 0x2DB8130, address check 0x13CF638 with W0 = 1, and tile register writes 0x13D0A0C.
    Replaced by Python: the 32-bit register write 0x5DD28, which is recorded, the aEncYC
    record getter 0x2D0D3A4, and the two message calls 0x14C630C and 0x14D87A0 that the driver
    makes only before it returns an error. No hardware is involved.
    """

    ADDRESS_CHECK = 0x13CF638
    PITCH_GETTER = 0x2DA7944
    OFFSET_GETTER = 0x2DBD128
    ROW_SIZE_GETTER = 0x2DBD198
    PLANE_FILL = (0x2DB7C4C, 0x2DB7D50)
    TILE_FILL = (0x2DB801C, 0x2DB8030)
    UPPER_WORD_CLEAR = (0x2DB8130, 0x2DB8160)
    TILE_WRITES = (0x13D0A0C, 0x13D0A34)
    REGISTER_WRITE = 0x5DD28
    RECORD_GETTER = 0x2D0D3A4
    MESSAGE_CALLS = (0x14C630C, 0x14D87A0)
    PARAMETER_STRUCT = 0x394FE60
    THIRD_STREAM_OFFSET = 0xB8
    CONTEXT = 1 << 36
    HANDLES = (1 << 36) + 0x100000
    RECORDS = (1 << 36) + 0x200000

    EXIADDR0 = 0xFF90E710
    EXOADDR0 = 0xFF90E714
    EXIADDR1 = 0xFF90E718
    EXOADDR1 = 0xFF90E71C
    BADR_P00 = 0xFFD15E00
    BADR_P01 = 0xFFD15E04
    BADR_STR0 = 0xFFD15E40
    BADR_STR1 = 0xFFD15E44
    STR_BUF_SIZE = 0xFFD15E60
    STR_BUF_MODE = 0xFFD15E68
    BADR_NALU = 0xFFD15E90
    NALU_BUF_SIZE = 0xFFD15EB0
    BADR_TILE_INFO0 = 0xFFD15ED4
    BADR_TILE_INFO1 = 0xFFD15ED8
    IMG_BANK_NUM = 0xFFD15EE0
    IMG_WIDX = 0xFFD15EE4
    IMG_WADR = 0xFFD15EE8
    IMG_BANK_RST = 0xFFD15EF4
    IMG_LINE_OFS = 0xFFD15F10
    REFBL_OFS = 0xFFD15F14

    def __init__(self, image: FirmwareImage) -> None:
        """Keep the image whose instructions are executed."""
        self.image = image

    def evaluate(self, function: int, arguments: tuple[int, ...]) -> int:
        """Run a leaf getter from the image and return its 32-bit result."""
        machine = MiniAArch64(self.image, {})
        return machine.run(function, dict(enumerate(arguments))) & MASK32

    def run(self, plan: MemoryPlan, clear_upper_words: bool = True) -> EmulationResult:
        """Execute fill, clear, address check and tile writes for one plan."""
        writes: list[tuple[int, int]] = []

        def log_write(machine: MiniAArch64) -> None:
            """Record one 32-bit register write."""
            writes.append((machine.registers[0] & MASK32, machine.registers[1] & MASK32))

        def give_records(machine: MiniAArch64) -> None:
            """Return the address of the serialized aEncYC records."""
            machine.registers[0] = self.RECORDS

        def skip_message(machine: MiniAArch64) -> None:
            """Return zero in place of a driver error message."""
            machine.registers[0] = 0

        stubs = dict.fromkeys(self.MESSAGE_CALLS, skip_message)
        stubs[self.REGISTER_WRITE] = log_write
        stubs[self.RECORD_GETTER] = give_records
        machine = MiniAArch64(self.image, stubs)
        self._prepare_context(machine, plan)
        struct_address = self.PARAMETER_STRUCT
        machine.run(self.PLANE_FILL[0], {19: self.CONTEXT}, self.PLANE_FILL[1])
        tile_registers = {19: self.CONTEXT, 23: struct_address}
        machine.run(self.TILE_FILL[0], tile_registers, self.TILE_FILL[1])
        if clear_upper_words:
            machine.run(self.UPPER_WORD_CLEAR[0], {}, self.UPPER_WORD_CLEAR[1])
        raw_code = machine.run(self.ADDRESS_CHECK, {0: 1, 1: struct_address}) & MASK32
        return_code = raw_code - (1 << 32) if raw_code >> 31 else raw_code
        if return_code == 0:
            machine.run(self.TILE_WRITES[0], {19: struct_address}, self.TILE_WRITES[1])
        return EmulationResult(return_code, tuple(writes), machine.steps)

    def _prepare_context(self, machine: MiniAArch64, plan: MemoryPlan) -> None:
        """Store the opened buffer handles as the recorder context would hold them.

        The third stream pointer is not filled by the encoder path. With W0 = 1 the driver only
        copies it to its shadow state at 0x13CF9F8, so its value cannot affect the result.
        """
        references = plan.list_records(ListId.A265REF)
        streams = plan.list_records(ListId.A265E)
        tiles = plan.list_records(ListId.A265TILE)
        header = plan.list_records(ListId.A265NAL)[0]
        handles = self.HANDLES
        machine.store(self.PARAMETER_STRUCT + self.THIRD_STREAM_OFFSET, 0, 8)
        machine.store(self.CONTEXT + 0x7CD0, handles, 8)
        machine.store(self.CONTEXT + 0x8388, SIZE_CLASS_6K, 4)
        machine.store(self.CONTEXT + 0x838C, ASPECT_3_2, 4)
        machine.store(self.CONTEXT + 0x839C, FORMAT_10BIT_422, 4)
        for offset, record in (
            (0x50, streams[0]),
            (0x90, streams[1]),
            (0x120, references[0]),
            (0x160, references[1]),
            (0x1A0, header),
            (0x428, tiles[0]),
            (0x468, tiles[1]),
        ):
            machine.store(handles + offset, record.address_a, 8)
        machine.store(handles + 0x60, streams[0].size_a, 4)
        machine.store(handles + 0x1F8, self.evaluate(self.PITCH_GETTER, (SIZE_CLASS_6K,)), 4)
        for record in plan.list_records(ListId.AENCYC):
            base = self.RECORDS + RECORD_STRIDE * record.index
            machine.store(base + 8, record.address_a, 8)
            machine.store(base + 16, record.address_b, 8)

    def expected_writes(
        self, plan: MemoryPlan, geometry: FrameGeometry
    ) -> tuple[tuple[int, int], ...]:
        """Derive the complete ordered register log from the plan without emulation."""
        images = plan.list_records(ListId.AENCYC)[:ENCODER_BANK_RECORDS]
        references = plan.list_records(ListId.A265REF)
        streams = plan.list_records(ListId.A265E)
        header = plan.list_records(ListId.A265NAL)[0]
        tiles = plan.list_records(ListId.A265TILE)
        writes = [
            (self.EXIADDR0, 0),
            (self.EXOADDR0, 0),
            (self.EXIADDR1, images[0].address_a >> 32),
            (self.EXOADDR1, 0),
            (self.IMG_BANK_RST, 1),
            (self.IMG_BANK_NUM, 4),
        ]
        for position, record in enumerate(images):
            bank, slot = divmod(position, 4)
            for plane, address in enumerate((record.address_a, record.address_b)):
                writes.append((self.IMG_WIDX, bank << 5 | slot * 2 + plane))
                writes.append((self.IMG_WADR, address & MASK32))
        offset = geometry.reference_offset
        writes += [
            (self.IMG_LINE_OFS, geometry.yc_pitch),
            (self.BADR_P00, references[0].address_a + offset & MASK32),
            (self.BADR_P01, references[1].address_a + offset & MASK32),
            (self.REFBL_OFS, geometry.reference_row_size),
            (self.BADR_STR0, streams[0].address_a & MASK32),
            (self.BADR_STR1, streams[1].address_a & MASK32),
            (self.STR_BUF_SIZE, streams[0].size_a),
            (self.STR_BUF_MODE, 0),
            (self.BADR_NALU, header.address_a & MASK32),
            (self.NALU_BUF_SIZE, header.size_a),
            (self.BADR_TILE_INFO0, tiles[0].address_a & MASK32),
            (self.BADR_TILE_INFO1, tiles[1].address_a & MASK32),
        ]
        return tuple(writes)


RESIDENT_LOADER = Reservation("FujiMod SD boot v2 resident loader", 0x00C90000, 0x00CD0000)
GYRO_SAMPLE_LEASE = MovieLease("gyro sample log", 0xB8000000, 0xBB000000)

BITSTREAM_HEAP = Span("RECR mode 2 heap", 0x81401000, 0x8D401000)

FIXED_RESERVATIONS = (
    Reservation("boot page mapping 0x14DA0E8", 0x0, 0x4000),
    Reservation("low runtime pages called by both images", 0x4A000, 0x5E000),
    Reservation("firmware window mapped by 0x14DA100", 0x1101000, 0x6F80000),
    Reservation("image A BSS cleared by 0x14D9B7C", 0x1C35000, 0x28EB000),
    Reservation("ARM64 stream-00f20274 at recovered base", 0x4E70000, 0x5C44000),
    Reservation("graphics 0x2DF3688 low area", 0x5F00000, 0x6F80000),
    Reservation("graphics 0x2DF3688 low control", 0x6F80000, 0x7000000),
    Reservation("fixed area 0x14D796C", 0x7000000, 0x7004000),
    Reservation("fixed area 0x14D842C", 0x7004000, 0x7008000),
    Reservation("fixed area 0x149559C", 0x7008000, 0x7808000),
    Reservation("fixed area 0x2C7CD78", 0x7808000, 0x7A9F000),
    Reservation("movie work area 0x2DA79DC low 0", 0x7BED000, 0x8342000),
    Reservation("movie work area 0x2DA79DC low 1", 0x8342000, 0x8A97000),
    Reservation("movie work area 0x2DA79DC pages", 0x91EA000, 0x91EC000),
    Reservation("fixed area 0x15D455C", 0x9941000, 0xA341000),
    Reservation("fixed area 0x1478B2C", 0xA341000, 0xA7F1000),
    Reservation("fixed area 0x1339A44", 0xA7F1000, 0xA86E000),
    Reservation("fixed area 0x14BC250", 0xAA4E000, 0xAB4E000),
    Reservation("fixed area 0x1103688", 0xAB4E000, 0xAD4E000),
    Reservation("fixed area 0x2E32C98", 0xAD4E000, 0xE769000),
    Reservation("fixed area 0x2DD2080", 0xF169000, 0xF269000),
    Reservation("recorder area 0x2D61EAC", 0xF4A5000, 0x112A5000),
    Reservation("recorder area 0x2DA7AF8", 0x131B2000, 0x132B2000),
    Reservation("AI detection 0x2DA7A84 ch0", 0x3FE00000, 0x40000000),
    Reservation("graphics and Metal 0x2DF3688", 0x40000000, 0x60000000),
    Reservation("capture buffer 0x3051820", 0x60001000, 0x60200000),
    Reservation("AI detection 0x2DA7A84 ch2", 0x80001000, 0x81401000),
    Reservation("movie work area 0x2DA79DC", 0x8D501000, 0x8E3AD000),
)


class FirmwareMemoryMap:
    """Channel windows, stock lists and reservations loaded from one firmware image."""

    def __init__(self, image: FirmwareImage) -> None:
        """Read every table once and keep immutable results."""
        self.image = image
        self.channels = self._read_channels()
        self.stock_records = tuple(self._read_stock_lists(STOCK_VARIANT))
        self.stock_record_set = frozenset(self.stock_records)
        self.reservations = (
            *FIXED_RESERVATIONS,
            *self._read_segments(),
            *self._read_recr_heaps(),
            *self._read_recr_slots(),
            self._read_management_area(),
            *self._read_protection_list(),
        )

    def _read_channels(self) -> tuple[Span, ...]:
        """Read the four {base, size} channel windows."""
        words = self.image.read_u64(CHANNEL_TABLE, CHANNEL_COUNT * 2)
        return tuple(
            Span(f"channel {index}", words[2 * index], words[2 * index] + words[2 * index + 1])
            for index in range(CHANNEL_COUNT)
        )

    def _read_stock_lists(self, variant: int) -> Iterator[BufferRecord]:
        """Yield every record of every non-empty list of one RECMR variant."""
        for list_id in range(RECMR_LISTS_PER_VARIANT):
            slot = RECMR_LIST_TABLE + 16 * (RECMR_LISTS_PER_VARIANT * variant + list_id)
            count = self.image.read_u16(slot)[0]
            pointer = self.image.read_u64(slot + 8)[0]
            if not count:
                continue
            name_pointer = self.image.read_u64(RECMR_NAME_TABLE + 8 * list_id)[0]
            name = self.image.read_c_string(name_pointer)
            for index in range(count):
                yield self._read_record(pointer + RECORD_STRIDE * index, list_id, name, index)

    def _read_record(self, address: int, list_id: int, name: str, index: int) -> BufferRecord:
        """Decode one 0x30-byte buffer record."""
        kind, address_a, address_b = self.image.read_u64(address, 3)
        size_a, size_b = self.image.read_u32(address + 24, 2)
        return BufferRecord(list_id, name, index, kind, address_a, address_b, size_a, size_b)

    def _read_segments(self) -> Iterator[Reservation]:
        """Yield the mapped ARM64 firmware segments."""
        for segment in self.image.segments:
            label = f"ARM64 segment {segment.name}"
            yield Reservation(label, segment.base_address, segment.end_address)

    def _read_recr_heaps(self, mode: int = RECR_MOVIE_MODE) -> Iterator[Reservation]:
        """Yield the RECR heaps that exist in one image mode, by default in movie mode 2."""
        descriptor = self.image.read_u64(RECR_HEAP_TABLE + 0x18 * mode)[0]
        pointers = self.image.read_u64(descriptor, CHANNEL_COUNT)
        counts = self.image.read_u32(descriptor + 32, CHANNEL_COUNT)
        for channel, (pointer, count) in enumerate(zip(pointers, counts, strict=True)):
            for index in range(count):
                base, size = self.image.read_u64(pointer + 32 * index + 16, 2)
                label = f"RECR mode {mode} heap ch{channel}[{index}]"
                yield self._recr_reservation(label, base, size)

    def movie_variant_planes(self) -> Iterator[Plane]:
        """Yield every buffer plane of all stock movie variants."""
        for variant in MOVIE_VARIANTS:
            for record in self._read_stock_lists(variant):
                yield from record.planes()

    def other_mode_heaps(self) -> tuple[Reservation, ...]:
        """Return the heaps of the still and USB RAW modes, which movie mode leaves unused."""
        return tuple(heap for mode in RECR_OTHER_MODES for heap in self._read_recr_heaps(mode))

    def _read_recr_slots(self) -> Iterator[Reservation]:
        """Yield every fixed RECR pool record that exists in movie image mode 2."""
        table = RECR_SLOT_TABLE + RECR_SLOT_MODE_STRIDE * RECR_MOVIE_MODE
        for slot_type in RECR_SLOT_TYPES:
            slot = table + 0x18 * (slot_type - RECR_SLOT_TYPES.start)
            count = self.image.read_u16(slot)[0]
            pointer = self.image.read_u64(slot + 8)[0]
            if not pointer or count >= 0x8000:
                continue
            for index in range(count):
                address = pointer + RECORD_STRIDE * index
                record = self._read_record(address, -1, f"RECR type {slot_type:#x}", index)
                for plane in record.planes():
                    yield self._recr_reservation(plane.label, plane.start, plane.size)

    @staticmethod
    def _recr_reservation(label: str, base: int, size: int) -> Reservation:
        """Waive stock a265E and aJpgE only for the exact bitstream heap they are cut from."""
        exact = (base, base + size) == (BITSTREAM_HEAP.start, BITSTREAM_HEAP.end)
        aliases = STOCK_EXCLUSIVE_PAIR if exact else frozenset()
        return Reservation(label, base, base + size, aliases)

    def _read_management_area(self) -> Reservation:
        """Read the lower movie management address; the upper end is an assumption."""
        row = self.image.read_u32(MANAGEMENT_TABLE + 0x18 * RECR_MOVIE_MODE, 6)
        if row[0] != RECR_MOVIE_MODE:
            raise ValueError(f"Unexpected management table row {row}.")
        return Reservation("movie management areas", min(row[2], row[4]), MANAGEMENT_END)

    def _read_protection_list(self) -> Iterator[Reservation]:
        """Yield attribute ranges that cover their own stock lists."""
        address = self.image.read_u64(PROTECTION_TABLE + 16 * STOCK_VARIANT + 8)[0]
        while True:
            base, size = self.image.read_u64(address, 2)
            if not size:
                return
            yield Reservation(f"protection range {base:#x}", base, base + size, PROTECTED_LISTS)
            address += 16

    def stock_span(self, list_ids: Iterable[int], channel: Span) -> Span:
        """Return the gap-free stock footprint of some lists inside one channel."""
        wanted = frozenset(list_ids)
        planes = sorted(
            (
                plane
                for record in self.stock_records
                if record.list_id in wanted
                for plane in record.planes()
                if channel.contains(plane)
            ),
            key=lambda plane: plane.start,
        )
        if not planes:
            raise ValueError(f"No stock footprint in {channel.label}.")
        for lower, upper in zip(planes, planes[1:]):
            if lower.end != upper.start:
                raise ValueError(f"Stock footprint has a gap after {lower.describe()}.")
        names = "+".join(sorted({plane.record.list_name for plane in planes}))
        return Span(f"stock {names} in {channel.label}", planes[0].start, planes[-1].end)


class MemoryVerifier:
    """Builds the Track 3A plans and evaluates every invariant on them."""

    def __init__(self, image: FirmwareImage | None = None) -> None:
        """Load the memory map and the frame geometry from the firmware image."""
        self.image = image if image is not None else FirmwareImage()
        self.memory_map = FirmwareMemoryMap(self.image)
        self.driver = EncoderDriver(self.image)
        self.geometry = self._read_geometry()

    def _read_geometry(self) -> FrameGeometry:
        """Read the picture size and evaluate the firmware's pitch and offset getters."""
        cell = 4 * (ASPECT_3_2 + 8 * SIZE_CLASS_6K)
        row = (SIZE_CLASS_6K, ASPECT_3_2, FORMAT_10BIT_422)
        return FrameGeometry(
            width=self.image.read_u32(WIDTH_TABLE + cell)[0],
            height=self.image.read_u32(HEIGHT_TABLE + cell)[0],
            yc_pitch=self.driver.evaluate(EncoderDriver.PITCH_GETTER, (SIZE_CLASS_6K,)),
            reference_offset=self.driver.evaluate(EncoderDriver.OFFSET_GETTER, row),
            reference_row_size=self.driver.evaluate(EncoderDriver.ROW_SIZE_GETTER, row),
        )

    def stock_plan(self) -> MemoryPlan:
        """Return unmodified stock variant 9, which is too small for 6240x4160."""
        return MemoryPlan("STOCK_VARIANT_9", self.memory_map.stock_records, 12, RECUT_LISTS)

    def profile_a(self) -> MemoryPlan:
        """Return the 12-slot plan with compact reference and tile buffers."""
        return self._build_profile(PROFILE_A_NAME, 12, COMPACT_LISTS)

    def profile_b(self) -> MemoryPlan:
        """Return the 10-slot plan that never leaves the stock variant 9 footprint."""
        return self._build_profile(PROFILE_B_NAME, 10, RECUT_LISTS)

    def _build_profile(
        self, name: str, aencyc_slots: int, bounded_lists: frozenset[ListId]
    ) -> MemoryPlan:
        """Combine unchanged stock lists with the recut RAW, YC, reference and tile lists."""
        stock = self.stock_plan()
        raw_low, raw_high = stock.list_records(ListId.ARAW)[:2]
        first_image = stock.list_records(ListId.AENCYC)[0]
        first_reference = stock.list_records(ListId.A265REF)[0]
        first_tile = stock.list_records(ListId.A265TILE)[0]
        records = [item for item in stock.records if item.list_id not in RECUT_LISTS]
        for index in range(6):
            base = (raw_low, raw_high)[index % 2]
            address = base.address_a + ARAW_SLOT * (index // 2)
            records.append(replace(base, index=index, address_a=address, size_a=ARAW_SLOT))
        for index in range(aencyc_slots):
            step = AENCYC_SLOT * index
            records.append(
                replace(
                    first_image,
                    index=index,
                    address_a=first_image.address_a + step,
                    address_b=first_image.address_b + step,
                    size_a=AENCYC_SLOT,
                    size_b=AENCYC_SLOT,
                )
            )
        for index, base in enumerate((raw_low, raw_high)):
            address = base.address_a + 3 * ARAW_SLOT
            changes = {"index": index, "kind": base.kind, "address_a": address}
            records.append(replace(first_reference, size_a=A265REF_SLOT, **changes))
        tile_base = raw_high.address_a + 3 * ARAW_SLOT + A265REF_SLOT
        for index in range(2):
            address = tile_base + A265TILE_SLOT * index
            changes = {"index": index, "kind": raw_high.kind, "address_a": address}
            records.append(replace(first_tile, size_a=A265TILE_SLOT, **changes))
        return MemoryPlan(name, tuple(records), aencyc_slots, bounded_lists)

    def verify_movie_lease(self, lease: MovieLease) -> tuple[int, tuple[str, ...]]:
        """Return the number of movie owners compared with a lease and every rule it breaks.

        The lease must be free of every movie buffer and fixed area, lie on whole pages inside one
        DRAM channel, and lie completely inside each still or USB RAW heap that it touches.
        """
        plans = (self.stock_plan(), self.profile_a(), self.profile_b())
        owners: tuple[Span, ...] = (
            *self.memory_map.movie_variant_planes(),
            *(plane for plan in plans for plane in plan.planes()),
            *self.memory_map.reservations,
            RESIDENT_LOADER,
        )
        name = lease.describe()
        errors = [
            f"{name} overlaps {owner.describe()}" for owner in owners if owner.overlaps(lease)
        ]
        if sum(channel.contains(lease) for channel in self.memory_map.channels) != 1:
            errors.append(f"{name} is not inside a single DRAM channel")
        if lease.size <= 0 or lease.start % PAGE or lease.end % PAGE:
            errors.append(f"{name} does not cover whole 4 KiB pages")
        errors += [
            f"{name} lies only partly inside {heap.describe()}"
            for heap in self.memory_map.other_mode_heaps()
            if heap.overlaps(lease) and not heap.contains(lease)
        ]
        return len(owners), tuple(errors)

    def verify(self, plan: MemoryPlan) -> VerificationReport:
        """Run every invariant; the driver emulation needs a plan of valid shape."""
        checks = [
            self.check_shape(plan),
            self.check_pairs(plan),
            self.check_reservations(plan),
            self.check_resident_loader(plan),
            self.check_channels(plan),
            self.check_stock_bounds(plan),
            self.check_alignment(plan),
            self.check_capacity(plan),
            self.check_low_words(plan),
            self.check_mmio_guardrails(plan),
            self.check_aencyc_high_word(plan),
        ]
        if not checks[0].violations:
            checks.append(self.check_driver_emulation(plan))
        return VerificationReport(plan.name, tuple(checks))

    def _is_unmodified_stock(self, plane: Plane) -> bool:
        """Return True when the plane belongs to a record copied unchanged from stock."""
        return plane.record in self.memory_map.stock_record_set

    def check_shape(self, plan: MemoryPlan) -> CheckResult:
        """Require the exact slot counts, unique keys and two planes per aEncYC record."""
        expected = {
            ListId.ARAW: 6,
            ListId.AENCYC: plan.aencyc_slots,
            ListId.A265REF: 2,
            ListId.A265TILE: 2,
        }
        problems = [
            f"list {list_id.name} has {len(plan.list_records(list_id))} records, needs {count}"
            for list_id, count in expected.items()
            if len(plan.list_records(list_id)) != count
        ]
        if plan.aencyc_slots < ENCODER_BANK_RECORDS:
            problems.append(f"encoder reads {ENCODER_BANK_RECORDS} aEncYC records")
        keys = [(record.list_id, record.index) for record in plan.records]
        if len(set(keys)) != len(keys):
            problems.append("duplicate list and index pair")
        if any(len(record.planes()) != 2 for record in plan.list_records(ListId.AENCYC)):
            problems.append("aEncYC record without two planes")
        violations = [Violation(InvariantCode.PROFILE_SHAPE, text) for text in problems]
        return CheckResult("profile shape", len(expected) + 3, tuple(violations))

    def check_pairs(self, plan: MemoryPlan) -> CheckResult:
        """Compare every plane with every other plane of the plan."""
        violations: list[Violation] = []
        comparisons = 0
        for first, second in combinations(plan.planes(), 2):
            comparisons += 1
            if not first.overlaps(second) or self._is_stock_exclusive_pair(first, second):
                continue
            detail = f"{first.describe()} overlaps {second.describe()}"
            violations.append(Violation(InvariantCode.PAIRWISE_OVERLAP, detail))
        return CheckResult("pairwise overlap", comparisons, tuple(violations))

    def _is_stock_exclusive_pair(self, first: Plane, second: Plane) -> bool:
        """Allow only unmodified stock a265E against unmodified stock aJpgE."""
        pair = {first.record.list_id, second.record.list_id}
        both_stock = self._is_unmodified_stock(first) and self._is_unmodified_stock(second)
        return both_stock and pair == STOCK_EXCLUSIVE_PAIR

    def check_reservations(self, plan: MemoryPlan) -> CheckResult:
        """Compare every plane with every documented movie-mode reservation."""
        violations: list[Violation] = []
        comparisons = 0
        for plane in plan.planes():
            for reservation in self.memory_map.reservations:
                comparisons += 1
                if not plane.overlaps(reservation):
                    continue
                waived = plane.record.list_id in reservation.stock_aliases
                if waived and self._is_unmodified_stock(plane):
                    continue
                detail = f"{plane.describe()} overlaps {reservation.describe()}"
                violations.append(Violation(InvariantCode.RESERVATION_OVERLAP, detail))
        return CheckResult("movie reservations", comparisons, tuple(violations))

    def check_resident_loader(self, plan: MemoryPlan) -> CheckResult:
        """Keep the resident loader clear of every plane and every reservation."""
        others: tuple[Span, ...] = (*plan.planes(), *self.memory_map.reservations)
        violations = [
            Violation(
                InvariantCode.RESIDENT_LOADER_COLLISION,
                f"{other.describe()} overlaps {RESIDENT_LOADER.describe()}",
            )
            for other in others
            if other.overlaps(RESIDENT_LOADER)
        ]
        return CheckResult("resident loader", len(others), tuple(violations))

    def check_channels(self, plan: MemoryPlan) -> CheckResult:
        """Require each plane inside one channel and record.kind equal to plane A's channel."""
        violations: list[Violation] = []
        planes = plan.planes()
        for plane in planes:
            hosts = [
                index
                for index, channel in enumerate(self.memory_map.channels)
                if channel.contains(plane)
            ]
            if not hosts:
                detail = f"{plane.describe()} is not inside a single DRAM channel"
                violations.append(Violation(InvariantCode.CHANNEL_CONTAINMENT, detail))
            elif plane.letter == "A" and hosts != [plane.record.kind]:
                detail = f"{plane.describe()} has kind {plane.record.kind}, channel {hosts[0]}"
                violations.append(Violation(InvariantCode.CHANNEL_KIND, detail))
        return CheckResult("channel containment", len(planes), tuple(violations))

    def check_stock_bounds(self, plan: MemoryPlan) -> CheckResult:
        """Keep the bounded lists inside the memory that stock variant 9 already uses.

        RAW, reference and tile buffers must stay in the stock aRAW and a265Ref footprint of
        channels 2 and 3, and aEncYC in its own stock footprint. Unmodified stock records are in
        the stock footprint by definition.
        """
        channels = self.memory_map.channels
        stock_span = self.memory_map.stock_span
        tile_bounds = tuple(
            stock_span((ListId.ARAW, ListId.A265REF), channel) for channel in channels[2:]
        )
        image_bounds = tuple(stock_span((ListId.AENCYC,), channel) for channel in channels[:2])
        violations: list[Violation] = []
        bounded = [
            plane
            for plane in plan.planes()
            if plane.record.list_id in plan.bounded_lists and not self._is_unmodified_stock(plane)
        ]
        for plane in bounded:
            is_image = plane.record.list_id == ListId.AENCYC
            bounds = image_bounds if is_image else tile_bounds
            if not any(bound.contains(plane) for bound in bounds):
                detail = f"{plane.describe()} leaves the stock variant 9 footprint"
                violations.append(Violation(InvariantCode.STOCK_BOUNDS, detail))
        return CheckResult("stock bounds", len(bounded), tuple(violations))

    def check_alignment(self, plan: MemoryPlan) -> CheckResult:
        """Check 4 KiB slots, 16-byte codec targets and the 48-byte RAW origin phase."""
        violations: list[Violation] = []
        planes = plan.planes()
        for plane in planes:
            if plane.start % PAGE or plane.size % PAGE:
                detail = f"{plane.describe()} is not 4 KiB aligned"
                violations.append(Violation(InvariantCode.ALIGNMENT_4K, detail))
        targets = [(plane.label, plane.start) for plane in planes if self._is_codec(plane)]
        targets += [
            (f"{record.list_name}[{record.index}] picture origin", address)
            for record in plan.list_records(ListId.A265REF)
            for address in (record.address_a + self.geometry.reference_offset,)
        ]
        targets.append(("aEncYC line pitch", self.geometry.yc_pitch))
        violations.extend(
            Violation(InvariantCode.ALIGNMENT_16B, f"{label} {value:#x} is not 16-byte aligned")
            for label, value in targets
            if value % CODEC_ALIGNMENT
        )
        raw_violations = self._check_raw_phase(plan)
        comparisons = len(planes) + len(targets) + len(plan.list_records(ListId.ARAW)) + 1
        return CheckResult("alignment", comparisons, (*violations, *raw_violations))

    @staticmethod
    def _is_codec(plane: Plane) -> bool:
        """Return True when the H.265 encoder addresses this plane by its low word."""
        return plane.record.list_id in CODEC_LISTS

    def _check_raw_phase(self, plan: MemoryPlan) -> list[Violation]:
        """Require whole 48-byte groups per line and the stock origin shift in each channel."""
        violations: list[Violation] = []
        if RAW_PITCH % RAW_ORIGIN_ALIGNMENT or RAW_PITCH != RAW_WIDTH * 3 // 2:
            detail = f"RAW pitch {RAW_PITCH} is not a packed 48-byte aligned line"
            violations.append(Violation(InvariantCode.ALIGNMENT_48B, detail))
        stock_shift = {
            record.kind: -record.address_a % RAW_ORIGIN_ALIGNMENT
            for record in self.stock_plan().list_records(ListId.ARAW)
        }
        for record in plan.list_records(ListId.ARAW):
            shift = -record.address_a % RAW_ORIGIN_ALIGNMENT
            if shift != stock_shift.get(record.kind):
                detail = f"aRAW[{record.index}] {record.address_a:#x} has origin shift {shift}"
                violations.append(Violation(InvariantCode.ALIGNMENT_48B, detail))
        return violations

    def capacity_table(self, plan: MemoryPlan) -> tuple[tuple[InvariantCode, Plane, int], ...]:
        """Return the code, plane and exact byte need for every recut plane."""
        fixed = {
            ListId.AENCYC: (InvariantCode.CAPACITY_AENCYC, self.geometry.aencyc_need),
            ListId.A265REF: (InvariantCode.CAPACITY_A265REF, self.geometry.a265ref_need),
            ListId.A265TILE: (InvariantCode.CAPACITY_A265TILE, self.geometry.a265tile_need),
        }
        rows: list[tuple[InvariantCode, Plane, int]] = []
        for plane in plan.planes():
            if plane.record.list_id == ListId.ARAW:
                need = -plane.start % RAW_ORIGIN_ALIGNMENT + RAW_PITCH * RAW_LINES
                rows.append((InvariantCode.CAPACITY_ARAW, plane, need))
            elif plane.record.list_id in fixed:
                code, need = fixed[ListId(plane.record.list_id)]
                rows.append((code, plane, need))
        return tuple(rows)

    def check_capacity(self, plan: MemoryPlan) -> CheckResult:
        """Require slot size >= frame need for every recut plane."""
        rows = self.capacity_table(plan)
        violations = [
            Violation(code, f"{plane.describe()} holds {plane.size:#x}, needs {need:#x}")
            for code, plane, need in rows
            if plane.size < need
        ]
        return CheckResult("frame capacity", len(rows), tuple(violations))

    def check_low_words(self, plan: MemoryPlan) -> CheckResult:
        """Require that a truncated codec address can name only one buffer of the plan.

        Ranges that truly overlap are reported by check_pairs, so this code marks pure aliases.
        """
        violations: list[Violation] = []
        comparisons = 0
        for first, second in combinations(plan.planes(), 2):
            if not (self._is_codec(first) or self._is_codec(second)):
                continue
            comparisons += 1
            if first.low_words_overlap(second) and not first.overlaps(second):
                detail = f"{first.describe()} and {second.describe()} share low 32-bit addresses"
                violations.append(Violation(InvariantCode.LOW32_ALIAS, detail))
        return CheckResult("low-word uniqueness", comparisons, tuple(violations))

    def check_mmio_guardrails(self, plan: MemoryPlan) -> CheckResult:
        """Keep every truncated range below the register block and below 0xF0000000."""
        violations: list[Violation] = []
        planes = plan.planes()
        limits = (
            (InvariantCode.MMIO_CEILING, MMIO_CEILING),
            (InvariantCode.DEVICE_NGNRE_TARGET, DEVICE_NGNRE_BASE),
        )
        for plane in planes:
            for code, limit in limits:
                if plane.low_end > limit:
                    detail = f"{plane.describe()} reaches low word {plane.low_end:#x} > {limit:#x}"
                    violations.append(Violation(code, detail))
        return CheckResult("MMIO guardrails", len(planes) * len(limits), tuple(violations))

    def check_aencyc_high_word(self, plan: MemoryPlan) -> CheckResult:
        """Require one upper address word for all aEncYC planes, which the driver never checks."""
        records = plan.list_records(ListId.AENCYC)
        planes = [plane for record in records for plane in record.planes()]
        words = sorted({address >> 32 for plane in planes for address in (plane.start, plane.end)})
        violations: tuple[Violation, ...] = ()
        if len(words) > 1:
            detail = f"aEncYC planes use upper words {words}"
            violations = (Violation(InvariantCode.AENCYC_HIGH_WORD, detail),)
        return CheckResult("aEncYC upper word", len(planes), violations)

    def check_driver_emulation(self, plan: MemoryPlan) -> CheckResult:
        """Run the firmware address check and compare its complete register log."""
        result = self.driver.run(plan)
        expected = self.driver.expected_writes(plan, self.geometry)
        violations: list[Violation] = []
        if result.return_code != 0:
            detail = f"0x13CF638(1) returned {result.return_code}"
            violations.append(Violation(InvariantCode.EMULATION_RETURN_CODE, detail))
        if result.writes != expected:
            pairs = zip(result.writes, expected)
            first = next((index for index, pair in enumerate(pairs) if pair[0] != pair[1]), None)
            detail = (
                f"{len(result.writes)} register writes, {len(expected)} expected, "
                f"first difference at index {first}"
            )
            violations.append(Violation(InvariantCode.EMULATION_REGISTERS, detail))
        return CheckResult("driver emulation", len(expected) + 1, tuple(violations))


def main() -> int:
    """Verify both Track 3A profiles and return 0 only when every invariant holds."""
    verifier = MemoryVerifier()
    all_passed = True
    for plan in (verifier.profile_a(), verifier.profile_b()):
        report = verifier.verify(plan)
        all_passed = all_passed and report.passed
        print("\n".join(report.format_lines()))
        margins: dict[InvariantCode, tuple[int, int]] = {}
        for code, plane, need in verifier.capacity_table(plan):
            margin = plane.size - need
            if code not in margins or margin < margins[code][1]:
                margins[code] = (need, margin)
        for code, (need, margin) in margins.items():
            print(f"  {code:<22} need {need:#x} ({need:,}), smallest margin {margin:,} bytes")
    return 0 if all_passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
