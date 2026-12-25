"""Tests for the Track 3A DRAM invariant verifier, including adversarial plan mutations."""

from __future__ import annotations

import unittest
from dataclasses import replace

from opengate.memory_verifier import (
    AENCYC_SLOT,
    RESIDENT_LOADER,
    BufferRecord,
    EmulationError,
    EncoderDriver,
    InvariantCode,
    ListId,
    MemoryPlan,
    MemoryVerifier,
    MiniAArch64,
    Span,
)
from tests.firmware_guard import require_firmware

require_firmware()

VERIFIER = MemoryVerifier()


def record_of(plan: MemoryPlan, list_id: ListId, index: int) -> BufferRecord:
    """Return one record of a plan by list and index."""
    return plan.list_records(list_id)[index]


def merged_ranges(plan: MemoryPlan, list_id: ListId, letter: str) -> list[tuple[int, int]]:
    """Return the ranges covered by one plane letter of a list, joined where they touch."""
    merged: list[tuple[int, int]] = []
    chosen = [
        plane
        for plane in plan.planes()
        if plane.record.list_id == list_id and plane.letter == letter
    ]
    for plane in sorted(chosen, key=lambda item: item.start):
        if merged and merged[-1][1] == plane.start:
            merged[-1] = (merged[-1][0], plane.end)
        else:
            merged.append((plane.start, plane.end))
    return merged


class FirmwareTableTests(unittest.TestCase):
    """The inputs of the proof come from the firmware image and match the reports."""

    def test_channel_windows(self) -> None:
        """Table 0x18F24F8 describes four 1 GiB windows."""
        windows = [(channel.start, channel.end) for channel in VERIFIER.memory_map.channels]
        self.assertEqual(
            windows,
            [
                (0x0, 0x40000000),
                (0x40000000, 0x80000000),
                (0x80000000, 0xC0000000),
                (0x1C0000000, 0x200000000),
            ],
        )

    def test_stock_variant_9_lists(self) -> None:
        """Stock aEncYC, aRAW and a265Ref occupy the documented ranges."""
        stock = VERIFIER.stock_plan()
        self.assertEqual(
            merged_ranges(stock, ListId.AENCYC, "A"), [(0x18E02000, 0x2ECAE000)]
        )
        self.assertEqual(
            merged_ranges(stock, ListId.AENCYC, "B"), [(0x60259000, 0x76105000)]
        )
        self.assertEqual(
            merged_ranges(stock, ListId.ARAW, "A"),
            [(0x8E3AD000, 0x9BC6A000), (0x1C0081000, 0x1CD93E000)],
        )
        self.assertEqual(len(stock.planes()), 212)

    def test_frame_geometry(self) -> None:
        """Picture size, pitch and 10-bit 4:2:2 offsets are evaluated from the image."""
        geometry = VERIFIER.geometry
        self.assertEqual((geometry.width, geometry.height), (6240, 4160))
        self.assertEqual(geometry.yc_pitch, 8704)
        self.assertEqual(geometry.reference_offset, 0xB00)
        self.assertEqual(geometry.reference_row_size, 0x100)
        self.assertEqual(geometry.aencyc_need, 0x2289000)
        self.assertEqual(geometry.a265ref_need, 0x3EE9000)

    def test_required_reservations_are_modelled(self) -> None:
        """Each range named in the task is covered by one reservation."""
        required = (
            Span("management", 0x3FDF3000, 0x3FE00000),
            Span("AI detection", 0x80001000, 0x81401000),
            Span("movie work", 0x8D501000, 0x8E3AD000),
            Span("graphics", 0x40000000, 0x60000000),
            Span("capture", 0x60001000, 0x60200000),
            Span("RECR heap", 0x81401000, 0x8D401000),
            Span("RECR type 0x1C", 0xF471000, 0xF473000),
            Span("RECR type 0x2D", 0x130C8000, 0x130D1000),
            Span("image A", 0x1101000, 0x1C340E0),
            Span("image B", 0x28EB000, 0x37A6000),
        )
        for span in required:
            with self.subTest(span=span.label):
                covered = any(item.contains(span) for item in VERIFIER.memory_map.reservations)
                self.assertTrue(covered)
        self.assertEqual((RESIDENT_LOADER.start, RESIDENT_LOADER.end), (0xC90000, 0xCD0000))
        self.assertEqual(RESIDENT_LOADER.size, 256 * 1024)

    def test_every_stock_alias_waiver_is_used(self) -> None:
        """A waiver exists only for a list that stock really places in that reservation."""
        planes = VERIFIER.stock_plan().planes()
        waived = [item for item in VERIFIER.memory_map.reservations if item.stock_aliases]
        self.assertEqual(len(waived), 7)
        for reservation in waived:
            hosted = {
                plane.record.list_id for plane in planes if plane.overlaps(reservation)
            }
            with self.subTest(reservation=reservation.label):
                self.assertTrue(hosted)
                self.assertLessEqual(hosted, reservation.stock_aliases)


class ProfileTests(unittest.TestCase):
    """Both Track 3A profiles satisfy every invariant."""

    def test_profiles_pass_all_invariants(self) -> None:
        """Every check runs, the pair check is exhaustive and nothing fails."""
        for plan in (VERIFIER.profile_a(), VERIFIER.profile_b()):
            with self.subTest(profile=plan.name):
                report = VERIFIER.verify(plan)
                self.assertEqual(report.violations, ())
                self.assertTrue(report.passed)
                self.assertEqual(len(report.checks), 12)
                count = len(plan.planes())
                pairs = {check.name: check.comparisons for check in report.checks}
                self.assertEqual(pairs["pairwise overlap"], count * (count - 1) // 2)

    def test_profile_a_layout(self) -> None:
        """Profile A has 6 RAW, 12 YC, 2 reference and 2 tile slots at the compact addresses."""
        plan = VERIFIER.profile_a()
        self.assertEqual(
            merged_ranges(plan, ListId.ARAW, "A"),
            [(0x8E3AD000, 0x997AD000), (0x1C0081000, 0x1CB481000)],
        )
        self.assertEqual(
            merged_ranges(plan, ListId.A265REF, "A"),
            [(0x997AD000, 0x9D696000), (0x1CB481000, 0x1CF36A000)],
        )
        self.assertEqual(
            merged_ranges(plan, ListId.A265TILE, "A"), [(0x1CF36A000, 0x1CF3AA000)]
        )
        self.assertEqual(merged_ranges(plan, ListId.AENCYC, "A"), [(0x18E02000, 0x32C6E000)])
        self.assertEqual(merged_ranges(plan, ListId.AENCYC, "B"), [(0x60259000, 0x7A0C5000)])
        self.assertEqual(len(plan.list_records(ListId.ARAW)), 6)
        self.assertEqual(len(plan.list_records(ListId.AENCYC)), 12)

    def test_profile_b_stays_inside_stock_aencyc(self) -> None:
        """Profile B keeps 10 YC slots inside the exact stock aEncYC ranges."""
        plan = VERIFIER.profile_b()
        self.assertEqual(len(plan.list_records(ListId.AENCYC)), 10)
        self.assertEqual(merged_ranges(plan, ListId.AENCYC, "A"), [(0x18E02000, 0x2E75C000)])
        self.assertEqual(merged_ranges(plan, ListId.AENCYC, "B"), [(0x60259000, 0x75BB3000)])

    def test_stock_variant_9_is_rejected(self) -> None:
        """Control: the stock slots are too small for the 3:2 full-area frame."""
        codes = VERIFIER.verify(VERIFIER.stock_plan()).codes
        self.assertEqual(
            codes,
            {
                InvariantCode.PROFILE_SHAPE,
                InvariantCode.CAPACITY_ARAW,
                InvariantCode.CAPACITY_AENCYC,
                InvariantCode.CAPACITY_A265REF,
                InvariantCode.CAPACITY_A265TILE,
            },
        )


class AdversarialMutationTests(unittest.TestCase):
    """Single-record mutations fail with exactly the expected invariant codes."""

    def assert_codes(self, plan: MemoryPlan, expected: set[InvariantCode]) -> None:
        """Verify twice and require identical reports with exactly the expected codes."""
        first = VERIFIER.verify(plan)
        second = VERIFIER.verify(plan)
        self.assertEqual(first, second)
        self.assertFalse(first.passed)
        self.assertEqual(first.codes, expected, "\n".join(first.format_lines()))

    def test_overlap(self) -> None:
        """A tile buffer moved onto a reference buffer is a pairwise overlap."""
        plan = VERIFIER.profile_a()
        target = record_of(plan, ListId.A265REF, 1).address_a
        moved = replace(record_of(plan, ListId.A265TILE, 0), address_a=target)
        self.assert_codes(plan.with_record(moved), {InvariantCode.PAIRWISE_OVERLAP})

    def test_channel_escape(self) -> None:
        """A tile buffer that straddles the start of channel 3 is not contained."""
        plan = VERIFIER.profile_a()
        moved = replace(record_of(plan, ListId.A265TILE, 1), address_a=0x1BFFE1000)
        self.assert_codes(
            plan.with_record(moved),
            {InvariantCode.CHANNEL_CONTAINMENT, InvariantCode.STOCK_BOUNDS},
        )

    def test_undersized_a265ref(self) -> None:
        """A reference buffer one page too small fails its capacity inequality."""
        plan = VERIFIER.profile_a()
        small = replace(record_of(plan, ListId.A265REF, 0), size_a=0x3EE8000)
        self.assert_codes(plan.with_record(small), {InvariantCode.CAPACITY_A265REF})

    def test_mixed_aencyc_high_word_is_silent_in_the_driver(self) -> None:
        """The driver accepts a mixed upper word, so only the static invariant catches it."""
        plan = VERIFIER.profile_a()
        moved = replace(record_of(plan, ListId.AENCYC, 1), address_a=0x1E93D0000, kind=3)
        mutated = plan.with_record(moved)
        self.assert_codes(mutated, {InvariantCode.AENCYC_HIGH_WORD})
        self.assertEqual(VERIFIER.driver.run(mutated).return_code, 0)

    def test_mmio_ceiling_breach(self) -> None:
        """A low word above 0xF7FFFFF8 breaches both hardware address limits."""
        plan = VERIFIER.profile_a()
        moved = replace(record_of(plan, ListId.A265TILE, 1), address_a=0x1F7FE0000)
        self.assert_codes(
            plan.with_record(moved),
            {
                InvariantCode.MMIO_CEILING,
                InvariantCode.DEVICE_NGNRE_TARGET,
                InvariantCode.STOCK_BOUNDS,
            },
        )

    def test_device_ngnre_target_below_the_ceiling(self) -> None:
        """A 0xFxxxxxxx low word is rejected even when it is below the MMIO ceiling."""
        plan = VERIFIER.profile_a()
        moved = replace(record_of(plan, ListId.A265TILE, 1), address_a=0x1F0000000)
        self.assert_codes(
            plan.with_record(moved),
            {InvariantCode.DEVICE_NGNRE_TARGET, InvariantCode.STOCK_BOUNDS},
        )

    def test_resident_loader_collision(self) -> None:
        """A buffer at 0xC90000 collides with the resident loader."""
        plan = VERIFIER.profile_a()
        moved = replace(record_of(plan, ListId.A265TILE, 0), address_a=0xC90000, kind=0)
        self.assert_codes(
            plan.with_record(moved),
            {InvariantCode.RESIDENT_LOADER_COLLISION, InvariantCode.STOCK_BOUNDS},
        )

    def test_graphics_reservation_overlap(self) -> None:
        """A buffer inside the graphics region hits a movie-mode reservation."""
        plan = VERIFIER.profile_a()
        moved = replace(record_of(plan, ListId.A265TILE, 0), address_a=0x50000000, kind=1)
        self.assert_codes(
            plan.with_record(moved),
            {InvariantCode.RESERVATION_OVERLAP, InvariantCode.STOCK_BOUNDS},
        )

    def test_low_word_alias(self) -> None:
        """A buffer whose truncated address names a265Nal is an alias, not an overlap."""
        plan = VERIFIER.profile_a()
        moved = replace(record_of(plan, ListId.A265TILE, 0), address_a=0x18D401000)
        self.assert_codes(
            plan.with_record(moved),
            {
                InvariantCode.LOW32_ALIAS,
                InvariantCode.CHANNEL_CONTAINMENT,
                InvariantCode.STOCK_BOUNDS,
            },
        )

    def test_wrong_channel_kind(self) -> None:
        """The record kind has to name the channel of plane A."""
        plan = VERIFIER.profile_a()
        changed = replace(record_of(plan, ListId.A265REF, 1), kind=2)
        self.assert_codes(plan.with_record(changed), {InvariantCode.CHANNEL_KIND})

    def test_alignment_mutations(self) -> None:
        """Each alignment rule has its own code."""
        plan = VERIFIER.profile_a()
        tile = record_of(plan, ListId.A265TILE, 1)
        raw = record_of(plan, ListId.ARAW, 4)
        page_only = replace(tile, address_a=tile.address_a + 16)
        page_and_codec = replace(tile, address_a=tile.address_a + 8)
        raw_phase = replace(raw, address_a=raw.address_a + 0x1000, size_a=raw.size_a - 0x1000)
        cases = (
            (page_only, {InvariantCode.ALIGNMENT_4K}),
            (page_and_codec, {InvariantCode.ALIGNMENT_4K, InvariantCode.ALIGNMENT_16B}),
            (raw_phase, {InvariantCode.ALIGNMENT_48B}),
        )
        for changed, expected in cases:
            with self.subTest(expected=sorted(expected)):
                self.assert_codes(plan.with_record(changed), expected)

    def test_undersized_raw_image_and_tile_slots(self) -> None:
        """Stock slot sizes are too small for the RAW, YC and tile buffers."""
        plan = VERIFIER.profile_a()
        cases = (
            (ListId.ARAW, 0x2B59000, InvariantCode.CAPACITY_ARAW),
            (ListId.AENCYC, 0x1D39000, InvariantCode.CAPACITY_AENCYC),
            (ListId.A265TILE, 0x11000, InvariantCode.CAPACITY_A265TILE),
        )
        for list_id, size, code in cases:
            with self.subTest(code=code):
                small = replace(record_of(plan, list_id, 0), size_a=size)
                self.assert_codes(plan.with_record(small), {code})

    def test_profile_b_rejects_a_slot_outside_stock_bounds(self) -> None:
        """An address that Profile A may use breaks the zero-gap rule of Profile B."""
        plan = VERIFIER.profile_b()
        last = record_of(plan, ListId.AENCYC, 9)
        moved = replace(last, address_a=last.address_a + AENCYC_SLOT)
        self.assert_codes(plan.with_record(moved), {InvariantCode.STOCK_BOUNDS})

    def test_stock_waiver_does_not_cover_changed_records(self) -> None:
        """A moved a265E record loses the aJpgE and RECR heap waivers."""
        plan = VERIFIER.profile_a()
        stream = record_of(plan, ListId.A265E, 2)
        moved = replace(stream, address_a=stream.address_a + 0x1000)
        self.assert_codes(
            plan.with_record(moved),
            {InvariantCode.PAIRWISE_OVERLAP, InvariantCode.RESERVATION_OVERLAP},
        )

    def test_missing_slot_fails_the_shape(self) -> None:
        """A plan with one aEncYC slot missing is rejected before emulation."""
        plan = VERIFIER.profile_a()
        last = record_of(plan, ListId.AENCYC, 11)
        kept = tuple(record for record in plan.records if record != last)
        self.assert_codes(replace(plan, records=kept), {InvariantCode.PROFILE_SHAPE})


class DriverEmulationTests(unittest.TestCase):
    """The firmware's own address check accepts both profiles."""

    def test_register_writes(self) -> None:
        """Return code is 0 and the ExIADDR and BADR registers hold the plan's addresses."""
        for plan in (VERIFIER.profile_a(), VERIFIER.profile_b()):
            with self.subTest(profile=plan.name):
                result = VERIFIER.driver.run(plan)
                self.assertEqual(result.return_code, 0)
                self.assertEqual(len(result.writes), 50)
                registers = dict(result.writes)
                expected = {
                    EncoderDriver.EXIADDR0: 0,
                    EncoderDriver.EXOADDR0: 0,
                    EncoderDriver.EXIADDR1: 0,
                    EncoderDriver.EXOADDR1: 0,
                    EncoderDriver.BADR_P00: 0x997ADB00,
                    EncoderDriver.BADR_P01: 0xCB481B00,
                    EncoderDriver.BADR_STR0: 0x81401000,
                    EncoderDriver.BADR_STR1: 0x85401000,
                    EncoderDriver.BADR_NALU: 0x8D401000,
                    EncoderDriver.BADR_TILE_INFO0: 0xCF36A000,
                    EncoderDriver.BADR_TILE_INFO1: 0xCF38A000,
                    EncoderDriver.IMG_LINE_OFS: 8704,
                }
                self.assertEqual({key: registers[key] for key in expected}, expected)
                planes = [value for key, value in result.writes if key == EncoderDriver.IMG_WADR]
                images = plan.list_records(ListId.AENCYC)[:8]
                flat = [item for one in images for item in (one.address_a, one.address_b)]
                self.assertEqual(planes, flat)

    def test_upper_word_clear_is_required(self) -> None:
        """Control: without the clear at 0x2DB8138 the check returns -30 and writes nothing."""
        result = VERIFIER.driver.run(VERIFIER.profile_a(), clear_upper_words=False)
        self.assertEqual(result.return_code, -30)
        self.assertEqual(result.writes, ())

    def test_driver_rejects_a_bad_stream_size(self) -> None:
        """A stream size that is not a power of two makes the real code return an error."""
        plan = VERIFIER.profile_a()
        changed = replace(record_of(plan, ListId.A265E, 0), size_a=0x3000000)
        mutated = plan.with_record(changed)
        self.assertEqual(VERIFIER.driver.run(mutated).return_code, -30)
        codes = VERIFIER.verify(mutated).codes
        self.assertIn(InvariantCode.EMULATION_RETURN_CODE, codes)
        self.assertIn(InvariantCode.EMULATION_REGISTERS, codes)

    def test_interpreter_is_strict(self) -> None:
        """Unwritten memory and code outside the image raise instead of being guessed."""
        machine = MiniAArch64(VERIFIER.image, {})
        with self.assertRaises(EmulationError):
            machine.load(0x394FE60, 4)
        with self.assertRaises(EmulationError):
            machine.run(0xC90000, {})


if __name__ == "__main__":
    unittest.main()
