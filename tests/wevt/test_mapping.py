from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING
from uuid import UUID

import pytest

from dissect.eventlog.wevt import CRIM, wevt_object
from dissect.eventlog.wevt.c_wevt import c_wevt
from dissect.eventlog.wevt.mapping import (
    BitmapMap,
    MapEntry,
    MapSource,
    MapStatus,
    ProviderMaps,
    ValueMap,
    interpret_sequence,
)

if TYPE_CHECKING:
    from dissect.eventlog.wevt import WEVT

DATA = Path(__file__).parent.parent / "_data"

PROVIDER_A = UUID("0a002690-3839-4e3a-b3b6-96d8df868d99")
PROVIDER_B = UUID("68621c25-df8d-4a6b-aabc-19a22e296a7c")


def vmap(offset: int, provider: UUID = PROVIDER_A, name: str = "Example", complete: bool = True) -> ValueMap:
    return ValueMap(
        entries=(MapEntry(value=1, message_table_id=0x1000), MapEntry(value=2, message_table_id=0x1001)),
        name=name,
        offset=offset,
        provider_id=provider,
        complete=complete,
    )


def bmap(offset: int, provider: UUID = PROVIDER_A, name: str = "Flags") -> BitmapMap:
    return BitmapMap(
        entries=(
            MapEntry(value=0x1, message_table_id=0x2000),
            MapEntry(value=0x2, message_table_id=0x2001),
            MapEntry(value=0x4, message_table_id=0x2002),
        ),
        name=name,
        offset=offset,
        provider_id=provider,
    )


class TestValueMap:
    def test_single_value_resolved(self) -> None:
        result = vmap(0x10).interpret(2)

        assert result.raw == 2
        assert result.status is MapStatus.RESOLVED
        assert result.entries == (MapEntry(value=2, message_table_id=0x1001),)
        assert result.reference == 0x10

    def test_value_is_never_interpreted_by_another_map(self) -> None:
        first = vmap(0x10, name="Shared")
        second = ValueMap(
            entries=(MapEntry(value=7, message_table_id=0x3000),),
            name="Shared",
            offset=0x10,  # same name and offset, different provider
            provider_id=PROVIDER_B,
        )

        result = second.interpret(2)

        assert result.status is MapStatus.UNRESOLVED
        assert result.raw == 2
        assert result.entries == ()
        # The result points at the map that was actually consulted, not at ``first``.
        assert result.source.provider_id == PROVIDER_B
        assert first.interpret(2).source.provider_id == PROVIDER_A

    def test_unknown_value_keeps_raw_value(self) -> None:
        result = vmap(0x10).interpret(0xDEAD)

        assert result.raw == 0xDEAD
        assert result.status is MapStatus.UNRESOLVED
        assert result.unresolved
        assert result.reason is not None

    def test_incomplete_map_matched_value_is_incomplete(self) -> None:
        result = vmap(0x10, complete=False).interpret(1)

        assert result.raw == 1
        assert result.status is MapStatus.INCOMPLETE
        assert result.entries == (MapEntry(value=1, message_table_id=0x1000),)
        assert result.reason is not None

    def test_non_integer_value_is_unresolved(self) -> None:
        result = vmap(0x10).interpret("1")

        assert result.raw == "1"
        assert result.status is MapStatus.UNRESOLVED


class TestBitmapMap:
    def test_single_flag(self) -> None:
        result = bmap(0x20).interpret(0x2)

        assert result.status is MapStatus.RESOLVED
        assert result.entries == (MapEntry(value=0x2, message_table_id=0x2001),)
        assert result.unknown_bits == 0

    def test_combined_flags_keep_known_and_unknown_bits(self) -> None:
        result = bmap(0x20).interpret(0x1 | 0x2 | 0x40)

        assert result.raw == 0x43
        assert result.status is MapStatus.PARTIAL
        assert {entry.value for entry in result.entries} == {0x1, 0x2}
        assert result.unknown_bits == 0x40

    def test_unknown_bits_are_not_dropped(self) -> None:
        result = bmap(0x20).interpret(0x80)

        assert result.status is MapStatus.UNRESOLVED
        assert result.entries == ()
        assert result.unknown_bits == 0x80
        assert result.raw == 0x80

    def test_zero_value(self) -> None:
        result = bmap(0x20).interpret(0)

        assert result.status is MapStatus.RESOLVED
        assert result.raw == 0
        assert result.unknown_bits == 0


class TestProviderMaps:
    def test_same_named_maps_do_not_cross_providers(self) -> None:
        maps_a = ProviderMaps(PROVIDER_A)
        maps_a.add(vmap(0x10, PROVIDER_A, name="Shared"))
        maps_b = ProviderMaps(PROVIDER_B)
        maps_b.add(ValueMap((MapEntry(value=9, message_table_id=0x9000),), "Shared", 0x20, PROVIDER_B))

        # Provider B does not contain offset 0x10, so it must not borrow provider A's map.
        result = maps_b.interpret(0x10, 1)

        assert result.status is MapStatus.MISSING
        assert result.raw == 1
        assert result.reference == 0x10
        assert maps_a.interpret(0x10, 1).status is MapStatus.RESOLVED

    def test_missing_reference(self) -> None:
        maps = ProviderMaps(PROVIDER_A)

        result = maps.interpret(None, 5)

        assert result.status is MapStatus.MISSING
        assert result.raw == 5
        assert result.reference is None

    def test_source_identity_is_part_of_equality(self) -> None:
        assert vmap(0x10, PROVIDER_A).source == vmap(0x10, PROVIDER_A).source
        assert vmap(0x10, PROVIDER_A).source != vmap(0x10, PROVIDER_B).source
        assert vmap(0x10, PROVIDER_A).source != vmap(0x20, PROVIDER_A).source
        assert vmap(0x10, PROVIDER_A).source != bmap(0x10, PROVIDER_A).source


class TestInterpretedValueExport:
    def test_export_keeps_raw_value_and_source(self) -> None:
        result = vmap(0x10).interpret(1)
        exported = result.export()

        assert exported["raw"] == 1
        assert exported["status"] == "resolved"
        assert exported["source"]["provider_id"] == str(PROVIDER_A)
        assert exported["source"]["offset"] == 0x10
        assert exported["reference"] == 0x10
        assert exported["entries"] == [{"value": 1, "message_table_id": 0x1000, "name": None}]

    def test_export_unresolved_keeps_raw_value(self) -> None:
        exported = vmap(0x10).interpret(42).export()

        assert exported["raw"] == 42
        assert exported["status"] == "unresolved"
        assert exported["entries"] == []

    def test_export_bitmap_keeps_unknown_bits(self) -> None:
        exported = bmap(0x20).interpret(0x1 | 0x4 | 0x8).export()

        assert exported["raw"] == 0xD
        assert exported["status"] == "partial"
        assert exported["unknown_bits"] == 0x8

    def test_interpreted_value_is_immutable(self) -> None:
        result = vmap(0x10).interpret(1)

        with pytest.raises(AttributeError):
            result.raw = 2  # type: ignore[misc]

    def test_source_export_roundtrip(self) -> None:
        source = MapSource(kind="vmap", offset=0x10, name="Example", provider_id=PROVIDER_A)

        assert source.export() == {
            "kind": "vmap",
            "offset": 0x10,
            "name": "Example",
            "provider_id": str(PROVIDER_A),
        }


class TestInterpretSequence:
    def test_array_elements_are_interpreted_individually(self) -> None:
        map_data = vmap(0x10)

        result = interpret_sequence(
            [1, 2, 9],
            lambda value: map_data.interpret(value),
            source=map_data.source,
            kind=map_data.kind,
        )

        assert result.raw == [1, 2, 9]
        assert result.status is MapStatus.PARTIAL
        assert [part.status for part in result.parts] == [
            MapStatus.RESOLVED,
            MapStatus.RESOLVED,
            MapStatus.UNRESOLVED,
        ]

    def test_empty_array(self) -> None:
        map_data = vmap(0x10)

        result = interpret_sequence([], lambda value: map_data.interpret(value))

        assert result.status is MapStatus.RESOLVED
        assert result.raw == []


class TestManifestIntegration:
    def test_provider_maps_are_scoped(self) -> None:
        with (DATA / "mpengine_etw.wevt").open("rb") as fh:
            crim = CRIM(fh)
            first, second = crim.wevt_headers()

            assert len(first.maps) == 5
            assert len(second.maps) == 0

            map_data = first.maps.get(0x18C)
            assert map_data is not None
            assert map_data.name == "SmsScan.ScanReason"
            assert map_data.provider_id == first.provider_id

            # Even though offset 0x18C is not a map of the second provider, the first
            # provider's map must not leak into it.
            assert second.maps.interpret(0x18C, 1).status is MapStatus.MISSING

    def test_map_reference_is_read_from_field_definition(self) -> None:
        with (DATA / "mpengine_etw.wevt").open("rb") as fh:
            crim = CRIM(fh)
            provider = next(crim.wevt_headers())

            template = next(
                template for template in provider.templates.values() if str(template.identifier).startswith("ccc1aa43")
            )
            descriptor = template.descriptor("ScanReason")

            assert descriptor is not None
            assert descriptor.map_reference == 0x18C
            assert template.field_map("ScanReason").name == "SmsScan.ScanReason"
            assert template.field_map_source("ScanReason").provider_id == provider.provider_id

    def test_template_interpretation_matches_field_definition(self) -> None:
        with (DATA / "mpengine_etw.wevt").open("rb") as fh:
            crim = CRIM(fh)
            provider = next(crim.wevt_headers())
            template = next(
                template for template in provider.templates.values() if str(template.identifier).startswith("ccc1aa43")
            )

            result = template.interpret("ScanReason", 3)

            assert result.status is MapStatus.RESOLVED
            assert result.raw == 3
            assert result.source.offset == 0x18C
            assert result.source.provider_id == provider.provider_id
            assert result.entries[0].value == 3

            # A field without a map reference and an unknown field both keep the raw value.
            assert template.interpret("ProcessId", 4).status is MapStatus.NO_MAP
            assert template.interpret("ProcessId", 4).raw == 4
            assert template.interpret("NotAField", 4).status is MapStatus.NO_MAP
            assert template.interpret("NotAField", 4).raw == 4

    def test_event_definition_reaches_own_provider_map(self) -> None:
        with (DATA / "mpengine_etw.wevt").open("rb") as fh:
            crim = CRIM(fh)
            provider = next(crim.wevt_headers())

            event = next(
                event
                for wevt_type in provider
                if wevt_type.signature == "EVNT"
                for event in wevt_type
                if provider.event_definition(event) is not None
                and provider.event_definition(event).field_map("ScanReason") is not None
            )

            exported = provider.export_event(event, {"ScanReason": 1, "ScanResult": 2})

            assert exported["ScanReason"]["raw"] == 1
            assert exported["ScanReason"]["status"] == "resolved"
            assert exported["ScanReason"]["source"]["provider_id"] == str(provider.provider_id)
            assert exported["ScanReason"]["reference"] == 0x18C

    def test_unresolvable_event_definition_keeps_raw_values(self) -> None:
        with (DATA / "mpengine_etw.wevt").open("rb") as fh:
            crim = CRIM(fh)
            provider = next(crim.wevt_headers())

            event = c_wevt.EVNT(template_offset=0xDEADBEEF)
            result = provider.interpret_event(event, {"ScanReason": 1})

            assert result["ScanReason"].status is MapStatus.MISSING
            assert result["ScanReason"].raw == 1

    def test_interpretation_is_not_rewritten_by_later_traversal(self) -> None:
        with (DATA / "mpengine_etw.wevt").open("rb") as fh:
            crim = CRIM(fh)
            provider = next(crim.wevt_headers())
            template = next(
                template for template in provider.templates.values() if str(template.identifier).startswith("ccc1aa43")
            )

            before = template.interpret("ScanReason", 3)
            before_export = before.export()

            # Walk the whole manifest twice, which re-parses every map and template.
            for _ in range(2):
                for wevt_type in provider:
                    list(wevt_type)

            after = template.interpret("ScanReason", 3)

            assert after == before
            assert after.export() == before_export


class TestLegacyCompatibility:
    def test_map_objects_still_expose_name_and_header(self) -> None:
        with (DATA / "mpengine_etw.wevt").open("rb") as fh:
            crim = CRIM(fh)
            provider = next(crim.wevt_headers())

            maps_section = next(wevt_type for wevt_type in provider if wevt_type.signature == "MAPS")
            definitions = list(maps_section)

            assert definitions
            for definition in definitions:
                assert definition.name.startswith("SmsScan.")
                assert definition.header.signature in (b"VMAP", b"BMAP")
                assert definition.offset > 0

    def test_uninterpreted_template_fields_unchanged(self) -> None:
        with (DATA / "services.wevt").open("rb") as fh:
            crim = CRIM(fh)
            provider = next(crim.wevt_headers())

            template = next(iter(provider.templates.values()))

            assert isinstance(template.template, dict)
            assert all(value is None for value in template.template.values())
            assert all(descriptor.map_reference is None for descriptor in template.names)


def build_map(
    signature: bytes,
    name: str,
    entries: list[tuple[int, int]],
    declared_entries: int | None = None,
    stored_entries: int | None = None,
) -> bytes:
    """Build a real ``VMAP``/``BMAP`` definition followed by its name ``DATA_ITEM``.

    The map name offset is manifest-relative and the object is parsed as if it started at
    offset 0, so the name ``DATA_ITEM`` is stored directly after the map definition. The
    header size is derived from the entries that are actually stored, while the declared
    entry count can be set independently to model an incomplete resource.
    """
    name_data = (name + "\x00").encode("utf-16-le")
    name_data += b"\x00" * (8 - (len(name_data) % 8))
    data_item = (len(name_data) + 4).to_bytes(4, "little") + name_data

    stored = entries if stored_entries is None else entries[:stored_entries]
    declared = declared_entries if declared_entries is not None else len(entries)
    body = b"\x00\x00\x00\x00" + declared.to_bytes(4, "little")
    for value, message_table_id in stored:
        body += value.to_bytes(4, "little") + message_table_id.to_bytes(4, "little")

    header_size = 12 + len(body)
    header = signature + header_size.to_bytes(4, "little") + header_size.to_bytes(4, "little")

    return header + body + data_item


def parse_map(
    signature: bytes,
    name: str,
    entries: list[tuple[int, int]],
    provider: UUID = PROVIDER_A,
    declared_entries: int | None = None,
    stored_entries: int | None = None,
) -> wevt_object.MAP:
    raw = build_map(
        signature,
        name,
        entries,
        declared_entries=declared_entries,
        stored_entries=stored_entries,
    )
    map_type = wevt_object.VMAP if signature == b"VMAP" else wevt_object.BMAP
    return map_type(0, raw, provider_id=provider)


class TestParsedMaps:
    def test_vmap_parses_entries_and_interpretation(self) -> None:
        parsed = parse_map(b"VMAP", "Test.Enum", [(1, 0x9001), (2, 0x9002), (3, 0xFFFFFFFF)])

        assert parsed.name == "Test.Enum"
        assert parsed.nr_of_entries == 3
        assert parsed.complete
        assert [entry.value for entry in parsed.entries] == [1, 2, 3]
        assert parsed.entries[2].message_table_id is None

        resolved = parsed.interpret(2)
        assert resolved.status is MapStatus.RESOLVED
        assert resolved.source == MapSource("vmap", 0, "Test.Enum", PROVIDER_A)
        assert resolved.entries[0].message_table_id == 0x9002

        assert parsed.interpret(9).status is MapStatus.UNRESOLVED

    def test_bmap_keeps_known_and_unknown_bits(self) -> None:
        parsed = parse_map(b"BMAP", "Test.Flags", [(0x1, 0x9101), (0x2, 0x9102), (0x4, 0x9103)])

        result = parsed.interpret(0x1 | 0x4 | 0x80)

        assert result.status is MapStatus.PARTIAL
        assert {entry.value for entry in result.entries} == {0x1, 0x4}
        assert result.unknown_bits == 0x80
        assert result.raw == 0x85

    def test_truncated_map_keeps_available_entries(self) -> None:
        # Declares three entries but the resource only stores the first one.
        parsed = parse_map(b"VMAP", "Test.Truncated", [(1, 0x9201), (2, 0x9202), (3, 0x9203)], stored_entries=1)

        assert not parsed.complete
        assert [entry.value for entry in parsed.entries] == [1]

        result = parsed.interpret(1)
        assert result.status is MapStatus.INCOMPLETE
        assert result.raw == 1
        assert result.entries[0].value == 1
        assert result.reason is not None

        # An unknown value in an incomplete map also stays explicitly incomplete.
        assert parsed.interpret(0xDEAD).status is MapStatus.INCOMPLETE

    def test_declared_more_entries_than_present(self) -> None:
        parsed = parse_map(
            b"VMAP",
            "Test.Overdeclared",
            [(1, 0x9301), (2, 0x9302)],
            declared_entries=4,
        )

        assert not parsed.complete
        assert [entry.value for entry in parsed.entries] == [1, 2]
        assert parsed.interpret(2).status is MapStatus.INCOMPLETE

    def test_map_name_and_source_are_provider_scoped(self) -> None:
        first = parse_map(b"VMAP", "Shared.Name", [(1, 0x9401)], provider=PROVIDER_A)
        second = parse_map(b"VMAP", "Shared.Name", [(1, 0x9501)], provider=PROVIDER_B)

        assert first.name == second.name
        assert first.source != second.source
        assert first.interpret(1).entries[0].message_table_id == 0x9401
        assert second.interpret(1).entries[0].message_table_id == 0x9501


@pytest.fixture
def scan_provider() -> WEVT:
    # The provider lazily re-reads from its file handle, so the fixture keeps it open.
    with (DATA / "mpengine_etw.wevt").open("rb") as fh:
        yield next(CRIM(fh).wevt_headers())


class TestEventDefinitionMaps:
    def test_event_field_map_points_at_own_provider_map(self, scan_provider: WEVT) -> None:
        provider = scan_provider
        event = next(
            event
            for wevt_type in provider
            if wevt_type.signature == "EVNT"
            for event in wevt_type
            if provider.event_field_map(event, "ScanReason") is not None
        )

        field_map = provider.event_field_map(event, "ScanReason")
        source = provider.event_field_map_source(event, "ScanReason")

        assert field_map.name == "SmsScan.ScanReason"
        assert source.provider_id == provider.provider_id
        assert source == field_map.source
        # A field without a map reference resolves to no map.
        assert provider.event_field_map(event, "ProcessId") is None
        assert provider.event_field_map_source(event, "ProcessId") is None

    def test_event_scoped_interpret_uses_event_definition(self, scan_provider: WEVT) -> None:
        provider = scan_provider
        event = next(
            event
            for wevt_type in provider
            if wevt_type.signature == "EVNT"
            for event in wevt_type
            if provider.event_field_map(event, "ScanReason") is not None
        )

        result = provider.interpret(event, "ScanReason", 2)

        assert result.status is MapStatus.RESOLVED
        assert result.raw == 2
        assert result.reference == 0x18C
        assert result.source == provider.event_field_map(event, "ScanReason").source
