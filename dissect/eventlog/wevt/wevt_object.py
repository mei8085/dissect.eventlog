"""This file contains wrappers for the different provider element types.

Using information gleamed of:
    https://github.com/libyal/libfwevt/blob/main/documentation/Windows%20Event%20manifest%20binary%20format.asciidoc
"""

from __future__ import annotations

from io import BytesIO
from typing import TYPE_CHECKING, Any
from uuid import UUID

from dissect.eventlog.bxml import Bxml, BxmlType, Template, WevtNameReader, parse_bxml
from dissect.eventlog.wevt.c_wevt import c_wevt
from dissect.eventlog.wevt.mapping import (
    BitmapMap,
    InterpretedValue,
    MapData,
    MapEntry,
    MapSource,
    MapStatus,
    ValueMap,
    interpret_sequence,
)

if TYPE_CHECKING:
    from dissect.eventlog.utils import KeyValueCollection
    from dissect.eventlog.wevt.mapping import ProviderMaps


class WevtObject:
    """Base object that functions as a wrapper for the header."""

    def __init__(self, offset: int, data: bytes):
        self.offset = offset
        self.header = getattr(c_wevt, self.__class__.__name__)(data)
        self.data = data[len(self.header) :]
        self.data_start = self.offset + len(self.header)
        self.data_offset = self.header.data_offset - self.data_start

    def __getattribute__(self, name: str) -> Any:
        try:
            return super().__getattribute__(name)
        except AttributeError:
            pass
        return getattr(self.header, name)

    def __repr__(self) -> str:
        """Use __slots__ to get all the data we need from the object."""
        output_data = [item + "=" + str(getattr(self, item)) for item in self.__slots__]
        return f"{self.__class__.__name__} {' '.join(output_data)}"

    def extract_name(self, data_offset: int) -> str:
        """data_offset is a relative offset that usually points to the data_item.
        This point is used to read the name for this specific.
        """
        return c_wevt.DATA_ITEM(self.data[data_offset:]).name.rstrip("\x00")


class WevtName(WevtObject):
    def __init__(self, offset: int, data: bytes):
        super().__init__(offset, data)
        self.name = self.extract_name(self.data_offset)


class CHAN(WevtName):
    __slots__ = ("id", "message_table_id", "name", "nr", "offset")


class OPCO(WevtName):
    __slots__ = ("message_table_id", "name", "offset", "task_id", "value")


class LEVL(WevtName):
    __slots__ = ("id", "message_table_id", "name", "offset")


class KEYW(WevtName):
    __slots__ = ("bitmask", "message_table_id", "name", "offset")


class MAP(WevtName):
    """Base for ``VMAP`` and ``BMAP`` map definitions.

    A map definition is a 12-byte header (signature, size and the offset of the map name)
    followed by two 32-bit words: one unused word and the number of entries. Each entry is
    8 bytes and stores the enumeration value (``VMAP``) or bit flag (``BMAP``) first and
    the message-table identifier second. The map name itself is stored via the regular
    ``data_offset``.

    The map is parsed once, eagerly, so an interpretation that a field or event object
    holds can never change when a later manifest traversal visits the same map again.
    """

    __slots__ = ("complete", "entries", "map", "name", "nr_of_entries", "offset", "provider_id")

    #: Nested map type used by ``interpret`` on the parsed :attr:`map`.
    _map_type: type[MapData] = MapData

    #: Offset of the entry array relative to the start of ``self.data``.
    _entries_start = 8

    def __init__(self, offset: int, data: bytes, provider_id: UUID | None = None):
        super().__init__(offset, data)
        self.provider_id = provider_id

        # ``self.data`` starts after the 12-byte map header (signature, size and the
        # offset of the map name), so the entry count is its second 32-bit word.
        self.nr_of_entries = c_wevt.uint32(self.data[4:8]) if len(self.data) >= 8 else 0
        self.entries, self.complete = self._read_entries()

        self.map = self._map_type(
            entries=self.entries,
            name=self.name,
            offset=self.offset,
            provider_id=self.provider_id,
            complete=self.complete,
        )

    def _read_entries(self) -> tuple[tuple[MapEntry, ...], bool]:
        """Read the map entries, keeping every entry that is completely present.

        An incomplete map (its declared size or the available bytes do not cover all
        declared entries) still exposes the entries that are fully available; the
        ``complete`` flag records that the map itself cannot be trusted to be exhaustive.
        """
        entries: list[MapEntry] = []
        required = self._entries_start + self.nr_of_entries * 8
        # ``self.data`` may extend past this map into neighbouring objects, so the map's
        # own declared size is the hard boundary for reading entries.
        body_size = max(0, self.header.size - len(self.header))
        available = min(len(self.data), body_size)

        for index in range(self.nr_of_entries):
            start = self._entries_start + index * 8
            if start + 8 > available:
                return tuple(entries), False

            value = c_wevt.uint32(self.data[start : start + 4])
            message_table_id = c_wevt.uint32(self.data[start + 4 : start + 8])
            entries.append(
                MapEntry(
                    value=value,
                    message_table_id=None if message_table_id == 0xFFFFFFFF else message_table_id,
                )
            )

        return tuple(entries), body_size >= required

    @property
    def source(self) -> MapSource:
        """Return the immutable identity of this map."""
        return MapSource(kind=self.map.kind, offset=self.offset, name=self.name, provider_id=self.provider_id)

    def interpret(self, value: Any) -> InterpretedValue:
        """Interpret a raw field value with this map."""
        return self.map.interpret(value, reference=self.offset)

    def __repr__(self) -> str:
        return (
            f"{self.__class__.__name__} name={self.name} offset=0x{self.offset:x} "
            f"entries={len(self.entries)} complete={self.complete}"
        )


class VMAP(MAP):
    """A value map: a single-value enumeration."""

    __slots__ = ()
    _map_type = ValueMap


class BMAP(MAP):
    """A bitmap map: a bit-flag map."""

    __slots__ = ()
    _map_type = BitmapMap


class PRVA(WevtObject):
    __slots__ = ("offset", "unknown")


class TASK(WevtName):
    __slots__ = ("id", "message_table_id", "mui_id", "name", "offset")

    def __init__(self, offset: int, data: bytes):
        super().__init__(offset, data)
        self.mui_id = UUID(bytes_le=self.header.mui_id)


class EVNT(WevtObject):
    __slots__ = (
        "channel",
        "flags",
        "id",
        "keyword",
        "level",
        "level_offset",
        "message_table_id",
        "offset",
        "opcode",
        "opcode_offset",
        "task",
        "task_offset",
        "template_offset",
        "version",
    )


class TEMP(WevtObject):
    __slots__ = ("identifier", "maps", "names", "offset", "provider_id", "template")

    def __init__(
        self,
        offset: int,
        data: bytes,
        maps: ProviderMaps | None = None,
        provider_id: UUID | None = None,
    ):
        super().__init__(offset, data)
        self.template = self._extract_bxml_template()

        self.identifier = UUID(bytes_le=self.header.identifier)
        self.maps = maps
        self.provider_id = provider_id
        self.names: list[TEMP_DESCRIPTOR] = []
        offset = self.data_offset
        for _ in range(self.header.nr_of_names):
            desc = TEMP_DESCRIPTOR(self.data_start + offset, self.data[offset:])
            self.names.append(desc)
            offset += len(desc.header)

    def _create_template_descriptor(self, start_offset: int, offset: int) -> TEMP_DESCRIPTOR:
        return TEMP_DESCRIPTOR(start_offset + offset, self.data[offset:])

    def _extract_bxml_template(self) -> KeyValueCollection:
        bxml_datastream = BytesIO(self.data[: self.data_offset])
        bxml = Bxml(bxml_stream=bxml_datastream, elf_chunk_stream=None)
        bxml.set_name_reader(WevtNameReader(bxml))
        bxml.template = Template()
        return parse_bxml(bxml)

    def bind(self, maps: ProviderMaps | None, provider_id: UUID | None = None) -> TEMP:
        """Attach the maps of the owning provider to this template.

        The maps are attached by reference but the template only ever looks up map data
        through them; an already interpreted value is an immutable snapshot that cannot be
        changed by attaching maps or by a later manifest traversal.
        """
        self.maps = maps
        self.provider_id = provider_id
        return self

    def descriptor(self, name: str) -> TEMP_DESCRIPTOR | None:
        """Return the field descriptor with the given name, if the template defines it."""
        for descriptor in self.names:
            if descriptor.name == name:
                return descriptor
        return None

    def field_map(self, name: str) -> MapData | None:
        """Return the map that the named field references, looked up in this provider only."""
        descriptor = self.descriptor(name)
        if descriptor is None or self.maps is None:
            return None
        return self.maps.get(descriptor.map_reference)

    def field_map_source(self, name: str) -> MapSource | None:
        """Return the identity of the map that the named field references, if it resolves."""
        field_map = self.field_map(name)
        return field_map.source if field_map is not None else None

    def interpret(self, name: str, value: Any) -> InterpretedValue:
        """Interpret a raw value for the named field.

        The field's map is only ever resolved in the map collection of the provider that
        owns this template. A field without a map reference, a reference that cannot be
        resolved in this provider and an incomplete map all yield an explicit status while
        still returning the original raw value.
        """
        descriptor = self.descriptor(name)
        if descriptor is None:
            return InterpretedValue(
                raw=value,
                status=MapStatus.NO_MAP,
                reason="field is not defined by this template",
            )

        reference = descriptor.map_reference
        if reference is None:
            return InterpretedValue(raw=value, status=MapStatus.NO_MAP, reason="field does not reference a map")

        if self.maps is None:
            return InterpretedValue(
                raw=value,
                status=MapStatus.MISSING,
                reference=reference,
                reason="no provider maps available for this template",
            )

        return self.maps.interpret(reference, value)

    def interpret_fields(
        self, values: KeyValueCollection | dict[str, Any], array: bool | None = None
    ) -> dict[str, InterpretedValue]:
        """Interpret a mapping of raw field values.

        Every value is interpreted independently against the map of its own field
        definition. Array values are interpreted element by element with the same map
        while the raw list stays intact; pass ``array=False`` to treat a list value as a
        single raw value instead.
        """
        result: dict[str, InterpretedValue] = {}
        for name, value in values.items():
            if (array is True or (array is None and isinstance(value, list))) and isinstance(value, list):
                field_map = self.field_map(name)
                if field_map is not None:
                    result[name] = interpret_sequence(
                        value,
                        lambda item, m=field_map: m.interpret(item, reference=m.offset),
                        source=field_map.source,
                        kind=field_map.kind,
                    )
                    continue
            result[name] = self.interpret(name, value)
        return result

    def export_fields(self, values: KeyValueCollection | dict[str, Any], array: bool | None = None) -> dict[str, Any]:
        """Interpret and export a mapping of raw field values."""
        return {name: interpretation.export() for name, interpretation in self.interpret_fields(values, array).items()}


class TEMP_DESCRIPTOR(WevtName):
    __slots__ = ("inType", "map_reference", "name", "outType")

    def __init__(self, offset: int, data: bytes):
        super().__init__(offset, data)

        self.inType = str(BxmlType(self.header.input_type))
        self.outType = str(BxmlType(self.header.output_type))
        # The map reference lives in the header's unknown2 field; 0 means "no map".
        self.map_reference = self.header.unknown2 or None
