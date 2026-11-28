from __future__ import annotations

from typing import TYPE_CHECKING, Any, BinaryIO
from uuid import UUID

import dissect.eventlog.wevt.wevt_object as wevt_objects
from dissect.eventlog.exceptions import UnknownSignatureException
from dissect.eventlog.wevt.c_wevt import c_wevt
from dissect.eventlog.wevt.mapping import InterpretedValue, MapStatus, ProviderMaps

if TYPE_CHECKING:
    from collections.abc import Iterator

    from dissect.eventlog.wevt.mapping import MapData, MapSource


class CRIM:
    """Start header of the WEVT_TEMPLATE
    Holds the number of providers inside the template.
    """

    fh: BinaryIO
    header: c_wevt.CRIM_HEADER

    def __init__(self, fh: BinaryIO):
        self.fh = fh
        self.header = c_wevt.CRIM_HEADER(fh)
        if self.header.signature != b"CRIM":
            raise UnknownSignatureException(f"Invalid signature, expected b'CRIM' got {self.header.signature}")

    @property
    def file_size(self) -> int:
        """Return size of the whole file."""
        return self.header.size

    def wevt_headers(self) -> Iterator[WEVT]:
        """Get the WEVT object for a specific provider."""
        for event_provider in self.header.event_providers:
            yield WEVT(event_provider, self.fh)


class WEVT:
    """Parse WEVT format and reads the files data into memory.
    Additionally, it goes through all items inside the file.
    """

    def __init__(self, provider: c_wevt.Event_Descriptor, fh: BinaryIO):
        self.event_provider = provider
        self.offset: int = provider.offset

        fh.seek(self.offset)
        self.header = c_wevt.WEVT(fh)
        fh.seek(self.offset)
        if self.header.signature != b"WEVT":
            raise UnknownSignatureException(f"Invalid signature, expected b'WEVT' got {self.header.signature}")

        self.payload_size = self.header.size
        self.data = memoryview(fh.read(self.payload_size))

        self._maps: ProviderMaps | None = None
        self._templates: dict[int, wevt_objects.TEMP] | None = None

    def __repr__(self) -> str:
        return f"<WEVT provider_id={self.provider_id} payload_size={self.payload_size} header={self.header}>"

    @property
    def len_types(self) -> int:
        return self.header.nr_of_types

    @property
    def payload_types(self) -> list[c_wevt.WEVT_TYPES]:
        return self.header.types

    @property
    def maps(self) -> ProviderMaps:
        """Return the maps defined by this provider only.

        The collection is scoped to this provider: field definitions in this manifest can
        only ever resolve their map references against these maps, never against a map
        that happens to have the same name in another provider.
        """
        if self._maps is None:
            maps = ProviderMaps(self.provider_id)
            for _type in self.payload_types:
                wevt_type = self._build_type(_type)
                if not isinstance(wevt_type, MAPS_WEVT_TYPE):
                    continue
                for map_definition in wevt_type:
                    maps.add(map_definition.map)
            self._maps = maps
        return self._maps

    @property
    def templates(self) -> dict[int, wevt_objects.TEMP]:
        """Return the templates of this provider, keyed by their manifest offset."""
        if self._templates is None:
            templates: dict[int, wevt_objects.TEMP] = {}
            for _type in self.payload_types:
                wevt_type = self._build_type(_type)
                if not isinstance(wevt_type, TTBL_WEVT_TYPE):
                    continue
                for template in wevt_type:
                    templates.setdefault(template.offset, template)
            self._templates = templates
        return self._templates

    def template(self, offset: int | None) -> wevt_objects.TEMP | None:
        """Return the template referenced by an event definition, if this provider has it."""
        if not offset:
            return None
        return self.templates.get(offset)

    def event_definition(self, event: wevt_objects.EVNT) -> wevt_objects.TEMP | None:
        """Return the template that an event definition references."""
        return self.template(event.template_offset)

    def event_field_map(self, event: wevt_objects.EVNT, name: str) -> MapData | None:
        """Return the map that a field of an event definition references.

        The map is resolved only within this provider. ``None`` is returned when the
        event definition cannot be resolved, the field is not defined, the field does not
        reference a map, or the referenced map is absent from this provider.
        """
        template = self.event_definition(event)
        if template is None:
            return None
        return template.field_map(name)

    def event_field_map_source(self, event: wevt_objects.EVNT, name: str) -> MapSource | None:
        """Return the identity of the map that a field of an event definition references."""
        field_map = self.event_field_map(event, name)
        return field_map.source if field_map is not None else None

    def interpret(self, event: wevt_objects.EVNT, name: str, value: Any) -> InterpretedValue:
        """Interpret a raw event value using the definition referenced by the event."""
        template = self.event_definition(event)
        if template is None:
            return InterpretedValue(
                raw=value,
                status=MapStatus.MISSING,
                reason="event definition does not resolve to a template in this provider",
            )
        return template.interpret(name, value)

    def interpret_event(self, event: wevt_objects.EVNT, values: dict[str, Any]) -> dict[str, InterpretedValue]:
        """Interpret every raw value of an event instance using the event's definition.

        Each field is interpreted with its own map, resolved only within this provider.
        Fields that are not defined by the referenced template, or whose maps are missing
        or incomplete, still yield the original raw value with an explicit status.
        """
        template = self.event_definition(event)
        if template is None:
            return {
                name: InterpretedValue(
                    raw=value,
                    status=MapStatus.MISSING,
                    reason="event definition does not resolve to a template in this provider",
                )
                for name, value in values.items()
            }
        return template.interpret_fields(values)

    def export_event(self, event: wevt_objects.EVNT, values: dict[str, Any]) -> dict[str, Any]:
        """Interpret and export every raw value of an event instance."""
        return {name: interpretation.export() for name, interpretation in self.interpret_event(event, values).items()}

    def _build_type(self, _type: c_wevt.WEVT_TYPES) -> WEVT_TYPE:
        next_offset = self._next_type_offset(_type.offset)
        signature = c_wevt.char[4](self.data[next_offset:])
        return self._choose_wevt_type(signature)(_type.offset, self.data[next_offset:], owner=self)

    def _choose_wevt_type(self, signature: bytes) -> type[WEVT_TYPE]:
        if signature == b"MAPS":
            return MAPS_WEVT_TYPE
        if signature == b"TTBL":
            return TTBL_WEVT_TYPE
        return WEVT_TYPE

    def __iter__(self) -> Iterator[WEVT_TYPE]:
        for _type in self.payload_types:
            yield self._build_type(_type)

    def _next_type_offset(self, offset: int) -> int:
        return offset - self.offset

    @property
    def provider_id(self) -> UUID:
        return UUID(bytes_le=self.event_provider.ProviderId)

    @property
    def size(self) -> int:
        return self.header.size


class WEVT_TYPE:
    """A wrapper that is used to create a wevt_object.
    This class assigns this object the correct offset value
    and passes the size of the data.
    """

    valid_signatures: tuple[str, ...] = (
        "CHAN",
        "TEMP",
        "PRVA",
        "TASK",
        "KEYW",
        "LEVL",
        "OPCO",
        "VMAP",
        "BMAP",
        "MAPS",
        "TTBL",
        "EVNT",
    )

    def __init__(self, offset: int, data: memoryview, owner: WEVT | None = None):
        self.offset = offset
        self.data = data
        self.owner = owner
        self.header = c_wevt.WEVT_TYPE(self.data)
        self.signature = self.header.signature.decode("ascii")
        if self.signature not in self.valid_signatures:
            raise UnknownSignatureException(f"Invalid WEVT_TYPE signature {self.signature}")
        self.payload = data[len(self.header) : self.header.size]

    @property
    def provider_id(self) -> UUID | None:
        """The identifier of the provider that owns this section."""
        return self.owner.provider_id if self.owner is not None else None

    def __iter__(self) -> Iterator[WEVT_TYPE]:
        offset = 4 if self.signature == "EVNT" else 0
        start_offset = len(self.header) + self.offset
        object_type = getattr(wevt_objects, self.signature)
        for _ in range(self.nr_of_items):
            item = self._create_item(object_type, start_offset + offset, self.payload[offset:])
            yield item
            offset += len(item.header)

    def _create_item(self, object_type: type, offset: int, data: Any) -> Any:
        """Create a single item, passing provider identity only to objects that track it."""
        if issubclass(object_type, wevt_objects.MAP):
            return object_type(offset, data, provider_id=self.provider_id)
        if issubclass(object_type, wevt_objects.TEMP):
            return object_type(
                offset,
                data,
                maps=self.owner.maps if self.owner is not None else None,
                provider_id=self.provider_id,
            )
        return object_type(offset, data)

    @property
    def nr_of_items(self) -> int:
        return self.header.nr_of_items

    @property
    def size(self) -> int:
        return self.header.size


class MAPS_WEVT_TYPE(WEVT_TYPE):
    """A specific MAPS type, that behaves differently from WEVT_TYPE.

    The MAPS header holds the offsets of its object just behind its header in any order.
    """

    def __iter__(self):
        offset = len(self.header) + self.offset

        for index in range(self.nr_of_items):
            map_offset = c_wevt.uint32(self.payload[index * 4 :])
            data = self.payload[(map_offset - offset) :]
            signature = c_wevt.char[4](data)
            map = self._get_map(signature)(map_offset, data, provider_id=self.provider_id)
            yield map

    def _get_map(self, signature: bytes) -> type[wevt_objects.MAP] | None:
        if signature == b"VMAP":
            return wevt_objects.VMAP
        if signature == b"BMAP":
            return wevt_objects.BMAP
        return None


class TTBL_WEVT_TYPE(WEVT_TYPE):
    """A specific WEVT Type that loads multiple TEMP."""

    def __iter__(self) -> Iterator[wevt_objects.TEMP]:
        offset = 0
        start_offset = len(self.header) + self.offset
        for _ in range(self.nr_of_items):
            template = wevt_objects.TEMP(
                start_offset + offset,
                self.payload[offset:],
                maps=self.owner.maps if self.owner is not None else None,
                provider_id=self.provider_id,
            )
            yield template
            offset += template.size
