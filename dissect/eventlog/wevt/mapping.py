"""Value and bitmap map interpretation for WEVT event fields.

A provider manifest can contain a ``MAPS`` section with value maps (``VMAP``) and bitmap
maps (``BMAP``). These maps are not merely display names: they are the authoritative
source for interpreting the raw value of an event field that references them.

The types in this module keep that forensic relationship explicit:

- :class:`MapSource` identifies *which* map was used: its provider, name, kind and the
  offset it was read from. Two maps that happen to share a name but belong to different
  providers therefore never compare equal.
- :class:`InterpretedValue` pairs the untouched raw value with the interpretation that was
  derived from a single map, the entries that were matched, any bits that could not be
  explained and an explicit :class:`MapStatus`.
- :class:`InterpretedValue.export` renders that pairing as a plain dictionary so that an
  exported interpretation can always be traced back to the value, the field's map
  reference and the map it came from.

Field definitions, instance values and exports all carry the same :class:`MapSource`
identity, so an interpretation can never silently be completed by a map from a different
provider.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from collections.abc import Iterator
    from uuid import UUID


class MapStatus(str, Enum):
    """Explicit state of an interpreted field value.

    The status never hides the raw value; it only tells a caller how much of that value
    could be explained by the map that the field referenced.
    """

    #: The value was fully explained by a complete map.
    RESOLVED = "resolved"
    #: Part of the value was explained, but flags or map entries remain unexplained.
    PARTIAL = "partial"
    #: The field referenced a map, but the value does not occur in it.
    UNRESOLVED = "unresolved"
    #: The field referenced a map that is not present in its own provider manifest.
    MISSING = "map_missing"
    #: The map exists, but its resource is incomplete. Matched entries are still exposed.
    INCOMPLETE = "map_incomplete"
    #: The field does not reference a map at all; only the raw value is available.
    NO_MAP = "no_map"


@dataclass(frozen=True, slots=True)
class MapEntry:
    """A single entry of a value or bitmap map.

    The entry value is the enumeration value for a ``VMAP`` and the bit mask for a
    ``BMAP``. The message-table identifier is the stable identity of the localised text
    that the provider associated with the entry; the text itself is not part of the
    manifest and is therefore not invented here.
    """

    value: int
    message_table_id: int | None = None
    name: str | None = None

    @property
    def display(self) -> str:
        """Return the most specific available identity for this entry."""
        if self.name is not None:
            return self.name
        if self.message_table_id is not None:
            return f"msg:0x{self.message_table_id:x}"
        return f"0x{self.value:x}"

    def export(self) -> dict[str, Any]:
        """Render this entry for export."""
        return {
            "value": self.value,
            "message_table_id": self.message_table_id,
            "name": self.name,
        }


@dataclass(frozen=True, slots=True)
class MapSource:
    """The identity of the map that produced an interpretation.

    All attributes are part of the identity: a value map named ``Example.Value`` in a
    different provider, at a different offset, or of a different kind is a different
    source and cannot be used to complete an interpretation.
    """

    kind: str
    offset: int
    name: str | None
    provider_id: UUID | None

    def export(self) -> dict[str, Any]:
        """Render this source for export."""
        return {
            "kind": self.kind,
            "offset": self.offset,
            "name": self.name,
            "provider_id": str(self.provider_id) if self.provider_id is not None else None,
        }


@dataclass(frozen=True, slots=True)
class InterpretedValue:
    """A raw event field value paired with its map interpretation.

    The ``raw`` value is never modified and remains available even when no map, an
    incomplete map or an unknown value prevents a full interpretation. ``entries`` holds
    every map entry that could be matched; for a bitmap ``unknown_bits`` holds the bits
    that no entry explained. ``status`` states explicitly how complete the interpretation
    is and ``reason`` gives the reason when it is not :attr:`MapStatus.RESOLVED`.

    ``reference`` is the map offset as referenced by the field definition. Together with
    ``source`` it lets a caller verify that the interpretation came from the map the
    definition actually pointed at.
    """

    raw: Any
    status: MapStatus
    source: MapSource | None = None
    kind: str | None = None
    entries: tuple[MapEntry, ...] = ()
    unknown_bits: int = 0
    text: str | None = None
    reason: str | None = None
    reference: int | None = None
    parts: tuple[InterpretedValue, ...] = ()

    @property
    def resolved(self) -> bool:
        """Whether the value was completely explained."""
        return self.status == MapStatus.RESOLVED

    @property
    def unresolved(self) -> bool:
        """Whether some or all of the value could not be explained."""
        return self.status != MapStatus.RESOLVED

    @property
    def known(self) -> tuple[MapEntry, ...]:
        """The map entries that could be matched, in map order."""
        return self.entries

    def export(self) -> dict[str, Any]:
        """Render the raw value and its interpretation for export.

        The exported dictionary keeps the map reference, source identity, raw value and
        interpretation together, so an exported field can always be traced back to the
        exact map and provider manifest it was interpreted with.
        """
        result: dict[str, Any] = {
            "raw": self.raw,
            "status": self.status.value,
            "text": self.text,
            "kind": self.kind,
            "reference": self.reference,
            "source": self.source.export() if self.source is not None else None,
            "entries": [entry.export() for entry in self.entries],
        }
        if self.unknown_bits:
            result["unknown_bits"] = self.unknown_bits
        if self.reason is not None:
            result["reason"] = self.reason
        if self.parts:
            result["parts"] = [part.export() for part in self.parts]
        return result

    def __str__(self) -> str:
        if self.text is not None:
            return self.text
        return str(self.raw)


class MapData:
    """Common base for a parsed value or bitmap map."""

    kind = "map"

    def __init__(
        self,
        entries: tuple[MapEntry, ...],
        name: str | None,
        offset: int,
        provider_id: UUID | None = None,
        complete: bool = True,
    ) -> None:
        self.entries = entries
        self.name = name
        self.offset = offset
        self.provider_id = provider_id
        self.complete = complete

    @property
    def source(self) -> MapSource:
        """Return the immutable identity of this map."""
        return MapSource(kind=self.kind, offset=self.offset, name=self.name, provider_id=self.provider_id)

    def interpret(self, value: Any, reference: int | None = None) -> InterpretedValue:
        """Interpret a raw field value with this map."""
        raise NotImplementedError

    def __repr__(self) -> str:
        return f"{self.__class__.__name__}(name={self.name!r} offset=0x{self.offset:x} entries={len(self.entries)})"


class ValueMap(MapData):
    """A ``VMAP``: a single-value enumeration map.

    A value is only explained when an entry of *this* map carries exactly that value.
    No other map is consulted, not even one with the same name in another provider.
    """

    kind = "vmap"

    def interpret(self, value: Any, reference: int | None = None) -> InterpretedValue:
        source = self.source
        reference = self.offset if reference is None else reference

        if not isinstance(value, int) or isinstance(value, bool):
            return InterpretedValue(
                raw=value,
                status=MapStatus.UNRESOLVED,
                source=source,
                kind=self.kind,
                reference=reference,
                reason="value is not an integer",
            )

        matched = tuple(entry for entry in self.entries if entry.value == value)
        if matched:
            # A matched value in an incomplete map is still only partially trustworthy:
            # the map cannot prove that the entry is the only or correct one.
            status = MapStatus.RESOLVED if self.complete else MapStatus.INCOMPLETE
            return InterpretedValue(
                raw=value,
                status=status,
                source=source,
                kind=self.kind,
                entries=matched,
                text=" | ".join(entry.display for entry in matched),
                reason=None if self.complete else "map resource is incomplete",
                reference=reference,
            )

        status = MapStatus.UNRESOLVED if self.complete else MapStatus.INCOMPLETE
        return InterpretedValue(
            raw=value,
            status=status,
            source=source,
            kind=self.kind,
            reference=reference,
            reason="value not present in map" if self.complete else "map resource is incomplete",
        )


class BitmapMap(MapData):
    """A ``BMAP``: a bit-flag map.

    Every entry carries the bit mask (or combined masks) that identifies its flag. An
    interpretation keeps every flag whose bits are set *and* reports the bits that no
    entry explained in :attr:`InterpretedValue.unknown_bits`, so a combined flag value is
    never truncated to its known part. A value of ``0x3`` therefore matches entries for
    ``0x1`` and ``0x2`` and keeps ``0x4`` as an unexplained bit.
    """

    kind = "bmap"

    def interpret(self, value: Any, reference: int | None = None) -> InterpretedValue:
        source = self.source
        reference = self.offset if reference is None else reference

        if not isinstance(value, int) or isinstance(value, bool):
            return InterpretedValue(
                raw=value,
                status=MapStatus.UNRESOLVED,
                source=source,
                kind=self.kind,
                reference=reference,
                reason="value is not an integer",
            )

        if value == 0:
            zero_entries = tuple(entry for entry in self.entries if entry.value == 0)
            status = MapStatus.RESOLVED if (zero_entries or self.complete) else MapStatus.INCOMPLETE
            return InterpretedValue(
                raw=value,
                status=status,
                source=source,
                kind=self.kind,
                entries=zero_entries,
                text=" | ".join(entry.display for entry in zero_entries) if zero_entries else "0",
                reference=reference,
            )

        matched = tuple(entry for entry in self.entries if entry.value and (value & entry.value) == entry.value)
        known_bits = 0
        for entry in matched:
            known_bits |= entry.value
        unknown_bits = value & ~known_bits

        if not self.complete:
            # An incomplete map cannot prove that the value is fully explained, even if
            # every currently known bit matched. The matched entries are still exposed.
            status = MapStatus.INCOMPLETE
            reason = "map resource is incomplete"
        elif not matched:
            status = MapStatus.UNRESOLVED
            reason = "no flag bits are explained by the map"
        elif unknown_bits:
            status = MapStatus.PARTIAL
            reason = "some flag bits are not explained by the map"
        else:
            status = MapStatus.RESOLVED
            reason = None

        return InterpretedValue(
            raw=value,
            status=status,
            source=source,
            kind=self.kind,
            entries=matched,
            unknown_bits=unknown_bits,
            text=" | ".join(entry.display for entry in matched) if matched else None,
            reason=reason,
            reference=reference,
        )


class ProviderMaps:
    """The maps of a single provider manifest, keyed by the offset field definitions use.

    A collection is built from exactly one provider's ``MAPS`` section. It is deliberately
    not a global registry: a map reference is therefore only ever resolved against the
    provider that owns the field definition, and identically named maps from other
    providers can never complete each other.
    """

    def __init__(self, provider_id: UUID | None = None) -> None:
        self.provider_id = provider_id
        self._maps: dict[int, MapData] = {}

    def add(self, map_data: MapData) -> None:
        """Add a map, keeping the first map registered at a given offset."""
        self._maps.setdefault(map_data.offset, map_data)

    def get(self, offset: int | None) -> MapData | None:
        """Return the map registered at ``offset`` in this provider, if any."""
        if offset is None:
            return None
        return self._maps.get(offset)

    def __iter__(self) -> Iterator[MapData]:
        return iter(self._maps.values())

    def __len__(self) -> int:
        return len(self._maps)

    def __contains__(self, offset: object) -> bool:
        return offset in self._maps

    def interpret(self, reference: int | None, value: Any) -> InterpretedValue:
        """Interpret ``value`` with the map that ``reference`` points at.

        A missing reference or a reference to a map that this provider does not contain
        yields an explicit :attr:`MapStatus.MISSING` result that still carries the raw
        value and the original reference.
        """
        map_data = self.get(reference)
        if map_data is None:
            return InterpretedValue(
                raw=value,
                status=MapStatus.MISSING,
                reference=reference,
                reason="map reference cannot be resolved in this provider",
            )
        return map_data.interpret(value, reference=reference)

    def __repr__(self) -> str:
        return f"ProviderMaps(provider_id={self.provider_id} maps={len(self._maps)})"


def value_map(entries: Any, name: str | None, offset: int, provider_id: UUID | None = None) -> ValueMap:
    """Convenience constructor for a :class:`ValueMap`."""
    return ValueMap(tuple(entries), name, offset, provider_id)


def bitmap_map(entries: Any, name: str | None, offset: int, provider_id: UUID | None = None) -> BitmapMap:
    """Convenience constructor for a :class:`BitmapMap`."""
    return BitmapMap(tuple(entries), name, offset, provider_id)


def interpret_sequence(
    values: Any, interpreter: Any, source: MapSource | None = None, kind: str | None = None
) -> InterpretedValue:
    """Interpret every element of an array value with the same map.

    WEVT fields may be arrays. Each element keeps its own interpretation, while ``raw``
    keeps the original list and the aggregate status reports the weakest guarantee.
    """
    parts = tuple(interpreter(value) for value in values)
    statuses = {part.status for part in parts}

    if not parts or statuses == {MapStatus.RESOLVED}:
        status = MapStatus.RESOLVED
    elif MapStatus.INCOMPLETE in statuses:
        status = MapStatus.INCOMPLETE
    elif MapStatus.MISSING in statuses:
        status = MapStatus.MISSING
    elif MapStatus.PARTIAL in statuses or MapStatus.UNRESOLVED in statuses:
        status = MapStatus.PARTIAL
    else:
        status = MapStatus.NO_MAP

    texts = [part.text for part in parts if part.text is not None]
    return InterpretedValue(
        raw=values,
        status=status,
        source=source,
        kind=kind,
        text=", ".join(texts) if texts else None,
        parts=parts,
    )
