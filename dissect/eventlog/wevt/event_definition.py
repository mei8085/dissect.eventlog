"""Event definition lookup for WEVT instrumentation manifests.

An event only has an identity inside the provider that publishes it. For a
manifest-based ETW provider the combination of provider identifier, event
identifier and event version is what selects the definition that describes the
event, and different versions of the same identifier are separate definitions.

A compiled ``EVNT`` definition additionally references the manifest elements
that give the event's channel, task, opcode and level their meaning:

* the channel is referenced by its numeric value (a channel definition's
  "value" field, stored as ``CHAN.nr`` in the compiled resource);
* the task, opcode and level are referenced by an absolute offset into the
  instrumentation manifest.

This module resolves those references against the *declared* elements of the
same provider. References are proven by their declared position (or value),
never by proximity: an offset that is not the start of a declared definition,
that falls outside the provider's declared section, or whose definition
declares a different identifier is reported as unresolved or conflicting. The
raw numeric value and offset recorded in the event definition are always kept,
so the original identity and whatever could not be resolved remain available.

The collection returned by :meth:`WEVT.event_definitions` and
:meth:`CRIM.event_definitions` is an additional view on the manifest. It does
not consume or alter the existing traversal of providers, element types and
manifest objects, which keeps working exactly as before.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
from enum import Enum
from typing import TYPE_CHECKING, Any

import dissect.eventlog.wevt.wevt_object as wevt_objects
from dissect.eventlog.exceptions import UnknownSignatureException
from dissect.eventlog.wevt.c_wevt import c_wevt

if TYPE_CHECKING:
    from collections.abc import Iterable, Iterator
    from uuid import UUID

    from dissect.eventlog.wevt.wevt import WEVT
    from dissect.eventlog.wevt.wevt_object import WevtObject


#: The "message table identifier not set" value used throughout the format.
MESSAGE_TABLE_UNSET = 0xFFFFFFFF

CHANNEL_DEFINITION_SIZE = len(c_wevt.CHAN())
TASK_DEFINITION_SIZE = len(c_wevt.TASK())
OPCODE_DEFINITION_SIZE = len(c_wevt.OPCO())
LEVEL_DEFINITION_SIZE = len(c_wevt.LEVL())
EVENT_DEFINITION_SIZE = len(c_wevt.EVNT())

#: Size of each fixed-size definition structure in the compiled format.
DEFINITION_SIZES = {
    "CHAN": CHANNEL_DEFINITION_SIZE,
    "TASK": TASK_DEFINITION_SIZE,
    "OPCO": OPCODE_DEFINITION_SIZE,
    "LEVL": LEVEL_DEFINITION_SIZE,
    "EVNT": EVENT_DEFINITION_SIZE,
}

#: The header field that carries the numeric identifier of a definition kind.
IDENTIFIER_FIELDS = {
    "CHAN": "nr",
    "TASK": "id",
    "OPCO": "value",
    "LEVL": "id",
    "EVNT": "id",
}


class ReferenceState(str, Enum):
    """The state of a reference from an event definition to another element."""

    #: The reference was proven and points at the definition that gives it meaning.
    RESOLVED = "resolved"
    #: The event definition recorded no reference for this element.
    ABSENT = "absent"
    #: A reference was recorded, but it cannot be proven to point at a definition.
    UNRESOLVED = "unresolved"
    #: A reference was recorded, but what it points at disagrees with the event.
    #:
    #: This covers offsets that hold a different element type, definitions that
    #: declare a different identifier, and channel values shared by more than one
    #: channel definition. A conflict is never settled by picking one candidate.
    CONFLICT = "conflict"


@dataclass(frozen=True, slots=True)
class EventIdentity:
    """The provider-scoped identity of an event definition.

    The event identifier and version are only meaningful together with the
    provider that publishes them; the same identifier may exist in many
    providers and the same identifier may have several versions.
    """

    provider_id: UUID
    event_id: int
    version: int


@dataclass(frozen=True, slots=True)
class DefinitionReference:
    """The result of resolving one channel/task/opcode/level reference.

    Attributes:
        kind: The element kind the reference points at (``CHAN``, ``TASK``,
            ``OPCO`` or ``LEVL``).
        value: The numeric value recorded in the event definition for this
            element. It is always kept, even when the reference cannot be
            resolved.
        offset: The absolute offset recorded in the event definition for
            offset-based references, or ``None`` for the value-based channel
            reference. It is always kept, even when the reference cannot be
            resolved.
        state: Whether the reference was resolved.
        provider_id: The provider whose definitions were consulted. References
            are never resolved against another provider's elements.
        definition: The manifest object the reference was proven to point at,
            or ``None`` when the reference did not resolve. Only set for
            :attr:`ReferenceState.RESOLVED`.
        header: The raw structure of the resolved definition, available when
            the definition's inline data could not be read in full.
        candidates: The manifest objects that conflict with this reference, in
            ascending manifest offset order. They are reported as evidence and
            are never substituted for :attr:`definition`.
        candidate_offsets: The absolute offsets of the conflicting candidates.
        reason: A short explanation of why the reference did not resolve.
    """

    kind: str
    value: int
    offset: int | None
    state: ReferenceState
    provider_id: UUID
    definition: WevtObject | None = field(default=None, repr=False, compare=False)
    header: Any = field(default=None, repr=False, compare=False)
    candidates: tuple[WevtObject, ...] = field(default=(), repr=False, compare=False)
    candidate_offsets: tuple[int, ...] = ()
    reason: str | None = None

    @property
    def resolved(self) -> bool:
        """Whether the reference was proven to point at a definition."""
        return self.state is ReferenceState.RESOLVED

    @property
    def is_resolved(self) -> bool:
        """Alias of :attr:`resolved`."""
        return self.resolved

    @property
    def is_absent(self) -> bool:
        """Whether the event definition recorded no reference at all."""
        return self.state is ReferenceState.ABSENT

    @property
    def is_unresolved(self) -> bool:
        """Whether the reference was recorded but could not be proven."""
        return self.state is ReferenceState.UNRESOLVED

    @property
    def is_conflict(self) -> bool:
        """Whether the reference disagrees with the definitions it points at."""
        return self.state is ReferenceState.CONFLICT

    @property
    def identifier(self) -> int | None:
        """The identifier declared by the resolved definition, if available."""
        if self.header is None:
            return None
        return getattr(self.header, IDENTIFIER_FIELDS.get(self.kind, "id"), None)

    @property
    def name(self) -> str | None:
        """The name of the resolved definition, or ``None`` when unresolved."""
        if self.definition is None:
            return None
        return getattr(self.definition, "name", None)


@dataclass(frozen=True, slots=True, eq=False)
class EventDefinition:
    """A single event definition, with its references resolved by declared source.

    Attributes:
        identity: The provider-scoped event identity (provider, identifier,
            version). Definitions that share an identity but live at different
            manifest offsets remain separate records.
        offset: The absolute offset of the event definition in the manifest.
        provider_offset: The absolute offset of the provider's ``WEVT`` section.
        header: The raw ``EVNT`` structure.
        channel: The resolved channel reference (value-based).
        task: The resolved task reference (offset-based).
        opcode: The resolved opcode reference (offset-based).
        level: The resolved level reference (offset-based).
        definition: The parsed manifest object for this event, or ``None`` when
            it could not be read in full.
    """

    identity: EventIdentity
    offset: int
    provider_offset: int
    header: Any = field(repr=False, compare=False)
    channel: DefinitionReference = field(repr=False, compare=False)
    task: DefinitionReference = field(repr=False, compare=False)
    opcode: DefinitionReference = field(repr=False, compare=False)
    level: DefinitionReference = field(repr=False, compare=False)
    definition: WevtObject | None = field(default=None, repr=False, compare=False)

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, EventDefinition):
            return NotImplemented
        return self.identity == other.identity and self.offset == other.offset

    def __hash__(self) -> int:
        return hash((self.identity, self.offset))

    def __repr__(self) -> str:
        return (
            f"<{self.__class__.__name__} provider_id={self.identity.provider_id} "
            f"event_id={self.identity.event_id} version={self.identity.version} offset=0x{self.offset:x}>"
        )

    @property
    def provider_id(self) -> UUID:
        """The identifier of the provider that publishes this event."""
        return self.identity.provider_id

    @property
    def event_id(self) -> int:
        """The numeric event identifier."""
        return self.identity.event_id

    @property
    def id(self) -> int:
        """Alias of :attr:`event_id`."""
        return self.identity.event_id

    @property
    def version(self) -> int:
        """The event definition version."""
        return self.identity.version

    @property
    def channel_value(self) -> int:
        """The raw channel value recorded in the event definition."""
        return self.header.channel

    @property
    def task_value(self) -> int:
        """The raw task code recorded in the event definition."""
        return self.header.task

    @property
    def opcode_value(self) -> int:
        """The raw opcode value recorded in the event definition."""
        return self.header.opcode

    @property
    def level_value(self) -> int:
        """The raw level value recorded in the event definition."""
        return self.header.level

    @property
    def keyword(self) -> int:
        """The keyword bitmask recorded in the event definition."""
        return self.header.keyword

    @property
    def message_table_id(self) -> int:
        """The message-table identifier recorded in the event definition."""
        return self.header.message_table_id

    @property
    def template_offset(self) -> int:
        """The raw template definition offset recorded in the event definition."""
        return self.header.template_offset

    @property
    def flags(self) -> int:
        """The flags recorded in the event definition."""
        return self.header.flags

    @property
    def channel_definition(self) -> WevtObject | None:
        """The channel definition this event resolves to, if any."""
        return self.channel.definition

    @property
    def task_definition(self) -> WevtObject | None:
        """The task definition this event resolves to, if any."""
        return self.task.definition

    @property
    def opcode_definition(self) -> WevtObject | None:
        """The opcode definition this event resolves to, if any."""
        return self.opcode.definition

    @property
    def level_definition(self) -> WevtObject | None:
        """The level definition this event resolves to, if any."""
        return self.level.definition

    @property
    def channel_name(self) -> str | None:
        """The name of the channel this event resolves to, if any."""
        return self.channel.name

    @property
    def task_name(self) -> str | None:
        """The name of the task this event resolves to, if any."""
        return self.task.name

    @property
    def opcode_name(self) -> str | None:
        """The name of the opcode this event resolves to, if any."""
        return self.opcode.name

    @property
    def level_name(self) -> str | None:
        """The name of the level this event resolves to, if any."""
        return self.level.name


class EventDefinitions(Sequence["EventDefinition"]):
    """An ordered collection of event definitions.

    The collection is a view over everything readable in a manifest (or in one
    provider) and never merges definitions: equally numbered definitions,
    including definitions that share a provider, identifier and version, remain
    separate records. Their manifest offsets are what keeps them addressable.

    Lookups return tuples rather than a single record, so a shared identity can
    never silently drop a definition.
    """

    def __init__(self, definitions: Iterable[EventDefinition] = ()) -> None:
        self._definitions = tuple(definitions)

    def __iter__(self) -> Iterator[EventDefinition]:
        return iter(self._definitions)

    def __len__(self) -> int:
        return len(self._definitions)

    def __getitem__(self, index: int | slice) -> EventDefinition | tuple[EventDefinition, ...]:
        return self._definitions[index]

    def __repr__(self) -> str:
        return f"{self.__class__.__name__}({list(self._definitions)!r})"

    def __eq__(self, other: object) -> bool:
        if isinstance(other, EventDefinitions):
            return self._definitions == other._definitions
        if isinstance(other, (list, tuple)):
            return self._definitions == tuple(other)
        return NotImplemented

    def __hash__(self) -> int:
        return hash(self._definitions)

    @property
    def providers(self) -> tuple[UUID, ...]:
        """The providers with at least one event definition, in encounter order."""
        seen: dict[UUID, None] = {}
        for definition in self._definitions:
            seen.setdefault(definition.provider_id, None)
        return tuple(seen)

    def for_provider(self, provider_id: UUID) -> EventDefinitions:
        """Return the definitions published by ``provider_id``."""
        return EventDefinitions(item for item in self._definitions if item.provider_id == provider_id)

    def for_event(self, provider_id: UUID, event_id: int) -> EventDefinitions:
        """Return every definition of ``event_id`` published by ``provider_id``, all versions."""
        return EventDefinitions(
            item for item in self._definitions if item.provider_id == provider_id and item.event_id == event_id
        )

    def find(
        self,
        provider: UUID | EventIdentity,
        event_id: int | None = None,
        version: int | None = None,
        offset: int | None = None,
    ) -> tuple[EventDefinition, ...]:
        """Return every definition matching a provider-scoped identity.

        ``provider`` may be an :class:`EventIdentity` or a provider identifier.
        Leaving ``event_id`` or ``version`` as ``None`` widens the match instead
        of guessing a value. Multiple records are returned when the manifest
        declares the same identity more than once, and they are ordered by
        manifest offset so the result does not depend on the order in which the
        resource happens to list its elements.
        """
        if isinstance(provider, EventIdentity):
            identity: EventIdentity | None = provider
            provider_id = provider.provider_id
        else:
            identity = None
            provider_id = provider

        matches = []
        for definition in self._definitions:
            if identity is not None:
                if definition.identity != identity:
                    continue
            else:
                if definition.provider_id != provider_id:
                    continue
                if event_id is not None and definition.event_id != event_id:
                    continue
                if version is not None and definition.version != version:
                    continue
            if offset is not None and definition.offset != offset:
                continue
            matches.append(definition)

        return tuple(sorted(matches, key=lambda item: item.offset))

    #: Alias of :meth:`find`.
    lookup = find

    def get(
        self,
        provider: UUID | EventIdentity,
        event_id: int | None = None,
        version: int | None = None,
        offset: int | None = None,
    ) -> EventDefinition | None:
        """Return the first definition matching a provider-scoped identity, if any.

        Use :meth:`find` when a shared identity must not be collapsed; this
        method only returns the definition with the lowest manifest offset.
        """
        matches = self.find(provider, event_id, version, offset)
        return matches[0] if matches else None

    def by_offset(self, offset: int) -> EventDefinition | None:
        """Return the definition stored at ``offset``, if any."""
        for definition in self._definitions:
            if definition.offset == offset:
                return definition
        return None

    def versions(self, provider_id: UUID, event_id: int) -> tuple[int, ...]:
        """Return the versions defined for an event, in ascending order."""
        return tuple(
            sorted(
                {
                    item.version
                    for item in self._definitions
                    if item.provider_id == provider_id and item.event_id == event_id
                }
            )
        )

    def event_ids(self, provider_id: UUID) -> tuple[int, ...]:
        """Return the event identifiers published by a provider, in ascending order."""
        return tuple(sorted({item.event_id for item in self._definitions if item.provider_id == provider_id}))

    def grouped_by_provider(self) -> dict[UUID, tuple[EventDefinition, ...]]:
        """Group the definitions by provider, preserving encounter order."""
        grouped: dict[UUID, list[EventDefinition]] = {}
        for definition in self._definitions:
            grouped.setdefault(definition.provider_id, []).append(definition)
        return {provider_id: tuple(items) for provider_id, items in grouped.items()}


@dataclass(slots=True)
class _DeclaredDefinition:
    """A definition element at a declared position inside a provider section."""

    kind: str
    offset: int
    header: Any
    definition: WevtObject | None


def _iter_wevt_types(wevt: WEVT) -> Iterator[Any]:
    """Yield the provider's element types that are fully inside its declared payload.

    Descriptors are read from the provider's own payload only. A descriptor that
    points outside the declared section, or that does not carry a known
    signature, is skipped instead of borrowing bytes from a neighbouring
    provider section.
    """
    section_start = wevt.offset
    section_end = wevt.offset + len(wevt.data)
    header_size = len(c_wevt.WEVT_TYPE())
    seen: set[int] = set()

    for descriptor in wevt.payload_types:
        type_offset = descriptor.offset
        if type_offset in seen:
            continue
        if type_offset < section_start or type_offset + header_size > section_end:
            continue

        data = wevt.data[type_offset - section_start :]
        signature = bytes(wevt.data[type_offset - section_start : type_offset - section_start + 4])
        try:
            wevt_type = wevt._choose_wevt_type(signature)(type_offset, data)
        except (UnknownSignatureException, EOFError, ValueError):
            continue

        seen.add(type_offset)
        yield wevt_type


def _parse_named_definition(kind: str, offset: int, data: memoryview, element_end: int) -> WevtObject | None:
    """Parse a definition whose inline name must lie inside its own element.

    ``data`` starts at the definition. It is bounded to the end of the element
    that declares the definition, so a data offset pointing past it cannot pick
    up bytes from a neighbouring element. Definitions whose inline name lies
    outside those bounds are reported through their header only, never with a
    name borrowed from elsewhere.
    """
    bounded = data[: element_end - offset]
    try:
        header = getattr(c_wevt, kind)(bounded)
    except (EOFError, ValueError):
        return None

    relative_offset = header.data_offset - (offset + len(header))
    if relative_offset < 0 or relative_offset >= len(bounded) - len(header):
        return None

    try:
        return getattr(wevt_objects, kind)(offset, bounded)
    except (EOFError, ValueError):
        return None


def _declared_definitions(wevt: WEVT, wevt_type: Any) -> Iterator[_DeclaredDefinition]:
    """Yield the definitions a single element type declares.

    Only complete definition structures that fit both the element's declared
    size and the provider's declared payload are yielded. Positions that are not
    declared by an element type are therefore never treated as a definition.
    """
    kind = wevt_type.signature
    if kind not in DEFINITION_SIZES:
        return

    section_start = wevt.offset
    section_end = wevt.offset + len(wevt.data)
    header_size = len(wevt_type.header)
    size = DEFINITION_SIZES[kind]

    payload_start = wevt_type.offset + header_size
    # EVNT element payloads start with a four byte prefix before the definitions.
    base = payload_start + 4 if kind == "EVNT" else payload_start
    type_end = min(wevt_type.offset + wevt_type.header.size, section_end)

    available = max(0, type_end - base)
    count = min(wevt_type.nr_of_items, available // size)

    for index in range(count):
        offset = base + index * size
        if offset < section_start or offset + size > section_end:
            break

        data = wevt.data[offset - section_start :]
        try:
            header = getattr(c_wevt, kind)(data)
        except (EOFError, ValueError):
            break

        definition: WevtObject | None = None
        if kind in ("CHAN", "TASK", "OPCO", "LEVL"):
            definition = _parse_named_definition(kind, offset, data, type_end)
        elif kind == "EVNT":
            try:
                definition = wevt_objects.EVNT(offset, data)
            except (EOFError, ValueError):
                definition = None

        yield _DeclaredDefinition(kind=kind, offset=offset, header=header, definition=definition)


def _provider_definitions(wevt: WEVT) -> tuple[list[_DeclaredDefinition], dict[str, dict[int, _DeclaredDefinition]]]:
    """Collect the declared definitions of one provider, keyed by absolute offset."""
    events: list[_DeclaredDefinition] = []
    by_kind: dict[str, dict[int, _DeclaredDefinition]] = {kind: {} for kind in DEFINITION_SIZES}

    for wevt_type in _iter_wevt_types(wevt):
        for definition in _declared_definitions(wevt, wevt_type):
            by_kind[definition.kind].setdefault(definition.offset, definition)
            if definition.kind == "EVNT":
                events.append(definition)

    for kind, declared in by_kind.items():
        by_kind[kind] = dict(sorted(declared.items()))
    events.sort(key=lambda item: item.offset)

    return events, by_kind


def _channel_matches(channel: _DeclaredDefinition, value: int) -> bool:
    """Whether a channel definition declares ``value`` as its numeric channel value.

    A compiled channel definition stores both its list identifier (``chid``) and
    the numeric channel value that an event definition refers to. Only the value
    field is compared: the identifier is a manifest-local list token and is not
    what an event's channel byte encodes.
    """
    return getattr(channel.header, "nr", None) == value


def _resolve_channel(provider_id: UUID, value: int, channels: dict[int, _DeclaredDefinition]) -> DefinitionReference:
    """Resolve a channel reference against the provider's declared channels."""
    candidates = [item for item in channels.values() if _channel_matches(item, value)]
    if not candidates:
        if value == 0:
            # Channel 0 is the default ETW channel: it is not an event-log
            # channel, and no channel definition has to exist for it. It is
            # never filled in with a channel definition from the same provider
            # just because one is declared.
            return DefinitionReference(
                kind="CHAN",
                value=value,
                offset=None,
                state=ReferenceState.ABSENT,
                provider_id=provider_id,
                reason="event records the default channel, which has no channel definition",
            )

        return DefinitionReference(
            kind="CHAN",
            value=value,
            offset=None,
            state=ReferenceState.UNRESOLVED,
            provider_id=provider_id,
            reason="no channel definition declares this value",
        )

    candidate_offsets = tuple(item.offset for item in candidates)
    if len(candidates) > 1:
        return DefinitionReference(
            kind="CHAN",
            value=value,
            offset=None,
            state=ReferenceState.CONFLICT,
            provider_id=provider_id,
            candidates=tuple(item.definition for item in candidates if item.definition is not None),
            candidate_offsets=candidate_offsets,
            reason="more than one channel definition declares this value",
        )

    candidate = candidates[0]
    return DefinitionReference(
        kind="CHAN",
        value=value,
        offset=None,
        state=ReferenceState.RESOLVED,
        provider_id=provider_id,
        definition=candidate.definition,
        header=candidate.header,
    )


def _resolve_offset(
    wevt: WEVT,
    provider_id: UUID,
    kind: str,
    value: int,
    offset: int,
    declared: dict[int, _DeclaredDefinition],
) -> DefinitionReference:
    """Resolve an offset-based reference against the provider's declared elements.

    The reference is proven only when ``offset`` is the start of a definition of
    the expected kind that is declared by this provider and whose identifier
    agrees with the event definition. Anything else keeps the raw value and
    offset and reports the reference as unresolved or conflicting.
    """
    section_start = wevt.offset
    section_end = wevt.offset + len(wevt.data)

    if offset == 0:
        return DefinitionReference(
            kind=kind,
            value=value,
            offset=offset,
            state=ReferenceState.ABSENT,
            provider_id=provider_id,
            reason="event definition records no definition offset",
        )

    if offset < section_start or offset + DEFINITION_SIZES[kind] > section_end:
        return DefinitionReference(
            kind=kind,
            value=value,
            offset=offset,
            state=ReferenceState.UNRESOLVED,
            provider_id=provider_id,
            reason="offset lies outside the provider's declared section",
        )

    candidate = declared.get(offset)
    if candidate is None:
        # Individual task, opcode and level definitions carry no signature of
        # their own, so an offset only identifies a definition when it is the
        # declared start of one. Anything else (a payload byte, an offset in the
        # middle of a definition, a byte borrowed from another element) stays
        # unresolved instead of being read as a definition.
        return DefinitionReference(
            kind=kind,
            value=value,
            offset=offset,
            state=ReferenceState.UNRESOLVED,
            provider_id=provider_id,
            reason="offset is not the start of a declared definition",
        )

    identifier = getattr(candidate.header, IDENTIFIER_FIELDS[kind])
    if identifier != value:
        return DefinitionReference(
            kind=kind,
            value=value,
            offset=offset,
            state=ReferenceState.CONFLICT,
            provider_id=provider_id,
            candidates=(candidate.definition,) if candidate.definition is not None else (),
            candidate_offsets=(candidate.offset,),
            reason=f"definition declares identifier {identifier} but the event records {value}",
        )

    return DefinitionReference(
        kind=kind,
        value=value,
        offset=offset,
        state=ReferenceState.RESOLVED,
        provider_id=provider_id,
        definition=candidate.definition,
        header=candidate.header,
    )


def _event_definition(
    wevt: WEVT, provider_id: UUID, item: _DeclaredDefinition, by_kind: dict[str, dict[int, _DeclaredDefinition]]
) -> EventDefinition:
    """Build a fully referenced definition record for one ``EVNT`` element."""
    header = item.header
    return EventDefinition(
        identity=EventIdentity(provider_id=provider_id, event_id=header.id, version=header.version),
        offset=item.offset,
        provider_offset=wevt.offset,
        header=header,
        channel=_resolve_channel(provider_id, header.channel, by_kind["CHAN"]),
        task=_resolve_offset(wevt, provider_id, "TASK", header.task, header.task_offset, by_kind["TASK"]),
        opcode=_resolve_offset(wevt, provider_id, "OPCO", header.opcode, header.opcode_offset, by_kind["OPCO"]),
        level=_resolve_offset(wevt, provider_id, "LEVL", header.level, header.level_offset, by_kind["LEVL"]),
        definition=item.definition,
    )


def event_definitions_from_wevt(wevt: WEVT) -> Iterator[EventDefinition]:
    """Yield the event definitions published by a single provider.

    Every definition keeps the identity of the provider it was declared in, and
    its references are resolved only against that provider's declared elements.
    The provider's normal traversal is left untouched.
    """
    provider_id = wevt.provider_id
    events, by_kind = _provider_definitions(wevt)

    for item in events:
        yield _event_definition(wevt, provider_id, item, by_kind)
