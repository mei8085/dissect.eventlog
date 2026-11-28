"""Task evidence cross-reference for WEVT instrumentation manifests.

The numeric identifier and the display name of a task only have meaning inside the
provider that declared them. A task definition additionally carries a localisation
message reference (message table identifier and MUI GUID) that identifies message
material, which is a different identity than the task itself.

The evidence records in this module keep those identities apart:

* :class:`TaskIdentity` scopes a numeric task identifier to its provider.
* :class:`TaskEvidence` pairs that identity with a name and the :class:`TaskNameSource`
  it was read from, plus the task definition's own manifest offset.
* :class:`MessageReference` exposes the message table identifier and MUI GUID as a
  separate object, independent from the task name.

Message material is never substituted with the task name: an unresolved reference
simply reports that it is unresolved while the original identifiers remain untouched.
Tasks that share a name remain separate records, and tasks without any message
reference keep their own provable facts instead of borrowing those of a neighbour.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
from enum import Enum
from typing import TYPE_CHECKING
from uuid import UUID

import dissect.eventlog.wevt.wevt_object as wevt_objects
from dissect.eventlog.wevt.c_wevt import c_wevt

if TYPE_CHECKING:
    from collections.abc import Iterable, Iterator

    from dissect.eventlog.wevt.wevt import WEVT, WEVT_TYPE
    from dissect.eventlog.wevt.wevt_object import TASK


#: Well-known "message table identifier not set" value from the binary format.
MESSAGE_TABLE_UNSET = 0xFFFFFFFF

#: Size of a single task definition, as described by the binary format.
TASK_DEFINITION_SIZE = len(c_wevt.TASK())

#: The all-zero GUID that accompanies an unset message table identifier.
EMPTY_GUID = UUID(int=0)


class TaskNameSource(str, Enum):
    """Where a task's display name came from."""

    #: The name was read from the inline data item of the task definition.
    MANIFEST = "manifest"
    #: The name came from resolved message material.
    #:
    #: This library does not resolve external message resources, so this source is not
    #: produced today. It exists to keep a name's origin distinguishable from the
    #: message reference itself, which is a separate identity.
    MESSAGE = "message"
    #: No name could be obtained for the task definition.
    MISSING = "missing"


class MessageReferenceState(str, Enum):
    """The state of a task's localisation message reference."""

    #: No message reference was recorded in the task definition.
    ABSENT = "absent"
    #: A message reference exists, but its message text has not been resolved.
    UNRESOLVED = "unresolved"


@dataclass(frozen=True, slots=True)
class MessageReference:
    """The localisation message reference stored in a task definition.

    The message table identifier is scoped to the provider and the MUI GUID identifies
    the message resource; together they locate message material. This is deliberately a
    separate object from the task name and task identity: an unresolved reference is not
    filled in with the task name, and its raw identifiers are never overwritten by
    display text.
    """

    message_table_id: int
    mui_id: UUID

    @classmethod
    def from_task(cls, task: TASK) -> MessageReference:
        """Build a reference from a parsed task definition."""
        return cls(message_table_id=task.message_table_id, mui_id=task.mui_id)

    @property
    def state(self) -> MessageReferenceState:
        """Whether a reference was recorded at all."""
        if self.message_table_id == MESSAGE_TABLE_UNSET and self.mui_id == EMPTY_GUID:
            return MessageReferenceState.ABSENT
        return MessageReferenceState.UNRESOLVED

    @property
    def is_set(self) -> bool:
        """Whether the task definition recorded a message reference."""
        return self.state is not MessageReferenceState.ABSENT

    @property
    def text(self) -> None:
        """The resolved message text, or ``None`` when it has not been resolved.

        Message text is never derived from the task name, so this stays ``None`` until
        message material is actually resolved.
        """
        return None


@dataclass(frozen=True, slots=True)
class TaskIdentity:
    """The identity of a task definition: its provider and numeric task identifier.

    The numeric identifier is only meaningful within the provider that declares it, so
    both parts together are required to identify a task.
    """

    provider_id: UUID
    task_id: int


@dataclass(frozen=True, slots=True)
class TaskEvidence:
    """All provable facts about a single task definition.

    Attributes:
        identity: The provider-scoped task identity.
        name: The task's display name, or ``None`` when no name could be obtained.
        name_source: Where :attr:`name` was read from.
        name_offset: Absolute offset of the inline name data item in the manifest, or
            ``None`` when no inline name was read.
        message: The task's localisation message reference, kept separate from the name.
        offset: Absolute offset of the task definition in the manifest.
        provider_offset: Absolute offset of the provider's WEVT section.
        definition: The original manifest object the evidence was read from, or ``None``
            when its inline name could not be read.
    """

    identity: TaskIdentity
    name: str | None
    name_source: TaskNameSource
    name_offset: int | None
    message: MessageReference
    offset: int
    provider_offset: int
    definition: TASK | None = field(default=None, compare=False, repr=False)

    @property
    def provider_id(self) -> UUID:
        """The identifier of the provider that owns this task."""
        return self.identity.provider_id

    @property
    def task_id(self) -> int:
        """The numeric task identifier, scoped to :attr:`provider_id`."""
        return self.identity.task_id

    @property
    def message_table_id(self) -> int:
        """The raw message table identifier recorded for this task."""
        return self.message.message_table_id

    @property
    def mui_id(self) -> UUID:
        """The raw MUI GUID recorded for this task.

        This GUID is the localisation resource identifier from the task definition; it
        belongs to the message reference identity, not to the provider-scoped numeric
        task identity, and it is never replaced by the task name.
        """
        return self.message.mui_id


class TaskEvidenceCollection(Sequence[TaskEvidence]):
    """An ordered collection of task evidence.

    Evidence is kept in encounter order and is never merged or de-duplicated by name:
    equally named tasks remain separate records, and their provider-scoped identities
    are what makes them addressable.
    """

    def __init__(self, evidence: Iterable[TaskEvidence] = ()):
        self._evidence = tuple(evidence)

    def __iter__(self) -> Iterator[TaskEvidence]:
        return iter(self._evidence)

    def __len__(self) -> int:
        return len(self._evidence)

    def __getitem__(self, index: int | slice) -> TaskEvidence | tuple[TaskEvidence, ...]:
        return self._evidence[index]

    def __repr__(self) -> str:
        return f"{self.__class__.__name__}({list(self._evidence)!r})"

    @property
    def providers(self) -> tuple[UUID, ...]:
        """The providers with at least one task, in encounter order."""
        seen: dict[UUID, None] = {}
        for item in self._evidence:
            seen.setdefault(item.provider_id, None)
        return tuple(seen)

    def for_provider(self, provider_id: UUID) -> TaskEvidenceCollection:
        """Return the evidence belonging to ``provider_id``."""
        return TaskEvidenceCollection(item for item in self._evidence if item.provider_id == provider_id)

    def find(self, provider_id: UUID | TaskIdentity, task_id: int | None = None) -> tuple[TaskEvidence, ...]:
        """Return all evidence matching a provider-scoped task identity.

        Multiple records are returned if the resource declares the same task identifier
        more than once, so no evidence is silently dropped.
        """
        if isinstance(provider_id, TaskIdentity):
            identity = provider_id
        elif task_id is not None:
            identity = TaskIdentity(provider_id=provider_id, task_id=task_id)
        else:
            raise TypeError("task_id is required when provider_id is not a TaskIdentity")

        return tuple(item for item in self._evidence if item.identity == identity)

    def get(self, provider_id: UUID | TaskIdentity, task_id: int | None = None) -> TaskEvidence | None:
        """Return the first evidence matching a provider-scoped task identity, if any."""
        matches = self.find(provider_id, task_id)
        return matches[0] if matches else None

    def by_name(self, name: str) -> tuple[TaskEvidence, ...]:
        """Return every record carrying ``name``.

        Because names are not unique across providers (or even within one), all matches
        are returned in encounter order instead of being collapsed into a single result.
        """
        return tuple(item for item in self._evidence if item.name == name)

    def message_references(self) -> tuple[tuple[TaskIdentity, MessageReference], ...]:
        """Return the message reference of every task that recorded one.

        Tasks without a message reference are omitted here; their provable facts remain
        available through the individual :class:`TaskEvidence` records.
        """
        return tuple((item.identity, item.message) for item in self._evidence if item.message.is_set)

    def grouped_by_provider(self) -> dict[UUID, tuple[TaskEvidence, ...]]:
        """Group the evidence by provider, preserving encounter order."""
        grouped: dict[UUID, list[TaskEvidence]] = {}
        for item in self._evidence:
            grouped.setdefault(item.provider_id, []).append(item)
        return {provider_id: tuple(items) for provider_id, items in grouped.items()}


def _read_inline_name(wevt_type: WEVT_TYPE, data_offset: int) -> str | None:
    """Read the inline name data item a task definition points at.

    The data item must lie inside the provider element's declared payload. If it does
    not, or if it cannot be decoded, no name is reported: bytes outside the declared
    section are never borrowed to fabricate one.
    """
    payload_start = wevt_type.offset + len(wevt_type.header)
    relative_offset = data_offset - payload_start
    if relative_offset < 0 or relative_offset >= len(wevt_type.payload):
        return None

    try:
        name = c_wevt.DATA_ITEM(wevt_type.payload[relative_offset:]).name.rstrip("\x00")
    except (EOFError, ValueError):
        return None

    return name or None


def task_evidence_from_task(provider_id: UUID, provider_offset: int, task: TASK) -> TaskEvidence:
    """Build the evidence record for a task definition that parsed as an object."""
    name = task.name or None

    return TaskEvidence(
        identity=TaskIdentity(provider_id=provider_id, task_id=task.id),
        name=name,
        name_source=TaskNameSource.MANIFEST if name else TaskNameSource.MISSING,
        name_offset=task.header.data_offset if name else None,
        message=MessageReference.from_task(task),
        offset=task.offset,
        provider_offset=provider_offset,
        definition=task,
    )


def task_evidence_from_type(provider_id: UUID, provider_offset: int, wevt_type: WEVT_TYPE) -> Iterator[TaskEvidence]:
    """Yield evidence for every readable task definition in a single ``TASK`` element.

    The definition header is read first so that the provider-scoped identity and the
    message reference remain available even when the inline name cannot be read. The
    original manifest object is attached only when the task itself parsed successfully.
    """
    payload_start = wevt_type.offset + len(wevt_type.header)

    for index in range(wevt_type.nr_of_items):
        item_offset = index * TASK_DEFINITION_SIZE
        data = wevt_type.payload[item_offset:]

        try:
            task_header = c_wevt.TASK(data)
        except EOFError:
            # The definition header itself is not present in this element; nothing
            # further is provable for the remaining definitions either.
            return

        name = _read_inline_name(wevt_type, task_header.data_offset)
        if name is not None:
            try:
                task = wevt_objects.TASK(payload_start + item_offset, data)
            except (EOFError, ValueError):
                task = None

            if task is not None:
                yield task_evidence_from_task(provider_id, provider_offset, task)
                continue

        yield TaskEvidence(
            identity=TaskIdentity(provider_id=provider_id, task_id=task_header.id),
            name=name,
            name_source=TaskNameSource.MANIFEST if name is not None else TaskNameSource.MISSING,
            name_offset=task_header.data_offset if name is not None else None,
            message=MessageReference(
                message_table_id=task_header.message_table_id,
                mui_id=UUID(bytes_le=task_header.mui_id),
            ),
            offset=payload_start + item_offset,
            provider_offset=provider_offset,
        )


def task_evidence_from_wevt(wevt: WEVT) -> Iterator[TaskEvidence]:
    """Yield evidence for every task definition declared by a single provider."""
    for wevt_type in wevt:
        if wevt_type.signature != "TASK":
            continue

        yield from task_evidence_from_type(wevt.provider_id, wevt.offset, wevt_type)
