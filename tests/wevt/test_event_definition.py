"""Tests for event definition lookup in WEVT instrumentation manifests.

An event definition is identified by its provider, its event identifier and its
version, and it references the channel, task, opcode and level definitions that
give those values their meaning. These tests build manifests by hand so that
references can be placed deliberately, and check that:

* the identity keeps the provider, event identifier and version together;
* equally numbered definitions remain separately addressable;
* references are resolved against the declared source and nothing else;
* missing or conflicting references keep their raw value and offset instead of
  being completed from an adjacent definition or a neighbouring provider;
* the existing manifest traversal keeps returning the same results.
"""

from __future__ import annotations

from io import BytesIO
from typing import TYPE_CHECKING, Any
from uuid import UUID

import pytest

from dissect.eventlog.wevt import CRIM, EventIdentity, ReferenceState
from dissect.eventlog.wevt.c_wevt import c_wevt
from tests._utils import create_data_item, create_header
from tests.conftest import absolute_path

if TYPE_CHECKING:
    from collections.abc import Callable, Sequence

    from dissect.eventlog.wevt import EventDefinitions

PROVIDER_X = UUID("11111111-1111-1111-1111-111111111111")
PROVIDER_Y = UUID("22222222-2222-2222-2222-222222222222")

CRIM_HEADER_SIZE = 16
EVENT_DESCRIPTOR_SIZE = 20
WEVT_HEADER_SIZE = 16
WEVT_TYPES_SIZE = 8
WEVT_TYPE_HEADER_SIZE = 12
EVNT_PREFIX_SIZE = 4

CHAN_SIZE = len(c_wevt.CHAN())
TASK_SIZE = len(c_wevt.TASK())
OPCO_SIZE = len(c_wevt.OPCO())
LEVL_SIZE = len(c_wevt.LEVL())
EVNT_SIZE = len(c_wevt.EVNT())

MESSAGE_TABLE_UNSET = 0xFFFFFFFF
EMPTY_GUID = b"\x00" * 16


def _entries_size(signature: str, count: int, data_size: int = 0) -> int:
    strides = {"CHAN": CHAN_SIZE, "TASK": TASK_SIZE, "OPCO": OPCO_SIZE, "LEVL": LEVL_SIZE, "EVNT": EVNT_SIZE}
    prefix = EVNT_PREFIX_SIZE if signature == "EVNT" else 0
    return WEVT_TYPE_HEADER_SIZE + prefix + strides[signature] * count + data_size


def _named_element(
    signature: str,
    entries: Sequence[dict[str, Any]],
    offset: int,
) -> tuple[bytes, list[int]]:
    """Build the payload of a named definition element at ``offset``.

    The definition headers come first and an 8-byte aligned data item with the
    entry name follows, exactly as a compiled manifest lays it out. Returns the
    payload (without the element header) and the absolute offset of each entry.
    """
    stride = {"CHAN": CHAN_SIZE, "TASK": TASK_SIZE, "OPCO": OPCO_SIZE, "LEVL": LEVL_SIZE}[signature]
    base = offset + WEVT_TYPE_HEADER_SIZE
    data_start = base + stride * len(entries)

    headers = b""
    data = b""
    entry_offsets: list[int] = []
    for index, entry in enumerate(entries):
        entry_offsets.append(base + index * stride)
        data_offset = data_start + len(data)
        if signature == "CHAN":
            header = create_header(
                "CHAN",
                id=entry.get("id", 0),
                data_offset=data_offset,
                nr=entry.get("nr", 0),
                message_table_id=entry.get("message_table_id", MESSAGE_TABLE_UNSET),
            ).dumps()
        elif signature == "TASK":
            header = create_header(
                "TASK",
                id=entry["id"],
                message_table_id=entry.get("message_table_id", MESSAGE_TABLE_UNSET),
                mui_id=entry.get("mui_id", EMPTY_GUID),
                data_offset=data_offset,
            ).dumps()
        elif signature == "OPCO":
            header = create_header(
                "OPCO",
                task_id=entry.get("task_id", 0),
                value=entry["value"],
                message_table_id=entry.get("message_table_id", MESSAGE_TABLE_UNSET),
                data_offset=data_offset,
            ).dumps()
        else:
            header = create_header(
                "LEVL",
                id=entry["id"],
                message_table_id=entry.get("message_table_id", MESSAGE_TABLE_UNSET),
                data_offset=data_offset,
            ).dumps()

        headers += header
        data += create_data_item(entry["name"])

    return headers + data, entry_offsets


def _build_section(
    section_offset: int,
    *,
    channels: Sequence[dict[str, Any]] = (),
    tasks: Sequence[dict[str, Any]] = (),
    opcodes: Sequence[dict[str, Any]] = (),
    levels: Sequence[dict[str, Any]] = (),
    events: Sequence[dict[str, Any]] = (),
    descriptor_order: Sequence[int] | None = None,
) -> bytes:
    """Build a provider's WEVT section at ``section_offset``.

    Definition entries are plain dicts. Events carry ``id`` and ``version`` plus
    optional raw values (``channel``, ``task``, ``opcode``, ``level``) and
    optional absolute ``task_offset`` / ``opcode_offset`` / ``level_offset``
    overrides. Tasks, opcodes, levels and channels carry ``name`` and are given
    an inline data item, as a compiled manifest does.

    When no override is given, an offset points at the definition carrying the
    raw value, which is what a well-formed manifest records. ``descriptor_order``
    permutes the provider element descriptors while the element bytes stay
    physically in place.
    """
    kinds = [
        ("CHAN", channels),
        ("TASK", tasks),
        ("OPCO", opcodes),
        ("LEVL", levels),
        ("EVNT", events),
    ]
    present = [(signature, entries) for signature, entries in kinds if entries]

    header_size = WEVT_HEADER_SIZE + WEVT_TYPES_SIZE * len(present)
    offsets: dict[str, int] = {}
    cursor = section_offset + header_size
    for signature, entries in present:
        offsets[signature] = cursor
        if signature == "EVNT":
            cursor += _entries_size(signature, len(entries))
        else:
            data_size = sum(len(create_data_item(entry["name"])) for entry in entries)
            cursor += _entries_size(signature, len(entries), data_size)

    def element_header(signature: bytes, size: int, count: int) -> bytes:
        return create_header("WEVT_TYPE", signature=signature, size=size, nr_of_items=count).dumps()

    blobs: list[tuple[str, bytes]] = []
    starts: dict[str, list[int]] = {}

    for signature in ("CHAN", "TASK", "OPCO", "LEVL"):
        entries = {"CHAN": channels, "TASK": tasks, "OPCO": opcodes, "LEVL": levels}[signature]
        if not entries:
            continue

        payload, starts[signature] = _named_element(signature, entries, offsets[signature])
        size = WEVT_TYPE_HEADER_SIZE + len(payload)
        blob = element_header(signature.encode(), size, len(entries)) + payload
        blobs.append((signature, blob))

    task_offsets = (
        {entry["id"]: offset for entry, offset in zip(tasks, starts.get("TASK", ()), strict=False)} if tasks else {}
    )
    opcode_offsets = (
        {entry["value"]: offset for entry, offset in zip(opcodes, starts.get("OPCO", ()), strict=False)}
        if opcodes
        else {}
    )
    level_offsets = (
        {entry["id"]: offset for entry, offset in zip(levels, starts.get("LEVL", ()), strict=False)} if levels else {}
    )

    if events:
        headers = b""
        for entry in events:
            task = entry.get("task", 0)
            opcode = entry.get("opcode", 0)
            level = entry.get("level", 0)
            headers += create_header(
                "EVNT",
                id=entry["id"],
                version=entry["version"],
                channel=entry.get("channel", 0),
                level=level,
                opcode=opcode,
                task=task,
                keyword=entry.get("keyword", 0),
                message_table_id=entry.get("message_table_id", MESSAGE_TABLE_UNSET),
                template_offset=entry.get("template_offset", 0),
                opcode_offset=entry.get("opcode_offset", opcode_offsets.get(opcode, 0)),
                level_offset=entry.get("level_offset", level_offsets.get(level, 0)),
                task_offset=entry.get("task_offset", task_offsets.get(task, 0)),
                data_counter=entry.get("data_counter", 0),
                data_offset=entry.get("data_offset", 0),
                flags=entry.get("flags", 0),
            ).dumps()
        blob = b"\x00" * EVNT_PREFIX_SIZE + headers
        blob = element_header(b"EVNT", WEVT_TYPE_HEADER_SIZE + len(blob), len(events)) + blob
        blobs.append(("EVNT", blob))

    descriptors = [
        c_wevt.WEVT_TYPES(type=index, offset=offsets[signature]) for index, (signature, _) in enumerate(blobs)
    ]
    if descriptor_order is not None:
        order = [index for index in descriptor_order if index < len(descriptors)]
        order += [index for index in range(len(descriptors)) if index not in order]
        descriptors = [descriptors[index] for index in order]
        for index, descriptor in enumerate(descriptors):
            descriptor.type = index

    body = b"".join(blob for _, blob in blobs)
    header = create_header(
        "WEVT",
        signature=b"WEVT",
        size=header_size + len(body),
        message_table_id=MESSAGE_TABLE_UNSET,
        nr_of_types=len(descriptors),
        types=descriptors,
    ).dumps()
    return header + body


def _resource(
    sections: Sequence[tuple[UUID, Callable[[int], bytes]]], directory_order: Sequence[int] | None = None
) -> bytes:
    """Build a CRIM resource from ``sections`` laid out physically in order.

    Each section builder receives its absolute offset. ``directory_order``
    permutes only the CRIM provider directory, leaving the physical layout in
    place, so attribution can be checked against a directory that disagrees with
    the physical order.
    """
    cursor = CRIM_HEADER_SIZE + EVENT_DESCRIPTOR_SIZE * len(sections)
    starts = []
    for _, build in sections:
        starts.append(cursor)
        cursor += len(build(0))

    blobs = [build(start) for (_, build), start in zip(sections, starts, strict=True)]
    order = list(range(len(sections))) if directory_order is None else list(directory_order)

    entries = [c_wevt.Event_Descriptor(ProviderId=sections[index][0].bytes_le, offset=starts[index]) for index in order]
    header = c_wevt.CRIM_HEADER(
        signature=b"CRIM",
        size=cursor,
        unknown=0,
        providers=len(entries),
        event_providers=entries,
    ).dumps()
    return header + b"".join(blobs)


def _single_provider_resource(**kwargs: Any) -> bytes:
    return _resource([(PROVIDER_X, lambda offset: _build_section(offset, **kwargs))])


def _definitions(blob: bytes) -> EventDefinitions:
    return CRIM(BytesIO(blob)).event_definitions()


def _definition_offsets(section_offset: int, **kwargs: Any) -> dict[str, list[int]]:
    """Absolute offsets of every definition, using the same element set as ``kwargs``.

    The offsets of a definition depend on which element types the section holds,
    so a probe must pass the same keywords as the final build to line up.
    """
    blob = _build_section(section_offset, **kwargs)
    descriptor = c_wevt.WEVT(bytes(blob))
    strides = {"CHAN": CHAN_SIZE, "TASK": TASK_SIZE, "OPCO": OPCO_SIZE, "LEVL": LEVL_SIZE, "EVNT": EVNT_SIZE}
    result: dict[str, list[int]] = {}
    for descriptor_entry in descriptor.types:
        relative = descriptor_entry.offset - section_offset
        signature = blob[relative : relative + 4].decode()
        if signature not in strides:
            continue
        prefix = EVNT_PREFIX_SIZE if signature == "EVNT" else 0
        base = descriptor_entry.offset + WEVT_TYPE_HEADER_SIZE + prefix
        element = c_wevt.WEVT_TYPE(bytes(blob[relative:]))
        result[signature] = [base + index * strides[signature] for index in range(element.nr_of_items)]
    return result


def test_identity_keeps_provider_event_id_and_version() -> None:
    """Provider, event identifier and version together identify a definition."""
    blob = _single_provider_resource(
        tasks=[{"id": 1, "name": "Task"}],
        events=[
            {"id": 100, "version": 0, "task": 1},
            {"id": 100, "version": 1, "task": 1},
            {"id": 100, "version": 2, "task": 1},
        ],
    )
    definitions = _definitions(blob)

    assert [item.identity for item in definitions] == [
        EventIdentity(provider_id=PROVIDER_X, event_id=100, version=0),
        EventIdentity(provider_id=PROVIDER_X, event_id=100, version=1),
        EventIdentity(provider_id=PROVIDER_X, event_id=100, version=2),
    ]
    assert definitions.versions(PROVIDER_X, 100) == (0, 1, 2)
    assert definitions.event_ids(PROVIDER_X) == (100,)

    version_1 = definitions.find(PROVIDER_X, 100, version=1)
    assert len(version_1) == 1
    assert version_1[0].version == 1


def test_same_number_definitions_coexist() -> None:
    """Two definitions with the same identifier and version are separate records."""
    blob = _single_provider_resource(
        tasks=[{"id": 1, "name": "First"}, {"id": 2, "name": "Second"}],
        events=[
            {"id": 7, "version": 0, "task": 1},
            {"id": 7, "version": 0, "task": 2},
        ],
    )
    definitions = _definitions(blob)

    matches = definitions.find(PROVIDER_X, 7, 0)
    assert len(matches) == 2
    assert {item.task.name for item in matches} == {"First", "Second"}

    # Collapsing the identity would drop evidence, so the explicit single-result
    # accessor only hands out the lowest-offset record.
    assert definitions.get(PROVIDER_X, 7, 0) is matches[0]

    for item in matches:
        assert definitions.by_offset(item.offset) is item
        assert definitions.find(PROVIDER_X, offset=item.offset) == (item,)


def test_references_point_at_their_declared_source() -> None:
    """Channel, task, opcode and level resolve to the provider's own definitions."""
    blob = _single_provider_resource(
        channels=[{"id": 0, "nr": 16, "name": "Provider/Operational"}],
        tasks=[{"id": 101, "name": "Autostart"}],
        opcodes=[{"task_id": 0, "value": 1, "name": "win:Start"}],
        levels=[{"id": 4, "name": "win:Informational"}],
        events=[{"id": 101, "version": 0, "channel": 16, "task": 101, "opcode": 1, "level": 4}],
    )
    definition = _definitions(blob)[0]

    assert definition.channel.state is ReferenceState.RESOLVED
    assert definition.channel.value == 16
    assert definition.channel.name == "Provider/Operational"
    assert definition.channel.provider_id == PROVIDER_X
    assert definition.channel_definition is definition.channel.definition

    assert definition.task.state is ReferenceState.RESOLVED
    assert definition.task.value == 101
    assert definition.task.name == "Autostart"
    assert definition.task.offset == definition.task_definition.offset
    assert definition.task.identifier == 101

    assert definition.opcode.state is ReferenceState.RESOLVED
    assert definition.opcode.name == "win:Start"
    assert definition.opcode.identifier == 1

    assert definition.level.state is ReferenceState.RESOLVED
    assert definition.level.name == "win:Informational"
    assert definition.level.identifier == 4

    assert definition.identity == EventIdentity(provider_id=PROVIDER_X, event_id=101, version=0)
    assert definition.channel_value == 16
    assert definition.task_value == 101
    assert definition.opcode_value == 1
    assert definition.level_value == 4


def test_missing_reference_is_not_filled_in() -> None:
    """A definition that records no offsets keeps that fact and its raw values."""
    blob = _single_provider_resource(
        channels=[{"id": 0, "nr": 8, "name": "System"}],
        tasks=[{"id": 5, "name": "SomeTask"}],
        levels=[{"id": 4, "name": "win:Informational"}],
        events=[{"id": 1, "version": 0, "channel": 0, "task": 5, "level": 4, "task_offset": 0, "level_offset": 0}],
    )
    definition = _definitions(blob)[0]

    assert definition.channel.state is ReferenceState.ABSENT
    assert definition.channel.value == 0
    assert definition.channel.definition is None
    assert definition.channel_name is None
    assert definition.channel_definition is None

    assert definition.task.state is ReferenceState.ABSENT
    assert definition.task.value == 5
    assert definition.task.offset == 0
    assert definition.task.definition is None
    assert definition.task_definition is None

    assert definition.level.state is ReferenceState.ABSENT
    assert definition.level.definition is None


def test_offset_inside_a_neighbouring_definition_is_unresolved() -> None:
    """An offset that is not a declared definition start is not read as one."""
    section_offset = CRIM_HEADER_SIZE + EVENT_DESCRIPTOR_SIZE
    tasks = [{"id": 1, "name": "First"}, {"id": 2, "name": "Second"}]
    events = [{"id": 9, "version": 0, "task": 2, "task_offset": 0}]
    probe = _definition_offsets(section_offset, tasks=tasks, events=events)
    second_task_offset = probe["TASK"][1]
    events[0]["task_offset"] = second_task_offset + 4

    blob = _resource([(PROVIDER_X, lambda offset: _build_section(offset, tasks=tasks, events=events))])
    definition = _definitions(blob)[0]

    assert definition.task.state is ReferenceState.UNRESOLVED
    assert definition.task.value == 2
    assert definition.task.offset == second_task_offset + 4
    assert definition.task.definition is None


def test_conflicting_identifier_is_reported_not_substituted() -> None:
    """A declared definition that declares another identifier is a conflict."""
    section_offset = CRIM_HEADER_SIZE + EVENT_DESCRIPTOR_SIZE
    tasks = [{"id": 1, "name": "First"}, {"id": 2, "name": "Second"}]
    events = [{"id": 9, "version": 0, "task": 1, "task_offset": 0}]
    probe = _definition_offsets(section_offset, tasks=tasks, events=events)
    second_task_offset = probe["TASK"][1]
    events[0]["task_offset"] = second_task_offset

    blob = _resource([(PROVIDER_X, lambda offset: _build_section(offset, tasks=tasks, events=events))])
    definition = _definitions(blob)[0]

    assert definition.task.state is ReferenceState.CONFLICT
    assert definition.task.value == 1
    assert definition.task.offset == second_task_offset
    assert definition.task.definition is None
    assert definition.task.candidate_offsets == (second_task_offset,)


def test_channel_value_without_a_definition_is_unresolved() -> None:
    """A channel value no declared channel carries stays unresolved."""
    blob = _single_provider_resource(
        channels=[{"id": 0, "nr": 8, "name": "System"}],
        events=[{"id": 1, "version": 0, "channel": 16}],
    )
    definition = _definitions(blob)[0]

    assert definition.channel.state is ReferenceState.UNRESOLVED
    assert definition.channel.value == 16
    assert definition.channel.definition is None


def test_channel_value_claimed_twice_is_a_conflict() -> None:
    """Two channels declaring the same value are reported, never merged."""
    blob = _single_provider_resource(
        channels=[{"id": 0, "nr": 16, "name": "First"}, {"id": 1, "nr": 16, "name": "Second"}],
        events=[{"id": 1, "version": 0, "channel": 16}],
    )
    definition = _definitions(blob)[0]

    assert definition.channel.state is ReferenceState.CONFLICT
    assert definition.channel.value == 16
    assert definition.channel.definition is None
    assert len(definition.channel.candidates) == 2
    assert len(definition.channel.candidate_offsets) == 2


def test_references_never_cross_provider_boundaries() -> None:
    """Definitions of another provider are not used to complete a reference."""
    section_offset = CRIM_HEADER_SIZE + 2 * EVENT_DESCRIPTOR_SIZE
    provider_x = _build_section(section_offset, events=[{"id": 1, "version": 0, "channel": 16}])
    provider_y_offset = section_offset + len(provider_x)
    y_events = [{"id": 2, "version": 0, "channel": 16, "task": 1}]
    y_tasks = [{"id": 1, "name": "Y/Task"}]
    y_offsets = _definition_offsets(
        provider_y_offset,
        channels=[{"id": 0, "nr": 16, "name": "Y/Channel"}],
        tasks=y_tasks,
        events=y_events,
    )
    y_task_offset = y_offsets["TASK"][0]
    provider_y = _build_section(
        provider_y_offset,
        channels=[{"id": 0, "nr": 16, "name": "Y/Channel"}],
        tasks=y_tasks,
        events=y_events,
    )
    provider_x = _build_section(
        section_offset,
        events=[{"id": 1, "version": 0, "channel": 16, "task": 1, "task_offset": y_task_offset}],
    )
    assert len(provider_x)

    blob = _resource(
        [
            (PROVIDER_X, lambda offset: provider_x),
            (PROVIDER_Y, lambda offset: provider_y),
        ]
    )
    definitions = _definitions(blob)
    x_definition = definitions.for_provider(PROVIDER_X)[0]

    assert x_definition.channel.state is ReferenceState.UNRESOLVED
    assert x_definition.channel.value == 16
    assert x_definition.task.state is ReferenceState.UNRESOLVED
    assert x_definition.task.value == 1
    assert x_definition.task.offset == y_task_offset
    assert x_definition.task.definition is None

    y_definition = definitions.for_provider(PROVIDER_Y)[0]
    assert y_definition.channel.state is ReferenceState.RESOLVED
    assert y_definition.channel.name == "Y/Channel"
    assert y_definition.task.state is ReferenceState.RESOLVED
    assert y_definition.task.name == "Y/Task"


@pytest.mark.parametrize("reversed_directory", [False, True])
def test_directory_order_does_not_change_attribution(reversed_directory: bool) -> None:
    """Swapping the CRIM directory leaves every provider its own definitions."""
    section_offset = CRIM_HEADER_SIZE + 2 * EVENT_DESCRIPTOR_SIZE
    provider_x = _build_section(
        section_offset,
        tasks=[{"id": 1, "name": "X/Task"}],
        events=[{"id": 1, "version": 0, "task": 1}],
    )
    provider_y_offset = section_offset + len(provider_x)
    provider_y = _build_section(
        provider_y_offset,
        tasks=[{"id": 1, "name": "Y/Task"}],
        events=[{"id": 1, "version": 0, "task": 1}],
    )
    sections = [
        (PROVIDER_X, lambda offset: provider_x),
        (PROVIDER_Y, lambda offset: provider_y),
    ]
    blob = _resource(sections, directory_order=[1, 0] if reversed_directory else None)
    definitions = _definitions(blob)

    assert definitions.find(PROVIDER_X, 1, 0)[0].task.name == "X/Task"
    assert definitions.find(PROVIDER_Y, 1, 0)[0].task.name == "Y/Task"

    expected_order = (PROVIDER_Y, PROVIDER_X) if reversed_directory else (PROVIDER_X, PROVIDER_Y)
    assert definitions.providers == expected_order


@pytest.mark.parametrize("descriptor_order", [None, [1, 0]])
def test_descriptor_order_does_not_change_resolution(descriptor_order: list[int] | None) -> None:
    """The order of element descriptors inside a provider changes nothing."""
    blob = _single_provider_resource(
        tasks=[{"id": 1, "name": "Task"}],
        opcodes=[{"task_id": 0, "value": 1, "name": "win:Start"}],
        events=[{"id": 1, "version": 0, "task": 1, "opcode": 1}],
        descriptor_order=descriptor_order,
    )
    definition = _definitions(blob)[0]

    assert definition.task.state is ReferenceState.RESOLVED
    assert definition.task.name == "Task"
    assert definition.opcode.state is ReferenceState.RESOLVED
    assert definition.opcode.name == "win:Start"


def _traversal(crim: CRIM) -> list[tuple[UUID, list[tuple[str, int, list[int]]]]]:
    return [
        (
            header.provider_id,
            [(wevt_type.signature, wevt_type.offset, [obj.offset for obj in wevt_type]) for wevt_type in header],
        )
        for header in crim.wevt_headers()
    ]


def test_manifest_traversal_is_unchanged_by_lookup() -> None:
    """Looking up definitions leaves the normal iteration results intact."""
    blob = _single_provider_resource(
        channels=[{"id": 0, "nr": 16, "name": "Channel"}],
        tasks=[{"id": 1, "name": "Task"}],
        events=[{"id": 1, "version": 0, "channel": 16, "task": 1}],
    )
    crim = CRIM(BytesIO(blob))

    before = _traversal(crim)
    definitions = crim.event_definitions()
    after = _traversal(crim)

    assert len(definitions) == 1
    assert before == after


def test_provider_level_lookup_does_not_consume_traversal() -> None:
    """A provider can be traversed again after its definitions were looked up."""
    blob = _single_provider_resource(
        tasks=[{"id": 1, "name": "Task"}],
        events=[{"id": 1, "version": 0, "task": 1}],
    )
    wevt = CRIM(BytesIO(blob)).wevt_headers().__next__()

    first = [(wevt_type.signature, [obj.offset for obj in wevt_type]) for wevt_type in wevt]
    definitions = wevt.event_definitions()
    second = [(wevt_type.signature, [obj.offset for obj in wevt_type]) for wevt_type in wevt]

    assert first == second
    assert len(definitions) == 1
    assert definitions[0].provider_id == PROVIDER_X


def test_collection_accessors() -> None:
    """The collection exposes the usual scoped lookups."""
    blob = _single_provider_resource(
        tasks=[{"id": 1, "name": "Task"}],
        events=[
            {"id": 1, "version": 0, "task": 1},
            {"id": 2, "version": 0, "task": 1},
        ],
    )
    definitions = _definitions(blob)

    assert definitions.providers == (PROVIDER_X,)
    assert definitions.for_provider(PROVIDER_X) == definitions
    assert definitions.for_provider(PROVIDER_Y) == ()
    assert definitions.for_event(PROVIDER_X, 1)[0].event_id == 1
    assert [item.event_id for item in definitions] == [1, 2]
    assert definitions.get(PROVIDER_X, 2).id == 2
    assert definitions.get(PROVIDER_X, 3) is None
    assert definitions.get(EventIdentity(PROVIDER_X, 1, 0)).offset == definitions[0].offset
    assert definitions.find(EventIdentity(PROVIDER_X, 1, 0)) == (definitions[0],)
    assert set(definitions.grouped_by_provider()) == {PROVIDER_X}
    assert definitions[0:1] == (definitions[0],)


def test_real_services_manifest() -> None:
    """The services manifest resolves every reference of every provider it can."""
    with absolute_path("_data/services.wevt").open("rb") as fh:
        definitions = CRIM(fh).event_definitions()

    diagnostic = definitions.for_provider(UUID("0063715b-eeda-4007-9429-ad526f62696e"))
    assert len(diagnostic) == 15
    for definition in diagnostic:
        assert definition.channel.state is ReferenceState.RESOLVED
        assert definition.channel.name == "Microsoft-Windows-Services/Diagnostic"
        assert definition.task.state is ReferenceState.RESOLVED
        assert definition.level.state is ReferenceState.RESOLVED
        assert definition.task.name

    # The System provider records neither offsets nor channel values for its
    # events; nothing may be filled in for it.
    system = definitions.for_provider(UUID("555908d1-a6d7-4695-8e1e-26931d2012f4"))
    assert len(system) == 43
    for definition in system:
        assert definition.channel.state is ReferenceState.ABSENT
        assert definition.task.state is ReferenceState.ABSENT
        assert definition.opcode.state is ReferenceState.ABSENT
        assert definition.level.state is ReferenceState.ABSENT
        assert definition.task_definition is None


def test_real_mpengine_manifest_versions() -> None:
    """Versions of one event identifier are all retrievable from a real manifest."""
    with absolute_path("_data/mpengine_etw.wevt").open("rb") as fh:
        definitions = CRIM(fh).event_definitions()

    provider = UUID("0a002690-3839-4e3a-b3b6-96d8df868d99")
    assert definitions.versions(provider, 1) == (1, 2)
    assert definitions.versions(provider, 2) == (1, 2, 3)

    matches = definitions.find(provider, 2)
    assert len(matches) == 3
    assert {item.version for item in matches} == {1, 2, 3}

    for definition in definitions.for_provider(provider):
        assert definition.task.state is ReferenceState.RESOLVED
        assert definition.opcode.state is ReferenceState.RESOLVED
        assert definition.level.state is ReferenceState.RESOLVED
        assert definition.channel.state is ReferenceState.ABSENT


def test_real_manifests_keep_all_event_definitions() -> None:
    """Every declared EVNT element is exposed exactly once."""
    for path, expected in (("_data/services.wevt", 60), ("_data/mpengine_etw.wevt", 130)):
        with absolute_path(path).open("rb") as fh:
            crim = CRIM(fh)
            declared = sum(
                wevt_type.nr_of_items
                for header in crim.wevt_headers()
                for wevt_type in header
                if wevt_type.signature == "EVNT"
            )
            definitions = crim.event_definitions()

        assert len(definitions) == expected == declared
        assert len({(item.identity, item.offset) for item in definitions}) == expected
