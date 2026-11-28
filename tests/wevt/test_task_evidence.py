"""Tests for the task evidence cross-reference.

Task identifiers and names are only meaningful within the provider that declares them,
while the message table identifier and MUI GUID identify message material. These tests
check that the evidence records keep those identities apart, keep equally named tasks
separate, and never let display text stand in for unresolved message material.
"""

from __future__ import annotations

from io import BytesIO
from uuid import UUID

import pytest

from dissect.eventlog.wevt import CRIM, WEVT_TYPE
from dissect.eventlog.wevt.c_wevt import c_wevt
from dissect.eventlog.wevt.task_evidence import (
    MESSAGE_TABLE_UNSET,
    TASK_DEFINITION_SIZE,
    MessageReference,
    MessageReferenceState,
    TaskEvidenceCollection,
    TaskIdentity,
    TaskNameSource,
    task_evidence_from_type,
)
from tests._utils import create_data_item, create_header
from tests.conftest import absolute_path

PROVIDER_X = UUID("11111111-1111-1111-1111-111111111111")
PROVIDER_Y = UUID("22222222-2222-2222-2222-222222222222")
MUI_A = UUID("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa")
MUI_B = UUID("bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb")
EMPTY_GUID = UUID(int=0)


def _task_header(
    task_id: int,
    data_offset: int,
    message_table_id: int = MESSAGE_TABLE_UNSET,
    mui_id: bytes = EMPTY_GUID.bytes_le,
) -> bytes:
    return create_header(
        "TASK",
        id=task_id,
        message_table_id=message_table_id,
        mui_id=mui_id,
        data_offset=data_offset,
    ).dumps()


def _task_element(offset: int, definitions: list[dict]) -> WEVT_TYPE:
    """Build a ``TASK`` WEVT_TYPE at absolute ``offset`` from ``definitions``.

    Each definition dict has ``id``, optional ``name``, ``message_table_id`` and
    ``mui_id``. When ``name`` is ``None`` the data offset points outside the payload.
    """
    header_size = len(c_wevt.WEVT_TYPE())
    payload_start = offset + header_size
    data_start = payload_start + TASK_DEFINITION_SIZE * len(definitions)

    headers = b""
    data = b""
    for definition in definitions:
        name = definition.get("name")
        if name is None:
            data_offset = payload_start + 0x10000
        else:
            data_offset = data_start + len(data)
            data += create_data_item(name)

        headers += _task_header(
            task_id=definition["id"],
            data_offset=data_offset,
            message_table_id=definition.get("message_table_id", MESSAGE_TABLE_UNSET),
            mui_id=definition.get("mui_id", EMPTY_GUID.bytes_le),
        )

    payload = headers + data
    element_header = create_header(
        "WEVT_TYPE",
        signature=b"TASK",
        size=header_size + len(payload),
        nr_of_items=len(definitions),
    ).dumps()
    return WEVT_TYPE(offset, element_header + payload)


@pytest.fixture
def collection() -> TaskEvidenceCollection:
    provider_x = task_evidence_from_type(
        PROVIDER_X,
        0x1000,
        _task_element(
            0x1000,
            [
                {"id": 1, "name": "Same", "message_table_id": 7, "mui_id": MUI_A.bytes_le},
                {"id": 2, "name": "Same"},
                {"id": 3, "name": None, "message_table_id": 8, "mui_id": MUI_B.bytes_le},
            ],
        ),
    )
    provider_y = task_evidence_from_type(
        PROVIDER_Y,
        0x2000,
        _task_element(0x2000, [{"id": 1, "name": "Same"}]),
    )
    return TaskEvidenceCollection([*provider_x, *provider_y])


def test_identity_is_provider_scoped(collection: TaskEvidenceCollection) -> None:
    """Same numeric task identifier in different providers is a different task."""
    x = collection.find(PROVIDER_X, 1)
    y = collection.find(PROVIDER_Y, 1)

    assert len(x) == 1
    assert len(y) == 1
    assert x[0].identity == TaskIdentity(provider_id=PROVIDER_X, task_id=1)
    assert y[0].identity == TaskIdentity(provider_id=PROVIDER_Y, task_id=1)
    assert x[0].identity != y[0].identity

    assert collection.get(TaskIdentity(provider_id=PROVIDER_Y, task_id=1)) is y[0]
    assert collection.get(PROVIDER_X, 999) is None


def test_same_name_tasks_stay_separate(collection: TaskEvidenceCollection) -> None:
    """Equally named tasks are not merged and each keeps its own identity."""
    matches = collection.by_name("Same")

    assert len(matches) == 3
    assert len({item.identity for item in matches}) == 3
    assert [item.identity for item in matches] == [
        TaskIdentity(provider_id=PROVIDER_X, task_id=1),
        TaskIdentity(provider_id=PROVIDER_X, task_id=2),
        TaskIdentity(provider_id=PROVIDER_Y, task_id=1),
    ]


def test_same_task_id_does_not_cross_providers() -> None:
    """One provider's task id and name do not leak into another provider's record.

    Both providers declare task id 1, but with different names and message references.
    Each record must report only the facts declared by its own provider.
    """
    provider_x = task_evidence_from_type(
        PROVIDER_X,
        0x1000,
        _task_element(0x1000, [{"id": 1, "name": "X task", "message_table_id": 11, "mui_id": MUI_A.bytes_le}]),
    )
    provider_y = task_evidence_from_type(
        PROVIDER_Y,
        0x2000,
        _task_element(0x2000, [{"id": 1, "name": "Y task", "message_table_id": 22, "mui_id": MUI_B.bytes_le}]),
    )
    collection = TaskEvidenceCollection([*provider_x, *provider_y])

    x = collection.get(PROVIDER_X, 1)
    y = collection.get(PROVIDER_Y, 1)

    assert (x.name, x.message_table_id, x.mui_id) == ("X task", 11, MUI_A)
    assert (y.name, y.message_table_id, y.mui_id) == ("Y task", 22, MUI_B)
    assert x.offset == 0x1000 + len(c_wevt.WEVT_TYPE())
    assert y.offset == 0x2000 + len(c_wevt.WEVT_TYPE())


def test_name_source_and_offset(collection: TaskEvidenceCollection) -> None:
    """A name read inline is attributed to the manifest and carries its data offset."""
    task_one = collection.get(PROVIDER_X, 1)
    assert task_one.name == "Same"
    assert task_one.name_source is TaskNameSource.MANIFEST
    assert task_one.name_offset is not None
    assert task_one.offset == 0x1000 + len(c_wevt.WEVT_TYPE())


def test_missing_name_keeps_provable_facts(collection: TaskEvidenceCollection) -> None:
    """A task without a readable name still reports its identity and message reference."""
    task_three = collection.get(PROVIDER_X, 3)

    assert task_three.name is None
    assert task_three.name_source is TaskNameSource.MISSING
    assert task_three.name_offset is None
    assert task_three.identity == TaskIdentity(provider_id=PROVIDER_X, task_id=3)
    assert task_three.message.message_table_id == 8
    assert task_three.message.mui_id == MUI_B
    assert task_three.offset == 0x1000 + len(c_wevt.WEVT_TYPE()) + 2 * TASK_DEFINITION_SIZE


def test_message_reference_is_separate_from_name(collection: TaskEvidenceCollection) -> None:
    """A set message reference is unresolved, never filled in with the task name."""
    task_one = collection.get(PROVIDER_X, 1)

    assert task_one.message.state is MessageReferenceState.UNRESOLVED
    assert task_one.message.is_set
    assert task_one.message.text is None
    assert task_one.message.text != task_one.name
    assert task_one.message.message_table_id == 7
    assert task_one.message.mui_id == MUI_A

    references = dict(collection.message_references())
    assert references[TaskIdentity(provider_id=PROVIDER_X, task_id=1)] == task_one.message
    assert TaskIdentity(provider_id=PROVIDER_X, task_id=2) not in references


def test_absent_message_reference_is_not_invented(collection: TaskEvidenceCollection) -> None:
    """A task without a message reference reports it as absent instead of guessing."""
    task_two = collection.get(PROVIDER_X, 2)

    assert task_two.message.state is MessageReferenceState.ABSENT
    assert not task_two.message.is_set
    assert task_two.message.text is None
    assert task_two.name == "Same"


@pytest.mark.parametrize(
    ("message_table_id", "mui_id", "expected_state"),
    [
        (MESSAGE_TABLE_UNSET, EMPTY_GUID, MessageReferenceState.ABSENT),
        (5, EMPTY_GUID, MessageReferenceState.UNRESOLVED),
        (MESSAGE_TABLE_UNSET, MUI_A, MessageReferenceState.UNRESOLVED),
        (5, MUI_A, MessageReferenceState.UNRESOLVED),
    ],
)
def test_message_reference_states(message_table_id: int, mui_id: UUID, expected_state: MessageReferenceState) -> None:
    reference = MessageReference(message_table_id=message_table_id, mui_id=mui_id)
    assert reference.state is expected_state
    assert reference.is_set is (expected_state is not MessageReferenceState.ABSENT)


def test_grouping_and_provider_views(collection: TaskEvidenceCollection) -> None:
    """Evidence is addressable by provider without losing encounter order."""
    assert collection.providers == (PROVIDER_X, PROVIDER_Y)
    assert [item.task_id for item in collection.for_provider(PROVIDER_X)] == [1, 2, 3]
    assert [item.task_id for item in collection.for_provider(PROVIDER_Y)] == [1]

    grouped = collection.grouped_by_provider()
    assert list(grouped) == [PROVIDER_X, PROVIDER_Y]
    assert [item.task_id for item in grouped[PROVIDER_X]] == [1, 2, 3]


def test_collection_is_stable_after_iteration(collection: TaskEvidenceCollection) -> None:
    """Records are materialised at parse time and do not change on later iteration."""
    first = list(collection)
    second = list(collection)

    assert first == second
    assert [item.identity for item in first] == [item.identity for item in second]


def test_unreadable_name_does_not_borrow_neighbour_payload() -> None:
    """A data offset outside the element's own payload never resolves a name."""
    element = _task_element(0x3000, [{"id": 4, "name": None}])
    evidence = list(task_evidence_from_type(PROVIDER_X, 0x3000, element))

    assert len(evidence) == 1
    assert evidence[0].name is None
    assert evidence[0].name_source is TaskNameSource.MISSING
    assert evidence[0].message.state is MessageReferenceState.ABSENT


def test_truncated_definition_reports_available_definitions() -> None:
    """A truncated element yields the readable definitions and stops without inventing one.

    The first definition header is present, so its identity is still provable even
    though its name data item was cut off. The second definition is not readable at
    all and is not invented from the truncated bytes.
    """
    element = _task_element(0x4000, [{"id": 5, "name": "Readable"}, {"id": 6, "name": "Gone"}])
    truncated_header = create_header(
        "WEVT_TYPE",
        signature=b"TASK",
        size=element.header.size,
        nr_of_items=2,
    ).dumps()
    truncated = WEVT_TYPE(
        0x4000,
        truncated_header + element.payload[: TASK_DEFINITION_SIZE + 4],
    )

    evidence = list(task_evidence_from_type(PROVIDER_X, 0x4000, truncated))

    assert [item.task_id for item in evidence] == [5]
    assert evidence[0].name is None
    assert evidence[0].name_source is TaskNameSource.MISSING


PROVIDER_TASK_COUNTS = {
    UUID("0063715b-eeda-4007-9429-ad526f62696e"): 8,
    UUID("06184c97-5201-480e-92af-3a3626c5b140"): 1,
}


def test_services_fixture_integration() -> None:
    """Real manifests expose their tasks per provider without changing legacy reads."""
    with absolute_path("_data/services.wevt").open("rb") as fh:
        crim = CRIM(BytesIO(fh.read()))

    collection = crim.task_evidence()
    grouped = collection.grouped_by_provider()

    assert {provider_id: len(items) for provider_id, items in grouped.items()} == PROVIDER_TASK_COUNTS
    assert collection.providers == tuple(PROVIDER_TASK_COUNTS)

    services = collection.for_provider(UUID("0063715b-eeda-4007-9429-ad526f62696e"))
    assert [item.task_id for item in services] == [101, 103, 105, 107, 108, 200, 201, 202]
    assert services[0].name == "Autostart"
    assert services[0].name_source is TaskNameSource.MANIFEST


def test_legacy_task_iteration_is_unchanged() -> None:
    """The original manifest objects still read tasks the way they did before."""
    with absolute_path("_data/services.wevt").open("rb") as fh:
        crim = CRIM(BytesIO(fh.read()))

    legacy = []
    for provider in crim.wevt_headers():
        for wevt_type in provider:
            if wevt_type.signature != "TASK":
                continue
            legacy.extend(
                (provider.provider_id, task.id, task.name, task.message_table_id, task.mui_id) for task in wevt_type
            )

    evidence = [
        (item.provider_id, item.task_id, item.name, item.message.message_table_id, item.message.mui_id)
        for item in crim.task_evidence()
    ]

    assert legacy == evidence
