from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

from dissect.eventlog.bxml import BxmlSub, Template
from dissect.eventlog.bxml.bxml import BxmlTag
from dissect.eventlog.evtx import Evtx
from dissect.eventlog.utils import Field, KeyValueCollection

if TYPE_CHECKING:
    from collections.abc import Callable
    from pathlib import Path


def make_tag(name: str, attributes: dict | None = None, children: list | None = None) -> BxmlTag:
    tag = BxmlTag(name)
    if attributes:
        tag.add_attributes(attributes)
    if children:
        tag.add_children(children)
    return tag


def make_sub(value: object, sub_id: int = 0) -> BxmlSub:
    sub = BxmlSub(sub_id)
    sub.set(value)
    return sub


def parse_tree(root: BxmlTag) -> KeyValueCollection:
    """Drive the same recursive extraction the BXML parser uses for both decode paths."""
    collection = KeyValueCollection()
    Template()._get_map_recursive(root, [], collection)
    return collection


class TestKeyValueCollection:
    def test_legacy_dictionary_access_is_unchanged(self) -> None:
        collection = KeyValueCollection()
        collection["foo"] = "bar"
        collection["foo"] = "baz"

        assert dict(collection) == {"foo": "bar", "foo_1": "baz"}
        assert collection.idx == {"foo": 1}

    def test_duplicate_names_keep_every_piece_of_evidence(self) -> None:
        collection = KeyValueCollection()
        collection.add_field("foo", "first", location="System/A")
        collection.add_field("foo", "second", location="System/B")

        # The convenient view keeps both values under distinct generated keys
        assert collection["foo"] == "first"
        assert collection["foo_1"] == "second"

        # The ordered view keeps both entries, neither overwrites the other
        assert [field.value for field in collection.ordered_fields()] == ["first", "second"]
        assert [field.name for field in collection.ordered_fields()] == ["foo", "foo"]
        assert [field.location for field in collection.ordered_fields()] == ["System/A", "System/B"]

    def test_native_and_generated_name_conflict_does_not_overwrite_evidence(self) -> None:
        collection = KeyValueCollection()
        # An expanded name (System_Provider) and a native field that happens to expand
        # to the same string must both survive.
        collection.add_field("System_Provider", "expanded", name="Provider", location="System")
        collection.add_field("System_Provider", "native", name="System_Provider", location="UserData")

        assert collection["System_Provider"] == "expanded"
        assert collection["System_Provider_1"] == "native"
        assert [field.name for field in collection.ordered_fields()] == ["Provider", "System_Provider"]
        assert [field.value for field in collection.ordered_fields()] == ["expanded", "native"]

    def test_fields_are_ordered_by_encounter(self) -> None:
        collection = KeyValueCollection()
        for name in ("a", "b", "c"):
            collection.add_field(name, name.upper(), location="loc")

        fields = list(collection.ordered_fields())
        assert [field.index for field in fields] == [0, 1, 2]
        assert [field.name for field in fields] == ["a", "b", "c"]

    def test_field_identity_is_always_paired_with_its_value(self) -> None:
        sentinel = object()
        collection = KeyValueCollection()
        collection.add_field("k", sentinel, location="where")

        field = collection.fields[0]
        assert isinstance(field, Field)
        assert collection[field.key] is field.value is sentinel

    def test_reverse_reconstructs_original_identity(self) -> None:
        collection = KeyValueCollection()
        collection.add_field("System_EventID", 1, name="EventID", location="System/EventID")
        collection.add_field("System_EventID", 2, name="EventID", location="UserData/EventID")

        assert collection.reverse() == [
            (("EventID", "System/EventID", 0), 1),
            (("EventID", "UserData/EventID", 1), 2),
        ]

    def test_reverse_roundtrips_the_dictionary_view(self) -> None:
        collection = KeyValueCollection()
        collection.add_field("dup", "a", location="x")
        collection.add_field("dup", "b", location="y")

        rebuilt = {field.key: field.value for field in collection.ordered_fields()}
        assert rebuilt == dict(collection) == {"dup": "a", "dup_1": "b"}


class TestMaterialization:
    def test_bxml_sub_is_resolved_when_added_to_a_collection(self) -> None:
        root = make_tag("Event", children=[make_tag("System", children=[make_tag("Level", children=[make_sub(4)])])])

        collection = parse_tree(root)

        assert collection["Level"] == 4
        assert all(not isinstance(field.value, BxmlSub) for field in collection.ordered_fields())

    def test_nested_bxml_sub_values_are_resolved(self) -> None:
        data = make_tag("Data", children=[make_sub([make_sub("deep", sub_id=1), "plain"])])
        root = make_tag("Event", children=[make_tag("EventData", children=[data])])

        collection = parse_tree(root)

        assert collection["Data"] == ["deep", "plain"]


class TestBxmlIdentity:
    def test_attribute_identity_records_native_name_and_location(self) -> None:
        root = make_tag(
            "Event",
            children=[
                make_tag("System", children=[make_tag("Provider", attributes={"Name": "TestApp"})]),
            ],
        )

        collection = parse_tree(root)

        field = collection.fields[0]
        assert field.name == "Name"
        assert field.key == "Provider_Name"
        assert field.location == "System/Provider"
        assert field.value == "TestApp"
        # The expanded, convenient access path still works
        assert collection["Provider_Name"] == "TestApp"

    def test_named_data_uses_native_name(self) -> None:
        data_tag = make_tag("Data", attributes={"Name": "CustomField"}, children=[make_sub("custom-value")])
        root = make_tag("Event", children=[make_tag("EventData", children=[data_tag])])

        collection = parse_tree(root)

        field = next(field for field in collection.ordered_fields() if field.name == "CustomField")
        assert field.key == "CustomField"
        assert field.location == "EventData/Data"
        assert field.value == "custom-value"

    def test_template_and_direct_decode_follow_the_same_retention_rule(self) -> None:
        def build_tree() -> BxmlTag:
            return make_tag(
                "Event",
                children=[
                    make_tag(
                        "System",
                        children=[
                            make_tag("Provider", attributes={"Name": "P"}),
                            make_tag("EventID", children=[make_sub(7)]),
                        ],
                    )
                ],
            )

        # Directly decoded BxmlTag path (parse_bxml's non-template branch uses this method)
        direct = parse_tree(build_tree())

        # Template instance path (as_full_map)
        template = Template()
        template.element = build_tree()
        templated = template.as_full_map()

        assert [(f.name, f.location, f.value) for f in direct.ordered_fields()] == [
            (f.name, f.location, f.value) for f in templated.ordered_fields()
        ]
        assert dict(direct) == dict(templated)


class TestEvtxEventIsolation:
    def test_retained_event_is_unaffected_by_later_parsing(self, get_absolute_path: Callable[[str], Path]) -> None:
        with get_absolute_path("_data/TestLogX.evtx").open("rb") as fh:
            iterator = iter(Evtx(fh))
            first = next(iterator)

            snapshot = [(f.name, f.key, f.location, f.index, f.value) for f in first.fields]
            first_timestamp = first["TimeCreated_SystemTime"]

            # Consume every remaining event, which reuses and overwrites cached templates
            remaining = list(iterator)
            assert remaining

            # The retained first event keeps its own values and identity
            assert first["TimeCreated_SystemTime"] == first_timestamp
            assert [(f.name, f.key, f.location, f.index, f.value) for f in first.fields] == snapshot

    def test_records_contain_no_shared_mutable_placeholders(self, get_absolute_path: Callable[[str], Path]) -> None:
        with get_absolute_path("_data/TestLogX.evtx").open("rb") as fh:
            records = list(Evtx(fh))

        def contains_placeholder(obj: object, seen: set[int] | None = None) -> bool:
            seen = seen or set()
            if id(obj) in seen:
                return False
            seen.add(id(obj))
            if isinstance(obj, BxmlSub):
                return True
            if isinstance(obj, dict):
                return any(contains_placeholder(value, seen) for value in obj.values())
            if isinstance(obj, list):
                return any(contains_placeholder(item, seen) for item in obj)
            return False

        assert not any(contains_placeholder(record) for record in records)

    def test_every_record_has_ordered_reversible_field_view(self, get_absolute_path: Callable[[str], Path]) -> None:
        with get_absolute_path("_data/TestLogX.evtx").open("rb") as fh:
            records = list(Evtx(fh))

        for record in records:
            assert len(record.fields) == len(record)
            assert [field.index for field in record.ordered_fields()] == list(range(len(record.fields)))
            # Identity and value stay paired, and the generated key resolves to the same value
            for field in record.ordered_fields():
                assert record[field.key] is field.value
            # The ordered view round-trips back into the dictionary view
            rebuilt = {field.key: field.value for field in record.ordered_fields()}
            assert rebuilt == dict(record)


class TestFieldDataclass:
    def test_field_identity_is_frozen(self) -> None:
        field = Field(name="n", key="k", location="l", index=0, value="v")
        with pytest.raises(AttributeError):
            field.name = "other"  # type: ignore[misc]
