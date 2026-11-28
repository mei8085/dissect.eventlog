from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from collections.abc import Iterator


@dataclass(frozen=True, slots=True)
class Field:
    """An ordered, reversible view on a single event field.

    The convenient dictionary access on :class:`KeyValueCollection` stores values under a
    generated key (the expanded name, suffixed with an index on duplicates). A ``Field``
    keeps the original identity of that value next to it, so the flattened dictionary can
    always be reversed back to the source structure:

    - ``name``: the original field name as it appeared in the event, before duplicate
      handling and name expansion.
    - ``key``: the generated key under which the value is stored in the collection.
    - ``location``: the path of the owning element within the event.
    - ``index``: the zero-based position of the field in encounter order.
    - ``value``: the materialized field value, paired with its identity.
    """

    name: str
    key: str
    location: str
    index: int
    value: Any


class KeyValueCollection(dict):
    """A dictionary subclass that handles setting duplicate keys by appending an index number to the duplicate key.

    Example:
        >>>  d = KeyValueCollection()
        >>>  d["foo"] = "bar"
        >>>  d["foo"] = "baz"  # Duplicate key
        >>>  d
        {'foo': 'bar', 'foo_1': 'baz'}

    Besides the dictionary view, every assigned field is retained in encounter order in
    :attr:`fields` as a :class:`Field`, preserving its original name, location and position
    even when its dictionary key was expanded or renamed because of a duplicate.
    """

    def __init__(self):
        super().__init__()
        self.idx = {}
        self.fields: list[Field] = []

    def __setitem__(self, key: str, value: Any) -> None:
        self.add_field(key, value)

    def add_field(self, key: str, value: Any, name: str | None = None, location: str = "") -> str:
        """Add a field while preserving its original identity.

        Args:
            key: The expanded field name, used as the dictionary key before duplicate handling.
            value: The materialized field value.
            name: The original field name before duplicate handling and name expansion.
                Defaults to ``key`` when no separate original name is available.
            location: The path of the element that owns the field within the event.

        Returns:
            The generated key under which the value is stored in the dictionary view.
        """
        generated_key = self._next_key(key)
        dict.__setitem__(self, generated_key, value)
        self._record_field(
            name=name if name is not None else key,
            key=generated_key,
            location=location,
            value=value,
        )
        return generated_key

    def _next_key(self, key: str) -> str:
        """Determine the dictionary key, appending an index on duplicate keys."""
        if key in self.idx:
            self.idx[key] += 1
            return f"{key}_{self.idx[key]}"

        self.idx[key] = 0
        return key

    def _record_field(self, name: str, key: str, location: str, value: Any) -> None:
        self.fields.append(Field(name=name, key=key, location=location, index=len(self.fields), value=value))

    def ordered_fields(self) -> Iterator[Field]:
        """Yield all fields in the order they were encountered."""
        return iter(self.fields)

    def reverse(self) -> list[tuple[tuple[str, str, int], Any]]:
        """Reconstruct the ordered, original identity of every field.

        Returns:
            A list of ``((name, location, index), value)`` tuples in encounter order,
            reversing the generated dictionary keys back to their original identities.
        """
        return [((field.name, field.location, field.index), field.value) for field in self.fields]
