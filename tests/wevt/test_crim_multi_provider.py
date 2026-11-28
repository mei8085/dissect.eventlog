"""Integration tests for CRIM resources that hold multiple providers.

A single CRIM resource can store the event definitions of more than one
provider. These tests use the binary format and the public manifest reading
contract (``CRIM -> WEVT -> WEVT_TYPE -> objects``, as used by
``examples/parse_wevt.py``) as the source of truth and verify that:

- every object is read from the section its provider declared in the CRIM
  directory, even when the directory order differs from the physical order;
- an incomplete section surfaces its failure (and its readable parts) under
  its own provider, without borrowing bytes from an adjacent section to
  form a seemingly complete manifest;
- single provider resources keep reading as before.
"""

from __future__ import annotations

import uuid
from io import BytesIO
from typing import TYPE_CHECKING

import pytest

from dissect.eventlog.wevt import CRIM
from dissect.eventlog.wevt.c_wevt import c_wevt
from dissect.eventlog.wevt.wevt_object import WevtName
from tests._utils import create_data_item, create_header, create_header_type
from tests.conftest import absolute_path

if TYPE_CHECKING:
    from collections.abc import Iterator
    from uuid import UUID

    from dissect.eventlog.wevt import WEVT

GUID_X = uuid.UUID("11111111-1111-1111-1111-111111111111")
GUID_Y = uuid.UUID("22222222-2222-2222-2222-222222222222")
GUID_A = uuid.UUID("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa")
GUID_B = uuid.UUID("bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb")

CRIM_HEADER_SIZE = 16
EVENT_DESCRIPTOR_SIZE = 20
WEVT_HEADER_SIZE = 16
WEVT_TYPES_SIZE = 8
WEVT_TYPE_HEADER_SIZE = 12
CHAN_SIZE = 16


def _chan_blob(
    blob_offset: int,
    name: str,
    data_offset: int | None = None,
    claimed_size: int | None = None,
) -> bytes:
    """A CHAN WEVT_TYPE blob with a single channel, placed at absolute ``blob_offset``.

    ``claimed_size`` overrides the size written into the WEVT_TYPE header,
    which allows a type to claim bytes beyond its physical ones.
    """
    if data_offset is None:
        data_offset = blob_offset + WEVT_TYPE_HEADER_SIZE + CHAN_SIZE
    item = create_header_type("CHAN", id=1, data_offset=data_offset, nr=0, message_table_id=0)
    data_item = create_data_item(name)
    header = create_header(
        "WEVT_TYPE",
        signature=b"CHAN",
        size=claimed_size if claimed_size is not None else WEVT_TYPE_HEADER_SIZE + CHAN_SIZE + len(data_item),
        nr_of_items=1,
    ).dumps()
    return header + item + data_item


def _wevt_section(section_offset: int, blobs: list[bytes], declared_size: int | None = None) -> bytes:
    """A WEVT section placed at absolute ``section_offset`` holding ``blobs``.

    ``declared_size`` overrides the size written into the WEVT header, which
    allows declaring a section smaller than its physical bytes.
    """
    header_size = WEVT_HEADER_SIZE + WEVT_TYPES_SIZE * len(blobs)
    types = []
    body = b""
    offset = section_offset + header_size
    for index, blob in enumerate(blobs):
        types.append(c_wevt.WEVT_TYPES(type=index, offset=offset))
        body += blob
        offset += len(blob)
    header = c_wevt.WEVT(
        signature=b"WEVT",
        size=declared_size if declared_size is not None else header_size + len(body),
        message_table_id=0,
        nr_of_types=len(blobs),
        types=types,
    ).dumps()
    return header + body


def _crim(directory: list[tuple[UUID, int]], body: bytes) -> bytes:
    """A CRIM resource with ``directory`` as provider directory and ``body`` as physical data."""
    header = c_wevt.CRIM_HEADER(
        signature=b"CRIM",
        size=0,
        unknown=0,
        providers=len(directory),
        event_providers=[
            c_wevt.Event_Descriptor(ProviderId=guid.bytes_le, offset=offset) for guid, offset in directory
        ],
    ).dumps()
    blob = header + body
    return blob[:4] + len(blob).to_bytes(4, "little") + blob[8:]


def _two_provider_crim(directory: list[tuple[UUID, str]]) -> tuple[bytes, dict[UUID, tuple[int, int]]]:
    """Build a CRIM resource with one section per provider, physically laid out in directory order.

    Returns the resource and a mapping of provider id to its declared ``(offset, end)`` range.
    """
    offset = CRIM_HEADER_SIZE + EVENT_DESCRIPTOR_SIZE * len(directory)
    body = b""
    sections = {}
    entries = []
    for guid, channel_name in directory:
        section = _wevt_section(offset, [_chan_blob(offset + WEVT_HEADER_SIZE + WEVT_TYPES_SIZE, channel_name)])
        sections[guid] = (offset, offset + len(section))
        entries.append((guid, offset))
        body += section
        offset += len(section)
    return _crim(entries, body), sections


def _object_names(wevt: WEVT) -> list[str]:
    return [obj.name for wevt_type in wevt for obj in wevt_type if isinstance(obj, WevtName)]


def _object_offsets(wevt: WEVT) -> Iterator[int]:
    return (obj.offset for wevt_type in wevt for obj in wevt_type)


@pytest.mark.parametrize("swap", [False, True], ids=["directory_matches_physical", "directory_reversed"])
def test_objects_come_from_own_declared_section(swap: bool) -> None:
    """Each provider's objects are read from its own declared section.

    Reordering the CRIM directory relative to the physical layout must not
    change which content is attributed to which provider.
    """
    directory = [(GUID_X, "X/Channel"), (GUID_Y, "Y/Channel")]
    if swap:
        # Keep the physical layout, only permute the directory entries.
        blob, sections = _two_provider_crim(directory)
        entries = [(guid, sections[guid][0]) for guid, _ in reversed(directory)]
        blob = _crim(entries, blob[CRIM_HEADER_SIZE + EVENT_DESCRIPTOR_SIZE * 2 :])
    else:
        blob, sections = _two_provider_crim(directory)

    crim = CRIM(BytesIO(blob))
    headers = list(crim.wevt_headers())
    assert [header.provider_id for header in headers] == [GUID_Y, GUID_X] if swap else [GUID_X, GUID_Y]

    expected_names = {GUID_X: ["X/Channel"], GUID_Y: ["Y/Channel"]}
    for header in headers:
        start, end = sections[header.provider_id]
        assert header.offset == start
        assert header.offset + header.payload_size == end
        assert _object_names(header) == expected_names[header.provider_id]
        for offset in _object_offsets(header):
            assert start <= offset < end


def test_incomplete_section_does_not_borrow_from_neighbour() -> None:
    """A truncated section fails under its own provider instead of completing itself from the next one.

    Provider A declares a payload that ends before the name of its channel.
    Physically, provider B's section follows immediately, and A's channel
    points exactly at B's channel name: an implementation that reads past
    A's declared section would return a seemingly complete manifest holding
    B's content under A's identity.
    """
    a_offset = CRIM_HEADER_SIZE + EVENT_DESCRIPTOR_SIZE * 2
    a_declared_size = WEVT_HEADER_SIZE + WEVT_TYPES_SIZE + WEVT_TYPE_HEADER_SIZE + CHAN_SIZE
    a_chan_offset = a_offset + WEVT_HEADER_SIZE + WEVT_TYPES_SIZE
    b_offset = a_offset + a_declared_size
    b_chan_offset = b_offset + WEVT_HEADER_SIZE + WEVT_TYPES_SIZE
    b_data_item_offset = b_chan_offset + WEVT_TYPE_HEADER_SIZE + CHAN_SIZE

    # A's channel claims a size that reaches the end of B's channel name, so an
    # implementation reading past A's declared section would resolve it.
    b_chan = _chan_blob(b_chan_offset, "B/Channel")
    a_claimed_size = b_data_item_offset + len(create_data_item("B/Channel")) - a_chan_offset
    a_chan = _chan_blob(a_chan_offset, "A/Channel", data_offset=b_data_item_offset, claimed_size=a_claimed_size)
    a_section = _wevt_section(a_offset, [a_chan], declared_size=a_declared_size)[:a_declared_size]
    b_section = _wevt_section(b_offset, [b_chan])

    blob = _crim([(GUID_A, a_offset), (GUID_B, b_offset)], a_section + b_section)

    crim = CRIM(BytesIO(blob))
    headers = list(crim.wevt_headers())

    # The failure is attributed to provider A: its WEVT header parsed fine,
    # but its content is incomplete and must not be satisfied from B's section.
    assert headers[0].provider_id == GUID_A
    assert headers[0].offset == a_offset
    with pytest.raises(EOFError):
        _object_names(headers[0])

    # The adjacent provider remains fully readable with its own content.
    assert headers[1].provider_id == GUID_B
    assert _object_names(headers[1]) == ["B/Channel"]


def test_single_provider_crim() -> None:
    """A CRIM resource holding a single provider keeps reading as before."""
    blob, sections = _two_provider_crim([(GUID_X, "X/Channel")])

    crim = CRIM(BytesIO(blob))
    assert crim.file_size == len(blob)

    headers = list(crim.wevt_headers())
    assert len(headers) == 1
    assert headers[0].provider_id == GUID_X
    assert headers[0].offset == sections[GUID_X][0]
    assert _object_names(headers[0]) == ["X/Channel"]


SERVICES_PROVIDERS = [
    (uuid.UUID("0063715b-eeda-4007-9429-ad526f62696e"), 0x4C, "Microsoft-Windows-Services/Diagnostic"),
    (uuid.UUID("06184c97-5201-480e-92af-3a3626c5b140"), 0x1D4C, "Microsoft-Windows-Services-Svchost/Diagnostic"),
    (uuid.UUID("555908d1-a6d7-4695-8e1e-26931d2012f4"), 0x20A0, "System"),
]

MPENGINE_PROVIDERS = [
    (uuid.UUID("0a002690-3839-4e3a-b3b6-96d8df868d99"), 0x38, None),
    (uuid.UUID("68621c25-df8d-4a6b-aabc-19a22e296a7c"), 0xFCCC, None),
]

# Marker names that may only appear under the provider that declared them.
PROVIDER_MARKERS = {
    "_data/services.wevt": {
        uuid.UUID("0063715b-eeda-4007-9429-ad526f62696e"): {
            "Microsoft-Windows-Services/Diagnostic",
            "Performance",
            "ServiceStatusChange",
        },
        uuid.UUID("06184c97-5201-480e-92af-3a3626c5b140"): {
            "Microsoft-Windows-Services-Svchost/Diagnostic",
            "ServiceMain",
        },
        uuid.UUID("555908d1-a6d7-4695-8e1e-26931d2012f4"): {
            "System",
            "win:EventlogClassic",
        },
    },
    "_data/mpengine_etw.wevt": {
        uuid.UUID("0a002690-3839-4e3a-b3b6-96d8df868d99"): {
            "SmsScan.ScanReason",
            "ScanRequestTask",
        },
        uuid.UUID("68621c25-df8d-4a6b-aabc-19a22e296a7c"): {
            "DataDrivenSignatureTask",
        },
    },
}


@pytest.mark.parametrize(
    ("path", "providers"),
    [
        ("_data/services.wevt", SERVICES_PROVIDERS),
        ("_data/mpengine_etw.wevt", MPENGINE_PROVIDERS),
    ],
)
def test_real_file_provider_directory(path: str, providers: list[tuple[UUID, int, str | None]]) -> None:
    """The CRIM directory of a real resource yields each provider at its declared offset."""
    with absolute_path(path).open("rb") as fh:
        crim = CRIM(fh)
        headers = list(crim.wevt_headers())

    assert [header.provider_id for header in headers] == [provider_id for provider_id, _, _ in providers]
    for header, (_, offset, channel_name) in zip(headers, providers, strict=True):
        assert header.offset == offset
        if channel_name is not None:
            channels = [obj for wevt_type in header for obj in wevt_type if isinstance(obj, WevtName)]
            assert channel_name in {obj.name for obj in channels}


@pytest.mark.parametrize("path", ["_data/services.wevt", "_data/mpengine_etw.wevt"])
def test_real_file_objects_stay_within_own_section(path: str) -> None:
    """Every object of a real resource is read from the section of its own provider."""
    with absolute_path(path).open("rb") as fh:
        crim = CRIM(fh)
        sections = []
        for header in crim.wevt_headers():
            start, end = header.offset, header.offset + header.payload_size
            sections.append((start, end))
            for offset in _object_offsets(header):
                assert start <= offset < end

    # Declared sections do not overlap, so no object can belong to two providers.
    sections.sort()
    assert all(sections[index][1] <= sections[index + 1][0] for index in range(len(sections) - 1))


@pytest.mark.parametrize("path", ["_data/services.wevt", "_data/mpengine_etw.wevt"])
def test_real_file_provider_content_is_not_shared(path: str) -> None:
    """Marker definitions of one provider never show up under another provider."""
    with absolute_path(path).open("rb") as fh:
        crim = CRIM(fh)
        names_per_provider = {header.provider_id: set(_object_names(header)) for header in crim.wevt_headers()}

    markers = PROVIDER_MARKERS[path]
    assert set(names_per_provider) == set(markers)
    for provider_id, own_markers in markers.items():
        foreign_markers = set().union(*(markers[other] for other in markers if other != provider_id))
        assert own_markers <= names_per_provider[provider_id]
        assert not foreign_markers & names_per_provider[provider_id]
