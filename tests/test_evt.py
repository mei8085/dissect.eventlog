from __future__ import annotations

import io
import struct
from typing import TYPE_CHECKING

import pytest

from dissect.eventlog.evt.c_evt import c_evt
from dissect.eventlog.evt.evt import EVENTLOGRECORD_SIZE, Evt, parse_chunk

if TYPE_CHECKING:
    from collections.abc import Callable, Sequence
    from pathlib import Path

# $rawData = [System.Text.Encoding]::Unicode.GetBytes("Test Binary Data")
# $rawData2 = [System.Text.Encoding]::Unicode.GetBytes("Test Binary Data 2")

# New-EventLog -Source TestApp -LogName TestLogX

# Write-EventLog -Source TestApp -LogName TestLogX -EntryType Information -EventId 1 -entry "Test log entry, information"  # noqa
# Write-EventLog -Source TestApp -LogName TestLogX -EntryType Error -EventId 2 -entry "Test log entry, error"
# Write-EventLog -Source TestApp -LogName TestLogX -EntryType Warning -EventId 3 -entry "Test log entry, warning"
# Write-EventLog -Source TestApp -LogName TestLogX -Category 99 -EntryType FailureAudit -EventId 65534 -entry "Test log entry, failure audit" -RawData $rawData  # noqa
# Write-EventLog -Source TestApp -LogName TestLogX -Category 1 -EntryType SuccessAudit -EventId 5 -entry "Test log entry, success audit" -RawData $rawData2  # noqa


@pytest.mark.parametrize("log_filename", ["_data/TestLog.evt", "_data/TestLog-dirty.evt"])
def test_evt_parsing(get_absolute_path: Callable[[str], Path], log_filename: str) -> None:
    file_path: Path = get_absolute_path(log_filename)

    with file_path.open("rb") as fh:
        records = list(Evt(fh))

        assert len(records) == 5

        assert {rec.Computername for rec in records} == {"POPSICKL-79ADD4"}
        assert {rec.SourceName for rec in records} == {"TestApp"}

        # https://docs.microsoft.com/en-us/dotnet/api/system.diagnostics.eventlogentrytype?view=net-5.0
        event_types = {
            "Information": 4,
            "Error": 1,
            "Warning": 2,
            "FailureAudit": 16,
            "SuccessAudit": 8,
        }
        assert [
            # EventType, EventID, EventCategory, Message
            (event_types["Information"], 1, 1, "Test log entry, information"),
            (event_types["Error"], 2, 1, "Test log entry, error"),
            (event_types["Warning"], 3, 1, "Test log entry, warning"),
            (event_types["FailureAudit"], 65534, 99, "Test log entry, failure audit"),
            (event_types["SuccessAudit"], 5, 1, "Test log entry, success audit"),
        ] == [(rec.EventType, rec.EventID, rec.EventCategory, rec.Strings[0]) for rec in records]

        events_with_data = records[-2:]

        # other records have no Data
        assert not records[0].Data

        assert events_with_data[0].Data
        assert events_with_data[0].Data.decode("utf-16") == "Test Binary Data"

        assert events_with_data[1].Data
        assert events_with_data[1].Data.decode("utf-16") == "Test Binary Data 2"


def _utf16z(text: str) -> bytes:
    """Encode a null-terminated UTF-16-LE string, as stored in EVT records."""
    return text.encode("utf-16-le") + b"\x00\x00"


def build_evt_record(
    *,
    record_number: int = 1,
    event_id: int = 1,
    event_type: int = 4,
    category: int = 1,
    source: str = "TestApp",
    computer: str = "TESTBOX",
    strings: Sequence[str] = (),
    data: bytes = b"",
    data_before_strings: bool = False,
) -> bytes:
    """Build a synthetic EVENTLOGRECORD chunk, as understood by ``parse_chunk``.

    The record body holds the source/computer names, the message insertion
    strings and the binary data attachment as separate regions, each only
    reachable through its declared offset/length in the record header.
    """
    names_blob = _utf16z(source) + _utf16z(computer)
    strings_blob = b"".join(_utf16z(string) for string in strings)

    regions: dict[str, tuple[int, bytes]] = {}
    offset = EVENTLOGRECORD_SIZE + len(names_blob)
    ordered = [("data", data), ("strings", strings_blob)] if data_before_strings else [("strings", strings_blob), ("data", data)]
    for name, blob in ordered:
        regions[name] = (offset, blob)
        offset += len(blob)

    string_offset = regions["strings"][0] if strings else 0
    data_offset = regions["data"][0] if data else 0

    length = offset + 4  # room for the trailing Length field
    header = c_evt.EVENTLOGRECORD(
        Length=length,
        Reserved=0x654C664C,
        RecordNumber=record_number,
        TimeGenerated=1700000000,
        TimeWritten=1700000001,
        EventID=event_id,
        EventType=event_type,
        NumStrings=len(strings),
        EventCategory=category,
        ReservedFlags=0,
        ClosingRecordNumber=0,
        StringOffset=string_offset,
        UserSidLength=0,
        UserSidOffset=0,
        DataLength=len(data),
        DataOffset=data_offset,
    )
    body = names_blob + b"".join(blob for _, blob in ordered)
    return header.dumps() + body + struct.pack("<I", length)


def build_evt_file(records: Sequence[bytes]) -> io.BytesIO:
    """Wrap synthetic EVENTLOGRECORD chunks in a minimal, clean EVT file."""
    body = b"".join(records)
    header = c_evt.EVENTLOGHEADER(
        HeaderSize=0x30,
        Signature=b"LfLe",
        MajorVersion=1,
        MinorVersion=1,
        StartOffset=0x30,
        EndOffset=0x30 + len(body),
        CurrentRecordNumber=len(records),
        OldestRecordNumber=1,
        MaxSize=0x100000,
        Flags=0,
        Retention=0,
        EndHeaderSize=0x30,
    )
    return io.BytesIO(header.dumps() + body)


def test_evt_record_strings_preserve_count_and_order() -> None:
    """Message insertion strings keep their declared count and order, including duplicates."""
    chunk = build_evt_record(strings=["beta", "alpha", "beta"])

    (record,) = parse_chunk(chunk)

    assert record.record.NumStrings == 3
    assert record.Strings == ["beta", "alpha", "beta"]
    assert all(isinstance(string, str) for string in record.Strings)


def test_evt_record_data_is_independent_binary_attachment() -> None:
    """The data attachment is returned as the raw bytes of its own declared region."""
    payload = bytes(range(256))
    chunk = build_evt_record(strings=["only string"], data=payload)

    (record,) = parse_chunk(chunk)

    assert record.Strings == ["only string"]
    assert isinstance(record.Data, bytes)
    assert record.Data == payload


def test_evt_record_display_text_does_not_change_material_identity() -> None:
    """A data attachment that decodes to the same text as a string is still data, not a string."""
    text = "shared display text"
    data = text.encode("utf-16-le")
    chunk = build_evt_record(strings=[text], data=data)

    (record,) = parse_chunk(chunk)

    # Both materials happen to render as the same text ...
    assert record.Strings == [text]
    assert record.Data.decode("utf-16-le") == text

    # ... but they keep their distinct identities
    assert isinstance(record.Strings[0], str)
    assert isinstance(record.Data, bytes)
    assert record.Data == data

    # ... and each occupies exactly its own declared region in the raw record
    raw = record.record
    assert chunk[raw.DataOffset : raw.DataOffset + raw.DataLength] == data
    assert chunk[raw.StringOffset : raw.DataOffset] == _utf16z(text)


def test_evt_record_regions_are_resolved_by_declared_offsets() -> None:
    """Regions are found through their declared offsets, not through their physical order."""
    strings = ["first", "second"]
    data = b"\xde\xad\xbe\xef" * 4
    chunk = build_evt_record(strings=strings, data=data, data_before_strings=True)

    (record,) = parse_chunk(chunk)

    raw = record.record
    assert raw.DataOffset < raw.StringOffset
    assert record.Strings == strings
    assert record.Data == data
    assert chunk[raw.DataOffset : raw.DataOffset + raw.DataLength] == data


def test_evt_record_missing_data_is_not_backfilled_from_strings() -> None:
    """A record without a data attachment yields empty Data; its strings are unaffected."""
    chunk = build_evt_record(strings=["alpha", "beta"])

    (record,) = parse_chunk(chunk)

    assert record.Strings == ["alpha", "beta"]
    assert record.Data == b""


def test_evt_record_missing_strings_is_not_backfilled_from_data() -> None:
    """A record without strings yields no Strings, even if the data looks like UTF-16 text."""
    data = "not a string parameter".encode("utf-16-le") + b"\x00\x00"
    chunk = build_evt_record(data=data)

    (record,) = parse_chunk(chunk)

    assert record.record.NumStrings == 0
    assert record.Strings == []
    assert record.Data == data


def test_evt_record_with_neither_strings_nor_data() -> None:
    """A record with neither material yields empty results for both, without cross-filling."""
    chunk = build_evt_record()

    (record,) = parse_chunk(chunk)

    assert record.Strings == []
    assert record.Data == b""
    assert record.UserSid is None


def test_evt_file_records_keep_independent_parts() -> None:
    """Through the public Evt reader, each record's strings and data stay independent."""
    chunks = [
        build_evt_record(record_number=1, strings=["with", "strings"], data=b"\x01\x02\x03"),
        build_evt_record(record_number=2, strings=["only strings"]),
        build_evt_record(record_number=3, data="only data".encode("utf-16-le")),
    ]
    fh = build_evt_file(chunks)

    records = list(Evt(fh))

    assert len(records) == 3

    assert records[0].Strings == ["with", "strings"]
    assert records[0].Data == b"\x01\x02\x03"

    assert records[1].Strings == ["only strings"]
    assert records[1].Data == b""

    assert records[2].Strings == []
    assert records[2].Data == "only data".encode("utf-16-le")

    # Ordinary record fields keep their established meaning
    assert {record.SourceName for record in records} == {"TestApp"}
    assert {record.Computername for record in records} == {"TESTBOX"}
    assert [record.RecordNumber for record in records] == [1, 2, 3]
