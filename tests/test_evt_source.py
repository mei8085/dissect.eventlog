from __future__ import annotations

import copy
import io
import struct
from dataclasses import FrozenInstanceError
from typing import TYPE_CHECKING

import pytest

from dissect.eventlog.evt.c_evt import c_evt
from dissect.eventlog.evt.evt import EVENTLOGRECORD_SIZE, Evt, Record, parse_chunk
from dissect.eventlog.evt.source import MappedStream, RecordSource, SourceMap, SourceRange, read_ranges

if TYPE_CHECKING:
    from collections.abc import Callable
    from pathlib import Path

HEADER_SIZE = len(c_evt.EVENTLOGHEADER)
EOF_SIZE = len(c_evt.EVENTLOGEOF)


def _read_raw_record(path: Path, offset: int) -> bytes:
    with path.open("rb") as fh:
        fh.seek(offset)
        length = struct.unpack("<I", fh.read(4))[0]
        fh.seek(offset)
        return fh.read(length)


def _wrap_record(raw_record: bytes, split_at: int, *, record_number: int = 1) -> bytes:
    """Place a single record into an image where the ring buffer has wrapped.

    The record is split into two physical fragments:

    * fragment one starts at ``part1_offset`` and runs to the end of the image;
    * fragment two continues directly after the file header.

    An EOF record terminates the wrapped, second fragment. The returned bytes are a
    complete, parseable EVT image.
    """
    part1_size = split_at
    part2_size = len(raw_record) - part1_size

    part2_region_end = HEADER_SIZE + part2_size + EOF_SIZE
    part1_offset = part2_region_end + 16
    total = part1_offset + part1_size

    image = bytearray(b"\x00" * total)
    image[0:HEADER_SIZE] = c_evt.EVENTLOGHEADER(
        HeaderSize=HEADER_SIZE,
        Signature=b"LfLe",
        MajorVersion=1,
        MinorVersion=1,
        StartOffset=part1_offset,
        EndOffset=part1_offset,
        CurrentRecordNumber=record_number + 1,
        OldestRecordNumber=record_number,
        MaxSize=total,
        Flags=0,
        Retention=0,
        EndHeaderSize=HEADER_SIZE,
    ).dumps()

    # First physical fragment: the tail of the record at the end of the image.
    image[part1_offset:total] = raw_record[:part1_size]
    # Second physical fragment: the head of the record right after the header.
    image[HEADER_SIZE : HEADER_SIZE + part2_size] = raw_record[part1_size:]

    eof_offset = HEADER_SIZE + part2_size
    image[eof_offset : eof_offset + EOF_SIZE] = c_evt.EVENTLOGEOF(
        RecordSizeBeginning=EOF_SIZE,
        One=0x11111111,
        Two=0x22222222,
        Three=0x33333333,
        Four=0x44444444,
        BeginRecord=part1_offset,
        EndRecord=part1_offset,
        CurrentRecordNumber=record_number + 1,
        OldestRecordNumber=record_number,
        RecordSizeEnd=EOF_SIZE,
    ).dumps()

    return bytes(image)


def _ranges_byte_length(ranges: tuple[SourceRange, ...]) -> int:
    return sum(source_range.length for source_range in ranges)


@pytest.mark.parametrize("log_filename", ["_data/TestLog.evt", "_data/TestLog-dirty.evt"])
def test_record_source_points_at_original_bytes(get_absolute_path: Callable[[str], Path], log_filename: str) -> None:
    path = get_absolute_path(log_filename)
    raw_image = path.read_bytes()

    with path.open("rb") as fh:
        records = list(Evt(fh))

        assert records
        for record in records:
            source = record.source
            assert isinstance(source, RecordSource)

            # The complete record maps back to exactly its declared length.
            assert _ranges_byte_length(source.record) == record.record.Length
            assert read_ranges(source.record, fh) == b"".join(
                raw_image[rng.offset : rng.offset + rng.length] for rng in source.record
            )

            # The fixed header always maps to the first EVENTLOGRECORD_SIZE bytes.
            assert source.header == (SourceRange(source.record[0].offset, EVENTLOGRECORD_SIZE),)

            # Every string-like fragment decodes back to the logical field it backs.
            assert read_ranges(source.source_name, fh).decode("utf-16-le").rstrip("\x00") == record.SourceName
            assert read_ranges(source.computer_name, fh).decode("utf-16-le").rstrip("\x00") == record.Computername

            # Strings are tracked one fragment per logical string, in field order.
            assert len(source.strings) == len(record.Strings)
            for string_ranges, value in zip(source.strings, record.Strings, strict=True):
                assert read_ranges(string_ranges, fh).decode("utf-16-le").rstrip("\x00") == value

            # Data maps byte-for-byte to the logical Data field.
            assert read_ranges(source.data, fh) == record.Data

            # Every recorded range points inside the image and carries real bytes.
            for ranges in (source.record, source.header, source.source_name, source.computer_name, source.data):
                for source_range in ranges:
                    assert source_range.length > 0
                    assert 0 <= source_range.offset < len(raw_image)
                    assert source_range.offset + source_range.length <= len(raw_image)


def test_record_source_data_fragment(get_absolute_path: Callable[[str], Path]) -> None:
    path = get_absolute_path("_data/TestLog.evt")
    raw_image = path.read_bytes()

    with path.open("rb") as fh:
        records = list(Evt(fh))

        # Records without raw data carry no fabricated data fragment.
        assert records[0].source.data == ()
        assert records[0].source.user_sid == ()

        for record in records[-2:]:
            assert record.Data
            assert _ranges_byte_length(record.source.data) == record.record.DataLength
            assert read_ranges(record.source.data, fh) == record.Data
            assert record.Data in raw_image


def test_wrapped_record_reassembles_with_identity_and_order(get_absolute_path: Callable[[str], Path]) -> None:
    path = get_absolute_path("_data/TestLog.evt")
    # Record #1 lives at offset 0x30; split it so its body crosses the wrap.
    raw_record = _read_raw_record(path, 0x30)
    image = _wrap_record(raw_record, split_at=110)

    records = list(Evt(io.BytesIO(image)))
    assert len(records) == 1
    record = records[0]

    # Ring-buffer reassembly must not change event identity or field order.
    with path.open("rb") as reference_fh:
        reference = next(iter(Evt(reference_fh)))
    assert record.RecordNumber == reference.RecordNumber
    assert record.EventID == reference.EventID
    assert record.SourceName == reference.SourceName
    assert record.Computername == reference.Computername
    assert record.Strings == reference.Strings

    source = record.source

    # The envelope is two physical fragments whose lengths sum to the record length.
    assert len(source.record) == 2
    assert _ranges_byte_length(source.record) == len(raw_record)
    assert read_ranges(source.record, io.BytesIO(image)) == raw_record

    # The string fragment genuinely straddles the wrap and still decodes correctly.
    string_ranges = source.strings[0]
    assert len(string_ranges) == 2
    assert read_ranges(string_ranges, io.BytesIO(image)).decode("utf-16-le").rstrip("\x00") == record.Strings[0]


def test_wrapped_data_fragment_is_split_across_ranges(get_absolute_path: Callable[[str], Path]) -> None:
    path = get_absolute_path("_data/TestLog.evt")
    raw_record = _read_raw_record(path, 0x214)  # record #4, carries raw Data

    data_offset = struct.unpack_from("<I", raw_record, 52)[0]
    data_length = struct.unpack_from("<I", raw_record, 48)[0]
    image = _wrap_record(raw_record, split_at=data_offset + 10)

    record = next(iter(Evt(io.BytesIO(image))))
    source = record.source

    assert len(source.data) == 2
    assert _ranges_byte_length(source.data) == data_length
    assert read_ranges(source.data, io.BytesIO(image)) == record.Data
    assert record.Data.decode("utf-16") == "Test Binary Data"
    # The reassembled whole still equals the original logical record.
    assert read_ranges(source.record, io.BytesIO(image)) == raw_record


def test_source_info_is_stable_across_iteration(get_absolute_path: Callable[[str], Path]) -> None:
    path = get_absolute_path("_data/TestLog.evt")

    with path.open("rb") as fh:
        iterator = iter(Evt(fh))
        first = next(iterator)
        snapshot = copy.deepcopy(first.source)
        list(iterator)  # drive the shared handle through the remaining records

    assert first.source == snapshot
    with path.open("rb") as fh:
        assert first.source.read(fh) == read_ranges(snapshot.record, fh)


def test_source_objects_are_immutable(get_absolute_path: Callable[[str], Path]) -> None:
    path = get_absolute_path("_data/TestLog.evt")
    with path.open("rb") as fh:
        source = next(iter(Evt(fh))).source

    with pytest.raises(FrozenInstanceError):
        source.record = ()  # type: ignore[misc]
    with pytest.raises(FrozenInstanceError):
        source.record[0].offset = 1  # type: ignore[misc]


def test_legacy_record_construction_remains_supported() -> None:
    # Existing callers that build or unpack the original 16 positional fields keep working.
    legacy = Record(*(None for _ in range(16)))
    assert legacy.source is None
    assert len(legacy[:16]) == 16


def test_parse_chunk_tracks_chunk_relative_source(get_absolute_path: Callable[[str], Path]) -> None:
    path = get_absolute_path("_data/TestLog.evt")
    raw_record = _read_raw_record(path, 0x2E0)  # record #5, carries raw Data

    parsed = parse_chunk(raw_record)
    record = next(iter(parsed))

    # A standalone chunk has no outer image, so coordinates are chunk-relative.
    assert record.source.record == (SourceRange(0, len(raw_record)),)
    buffer = io.BytesIO(raw_record)
    assert record.source.read(buffer) == raw_record
    assert read_ranges(record.source.data, buffer) == record.Data
    assert read_ranges(record.source.source_name, buffer).decode("utf-16-le").rstrip("\x00") == record.SourceName


def test_physical_ranges_never_fabricates_unobtained_bytes() -> None:
    source_map = SourceMap.wrapped(
        first_physical_offset=200, first_length=60, second_physical_offset=48, second_length=30
    )

    # Fully inside the first segment.
    assert source_map.physical_ranges(10, 5) == (SourceRange(210, 5),)

    # A span crossing the logical wrap boundary produces two ordered ranges.
    assert source_map.physical_ranges(50, 30) == (SourceRange(250, 10), SourceRange(48, 20))

    # A span extending beyond the mapped bytes is clipped, not extended.
    assert source_map.physical_ranges(80, 20) == (SourceRange(68, 10),)

    # A span entirely beyond the mapped bytes yields no evidence at all.
    assert source_map.physical_ranges(100, 8) == ()

    # Empty / negative spans never produce ranges.
    assert source_map.physical_ranges(0, 0) == ()
    assert source_map.physical_ranges(5, -1) == ()

    # The whole logical record maps to exactly its mapped length.
    assert _ranges_byte_length(source_map.physical_ranges(0, source_map.logical_size)) == source_map.logical_size


def test_mapped_stream_does_not_pad_truncated_reads() -> None:
    source_map = SourceMap.contiguous(physical_offset=0, length=40)
    stream = MappedStream(io.BytesIO(b"\xab" * 40), source_map)

    stream.seek(35)
    # Requesting more bytes than exist returns only the obtained bytes, never padding.
    assert stream.read(100) == b"\xab" * 5
    assert stream.tell() == 40


def test_mapped_stream_reads_across_wrap_boundary() -> None:
    # logical [0, 8) -> physical 16..23 ; logical [8, 12) -> physical 0..3
    backing = bytes(range(16)) + bytes(range(100, 108))
    source_map = SourceMap.wrapped(first_physical_offset=16, first_length=8, second_physical_offset=0, second_length=4)
    stream = MappedStream(io.BytesIO(backing), source_map)

    stream.seek(6)
    # logical 6,7 map to physical 22,23 (= backing values 106,107);
    # logical 8..11 map to physical 0..3 (= backing values 0..3)
    assert stream.read(6) == bytes((106, 107, 0, 1, 2, 3))
    assert stream.tell() == 12
