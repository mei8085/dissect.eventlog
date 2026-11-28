from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, BinaryIO

if TYPE_CHECKING:
    from collections.abc import Sequence


@dataclass(frozen=True, slots=True)
class SourceRange:
    """A contiguous run of original bytes that participated in parsing.

    Coordinates are absolute byte offsets into the image the event log was
    read from. A single logical piece of evidence may be backed by multiple
    ranges when the ring buffer wrapped it across the end of the image.
    """

    offset: int
    length: int

    def read(self, fh: BinaryIO) -> bytes:
        """Return the original bytes covered by this range from ``fh``."""
        if self.length == 0:
            return b""

        pos = fh.tell()
        fh.seek(self.offset)
        try:
            return fh.read(self.length)
        finally:
            fh.seek(pos)


@dataclass(frozen=True, slots=True)
class _SourceSegment:
    """One contiguous mapping between logical record coordinates and file coordinates."""

    logical_offset: int
    physical_offset: int
    length: int


class SourceMap:
    """Maps the logical coordinates of a (possibly reassembled) record to file coordinates.

    A record that was split by the ring buffer is represented by multiple segments,
    one for each physical fragment, in logical order. Every segment describes where a
    run of logical record bytes lives inside the original image. Segments are bounded,
    so coordinates that were never backed by obtained bytes can never be reported.
    """

    def __init__(self, segments: Sequence[_SourceSegment]):
        self._segments = tuple(segments)
        if not self._segments:
            raise ValueError("A SourceMap requires at least one segment")

    @classmethod
    def contiguous(cls, physical_offset: int, length: int) -> SourceMap:
        """Build a map for a record stored contiguously at ``physical_offset``."""
        return cls((_SourceSegment(0, physical_offset, length),))

    @classmethod
    def wrapped(
        cls,
        first_physical_offset: int,
        first_length: int,
        second_physical_offset: int,
        second_length: int,
    ) -> SourceMap:
        """Build a map for a record split by the ring buffer.

        The first ``first_length`` logical bytes live at ``first_physical_offset``;
        the remaining ``second_length`` logical bytes continue at
        ``second_physical_offset``. Both physical fragments are bounded, so only the
        bytes that were actually obtained can ever be reported as evidence.
        """
        return cls(
            (
                _SourceSegment(0, first_physical_offset, first_length),
                _SourceSegment(first_length, second_physical_offset, second_length),
            )
        )

    @property
    def logical_size(self) -> int:
        last = self._segments[-1]
        return last.logical_offset + last.length

    def physical_ranges(self, logical_offset: int, length: int) -> tuple[SourceRange, ...]:
        """Translate a logical span into the physical ranges backing it.

        Only bytes actually covered by a mapped segment are returned. Logical bytes
        that were never obtained are never turned into evidence, so a span that
        partially or fully falls outside the mapped segments is clipped or dropped
        rather than extended with fabricated ranges. The returned ranges follow
        logical order and never overlap.
        """
        if length <= 0:
            return ()

        logical_end = logical_offset + length
        ranges: list[SourceRange] = []

        for segment in self._segments:
            segment_logical_end = segment.logical_offset + segment.length

            if logical_end <= segment.logical_offset:
                break
            if logical_offset >= segment_logical_end:
                continue

            overlap_start = max(logical_offset, segment.logical_offset)
            overlap_end = min(logical_end, segment_logical_end)
            if overlap_end <= overlap_start:
                continue

            ranges.append(
                SourceRange(
                    segment.physical_offset + (overlap_start - segment.logical_offset),
                    overlap_end - overlap_start,
                )
            )

        return tuple(ranges)

    def physical_span(self, logical_start: int, logical_end: int) -> tuple[SourceRange, ...]:
        """Translate a half-open logical span ``[logical_start, logical_end)``."""
        return self.physical_ranges(logical_start, logical_end - logical_start)

    def _physical_offset(self, logical_offset: int) -> int | None:
        for segment in self._segments:
            segment_logical_end = segment.logical_offset + segment.length
            if logical_offset < segment.logical_offset:
                break
            if logical_offset < segment_logical_end:
                return segment.physical_offset + (logical_offset - segment.logical_offset)
        return None


class MappedStream:
    """Logical read view of a record over a :class:`SourceMap`.

    Presents the reassembled record as one contiguous logical stream while every
    read is served from the backing image at the mapped physical coordinate. This
    keeps ring-buffer reassembly transparent to the record parser without ever
    copying or inventing bytes.
    """

    def __init__(self, fh: BinaryIO, source_map: SourceMap):
        self._fh = fh
        self._map = source_map
        self._logical_pos = 0

    def tell(self) -> int:
        return self._logical_pos

    def seek(self, logical_offset: int) -> int:
        if logical_offset < 0:
            msg = f"Negative logical offset {logical_offset} is not valid"
            raise EOFError(msg)
        self._logical_pos = logical_offset
        return logical_offset

    def read(self, size: int = -1) -> bytes:
        if size is None or size < 0:
            size = self._map.logical_size - self._logical_pos

        chunks: list[bytes] = []
        remaining = size
        while remaining > 0:
            physical_offset = self._map._physical_offset(self._logical_pos)
            if physical_offset is None:
                break

            segment = self._segment_at(self._logical_pos)
            segment_logical_end = segment.logical_offset + segment.length
            readable = min(remaining, segment_logical_end - self._logical_pos)

            self._fh.seek(physical_offset)
            chunk = self._fh.read(readable)
            if not chunk:
                break

            chunks.append(chunk)
            self._logical_pos += len(chunk)
            remaining -= len(chunk)

            if len(chunk) < readable:
                # The image itself ended: do not invent the missing bytes.
                break

        return b"".join(chunks)

    def _segment_at(self, logical_offset: int) -> _SourceSegment:
        for segment in self._map._segments:
            segment_logical_end = segment.logical_offset + segment.length
            if logical_offset < segment_logical_end:
                return segment
        # Unreachable while reading: callers first resolve a physical offset,
        # which only succeeds for offsets inside a segment.
        raise EOFError("No mapped segment contains the requested logical offset")


def read_ranges(ranges: Sequence[SourceRange], fh: BinaryIO) -> bytes:
    """Read and concatenate the original bytes covered by ``ranges`` from ``fh``."""
    return b"".join(source_range.read(fh) for source_range in ranges)


@dataclass(frozen=True, slots=True)
class RecordSource:
    """Physical provenance of a parsed event and every evidence fragment inside it.

    All ranges are absolute coordinates into the image the event log was read from
    and are fully materialised at parse time, so they remain valid after the parser
    continues iterating and the underlying file handle moves on. Ranges appear in
    logical field order; each fragment may itself consist of multiple ranges when the
    ring buffer split it across the end of the image. Fragments without backing bytes
    are represented by empty tuples rather than fabricated coordinates.
    """

    record: tuple[SourceRange, ...]
    header: tuple[SourceRange, ...]
    source_name: tuple[SourceRange, ...]
    computer_name: tuple[SourceRange, ...]
    user_sid: tuple[SourceRange, ...]
    strings: tuple[tuple[SourceRange, ...], ...]
    data: tuple[SourceRange, ...]

    def read(self, fh: BinaryIO) -> bytes:
        """Return the original bytes of the complete record from ``fh``."""
        return read_ranges(self.record, fh)

    def read_fragment(self, name: str, fh: BinaryIO) -> bytes:
        """Return the original bytes backing the evidence fragment ``name`` from ``fh``."""
        return read_ranges(getattr(self, name), fh)
