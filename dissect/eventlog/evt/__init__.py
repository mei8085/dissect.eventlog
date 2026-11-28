from __future__ import annotations

from dissect.eventlog.evt.evt import Evt, parse_chunk, parse_record
from dissect.eventlog.evt.source import RecordSource, SourceMap, SourceRange, read_ranges

__all__ = (
    "Evt",
    "RecordSource",
    "SourceMap",
    "SourceRange",
    "parse_chunk",
    "parse_record",
    "read_ranges",
)
