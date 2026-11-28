from __future__ import annotations

from dissect.eventlog.wevt.task_evidence import (
    MessageReference,
    MessageReferenceState,
    TaskEvidence,
    TaskEvidenceCollection,
    TaskIdentity,
    TaskNameSource,
)
from dissect.eventlog.wevt.wevt import CRIM, MAPS_WEVT_TYPE, TTBL_WEVT_TYPE, WEVT, WEVT_TYPE
from dissect.eventlog.wevt.wevt_object import WevtObject

__all__ = (
    "CRIM",
    "MAPS_WEVT_TYPE",
    "TTBL_WEVT_TYPE",
    "WEVT",
    "WEVT_TYPE",
    "MessageReference",
    "MessageReferenceState",
    "TaskEvidence",
    "TaskEvidenceCollection",
    "TaskIdentity",
    "TaskNameSource",
    "WevtObject",
)
