from __future__ import annotations

from dissect.eventlog.wevt.event_definition import (
    DefinitionReference,
    EventDefinition,
    EventDefinitions,
    EventIdentity,
    ReferenceState,
)
from dissect.eventlog.wevt.wevt import CRIM, MAPS_WEVT_TYPE, TTBL_WEVT_TYPE, WEVT, WEVT_TYPE
from dissect.eventlog.wevt.wevt_object import WevtObject

__all__ = (
    "CRIM",
    "MAPS_WEVT_TYPE",
    "TTBL_WEVT_TYPE",
    "WEVT",
    "WEVT_TYPE",
    "DefinitionReference",
    "EventDefinition",
    "EventDefinitions",
    "EventIdentity",
    "ReferenceState",
    "WevtObject",
)
