import sys

sys.path.insert(0, "/srv/fb2/claude-homes/mei8085/.local/lib/python3.12/site-packages")
sys.path.insert(0, "/srv/fb2/mei8085/0448-dissect-eventlog-5-3b7d9b66")

from dissect.eventlog.wevt.wevt import MAPS_WEVT_TYPE, WEVT_TYPE
from dissect.eventlog.exceptions import UnknownSignatureException

print("== MAPS with an unknown inner signature ==")
# MAPS header: signature, size, nr_of_items=1; then uint32 offset pointing right after the offset table
maps = b"MAPS" + (64).to_bytes(4, "little") + (1).to_bytes(4, "little")
inner_off = len(maps) + 4
maps += inner_off.to_bytes(4, "little")
maps += b"XXXX" + (16).to_bytes(4, "little") + (0).to_bytes(4, "little")
try:
    for item in MAPS_WEVT_TYPE(0, maps):
        print("  yielded:", item)
except Exception as e:
    print(f"  {type(e).__name__}: {e}")

print()
print("== WEVT_TYPE with unknown top-level signature ==")
data = b"TEST" + (12).to_bytes(4, "little") + (0).to_bytes(4, "little")
try:
    WEVT_TYPE(0, data)
except UnknownSignatureException as e:
    print(f"  UnknownSignatureException: {e}")

print()
print("== BxmlType str() preserves numeric identity for unknown ids ==")
from dissect.eventlog.bxml.bxml import BxmlType
for raw in (0x16, 0x1F, 0x22, 0x7F):
    t = BxmlType(raw)
    print(f"  0x{raw:02x} -> str={str(t)!r}, int={int(t)}, is BxmlType={isinstance(t, BxmlType)}")
