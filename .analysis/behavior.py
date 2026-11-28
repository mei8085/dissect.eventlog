import sys
from io import BytesIO

sys.path.insert(0, "/srv/fb2/claude-homes/mei8085/.local/lib/python3.12/site-packages")
sys.path.insert(0, "/srv/fb2/mei8085/0448-dissect-eventlog-5-3b7d9b66")

from dissect.eventlog.bxml.bxml import (
    BxmlType, TYPE_READERS, BxmlTemplateDescriptor, read_value, _read_descriptor_value, Bxml, BxmlException,
)
from dissect.eventlog.bxml.c_bxml import c_bxml

print("== 1. BxmlType identity for known and unknown ids ==")
for v in (0x01, 0x08, 0x0F, 0x20, 0x21, 0x23, 0x7F, 0xFF):
    t = BxmlType(v)
    print(f"  raw=0x{v:02x} -> {str(t)!r:<12} int(t)={int(t):3d} in_READERS={t in TYPE_READERS}")

print()
print("== 2. descriptor for unknown type 0x7F (no array bit) ==")
desc_struct = c_bxml.BXML_TEMPLATE_VALUE_DESC(size=4, type_id=0x7F, a=0)
d = BxmlTemplateDescriptor(desc_struct)
print(f"  type_id={d.type_id!r} is_array={d.is_array} has_type_reader={d.has_type_reader}")

print()
print("== 3. read_value vs _read_descriptor_value on unknown type ==")
bxml = Bxml(BytesIO(b"\x01\x02\x03\x04"), None)
try:
    read_value(bxml, d, None)
except BxmlException as e:
    print(f"  read_value raised BxmlException: {e}")
result = _read_descriptor_value(bxml, d)
print(f"  _read_descriptor_value -> {result!r}")

print()
print("== 4. EVTHANDLE(0x20) and EVTXML(0x23): no reader, not BINXML ==")
for v in (0x20, 0x23):
    ds = c_bxml.BXML_TEMPLATE_VALUE_DESC(size=4, type_id=v, a=0)
    dd = BxmlTemplateDescriptor(ds)
    bx = Bxml(BytesIO(b"\x00" * 8), None)
    try:
        read_value(bx, dd, None)
    except BxmlException as e:
        print(f"  0x{v:02x} -> BxmlException: {e}")
    res = _read_descriptor_value(bx, dd)
    print(f"  0x{v:02x} via _read_descriptor_value -> {res!r}")

print()
print("== 5. BINXML(0x21) is handled despite no TYPE_READERS entry ==")
ds = c_bxml.BXML_TEMPLATE_VALUE_DESC(size=0, type_id=0x21, a=0)
dd = BxmlTemplateDescriptor(ds)
print(f"  0x21 has_type_reader={dd.has_type_reader}, type_id={dd.type_id!r}")

print()
print("== 6. array mask 0x80 is stripped before BxmlType lookup ==")
ds = c_bxml.BXML_TEMPLATE_VALUE_DESC(size=8, type_id=0x88, a=0)  # 0x88 = array + UINT32
dd = BxmlTemplateDescriptor(ds)
print(f"  raw=0x88 -> type_id={dd.type_id!r} is_array={dd.is_array} has_type_reader={dd.has_type_reader}")

print()
print("== 7. dynamic member registration is process-global ==")
t1 = BxmlType(0x7F)
t2 = BxmlType(0x7F)
print(f"  same object? {t1 is t2}; name={t2.name!r}")
