import sys
from collections import Counter

sys.path.insert(0, "/srv/fb2/claude-homes/mei8085/.local/lib/python3.12/site-packages")
sys.path.insert(0, "/srv/fb2/mei8085/0448-dissect-eventlog-5-3b7d9b66")

from dissect.eventlog.wevt import CRIM
from dissect.eventlog.bxml.bxml import BxmlType, TYPE_READERS

for path in sys.argv[1:]:
    print("=" * 70)
    print("FILE:", path.split("/")[-1])
    in_types, out_types, mismatches = Counter(), Counter(), []
    with open(path, "rb") as fh:
        crim = CRIM(fh)
        for wevt in crim.wevt_headers():
            for wevt_type in wevt:
                if wevt_type.signature != "TTBL":
                    continue
                for temp in wevt_type:
                    for d in temp.names:
                        raw_in, raw_out = d.header.input_type, d.header.output_type
                        in_types[(raw_in, d.inType, raw_in in TYPE_READERS)] += 1
                        out_types[(raw_out, d.outType, raw_out in TYPE_READERS)] += 1
                        if raw_in != raw_out:
                            mismatches.append((str(temp.identifier), d.name, raw_in, d.inType, raw_out, d.outType))
    print("inType histogram (raw, name, has_reader):")
    for k, v in sorted(in_types.items()):
        print(f"  0x{k[0]:02x} {k[1]:<14} reader={k[2]!s:<5} x{v}")
    print("outType histogram (raw, name, has_reader):")
    for k, v in sorted(out_types.items()):
        print(f"  0x{k[0]:02x} {k[1]:<14} reader={k[2]!s:<5} x{v}")
    print(f"inType != outType cases: {len(mismatches)}")
    for m in mismatches[:25]:
        print("  ", m)
