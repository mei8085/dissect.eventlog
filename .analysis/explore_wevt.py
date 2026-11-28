import sys

sys.path.insert(0, "/srv/fb2/claude-homes/mei8085/.local/lib/python3.12/site-packages")
sys.path.insert(0, "/srv/fb2/mei8085/0448-dissect-eventlog-5-3b7d9b66")

from dissect.eventlog.wevt import CRIM
from dissect.eventlog.wevt.wevt_object import TEMP, TEMP_DESCRIPTOR

for path in sys.argv[1:]:
    print("=" * 80)
    print("FILE:", path)
    with open(path, "rb") as fh:
        crim = CRIM(fh)
        for wevt in crim.wevt_headers():
            print(f"PROVIDER {wevt.provider_id} payload_size={wevt.payload_size} nr_types={wevt.len_types}")
            for wevt_type in wevt:
                sig = wevt_type.signature
                print(f"  TYPE {sig} nr_of_items={wevt_type.nr_of_items}")
                if sig == "TTBL":
                    for temp in wevt_type:
                        assert isinstance(temp, TEMP)
                        print(f"    TEMP id={temp.identifier} nr_names={len(temp.names)}")
                        print(f"      bxml template: {dict(temp.template)}"[:300])
                        for d in temp.names:
                            assert isinstance(d, TEMP_DESCRIPTOR)
                            print(f"      DESC name={d.name!r} inType={d.inType!r} outType={d.outType!r} "
                                  f"raw_in=0x{d.header.input_type:02x} raw_out=0x{d.header.output_type:02x}")
                else:
                    for obj in wevt_type:
                        print(f"    {obj!r}"[:200])
