import sys
sys.path.insert(0, "/srv/fb2/claude-homes/mei8085/.local/lib/python3.12/site-packages")
sys.path.insert(0, "/srv/fb2/mei8085/0448-dissect-eventlog-5-3b7d9b66")
from pathlib import Path
from dissect.eventlog.evtx import Evtx

count = 0
for rec in Evtx(Path("/srv/fb2/mei8085/0448-dissect-eventlog-5-3b7d9b66/tests/_data/TestLogX.evtx").open("rb")):
    count += 1
    print(dict(rec))
    if count >= 3:
        break
print("records shown:", count)
