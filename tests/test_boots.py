# SPDX-License-Identifier: GPL-3.0-or-later
import json, os, tempfile, time
from types import SimpleNamespace as NS
import collector
from collector import parse_clean
from core import connect

def e(ts, msg="x", **kw):
    return json.dumps(dict(MESSAGE=msg, __REALTIME_TIMESTAMP=str(int(ts * 1e6)), **kw))
STOPPED, SHUTDOWN, UNIT_STOPPED = "d93fb3c9c24d451a97cea615ce59c00b", "98268866d1d54a499c4e98921d93bc40", "9d1aaa27d60140bd96365438aad20286"
last = 10_000.0

assert parse_clean(e(last - 1, "Journal stopped", MESSAGE_ID=STOPPED), last) == 1
assert parse_clean(e(last - 2, "Shutting down.", MESSAGE_ID=SHUTDOWN), last) == 1
assert parse_clean(e(last - 2, "Shutting down."), last) == 1                       # text alone is enough
assert parse_clean("\n".join([e(last - 500, "Journal stopped", MESSAGE_ID=STOPPED), e(last - 3, "boom")]), last) == 0   # journald restarted, then it died
assert parse_clean(e(last - 1, "Stopped foo.service", MESSAGE_ID=UNIT_STOPPED), last) == 0
assert parse_clean(e(last - 1, "Shutting down X daemon"), last) == 0
assert parse_clean("", last) is None and parse_clean("garbage\n", last) is None

# collect_boots: verdict from the markers, re-checked once for boots stored by the old heuristic
db = connect(os.path.join(tempfile.mkdtemp(), "t.db"))
now = time.time()
B = {"a": (now - 3000, now - 2000), "b": (now - 1900, now - 1000), "c": (now - 900, now - 1)}
boots = [dict(boot_id=k, first_entry=int(f * 1e6), last_entry=int(l * 1e6)) for k, (f, l) in B.items()]
tails = {"a": e(B["a"][1] - 1, "Journal stopped", MESSAGE_ID=STOPPED), "b": e(B["b"][1] - 60, "some service"), "c": ""}
asked = []
def fake(cmd, **kw):
    if "--list-boots" in cmd:
        return NS(stdout=json.dumps(boots), returncode=0)
    asked.append(cmd[cmd.index("-b") + 1])
    return NS(stdout=tails[asked[-1]], returncode=0)
collector.subprocess.run = fake
collector._kernel = lambda bid: "6.1"
db.execute("INSERT INTO boots VALUES('a',?,?,'6.1',0)", B["a"])          # judged unclean by the old heuristic
collector._add(db, B["a"][1], "unclean", 3, "system", "Boot ended without a clean shutdown", "a", {})
collector.collect_boots(db); db.commit()
q = lambda: dict(db.execute("SELECT boot_id, clean FROM boots"))
assert q() == {"a": 1, "b": 0, "c": None}, q()
assert [r[0] for r in db.execute("SELECT boot_id FROM events WHERE category='unclean'")] == ["b"]
n = len(asked); collector.collect_boots(db); assert len(asked) == n          # verdicts are kept, not asked again
# an unreadable journal during the re-check keeps the earlier verdict
db.execute("DELETE FROM meta WHERE k='clean_v3'")
collector.subprocess.run = lambda cmd, **kw: NS(stdout=json.dumps(boots), returncode=0) if "--list-boots" in cmd else NS(stdout="", returncode=1)
collector.collect_boots(db); assert q() == {"a": 1, "b": 0, "c": None}, q()
print("boots ok")
