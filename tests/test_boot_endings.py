# SPDX-License-Identifier: GPL-3.0-or-later
import json, os, tempfile, time
from types import SimpleNamespace as NS
import collector
from collector import parse_clean
from core import connect, category_counts, daily_scores

def e(ts, msg, **kw):
    return json.dumps(dict(MESSAGE=msg, __REALTIME_TIMESTAMP=str(int(ts * 1e6)), **kw))
last = 10_000.0
tail = lambda *lines: "\n".join(lines)

assert parse_clean(tail(e(last - 1, "sysrq: Emergency Sync")), last) == 2
assert parse_clean(tail(e(last - 5, "sysrq: Emergency Sync"), e(last - 1, "sysrq: Resetting")), last) == 2
assert parse_clean(tail(e(last - 400, "sysrq: Emergency Sync"), e(last - 1, "boom")), last) == 0
assert parse_clean(tail(e(last - 19, "PM: suspend entry (deep)"), e(last - 1, "x")), last) == 3
assert parse_clean(tail(e(last - 1, "PM: hibernation: hibernation entry")), last) == 3
assert parse_clean(tail(e(last - 30, "PM: suspend entry (deep)"), e(last - 20, "PM: suspend exit"), e(last - 1, "x")), last) == 0
assert parse_clean(tail(e(last - 30, "PM: hibernation: hibernation entry"), e(last - 20, "PM: hibernation: hibernation exit")), last) == 0
assert parse_clean(tail(e(last - 2, "PM: suspend entry (deep)"), e(last - 1, "Journal stopped")), last) == 1

db = connect(os.path.join(tempfile.mkdtemp(), "t.db"))
now = time.time()
B = {k: (now - 5000 + i * 1000, now - 4100 + i * 1000) for i, k in enumerate("abcd")}
boots = [dict(boot_id=k, first_entry=int(f * 1e6), last_entry=int(l * 1e6)) for k, (f, l) in B.items()]
tails = {"a": e(B["a"][1] - 1, "sysrq: Emergency Sync"), "b": e(B["b"][1] - 1, "PM: suspend entry (deep)"),
         "c": e(B["c"][1] - 60, "x"), "d": ""}
def fake(cmd, **kw):
    if "--list-boots" in cmd:
        return NS(stdout=json.dumps(boots), returncode=0)
    return NS(stdout=tails[cmd[cmd.index("-b") + 1]], returncode=0)
collector.subprocess.run = fake
collector._kernel = lambda bid: "6.1"
collector.collect_boots(db); db.commit()
assert dict(db.execute("SELECT boot_id, clean FROM boots")) == {"a": 2, "b": 3, "c": 0, "d": None}
ev = lambda: sorted(db.execute("SELECT boot_id, category, message FROM events WHERE source='system'"))
assert ev() == [("a", "change", "Boot ended with a sysrq reset"), ("b", "unclean", "Boot ended while the machine was asleep"),
                ("c", "unclean", "Boot ended without a clean shutdown")], ev()
collector.collect_boots(db); db.commit()
assert len(ev()) == 3

# boots judged by the previous check are re-filed once
db.execute("DELETE FROM meta WHERE k='clean_v3'")
db.execute("UPDATE boots SET clean=0 WHERE boot_id='a'")
collector._add(db, B["a"][1], "unclean", 3, "system", "Boot ended without a clean shutdown", "a", {})
db.execute("DELETE FROM events WHERE category='change' AND source='system'")
collector.collect_boots(db); db.commit()
assert ev()[0] == ("a", "change", "Boot ended with a sysrq reset") and len(ev()) == 3, ev()

# a sysrq reset costs nothing, an unexplained end does
evs = [(t, c, s) for t, c, s in db.execute("SELECT ts, category, source FROM events WHERE source='system'")]
day = __import__("datetime").datetime.fromtimestamp(now).date()
only_reset = daily_scores([x for x in evs if x[1] == "change"], today=day)
assert only_reset[day] == 10, only_reset
assert daily_scores([x for x in evs if x[1] == "unclean"], today=day)[day] < 10
print("boot endings ok")
