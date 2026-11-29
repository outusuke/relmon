# SPDX-License-Identifier: GPL-3.0-or-later
import json, os, tempfile, time
from types import SimpleNamespace as NS
import collector
from core import connect

def show(text, rc=0):
    return lambda cmd, **kw: NS(stdout=text, returncode=rc)
mono = lambda age: int((time.monotonic() - age) * 1e6)
near = lambda got, want: got is not None and abs(got - want) < 2

assert near(collector._failed_at(show(f"StateChangeTimestampMonotonic={mono(30)}\nInactiveEnterTimestampMonotonic=0\n"), [], "x.service"), time.time() - 30)
assert near(collector._failed_at(show(f"StateChangeTimestampMonotonic=0\nInactiveEnterTimestampMonotonic={mono(60)}\n"), [], "x.service"), time.time() - 60)
assert collector._failed_at(show("StateChangeTimestampMonotonic=0\nInactiveEnterTimestampMonotonic=0\n"), [], "x") is None
assert collector._failed_at(show("StateChangeTimestampMonotonic=abc\n"), [], "x") is None and collector._failed_at(show(""), [], "x") is None
assert near(collector._failed_at(show(f"StateChangeTimestampMonotonic={mono(-500)}\n"), [], "x"), time.time())   # never in the future
def missing(c, **k): raise FileNotFoundError("systemctl")
assert collector._failed_at(missing, [], "x") is None
seen = []
collector._failed_at(lambda c, **k: seen.append(c) or NS(stdout=""), ["--user"], "foo.service")
assert seen[0][:5] == ["systemctl", "--user", "show", "foo.service", "--property=StateChangeTimestampMonotonic,InactiveEnterTimestampMonotonic"]

age = min(600, time.monotonic() / 2)
# collect_failed stamps the event with the failure time, and falls back to now when systemd gives none
j = json.dumps([{"unit": "foo.service", "description": "Foo", "active": "failed"}, {"unit": "bar.mount", "active": "failed"}])
def fake(cmd, **kw):
    if "show" in cmd:
        return NS(stdout=f"StateChangeTimestampMonotonic={mono(age)}\n" if "foo.service" in cmd else "", returncode=0)
    return NS(stdout=j if "--user" not in cmd else "[]", returncode=0)
db = connect(os.path.join(tempfile.mkdtemp(), "t.db"))
collector.collect_failed(db, fake, boot="B1"); db.commit()
ts = dict(db.execute("SELECT source, ts FROM events"))
assert near(ts["foo.service"], time.time() - age) and near(ts["bar.mount"], time.time()), ts
print("failed_at ok")
