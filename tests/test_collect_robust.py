# SPDX-License-Identifier: GPL-3.0-or-later
import json, os, tempfile, time
import collector
from core import connect

real_journal = collector._journal
db = connect(os.path.join(tempfile.mkdtemp(), "t.db"))
now = str(int(time.time() * 1e6))
def entry(**kw):
    return json.dumps(dict(dict(MESSAGE="boom", SYSLOG_IDENTIFIER="app", PRIORITY="3", _BOOT_ID="b1",
                                __REALTIME_TIMESTAMP=now), **kw))

lines = [entry(MESSAGE=list(b"hi there"), __CURSOR="c1"),
         entry(MESSAGE="bad prio", PRIORITY="x", __CURSOR="c2"),
         json.dumps(dict(MESSAGE="no ts", SYSLOG_IDENTIFIER="app", __CURSOR="c3"))]
seen = []
collector._journal = lambda args: seen.append(args) or iter(lines)
collector.purge_containers = lambda db: None
collector.collect_journal(db)
rows = db.execute("SELECT message, severity FROM events ORDER BY id").fetchall()
assert rows == [("hi there", 3), ("bad prio", 3)], rows
assert db.execute("SELECT v FROM meta WHERE k='cursor'").fetchone()[0] == "c3"
assert seen[0] == ["--since", "90 days ago"], seen

tried = []
def rotated(args):
    tried.append(args[0])
    if args[0] == "--after-cursor":
        raise collector.JournalError
    return iter(lines)
collector._journal = rotated
collector.collect_journal(db)
assert tried == ["--after-cursor", "--since"], tried

bindir = tempfile.mkdtemp()
fake = os.path.join(bindir, "journalctl")
open(fake, "w").write("#!/bin/sh\necho '{\"MESSAGE\": \"x\"}'\nexit 1\n")
os.chmod(fake, 0o755)
old_path = os.environ["PATH"]
os.environ["PATH"] = bindir
got = []
try:
    for l in real_journal([]): got.append(l)
    raise SystemExit("should raise")
except collector.JournalError: pass
assert len(got) == 1
os.environ["PATH"] = tempfile.mkdtemp()
try: list(real_journal([])); raise SystemExit("should raise")
except collector.JournalError: pass
os.environ["PATH"] = old_path

calls = []
for n in ("collect_boots", "collect_journal", "collect_coredumps", "collect_failed", "prune_old", "notify_new"):
    setattr(collector, n, lambda d, *a, n=n: calls.append(n))
def boom(d): raise RuntimeError("locked")
collector.collect_journal = boom
lp = os.path.join(tempfile.mkdtemp(), "l")
try: collector.run_once(db, lp); raise SystemExit("should raise")
except RuntimeError: pass
assert calls == ["collect_boots", "collect_coredumps", "collect_failed", "prune_old", "notify_new"], calls
collector.collect_journal = lambda d: None
assert collector.run_once(db, lp) is True
print("robust ok")
