# SPDX-License-Identifier: GPL-3.0-or-later
import contextlib, io, os, subprocess, sys, tempfile
from types import SimpleNamespace as R
import collector

def journal(rc=0, err=""):
    return lambda args, **kw: R(stdout="", stderr=err, returncode=rc)
def gone(*a, **k):
    raise FileNotFoundError("journalctl")
coredump = lambda p: "|/usr/lib/systemd/systemd-coredump %P %u %g %s %t %c %h\n"

assert collector.doctor(journal(), lambda p: True, coredump) == [
    (True, "the journal is readable"), (True, "the journal is kept across reboots"), (True, "crashes are collected by systemd-coredump")]

hint = "Hint: You are currently not seeing messages from other users and the system.\n"
assert collector.doctor(journal(err=hint), lambda p: True, coredump)[0][0] is False
assert "systemd-journal group" in collector.doctor(journal(1), lambda p: True, coredump)[0][1]
assert collector.doctor(gone, lambda p: True, coredump)[0][0] is False
assert collector.doctor(lambda *a, **k: (_ for _ in ()).throw(subprocess.TimeoutExpired("j", 30)), lambda p: True, coredump)[0][0] is False

kept = collector.doctor(journal(), lambda p: False, coredump)[1]
assert kept[0] is False and "events from before the last boot are lost" in kept[1]

apport = collector.doctor(journal(), lambda p: True, lambda p: "|/usr/share/apport/apport -p%p -s%s -c%c\n")[2]
assert apport[0] is False and "core_pattern: |/usr/share/apport/apport -p%p -s%s -c%c" in apport[1]
def unreadable(p): raise PermissionError(p)
assert "core_pattern: unreadable" in collector.doctor(journal(), lambda p: True, unreadable)[2][1]

def run(*a):
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        return collector.main(list(a)), out.getvalue()
collector.doctor = lambda: [(True, "a"), (True, "b")]
assert run("--doctor") == (0, "ok:      a\nok:      b\n")
collector.doctor = lambda: [(True, "a"), (False, "b")]
assert run("--doctor") == (1, "ok:      a\nproblem: b\n")

with contextlib.redirect_stderr(io.StringIO()):
    try: collector.make_parser().parse_args(["--report", "--doctor"])
    except SystemExit as e: assert e.code == 2

here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
env = dict(os.environ, HOME=tempfile.mkdtemp(), PATH=tempfile.mkdtemp())
for script in ("collector.py", "app.py"):
    r = subprocess.run([sys.executable, os.path.join(here, script), "--doctor"], capture_output=True, text=True, env=env)
    assert r.returncode == 1 and r.stdout.startswith("problem: the journal cannot be read"), (script, r.stdout, r.stderr)
print("doctor ok")
