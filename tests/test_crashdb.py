# SPDX-License-Identifier: GPL-3.0-or-later
import os, tempfile
from datetime import datetime
import crashdb
from crashdb import abrt_reports, apport_reports, apport_fields, crash_reports

TS = datetime(2026, 11, 28, 22, 10, 11).timestamp()
tmp = tempfile.mkdtemp()
put = lambda *p, text="": (os.makedirs(os.path.dirname(os.path.join(tmp, *p)), exist_ok=True), open(os.path.join(tmp, *p), "w").write(text))

for name, t, exe in (("ccpp-1", TS + 5, "/usr/bin/firefox"), ("ccpp-2", TS + 5, "/usr/bin/other"), ("ccpp-3", TS + 900, "/usr/bin/firefox")):
    put("abrt", name, "time", text=f"{int(t)}\n"); put("abrt", name, "executable", text=exe + "\n")
    put("abrt", name, "reason", text=f"{os.path.basename(exe)} killed by SIGSEGV\n")
put("abrt", "ccpp-1", "package", text="firefox-130.0-1.fc41\n"); put("abrt", "ccpp-1", "count", text="3\n")
put("abrt", "ccpp-1", "backtrace", text="Thread 1\n#0  0x1 in raise ()\n#1  0x2 in abort ()\n")
put("abrt", "junk", "time", text="not a number\n")
put("abrt", "plain", "time", text=f"{int(TS)}\n"); put("abrt", "plain", "executable", text="/usr/bin/plain\n")
put("abrt", "plain", "reason", text="plain killed by SIGSEGV\n"); put("abrt", "plain", "count", text="1\n")
r = abrt_reports("/usr/bin/firefox", TS, [os.path.join(tmp, "abrt")])
assert r[0] == "ABRT: firefox killed by SIGSEGV" and "Package: firefox-130.0-1.fc41" in r and "Occurrences: 3" in r
assert "Backtrace:" in r and "#1  0x2 in abort ()" in r and r[-1].endswith("ccpp-1")      # right exe and time, not the others
assert abrt_reports("/usr/bin/plain", TS, [os.path.join(tmp, "abrt")]) == []                 # nothing beyond what systemd shows
put("abrt", "plain", "count", text="4\n")
assert abrt_reports("/usr/bin/plain", TS, [os.path.join(tmp, "abrt")])[:2] == ["ABRT: plain killed by SIGSEGV", "Occurrences: 4"]
assert abrt_reports("/usr/bin/none", TS, [os.path.join(tmp, "abrt")]) == [] and abrt_reports("/x", TS, ["/nonexistent"]) == []

CRASH = """ProblemType: Crash
Date: Sat Nov 28 22:10:12 2026
ExecutablePath: /usr/bin/firefox
Package: firefox 130.0+build1-0ubuntu1
Signal: 11
StacktraceTop:
 raise () at ../sysdeps/unix/raise.c:50
 abort () at abort.c:79
CoreDump: base64
 H4sIAAAAAAAA
"""
put("crash", "_usr_bin_firefox.1000.crash", text=CRASH)
put("crash", "_usr_bin_firefox.1001.crash", text=CRASH.replace("22:10:12", "09:00:00"))
f = apport_fields(os.path.join(tmp, "crash", "_usr_bin_firefox.1000.crash"))
assert f["Signal"] == "11" and f["StacktraceTop"].splitlines()[1] == "abort () at abort.c:79" and f["StacktraceTop"].startswith("raise") and "CoreDump" not in f
r = apport_reports("/usr/bin/firefox", TS, os.path.join(tmp, "crash"))
assert r[:3] == ["Apport report:", "Package: firefox 130.0+build1-0ubuntu1", "Signal: 11"] and "Stack (top):" in r
assert r[-1].endswith("_usr_bin_firefox.1000.crash")                                      # the 09:00 report is a different crash
assert apport_reports("/usr/bin/firefox", TS, "/nonexistent") == []
assert crash_reports(None, TS) == []
crashdb.can_read = lambda p: not p.endswith(("locked", ".1000.crash"))
os.makedirs(os.path.join(tmp, "locked"))
assert abrt_reports("/usr/bin/firefox", TS, [os.path.join(tmp, "locked")]) == [f"ABRT keeps reports in {tmp}/locked, but this user can't read it"]
r = apport_reports("/usr/bin/firefox", TS, os.path.join(tmp, "crash"))
assert len(r) == 1 and "can't read it" in r[0] and r[0].startswith("Apport report ")
print("crashdb ok")
