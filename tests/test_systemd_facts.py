# SPDX-License-Identifier: GPL-3.0-or-later
import json
from types import SimpleNamespace as R
import collector
collector.crashdb.crash_reports = lambda exe, ts: []   # keep the real /var/crash and ABRT dirs out of the test
from collector import parse_catalog, catalog_text, unit_info, unit_line, coredump_lines, signal_text, event_entry, systemd_facts

CAT = """-- be02cf6855d2428ba40df7e9d022f03d
Subject: A start job for unit @UNIT@ has failed
Defined-By: systemd
Support: http://example.org/support
Documentation: man:systemd.service(5)

A start job for unit @UNIT@ has finished with a failure.

The job identifier is @JOB_ID@ and the job result is @JOB_RESULT@.

"""
subject, docs, body = parse_catalog(CAT, {"UNIT": "foo.service", "JOB_ID": "42", "JOB_RESULT": "failed"})
assert subject == "A start job for unit foo.service has failed" and docs == ["man:systemd.service(5)"]
assert body.endswith("The job identifier is 42 and the job result is failed.") and "@" not in body
assert "?" in parse_catalog(CAT, {})[2]                                        # unknown field -> "?"
assert parse_catalog("-- x\nSubject[de]: Hallo @A@\n\ntext", {"A": "b"}) == ("Hallo b", [], "text")
assert parse_catalog("", {}) is None and parse_catalog("no header here", {}) is None

assert signal_text(11) == "SIGSEGV (11): Segmentation fault" and signal_text("6").startswith("SIGABRT (6)")
assert signal_text(None) is None and signal_text("SEGV") is None and signal_text(999) is None

TS, MSG = 1700000000.25, "Failed to start foo.service - Foo."
ENTRY = {"__REALTIME_TIMESTAMP": "1700000000250000", "MESSAGE": MSG, "MESSAGE_ID": "be02cf6855d2428ba40df7e9d022f03d",
         "UNIT": "foo.service", "JOB_ID": "42", "JOB_RESULT": "failed", "EXIT_CODE": "exited", "EXIT_STATUS": "1"}
OTHER = {"__REALTIME_TIMESTAMP": "1700000000250000", "MESSAGE": "something else"}
OLDER = dict(ENTRY, __REALTIME_TIMESTAMP="1700000000000000")


def fake(calls=None, entries=(OLDER, OTHER, ENTRY), docs="LoadState=loaded\nActiveState=failed\nResult=exit-code\nExecMainStatus=1\nNRestarts=3\nDocumentation=man:foo(8) https://foo.example/\n", cat=CAT, rc=0):
    def run(args, **kw):
        if calls is not None: calls.append(args)
        if args[0] == "journalctl" and "--dump-catalog" in args:
            return R(stdout=cat, returncode=rc)
        if args[0] == "journalctl":
            return R(stdout="\n".join(json.dumps(e) for e in entries) + "\nnot json\n", returncode=0)
        return R(stdout=docs, returncode=0)
    return run


assert event_entry(TS, "b", MSG, fake())["JOB_ID"] == "42"                     # right time and text, not its neighbours
assert event_entry(TS, "b", "nope", fake()) is None and event_entry(TS + 5, "b", MSG, fake()) is None
assert event_entry(TS, "b", MSG, lambda *a, **k: (_ for _ in ()).throw(OSError())) is None

d = dict(category="service", source="systemd", message=MSG, unit="init.scope", boot_id="b", raw={})
calls = []
out = systemd_facts(d, TS, fake(calls))
assert out[0] == "A start job for unit foo.service has failed" and "job result is failed" in out[1]
assert out[2:] == ["Result: failed", "Exit: exited, status 1", "Unit foo.service now failed: result exit-code, exit status 1, restarted 3 times",
                   "Documentation: man:systemd.service(5) man:foo(8) https://foo.example/"]
assert [a for a in calls if a[0] == "systemctl"][0][:3] == ["systemctl", "show", "foo.service"]   # UNIT field, not init.scope

bad = dict(ENTRY, MESSAGE_ID="--help")                                          # journal fields are writable by any local app
calls = []
assert systemd_facts(d, TS, fake(calls, entries=[bad]))[0] == "Result: failed"
assert not any("--dump-catalog" in a for a in calls)

crash = dict(category="crash", source="firefox", message="/usr/bin/firefox crashed (signal 11)", unit=None, boot_id="b",
             raw={"sig": 11, "exe": "/usr/bin/firefox"})
assert systemd_facts(crash, TS, fake(entries=[], docs="LoadState=loaded\nDocumentation=\n")) == ["Signal: SIGSEGV (11): Segmentation fault"]

quiet = dict(category="error", source="app", message="oops", unit=None, boot_id=None, raw={})
assert systemd_facts(quiet, TS, fake(entries=[], docs="LoadState=loaded\nDocumentation=\n")) == []
assert systemd_facts(quiet, TS, lambda *a, **k: (_ for _ in ()).throw(OSError())) == []

assert unit_info("foo.service", fake(docs="LoadState=loaded\nDocumentation=man:a(1) man:b(2)\n"))["Documentation"] == "man:a(1) man:b(2)"
assert unit_info("foo.service", fake(docs="LoadState=not-found\nDocumentation=\n")) == {}                  # unknown unit
assert unit_line("u", {"ActiveState": "active", "Result": "success", "NRestarts": "0"}) == ""
assert unit_line("u", {"ActiveState": "active", "NRestarts": "2"}) == "Unit u now active: restarted 2 times"

INFO = """           PID: 4242 (firefox)
        Signal: 11 (SEGV)
  Command Line: /usr/bin/firefox --new-window
    Executable: /usr/bin/firefox
       Storage: /var/lib/systemd/coredump/core.firefox.zst (present)
       Message: Process 4242 (firefox) of user 1000 dumped core.

                Stack trace of thread 4242:
                #0  0x00007f1 raise (libc.so.6 + 0x1)
                #1  0x00007f2 abort (libc.so.6 + 0x2)
"""
assert coredump_lines(INFO) == ["Command Line: /usr/bin/firefox --new-window",
                                "Storage: /var/lib/systemd/coredump/core.firefox.zst (present)", "Stack (top):",
                                "  #0  0x00007f1 raise (libc.so.6 + 0x1)", "  #1  0x00007f2 abort (libc.so.6 + 0x2)"]
assert coredump_lines("nothing useful") == []
cd_calls = []
def run_cd(args, **kw):
    cd_calls.append(args)
    return R(stdout=INFO, returncode=0) if args[0] == "coredumpctl" else fake(entries=[], docs="LoadState=loaded\n")(args, **kw)
crash["raw"] = dict(crash["raw"], pid=4242)
out = systemd_facts(crash, TS, run_cd)
assert out[0].startswith("Signal: SIGSEGV") and out[1].startswith("Command Line:") and out[-1].endswith("+ 0x2)")
assert cd_calls[-1][:3] == ["coredumpctl", "info", "--no-pager"] and cd_calls[-1][-1] == "4242"
assert catalog_text("x", fake(rc=1)) == "" and catalog_text("x", fake()) == CAT
print("systemd facts ok")
