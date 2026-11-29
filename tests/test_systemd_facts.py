# SPDX-License-Identifier: GPL-3.0-or-later
import json
from types import SimpleNamespace as R
import collector
collector.crashdb.crash_reports = lambda exe, ts: []   # keep the real /var/crash and ABRT dirs out of the test
from collector import parse_catalog, catalog_text, unit_info, unit_line, coredump_lines, crash_summary, package_info, errno_lines, signal_text, event_entry, systemd_facts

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
        if args[0] in ("rpm", "dpkg", "dpkg-query", "pacman"):
            return R(stdout="", returncode=1)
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
assert out[0].startswith("In plain words: firefox crashed inside libc.so.6 (raise)") and out[0].endswith("(invalid memory access).")
assert out[1].startswith("Next step: look for an update of firefox;") and out[2].startswith("Signal: SIGSEGV") and out[3].startswith("Command Line:")
assert out[-1].endswith("+ 0x2)")
cd = [c for c in cd_calls if c[0] == "coredumpctl"][-1]
assert cd[:3] == ["coredumpctl", "info", "--no-pager"] and cd[-1] == "4242"
assert catalog_text("x", fake(rc=1)) == "" and catalog_text("x", fake()) == CAT
FR = ["  #0  0x00007fe8 g_str_hash (libglib-2.0.so.0 + 0xdfd54)", "  #1  0x0000560a usage_get_default (gnome-usage + 0x4dd29)"]
r = crash_summary(FR, "/usr/bin/gnome-usage", "SIGSEGV (11): Segmentation fault")
assert len(r) == 1 and "inside the library libglib-2.0.so.0 (g_str_hash) while running its own code (usage_get_default)" in r[0]
assert "most likely in gnome-usage" in r[0] and r[0].endswith("(invalid memory access).")
assert "in its own code (usage_get_default)" in crash_summary(FR[1:], "/usr/bin/gnome-usage", None)[0]
STRIPPED = ["  #0  0x000055a09c69f49a n/a (chrome + 0xc74449a)", "  #1  0x000055a095f093e5 n/a (chrome + 0x5fae3e5)"]
assert crash_summary(STRIPPED, "/opt/google/chrome/chrome", "SIGTRAP (5): Trace/breakpoint trap") == [
    "In plain words: chrome crashed in its own code (a breakpoint or trap instruction, usually the program stopping itself after a failed internal check)."]
r = crash_summary(["  #0  0x1 n/a (libfoo.so.1 + 0x1)", "  #1  0x2 main (app + 0x2)"], "/usr/bin/app", None)[0]
assert r.startswith("In plain words: app crashed inside the library libfoo.so.1 while running its own code (main);") and "n/a" not in r
assert {"SIGABRT", "SIGBUS", "SIGFPE", "SIGILL", "SIGQUIT", "SIGSEGV", "SIGSYS", "SIGTRAP", "SIGXCPU", "SIGXFSZ"} <= set(collector.SIGNAL_MEANING)
assert crash_summary(STRIPPED, "/usr/bin/app", "SIGSYS (31): Bad system call")[0].endswith("(a blocked or invalid system call, often a sandbox rule stopping the program).")
assert crash_summary(STRIPPED, "/opt/google/chrome/chrome", "SIGKILL (9): Killed")[0].endswith("in its own code.")
assert crash_summary(["  #0  0x00007f53ee8f1cec n/a (n/a + 0x0)"], "/usr/bin/gnome-shell", "SIGABRT (6): Aborted") == [
    "In plain words: gnome-shell crashed, but its top stack frame could not be read, so where is unknown (the program aborted itself after a failed check)."]
assert crash_summary([], "/usr/bin/x", None) == [] and crash_summary(FR, None, None) == []

RPM = "gnome-usage-48.0-9.fc45\tUsage monitor\t1700000000\n"
def pkgs(out_rpm="", out_dpkg="", info=""):
    def run(args, **kw):
        if args[0] == "rpm": return R(stdout=out_rpm, returncode=0 if out_rpm else 1)
        if args[0] == "dpkg": return R(stdout=out_dpkg, returncode=0 if out_dpkg else 1)
        if args[0] == "dpkg-query": return R(stdout=info, returncode=0 if info else 1)
        raise OSError
    return run
assert package_info("/usr/bin/gnome-usage", pkgs(out_rpm=RPM)) == ("gnome-usage-48.0-9.fc45", "Usage monitor", 1700000000.0)
assert package_info("/usr/bin/x", pkgs(out_dpkg="libfoo:amd64, bar: /usr/bin/x\n", info="libfoo:amd64-1.2\tFoo lib\n")) == ("libfoo:amd64-1.2", "Foo lib", None)
assert package_info("/usr/bin/x", pkgs()) is None and package_info("-rf", pkgs(out_rpm=RPM)) is None and package_info(None, pkgs()) is None
assert package_info("/usr/bin/x", lambda *a, **k: (_ for _ in ()).throw(OSError())) is None

assert errno_lines("probe failed with error -110") == ["Error -110: ETIMEDOUT (Connection timed out)"]
assert errno_lines("xhci: ret=-22, rc -5 and error -22") == ["Error -22: EINVAL (Invalid argument)", "Error -5: EIO (Input/output error)"]
assert errno_lines("temperature -300 at pin -1 error 5") == [] and errno_lines(None) == []

crash["raw"] = dict(crash["raw"], exe="/usr/bin/gnome-usage")
def run_pkg(args, **kw):
    if args[0] == "rpm": return R(stdout=f"gnome-usage-48-1\tUsage monitor\t{int(TS - 2 * 86400 - 60)}\n", returncode=0)
    return run_cd(args, **kw)
out = systemd_facts(crash, TS, run_pkg)
assert "Program: Usage monitor" in out and "Package: gnome-usage-48-1" in out and "Installed or updated 2 day(s) before this crash" in out
def run_dump_pkg(args, **kw):
    assert args[0] not in ("rpm", "dpkg", "dpkg-query", "pacman"), "package manager asked despite Package:"
    if args[0] == "coredumpctl":
        return R(stdout=INFO.replace("    Executable:", "       Package: gnome-usage/48.0-9.fc45\n    Executable:"), returncode=0)
    return run_cd(args, **kw)
out = systemd_facts(crash, TS, run_dump_pkg)
assert "Package: gnome-usage/48.0-9.fc45" in out and out[1].startswith("Next step: look for an update of gnome-usage;")
assert not any(l.startswith(("Program:", "Installed")) for l in out)
print("systemd facts ok")
