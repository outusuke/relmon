# SPDX-License-Identifier: GPL-3.0-or-later
import subprocess
from datetime import datetime
from types import SimpleNamespace as R
from collector import package_info, PACKAGE_MANAGERS

TOOLS = {"rpm": "rpm", "dpkg": "dpkg", "pacman": "pacman"}


def machine(**have):
    """Fake run: only the named tools exist; have[tool] maps a command's tail to its stdout (missing -> exit 1)."""
    calls = []
    def run(args, **kw):
        calls.append(args)
        tool = next((k for k, v in TOOLS.items() if v == args[0]), "dpkg" if args[0] == "dpkg-query" else None)
        if tool not in have:
            raise FileNotFoundError(args[0])
        assert kw["env"]["LC_ALL"] == "C"
        out = have[tool].get(" ".join(args[1:]), "")
        return R(stdout=out, returncode=0 if out else 1)
    return run, calls


assert [m[0][0] for m in PACKAGE_MANAGERS] == ["rpm", "dpkg", "pacman"]

RPM_FMT = "-qf --qf %{NAME}-%{VERSION}-%{RELEASE}\\t%{SUMMARY}\\t%{INSTALLTIME}\\n /usr/bin/foo"
run, _ = machine(rpm={RPM_FMT: "foo-1.2-3.fc45\tA foo thing\t1700000000\n"})
assert package_info("/usr/bin/foo", run) == ("foo-1.2-3.fc45", "A foo thing", 1700000000.0)
run, _ = machine(rpm={RPM_FMT: "MozillaFirefox-130.0-1.1\tMozilla Firefox Web Browser\t1700000000\n"})   # openSUSE
assert package_info("/usr/bin/foo", run) == ("MozillaFirefox-130.0-1.1", "Mozilla Firefox Web Browser", 1700000000.0)
run, _ = machine(rpm={RPM_FMT: "foo-1-1\tA foo thing\t(none)\n"})
assert package_info("/usr/bin/foo", run) == ("foo-1-1", "A foo thing", None)

run, calls = machine(dpkg={"-S /usr/bin/foo": "foo: /usr/bin/foo\n",
                           "-W -f ${Package}-${Version}\\t${binary:Summary}\\n foo": "foo-1.2-1\tA foo thing\n"})
assert package_info("/usr/bin/foo", run) == ("foo-1.2-1", "A foo thing", None)
run, _ = machine(dpkg={"-S /usr/bin/foo": "libfoo:amd64, bar: /usr/bin/foo\n",
                       "-W -f ${Package}-${Version}\\t${binary:Summary}\\n libfoo:amd64": "libfoo:amd64-1.2\tFoo lib\n"})
assert package_info("/usr/bin/foo", run) == ("libfoo:amd64-1.2", "Foo lib", None)

QI = """Name            : foo
Version         : 1.2-3
Description     : A foo thing: fast
Architecture    : x86_64
Depends On      : glibc  gtk3
                  libx11
Install Date    : Sun Nov 19 09:00:00 2023
Install Reason  : Explicitly installed
"""
run, calls = machine(pacman={"-Qoq /usr/bin/foo": "foo\n", "-Qi foo": QI})
assert package_info("/usr/bin/foo", run) == ("foo-1.2-3", "A foo thing: fast", datetime(2023, 11, 19, 9, 0, 0).timestamp())
assert calls[-1] == ["pacman", "-Qi", "foo"]
run, _ = machine(pacman={"-Qoq /usr/bin/foo": "foo\n", "-Qi foo": QI.replace("Nov 19", "Nov  5")})        # %c pads the day
assert package_info("/usr/bin/foo", run)[2] == datetime(2023, 11, 5, 9, 0, 0).timestamp()
run, _ = machine(pacman={"-Qoq /usr/bin/foo": "foo\n", "-Qi foo": QI.replace("Sun Nov 19 09:00:00 2023", "garbled")})
assert package_info("/usr/bin/foo", run) == ("foo-1.2-3", "A foo thing: fast", None)
run, _ = machine(pacman={"-Qoq /usr/bin/foo": "foo\n", "-Qi foo": "error: package 'foo' was not found\n"})
assert package_info("/usr/bin/foo", run) is None

run, _ = machine(rpm={}, dpkg={"-S /usr/bin/foo": "foo: /usr/bin/foo\n",
                               "-W -f ${Package}-${Version}\\t${binary:Summary}\\n foo": "foo-1.2-1\tA foo thing\n"})
assert package_info("/usr/bin/foo", run)[0] == "foo-1.2-1"                    # rpm installed on Debian, owns nothing: next one answers
run, _ = machine(rpm={RPM_FMT: "foo-1-1\tFirst\t1\n"}, pacman={"-Qoq /usr/bin/foo": "foo\n", "-Qi foo": QI})
assert package_info("/usr/bin/foo", run)[1] == "First"                        # first manager that knows the file wins

run, calls = machine()                                                        # none of them installed
assert package_info("/usr/bin/foo", run) is None and len(calls) == len(PACKAGE_MANAGERS)
run, _ = machine(rpm={}, dpkg={}, pacman={})                 # all installed, none owns the file
assert package_info("/usr/bin/foo", run) is None
assert package_info("/usr/bin/foo", lambda *a, **k: (_ for _ in ()).throw(subprocess.TimeoutExpired("x", 10))) is None
run, calls = machine(rpm={RPM_FMT: "x\ty\t1\n"})
assert package_info("-rf", run) is None and package_info("bin/foo", run) is None and package_info(None, run) is None and not calls
print("package managers ok")
