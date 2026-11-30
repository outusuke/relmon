# SPDX-License-Identifier: GPL-3.0-or-later
from types import SimpleNamespace as R
from collector import diagnostic_commands as cmds, run_diagnostics

ev = lambda message, category="kernel", unit=None: dict(message=message, category=category, unit=unit)
assert cmds(ev("usb 1-1-port4: unable to enumerate USB device")) == [["lsusb", "-t"], ["lsusb"]]
assert cmds(ev("Failed to start foo.service - Foo.", "service", "init.scope")) == [["systemctl", "status", "--no-pager", "-n", "10", "foo.service"]]
assert cmds(ev("x", "service", "bar.service"))[0][-1] == "bar.service"
assert cmds(ev("Failed to start -x.service", "service")) == []   # a dash could pass for an option
assert cmds(ev("Buffer I/O error", "disk"))[0][0] == "lsblk"
assert [c[-1] for c in cmds(ev("gpu hang", "gpu"))] == ["::0300", "::0302", "::0380"]
assert cmds(ev("oom", "oom"))[0] == ["free", "-h"] and cmds(ev("package temperature", "thermal")) == [["sensors"]]
assert cmds(ev("wlp0s26u1u2: link is down"))[0] == ["nmcli", "device", "status"]
assert cmds(ev("something harmless", "error")) == []

def fake(outputs, calls):
    def run(argv, **kw):
        calls.append(argv)
        out = outputs.get(tuple(argv), R(stdout="", returncode=0))
        if isinstance(out, Exception): raise out
        return out
    return run

calls = []
run = fake({("lsusb", "-t"): R(stdout="/:  Bus 01\n", returncode=0), ("lsusb",): FileNotFoundError("lsusb")}, calls)
assert run_diagnostics([["lsusb", "-t"], ["lsusb"], ["free"]], run) == "$ lsusb -t\n/:  Bus 01"
big = R(stdout="\n".join(str(i) for i in range(50)), returncode=0)
text = run_diagnostics([["ps"]], fake({("ps",): big}, []))
assert text.splitlines()[0] == "$ ps" and text.endswith("... 10 more lines") and "49" not in text
assert run_diagnostics([["x"]], fake({}, [])) == ""
assert run_diagnostics([["sensors"]], fake({("sensors",): R(stdout="\x1b[1mcoretemp\x1b[0m\n", returncode=0)}, [])) == "$ sensors\ncoretemp"
calls = []
user = R(stdout="user unit\n", returncode=0)
run = fake({("systemctl", "status", "u.service"): R(stdout="", returncode=4), ("systemctl", "--user", "status", "u.service"): user}, calls)
assert run_diagnostics([["systemctl", "status", "u.service"]], run) == "$ systemctl --user status u.service\nuser unit" and len(calls) == 2
print("diagnostics ok")
