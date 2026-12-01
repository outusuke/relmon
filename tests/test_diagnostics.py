# SPDX-License-Identifier: GPL-3.0-or-later
import os, tempfile
from types import SimpleNamespace as R
from collector import diagnostic_steps, run_diagnostics, usb_port, usb_port_lines

TS = 1700000000.0
ev = lambda message, category="kernel", unit=None, **kw: dict(message=message, category=category, unit=unit, **kw)
titles = lambda *a, **k: [s.title for s in diagnostic_steps(ev(*a, **k), TS)]

assert usb_port("usb 1-1-port4: unable to enumerate USB device") == ("1-1.4", "1-1")
assert usb_port("usb 1-1.4: device not accepting address 24, error -32") == ("1-1.4", "1-1")
assert usb_port("usb usb1-port2: over-current") == ("1-2", "usb1") and usb_port("usb 2-3: new device") == ("2-3", "usb2")
assert usb_port("nothing about usb ports") is None

root = tempfile.mkdtemp()
def dev(name, **attrs):
    os.makedirs(os.path.join(root, name))
    for k, v in attrs.items(): open(os.path.join(root, name, k), "w").write(v + "\n")
dev("1-1", idVendor="8087", idProduct="0024", product="Rate Matching Hub", manufacturer="Intel Corp.", speed="480")
dev("1-1.1", idVendor="3537", idProduct="2106", product="HID zk", speed="12")
dev("1-1.2:1.0"); dev("1-1.1.3", idVendor="0000", idProduct="0000"); dev("1-2", idVendor="1111", idProduct="2222")
assert usb_port_lines("1-1.4", "1-1", root) == [
    "Port 1-1.4: nothing enumerated there now", "Hub 1-1: Intel Corp. Rate Matching Hub [8087:0024], 480 Mb/s",
    "  also on this hub, 1-1.1: HID zk [3537:2106], 12 Mb/s"]
assert usb_port_lines("1-1.1", "1-1", root)[0] == "Port 1-1.1: HID zk [3537:2106], 12 Mb/s"
assert usb_port_lines("1-1.4", "usb9", root) == ["Port 1-1.4: nothing enumerated there now"]

s = diagnostic_steps(ev("usb 1-1-port4: unable to enumerate USB device"), TS)
assert [x.title for x in s] == ["USB port 1-1.4 (hub 1-1)"]
assert s[0].run(None).endswith("try another port or cable.") and "nothing enumerated" in s[0].run(None)

t = titles("Failed to start foo.service - Foo.", "service", "init.scope")
assert t == ["journalctl -u foo.service around the event", "systemctl status --no-pager -n 0 foo.service"]
assert titles("x", "service", "bar.service")[0] == "journalctl -u bar.service around the event"
assert titles("Failed to start -x.service", "service") == []   # a dash could pass for an option

calls = []
def runner(argv, **kw): calls.append(argv); return R(stdout="line\n", returncode=0)
run_diagnostics(diagnostic_steps(ev("Failed to start foo.service", "service", boot_id="b1"), TS), runner)
j = calls[0]
assert j[:2] == ["journalctl", "--no-pager"] and j[j.index("-u") + 1] == "foo.service" and j[-2:] == ["-b", "b1"]
calls.clear()
run_diagnostics(diagnostic_steps(ev("x", "service", "foo.service", raw={"_SYSTEMD_USER_UNIT": "foo.service"}), TS), runner)
assert "--user-unit" in calls[0] and "-u" not in calls[0]

assert titles("Buffer I/O error on dev sda, logical block 5", "disk")[0] == "lsblk -o NAME,SIZE,TYPE,FSTYPE,MOUNTPOINTS /dev/sda"
assert titles("I/O error", "disk")[0] == "lsblk -o NAME,SIZE,TYPE,FSTYPE,MOUNTPOINTS"
assert [x[-1] for x in map(str.split, titles("gpu hang", "gpu"))] == ["::0300", "::0302", "::0380"]
assert titles("oom", "oom")[0] == "free -h" and titles("package temperature", "thermal") == ["sensors"]
assert titles("wlp0s26u1u2: link is down")[0] == "ip -br addr show dev wlp0s26u1u2"
assert titles("enable the thing") == [] and titles("something harmless", "error") == []

def fake(outputs):
    def run(argv, **kw):
        out = outputs.get(tuple(argv), R(stdout="", returncode=0))
        if isinstance(out, Exception): raise out
        return out
    return run
from collector import _command
c = lambda *argv: _command(list(argv))
assert run_diagnostics([c("a"), c("b"), c("c")], fake({("a",): R(stdout="/:  Bus 01\n", returncode=0), ("b",): FileNotFoundError("b")})) == "$ a\n/:  Bus 01"
big = R(stdout="\n".join(str(i) for i in range(50)), returncode=0)
text = run_diagnostics([c("ps")], fake({("ps",): big}))
assert text.splitlines()[0] == "$ ps" and text.endswith("... 10 more lines") and "49" not in text
assert run_diagnostics([c("x")], fake({})) == ""
assert run_diagnostics([c("sensors")], fake({("sensors",): R(stdout="\x1b[1mcoretemp\x1b[0m\n", returncode=0)})) == "$ sensors\ncoretemp"
user = R(stdout="user unit\n", returncode=0)
run = fake({("systemctl", "status", "u.service"): R(stdout="", returncode=4), ("systemctl", "--user", "status", "u.service"): user})
assert run_diagnostics([c("systemctl", "status", "u.service")], run) == "$ systemctl --user status u.service\nuser unit"
print("diagnostics ok")
