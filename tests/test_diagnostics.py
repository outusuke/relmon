# SPDX-License-Identifier: GPL-3.0-or-later
import os, tempfile
from types import SimpleNamespace as R
from collector import diagnostic_steps, run_diagnostics, usb_port, usb_port_lines, usb_last_seen, disk_lines, net_lines, oom_lines

TS = 1700000000.0
ev = lambda message, category="kernel", unit=None, **kw: dict(message=message, category=category, unit=unit, **kw)
titles = lambda *a, **k: [s.title for s in diagnostic_steps(ev(*a, **k), TS) if not s.title.startswith("Which ")]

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
NEVER = "The kernel never identified a device there this boot: it fails before the device says what it is. Unplug devices one at a time and run the check again."
assert usb_port_lines("1-1.4", "1-1", root) == [
    "Port 1-1.4: nothing enumerated there now", NEVER, "Hub 1-1: Intel Corp. Rate Matching Hub [8087:0024], 480 Mb/s",
    "Other USB devices connected now:", "  1-1.1: HID zk [3537:2106], 12 Mb/s", "  1-1.1.3: unknown device [0000:0000]",
    "  1-2: unknown device [1111:2222]"]
assert usb_port_lines("1-1.4", "1-1", root, seen=("2026-11-30 10:25", "Acme Stick [1234:abcd]")) == [
    "Port 1-1.4: nothing enumerated there now", "Last identified there (2026-11-30 10:25): Acme Stick [1234:abcd]"]
assert usb_port_lines("1-1.1", "1-1", root) == ["Port 1-1.1: HID zk [3537:2106], 12 Mb/s"]
assert usb_port_lines("1-1.4", "usb9", root)[2] == "Other USB devices connected now:"

s = diagnostic_steps(ev("usb 1-1-port4: unable to enumerate USB device"), TS)
assert [x.title for x in s] == ["USB port 1-1.4 (hub 1-1)"]
none = lambda argv, **kw: R(stdout="", returncode=1)
assert s[0].run(none).endswith("try another port or cable.") and "nothing enumerated" in s[0].run(none)

journal = "2026-11-30T10:25:01-0300 pc kernel: usb 1-1.4: New USB device found, idVendor=1234, idProduct=abcd, bcdDevice= 1.00\n" \
          "2026-11-30T10:25:01-0300 pc kernel: usb 1-1.4: Product: Stick\n2026-11-30T10:25:01-0300 pc kernel: usb 1-1.4: Manufacturer: Acme\n" \
          "2026-11-30T10:26:09-0300 pc kernel: usb 1-1.4: New USB device found, idVendor=1234, idProduct=abcd, bcdDevice= 1.00\n" \
          "2026-11-30T10:26:09-0300 pc kernel: usb 1-1.4: Product: Stick\n2026-11-30T10:26:09-0300 pc kernel: usb 1-1.4: Manufacturer: Acme\n"
seen_calls = []
def jr(argv, **kw): seen_calls.append(argv); return R(stdout=journal, returncode=0)
assert usb_last_seen("1-1.4", jr) == ("2026-11-30 10:26", "Acme Stick [1234:abcd]")
assert seen_calls[0][:3] == ["journalctl", "-k", "--no-pager"] and r"1\.4" in seen_calls[0][seen_calls[0].index("-g") + 1]
assert usb_last_seen("1-1.4", none) is None and usb_last_seen("1-1.4", lambda *a, **k: (_ for _ in ()).throw(OSError())) is None
assert "Last identified there (2026-11-30 10:26): Acme Stick [1234:abcd]" in s[0].run(jr)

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
assert len(titles("I/O error", "disk")) == 2 and len(titles("Buffer I/O error on dev sda", "disk")) == 1
assert titles("wlp0s26u1u2: link is down")[1].startswith("nmcli -f GENERAL.STATE,GENERAL.REASON,GENERAL.CONNECTION device show wlp0s26u1u2")
assert [x[-1] for x in map(str.split, titles("gpu hang", "gpu"))] == ["::0300", "::0302", "::0380"]
assert titles("package temperature", "thermal") == ["sensors"]
k = "Out of memory: Killed process 4242 (firefox) total-vm:9437184kB, anon-rss:3145728kB, file-rss:122880kB, shmem-rss:0kB, UID:1000 pgtables:9000kB oom_score_adj:0"
assert titles(k, "oom") == ["What was recorded about the kill"] and titles("invoked oom-killer: gfp_mask=0x1", "oom") == []
assert oom_lines(k) == ["Killed: firefox (pid 4242)", "It held 3.0 GB of program memory, 120 MB of file-backed and 0 MB of shared memory.",
                        "Address space it had reserved: 9.0 GB (mostly not in use)."]
assert diagnostic_steps(ev(k, "oom"), TS)[0].run(None) == "\n".join(oom_lines(k))
assert oom_lines("oom-kill:constraint=CONSTRAINT_NONE,nodemask=(null),cpuset=/,mems_allowed=0,global_oom,task_memcg=/user.slice,task=chrome,pid=77,uid=1000") == \
    ["Killed: chrome (pid 77)", "Why: the whole machine ran out of memory."]
assert oom_lines("oom-kill:constraint=CONSTRAINT_MEMCG,nodemask=(null),oom_memcg=/user.slice/a.scope,task_memcg=/user.slice/a.scope,task=x,pid=5,uid=0")[1] == \
    "Why: a memory limit was hit on /user.slice/a.scope, the machine as a whole may have had memory left."
assert oom_lines("Killed /user.slice/app.slice/foo.scope due to memory pressure for /user.slice/user-1000.slice being 63.12% > 50.00% for > 20s with reclaim activity") == \
    ["Killed by systemd-oomd: /user.slice/app.slice/foo.scope", "Memory pressure on /user.slice/user-1000.slice was 63.12%, over its 50.00% limit for 20s."]
assert titles("wlp0s26u1u2: link is down")[0] == "ip -br addr show dev wlp0s26u1u2"
assert titles("enable the thing") == [] and titles("something harmless", "error") == []

sysroot = tempfile.mkdtemp()
def sysfile(path, text=""):
    os.makedirs(os.path.dirname(path), exist_ok=True); open(path, "w").write(text + "\n")
usbdev = os.path.join(sysroot, "devices/pci0000:00/0000:00:14.0/usb1/1-1/1-1.4")
sysfile(os.path.join(usbdev, "idVendor"), "0bda"); sysfile(os.path.join(usbdev, "idProduct"), "8153"); sysfile(os.path.join(usbdev, "product"), "USB 10/100 LAN")
os.makedirs(os.path.join(usbdev, "1-1.4:1.0/net/enx1")); os.makedirs(os.path.join(usbdev, "1-1.4:1.0/host6/target6/sdb"))
os.makedirs(os.path.join(sysroot, "class/net")); os.makedirs(os.path.join(sysroot, "block"))
os.symlink(os.path.join(usbdev, "1-1.4:1.0/net/enx1"), os.path.join(sysroot, "class/net/enx1"))
os.symlink(os.path.join(usbdev, "1-1.4:1.0/host6/target6/sdb"), os.path.join(sysroot, "block/sdb"))
sysfile(os.path.join(usbdev, "1-1.4:1.0/net/enx1/operstate"), "down")
sysfile(os.path.join(usbdev, "1-1.4:1.0/host6/target6/sdb/size"), "31250000"); sysfile(os.path.join(usbdev, "1-1.4:1.0/host6/target6/sdb/removable"), "1")
sysfile(os.path.join(usbdev, "1-1.4:1.0/host6/target6/sdb/device/vendor"), "SanDisk"); sysfile(os.path.join(usbdev, "1-1.4:1.0/host6/target6/sdb/device/model"), "Ultra")
usbroot = os.path.join(sysroot, "usbdevs"); os.makedirs(usbroot); os.symlink(usbdev, os.path.join(usbroot, "1-1.4"))
assert net_lines("enx1", os.path.join(sysroot, "class/net"), usbroot) == ["enx1: down, USB adapter USB 10/100 LAN [0bda:8153] on port 1-1.4"]
assert disk_lines("sdb", os.path.join(sysroot, "block"), usbroot) == ["sdb: SanDisk Ultra, 16.0 GB, removable, on USB port 1-1.4 (USB 10/100 LAN [0bda:8153])"]
assert disk_lines("sdz", os.path.join(sysroot, "block"), usbroot) == [] and net_lines("nope", os.path.join(sysroot, "class/net"), usbroot) == []

assert titles("pcieport 0000:00:1c.0: AER: Corrected error received", "hardware") == ["lspci -nnk -s 0000:00:1c.0"]
assert titles("something broke", "hardware") == ["lspci -k"]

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
