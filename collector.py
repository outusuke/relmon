# SPDX-License-Identifier: GPL-3.0-or-later
"""Reads journal errors + coredumps into SQLite. Run: python collector.py [--follow]"""
import argparse, base64, errno, fcntl, hashlib, json, os, platform, re, shlex, signal, socket, subprocess, sys, threading, time
from collections import namedtuple
from datetime import datetime
import crashdb, integration
from core import report, connect, fingerprint, prune, retention_cutoff, new_alerts, newest_alert, classify, parse_failed, DB_PATH, RETENTION_DAYS, NUM_RE

TARGETS = ("timer", "menu", "all")
LOCK_PATH = os.path.join(os.path.dirname(DB_PATH), "collect.lock")


def _add(db, ts, cat, sev, src, msg, boot, raw, fp=None):
    db.execute("INSERT OR IGNORE INTO events(ts,category,severity,source,message,fingerprint,boot_id,raw_json)"
               " VALUES(?,?,?,?,?,?,?,?)",
               (ts, cat, sev, src, msg, fp or fingerprint(src, msg), boot or "", json.dumps(raw)))   # '' not NULL: UNIQUE ignores NULLs


class JournalError(Exception):
    pass


def _journal(args):   # streamed, so a long journal never sits in memory
    try:
        p = subprocess.Popen(["journalctl", "-p", "3", "-o", "json", "--no-pager"] + args,
                             stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    except OSError:
        raise JournalError
    timer = threading.Timer(120, p.kill)
    timer.start()
    try:
        yield from p.stdout
        rc = p.wait()
    finally:
        timer.cancel()
        p.stdout.close()
        if p.poll() is None:
            p.kill()
            p.wait()
    if rc != 0:
        raise JournalError


GENERIC_UNITS = {"init.scope", "system.slice", "user.slice", "-.slice"}   # name nothing in particular
GENERIC_SOURCES = {"systemd", "kernel", "audit", "unknown", "?"}           # every line of these would match
UNIT_RE = re.compile(r"[\w@:\\.-]+?\.(?:service|socket|timer|mount|automount|path|swap|target|device)\b")
ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")   # terminal colour codes some apps log
ID128_RE = re.compile(r"[0-9a-f]{32}")
MAX_ROWS, MAX_COLS = 6, 300   # fold longer messages / cut longer lines in the log view (the event itself is never cut)
STAMP_W = 13   # width of "HH:MM:SS.mmm " at the start of a display line
LogLine = namedtuple("LogLine", "prio text hit rel unit pid body n")   # rel = seconds from the event, n = repeat count


def context_args(ts, boot=None, window=30, limit=5000):   # safety cap; window_slice() trims to 300
    f = lambda t: datetime.fromtimestamp(t).strftime("%Y-%m-%d %H:%M:%S")   # journalctl reads local time
    a = ["journalctl", "--no-pager", "-o", "json", "--since", f(ts - window), "--until", f(ts + window),
         "-n", str(limit)]
    return a + ["-b", boot] if boot else a


def format_entry(e):
    """Journal JSON entry -> (timestamp, priority 0..7, display line, unit, pid)."""
    m = ANSI_RE.sub("", _text(e.get("MESSAGE"))).rstrip()
    ts = _ts(e) or 0.0
    src = e.get("SYSLOG_IDENTIFIER") or e.get("_COMM") or "?"
    pid = e.get("_PID")
    try:
        prio = int(e.get("PRIORITY", 6))
    except (TypeError, ValueError):
        prio = 6
    unit = e.get("_SYSTEMD_UNIT") or e.get("_SYSTEMD_USER_UNIT") or e.get("UNIT")
    return (ts, prio, f"{datetime.fromtimestamp(ts):%H:%M:%S.%f}"[:-3] + f" {src}" + (f"[{pid}]" if pid else "") + f": {m}",
            unit, pid)


def journalctl_command(ts, boot=None, window=30, warnings=False):
    """Shell command that shows the same journal window in a terminal."""
    f = lambda t: datetime.fromtimestamp(t).strftime("%Y-%m-%d %H:%M:%S")   # journalctl reads local time
    a = ["journalctl", "--no-pager", "--since", f(ts - window), "--until", f(ts + window)]
    if warnings: a += ["-p", "4"]
    if boot: a += ["-b", boot]
    return shlex.join(a)


def window_slice(items, ts, limit=300):
    """items: [(t, ...)] in time order. At most `limit` of them, centred on the one nearest ts
    (journalctl -n would keep the LAST lines and could cut the event off)."""
    if len(items) <= limit:
        return items
    i = min(range(len(items)), key=lambda j: abs(items[j][0] - ts))
    start = max(0, min(i - limit // 2, len(items) - limit))
    return items[start:start + limit]


def context_lines(ts, boot=None, window=30):
    """Journal lines (all priorities) within +-window s of ts.
    Returns (lines, error); lines = [LogLine], one of the two is None."""
    try:
        r = subprocess.run(context_args(ts, boot, window), capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired) as e:
        return None, f"Could not run journalctl: {e}"
    if r.returncode != 0:
        return None, (r.stderr.strip() or "journalctl failed") + "\n(Are you in the systemd-journal group?)"
    items = []
    for raw in r.stdout.splitlines():
        try:
            t, prio, text, unit, pid = format_entry(json.loads(raw))
        except ValueError:
            continue
        items.append((t, prio, text, abs(t - ts) < 0.0005, unit, pid))
    lines = [LogLine(p, x, h, t - ts, u, pid and str(pid), x[STAMP_W:], 1) for t, p, x, h, u, pid in window_slice(items, ts)]
    return lines or None, (None if lines else "No journal lines in this window (the journal may have rotated).")


def parse_catalog(text, fields):
    """(subject, docs, body) from `journalctl --dump-catalog ID` output, @FIELD@ filled in from the entry's fields. None if empty."""
    head, _, body = text.partition("\n\n")
    fill = lambda t: re.sub(r"@(\w+)@", lambda m: fields.get(m.group(1)) or "?", t)
    subject, docs = None, []
    for line in head.splitlines():
        if m := re.match(r"Subject(?:\[[^\]]*\])?:\s*(.*)", line):
            subject = fill(m.group(1))
        elif line.startswith("Documentation:"):
            docs = line.split(":", 1)[1].split()
    return (subject, docs, fill(body.strip())) if subject else None


def catalog_text(mid, run=subprocess.run):
    try:
        r = run(["journalctl", "--no-pager", "--dump-catalog", mid], capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.TimeoutExpired):
        return ""
    return r.stdout if r.returncode == 0 else ""


UNIT_PROPS = ("LoadState", "ActiveState", "Result", "ExecMainStatus", "NRestarts", "Documentation")


def unit_info(unit, run=subprocess.run):
    """systemctl show properties of a loaded system or user unit, {} if there is none."""
    for scope in ([], ["--user"]):
        try:
            out = run(["systemctl", *scope, "show", unit, "--property=" + ",".join(UNIT_PROPS)],
                      capture_output=True, text=True, timeout=10).stdout
        except (OSError, subprocess.TimeoutExpired):
            continue
        props = dict(l.split("=", 1) for l in (out or "").splitlines() if "=" in l)
        if props.get("LoadState") == "loaded":
            return props
    return {}


def unit_line(unit, p):
    """Current state of a unit and how it last ended, or '' when there is nothing worth saying."""
    bits = []
    if p.get("Result") not in (None, "", "success"):
        bits.append(f"result {p['Result']}")
        if p.get("ExecMainStatus") not in (None, "", "0"):
            bits.append(f"exit status {p['ExecMainStatus']}")
    if p.get("NRestarts") not in (None, "", "0"):
        bits.append(f"restarted {p['NRestarts']} times")
    return f"Unit {unit} now {p.get('ActiveState', '?')}: " + ", ".join(bits) if bits else ""


def coredump_lines(text):
    """Command line, package, storage and the top stack frames from `coredumpctl info` output."""
    out, frames = [], []
    for line in text.splitlines():
        if m := re.match(r"\s*(Command Line|Package|Storage):\s*(.+)", line):
            out.append(f"{m.group(1)}: {m.group(2).strip()}")
        elif re.match(r"\s*#\d+ ", line) and len(frames) < 6:
            frames.append("  " + line.strip())
    return out + (["Stack (top):"] + frames if frames else [])


def coredump_info(pid, ts, run=subprocess.run):
    stamp = lambda t: datetime.fromtimestamp(t).strftime("%Y-%m-%d %H:%M:%S")
    try:
        r = run(["coredumpctl", "info", "--no-pager", "--since", stamp(ts - 60), "--until", stamp(ts + 60), str(int(pid))],
                capture_output=True, text=True, timeout=20)
    except (OSError, ValueError, TypeError, subprocess.TimeoutExpired):
        return []
    return coredump_lines(r.stdout or "") if r.returncode == 0 else []


SIGNAL_MEANING = {
    "SIGSEGV": "invalid memory access",
    "SIGABRT": "the program aborted itself after a failed check",
    "SIGBUS": "bad memory access",
    "SIGFPE": "invalid arithmetic",
    "SIGILL": "invalid CPU instruction",
    "SIGTRAP": "a breakpoint or trap instruction, usually the program stopping itself after a failed internal check",
    "SIGSYS": "a blocked or invalid system call, often a sandbox rule stopping the program",
    "SIGQUIT": "the program was told to quit and dump core, by a person or another program",
    "SIGXCPU": "the program used more CPU time than its limit allowed",
    "SIGXFSZ": "the program tried to write a file larger than its size limit",
}
FRAME_RE = re.compile(r"#\d+\s+0x[0-9a-f]+\s+(\S+)\s+\((\S+)\s*\+")
ERRNO_RE = re.compile(r"(?:error|errno|err|ret|rc|returned|failed with)\W{0,3}(-\d{1,3})\b", re.I)


def crash_summary(frames, exe, sig):
    """Plain-words lines about where a crash happened and what to do, from the stack lines of coredump_lines()."""
    app = os.path.basename(exe or "")
    stack = [m.groups() for f in frames if (m := FRAME_RE.search(f))]
    if not stack or not app:
        return []
    (func, mod), own = stack[0], next((f for f, m in stack if m == app), None)
    why = SIGNAL_MEANING.get((sig or "").split(" ")[0])
    fn = lambda f: "" if f == "n/a" else f" ({f})"
    if mod == "n/a":
        where = f"{app} crashed, but its top stack frame could not be read, so where is unknown"
    elif mod == app:
        where = f"{app} crashed in its own code{fn(func)}"
    elif own:
        where = f"{app} crashed inside the library {mod}{fn(func)} while running its own code{fn(own)}; " \
                f"usually the app handed the library something invalid, so the bug is most likely in {app}"
    else:
        where = f"{app} crashed inside {mod}{fn(func)}, with none of its own code in the top of the stack"
    return [f"In plain words: {where}" + (f" ({why})." if why else ".")]


def _rpm(out):
    name, _, rest = out.splitlines()[0].partition("\t")
    summary, _, when = rest.partition("\t")
    return name, summary, float(when) if when.isdigit() else None


def _dpkg(out):
    name, _, summary = out.splitlines()[0].partition("\t")
    return name, summary, None


MONTHS = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()


def _pacman(out):
    f = dict(re.findall(r"^([A-Za-z][A-Za-z ]*?)\s*: (.*)$", out, re.M))
    if "Name" not in f:
        return None
    when = None
    # C-locale %c, read by hand: strptime would follow the GUI's locale
    m = re.search(r"([A-Z][a-z]{2}) +(\d+) (\d+):(\d+):(\d+) (\d{4})", f.get("Install Date", ""))
    if m and m[1] in MONTHS:
        when = time.mktime((int(m[6]), MONTHS.index(m[1]) + 1, int(m[2]), int(m[3]), int(m[4]), int(m[5]), 0, 0, -1))
    return f"{f['Name']}-{f.get('Version', '')}", f.get("Description", ""), when


# (owner command, regex for the package in its output, info command, parser of the info output); "{}" is the file or the
# package. A manager whose owner command already prints everything has no info command. One entry per package manager.
PACKAGE_MANAGERS = (
    (["rpm", "-qf", "--qf", "%{NAME}-%{VERSION}-%{RELEASE}\\t%{SUMMARY}\\t%{INSTALLTIME}\\n", "{}"], None, None, _rpm),
    (["dpkg", "-S", "{}"], r"^([^,\s]+?)(?:,|: )",
     ["dpkg-query", "-W", "-f", "${Package}-${Version}\\t${binary:Summary}\\n", "{}"], _dpkg),
    (["pacman", "-Qoq", "{}"], r"^(\S+)", ["pacman", "-Qi", "{}"], _pacman),
)


def package_info(exe, run=subprocess.run):
    """(name-version, one-line description, install time or None) of the package owning exe, from the first package
    manager on this machine that knows the file; None if there is none. Missing tools are skipped."""
    def ask(cmd, arg):
        try:
            r = run([arg if a == "{}" else a for a in cmd], capture_output=True, text=True, timeout=10,
                    env={**os.environ, "LC_ALL": "C"})
        except (OSError, subprocess.TimeoutExpired):
            return ""
        return r.stdout.strip() if r.returncode == 0 else ""
    if not exe or not exe.startswith("/"):
        return None
    for owner, pkg_re, info, parse in PACKAGE_MANAGERS:
        out = ask(owner, exe)
        if out and info:
            m = re.search(pkg_re, out.splitlines()[0])
            out = ask(info, m[1]) if m else ""
        if out and (found := parse(out)):
            return found
    return None


def errno_lines(message):
    """'Error -110: ETIMEDOUT (Connection timed out)' for each errno-looking number in a message."""
    out = []
    for n in ERRNO_RE.findall(message or ""):
        name = errno.errorcode.get(-int(n))
        if name and (line := f"Error {n}: {name} ({os.strerror(-int(n))})") not in out:
            out.append(line)
    return out


def signal_text(sig):
    """'SIGSEGV (11): Segmentation fault' from the signal number coredumpctl reports, else None."""
    try:
        s = signal.Signals(int(sig))
    except (TypeError, ValueError):
        return None
    return f"{s.name} ({s.value}): {signal.strsignal(s)}"


def event_entry(ts, boot, message, run=subprocess.run):
    """All fields of the journal entry an event was read from (same time and text), or None."""
    try:
        r = run(context_args(ts, boot, 1), capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        return None
    for raw in (r.stdout or "").splitlines():
        try:
            e = json.loads(raw)
        except ValueError:
            continue
        t = _ts(e)
        if t is not None and abs(t - ts) < 0.0005 and _text(e.get("MESSAGE")) == message:
            return {k: _text(v) for k, v in e.items()}
    return None


def systemd_facts(d, ts, run=subprocess.run):
    """What systemd itself says about an event, as display lines: catalog text, result, exit status, crash signal and
    the man pages of the unit. d is an event_detail() dict."""
    msg = d.get("message") or ""
    e = event_entry(ts, d.get("boot_id"), msg, run) or {}
    out, docs = [], []
    mid = e.get("MESSAGE_ID", "")
    if ID128_RE.fullmatch(mid) and (cat := parse_catalog(catalog_text(mid, run), e)):
        subject, docs, body = cat
        out += [subject] + ([body] if body else [])
    if res := e.get("UNIT_RESULT") or e.get("JOB_RESULT"):
        out.append(f"Result: {res}" + (f" ({RESULT_TEXT[res]})" if res in RESULT_TEXT else ""))
    if code := ", ".join(x for x in (e.get("EXIT_CODE"), e.get("EXIT_STATUS") and f"status {e['EXIT_STATUS']}") if x):
        out.append(f"Exit: {code}")
    raw = d.get("raw") or {}
    if sig := signal_text(raw.get("sig")):
        out.append(f"Signal: {sig}")
    if d.get("category") == "crash":
        dump = coredump_info(raw.get("pid"), ts, run)
        plain = crash_summary([l for l in dump if FRAME_RE.search(l)], raw.get("exe"), sig)
        have = next((l[8:].strip() for l in dump if l.startswith("Package:")), "")
        pkg = None if have else package_info(raw.get("exe"), run)
        extra = []
        if pkg:
            extra += ([f"Program: {pkg[1]}"] if pkg[1] else []) + [f"Package: {pkg[0]}"]
            if pkg[2] and 0 <= ts - pkg[2] < 14 * 86400:
                extra.append(f"Installed or updated {int((ts - pkg[2]) // 86400)} day(s) before this crash")
        if plain:
            update = have.split()[0].split("/")[0] if have else pkg[0] if pkg else os.path.basename(raw["exe"])
            plain.append(f"Next step: look for an update of {update}; "
                         "if it keeps crashing, report it with the details below (the copy button gathers them).")
        out = plain + out + extra + dump + crashdb.crash_reports(raw.get("exe"), ts)
    out += errno_lines(msg)
    units = []
    for u in [e.get("UNIT"), e.get("USER_UNIT"), d.get("unit")] + UNIT_RE.findall(msg):
        if u and not u.startswith("-") and u not in GENERIC_UNITS and u not in units:
            units.append(u)
    for u in units[:3]:
        p = unit_info(u, run)
        if line := unit_line(u, p):
            out.append(line)
        if found := p.get("Documentation", "").split():
            docs += [x for x in found if x not in docs]
        if line or found:
            break
    if docs:
        out.append("Documentation: " + " ".join(docs))
    return out


RESULT_TEXT = {"exit-code": "the program exited with an error code", "signal": "the program was killed by a signal",
               "core-dump": "the program crashed", "timeout": "it did not start or stop in time",
               "watchdog": "it stopped answering its watchdog", "oom-kill": "it was killed because memory ran out",
               "start-limit-hit": "it was restarted too often in a short time, so systemd stopped trying",
               "resources": "it failed for lack of resources", "dependency": "a unit it depends on failed"}
USB_PORT_RES = (re.compile(r"\busb (\d+)-([\d.]+)-port(\d+)"), re.compile(r"\busb usb(\d+)-port(\d+)"),
                re.compile(r"\busb (\d+)-([\d.]+)[: ]"))
USB_FAIL_RE = re.compile(r"unable to enumerate|not accepting address|device descriptor read")
DISK_RE = re.compile(r"\b(sd[a-z]+|vd[a-z]+|nvme\d+n\d+|mmcblk\d+)\b")
NET_RE = re.compile(r"\b((?:wl|en|eth|wlan)[a-z0-9]*\d[a-z0-9]*)\b")
PCI_RE = re.compile(r"\b((?:[0-9a-f]{4}:)?[0-9a-f]{2}:[0-9a-f]{2}\.\d)\b")
USB_SYSFS = "/sys/bus/usb/devices"
DIAG_LINES = 40
Step = namedtuple("Step", "title run")   # run(runner) -> text block, "" when there is nothing to show


def usb_port(msg):
    """(device path, hub path) of the USB port a kernel message names, e.g. 'usb 1-1-port4' -> ('1-1.4', '1-1'), else None."""
    if m := USB_PORT_RES[0].search(msg):
        return f"{m[1]}-{m[2]}.{m[3]}", f"{m[1]}-{m[2]}"
    if m := USB_PORT_RES[1].search(msg):
        return f"{m[1]}-{m[2]}", f"usb{m[1]}"
    if m := USB_PORT_RES[2].search(msg):
        return f"{m[1]}-{m[2]}", m[2].rpartition(".")[0] and f"{m[1]}-{m[2].rpartition('.')[0]}" or f"usb{m[1]}"
    return None


def usb_describe(name, root=USB_SYSFS):
    def attr(key):
        try:
            with open(os.path.join(root, name, key)) as f:
                return f.read().strip()
        except OSError:
            return ""

    label = " ".join(x for x in (attr("manufacturer"), attr("product")) if x) or "unknown device"
    speed = attr("speed")
    return f"{label} [{attr('idVendor')}:{attr('idProduct')}]" + (f", {speed} Mb/s" if speed else "")


def usb_last_seen(dev, runner):
    """(when, name) of the device the kernel last identified on this port during this boot, else None."""
    pat = rf"usb {re.escape(dev)}: (New USB device found|Product:|Manufacturer:)"
    try:
        r = runner(["journalctl", "-k", "--no-pager", "-o", "short-iso", "-g", pat, "-n", "30"],
                   capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.TimeoutExpired):
        return None
    when, ids, extra = "", "", {}
    for line in (r.stdout or "").splitlines():
        m = re.search(rf"usb {re.escape(dev)}: (?:New USB device found, idVendor=(\w+), idProduct=(\w+)|(Product|Manufacturer): (.*))", line)
        if m and m[1]:
            when, ids, extra = line[:16].replace("T", " "), f"{m[1]}:{m[2]}", {}
        elif m and ids:
            extra[m[3]] = m[4].strip()
    if not ids:
        return None
    return when, f"{' '.join(extra[k] for k in ('Manufacturer', 'Product') if k in extra) or 'unknown device'} [{ids}]"


def usb_port_lines(dev, hub, root=USB_SYSFS, seen=None):
    """What sysfs knows right now about one USB port. Only when the device there is unknown, the hub and everything else plugged in."""
    present = lambda name: os.path.isdir(os.path.join(root, name))
    if present(dev):
        return [f"Port {dev}: {usb_describe(dev, root)}"]
    if seen:
        return [f"Port {dev}: nothing enumerated there now", f"Last identified there ({seen[0]}): {seen[1]}"]
    out = [f"Port {dev}: nothing enumerated there now",
           "The kernel never identified a device there this boot: it fails before the device says what it is. "
           "Unplug devices one at a time and run the check again."]
    if present(hub):
        out.append(f"Hub {hub}: {usb_describe(hub, root)}")
    try:
        names = sorted(n for n in os.listdir(root) if re.fullmatch(r"\d+-\d+(\.\d+)*", n) and n not in (dev, hub))
    except OSError:
        names = []
    if names:
        out.append("Other USB devices connected now:")
        out += [f"  {n}: {usb_describe(n, root)}" for n in names]
    return out


def usb_owner(syspath, root=USB_SYSFS):
    """Port of the USB device a /sys path hangs off, or None."""
    ports = re.findall(r"/(\d+-\d+(?:\.\d+)*)(?=/)", os.path.realpath(syspath) + "/")
    return ports[-1] if ports and os.path.isdir(os.path.join(root, ports[-1])) else None


def _read(path):
    try:
        with open(path) as f:
            return f.read().strip()
    except OSError:
        return ""


def disk_lines(name, root="/sys/block", usb_root=USB_SYSFS):
    """Which physical drive a disk name is: model, size and, for a USB disk, the port it is plugged into."""
    base = os.path.join(root, name)
    if not os.path.isdir(base):
        return []
    model = " ".join(x for x in (_read(f"{base}/device/vendor"), _read(f"{base}/device/model")) if x)
    size = _read(f"{base}/size")
    parts = [model] if model else []
    if size.isdigit():
        parts.append(f"{int(size) * 512 / 1e9:.1f} GB")
    if _read(f"{base}/removable") == "1":
        parts.append("removable")
    if port := usb_owner(base, usb_root):
        parts.append(f"on USB port {port} ({usb_describe(port, usb_root)})")
    return [f"{name}: " + (", ".join(parts) or "no details in sysfs")]


def net_lines(name, root="/sys/class/net", usb_root=USB_SYSFS):
    """Which adapter an interface name is: link state, driver and where it is plugged in."""
    base = os.path.join(root, name)
    if not os.path.isdir(base):
        return []
    parts = [_read(f"{base}/operstate") or "unknown state"]
    if os.path.exists(f"{base}/device/driver"):
        parts.append("driver " + os.path.basename(os.path.realpath(f"{base}/device/driver")))
    if port := usb_owner(base, usb_root):
        parts.append(f"USB adapter {usb_describe(port, usb_root)} on port {port}")
    elif os.path.exists(f"{base}/device"):
        parts.append("at " + os.path.basename(os.path.realpath(f"{base}/device")))
    return [f"{name}: " + ", ".join(parts)]


def _kb(n):
    n = int(n)
    return f"{n / 1048576:.1f} GB" if n >= 1048576 else f"{n / 1024:.0f} MB"


def oom_lines(msg):
    """What an out-of-memory message says about the kill: who died, how much it held and what ran out."""
    if m := re.search(r"Killed process (\d+) \(([^)]+)\) total-vm:(\d+)kB, anon-rss:(\d+)kB, file-rss:(\d+)kB, shmem-rss:(\d+)kB", msg):
        return [f"Killed: {m[2]} (pid {m[1]})",
                f"It held {_kb(m[4])} of program memory, {_kb(m[5])} of file-backed and {_kb(m[6])} of shared memory.",
                f"Address space it had reserved: {_kb(m[3])} (mostly not in use)."]
    if m := re.search(r"oom-kill:constraint=(\w+).*?task=([^,]+),pid=(\d+)", msg):
        cg = re.search(r"oom_memcg=([^,\s]+)", msg)
        what = "the whole machine ran out of memory" if m[1] == "CONSTRAINT_NONE" else \
            f"a memory limit was hit{' on ' + cg[1] if cg else ''}, the machine as a whole may have had memory left"
        return [f"Killed: {m[2]} (pid {m[3]})", f"Why: {what}."]
    if m := re.search(r"Killed (\S+) due to memory pressure for (\S+) being ([\d.]+)% > ([\d.]+)% for > (\w+)", msg):
        return [f"Killed by systemd-oomd: {m[1]}", f"Memory pressure on {m[2]} was {m[3]}%, over its {m[4]}% limit for {m[5]}."]
    return []


def _block(head, text):
    lines = text.rstrip().splitlines()
    if not lines:
        return ""
    more = [f"... {len(lines) - DIAG_LINES} more lines"] if len(lines) > DIAG_LINES else []
    return "\n".join([head] + lines[:DIAG_LINES] + more)


def _command(argv, title=None):
    def run(runner):
        shown = argv
        try:
            r = runner(shown, capture_output=True, text=True, timeout=10)
            if shown[0] == "systemctl" and r.returncode == 4:   # not a system unit
                shown = [shown[0], "--user", *shown[1:]]
                r = runner(shown, capture_output=True, text=True, timeout=10)
        except (OSError, subprocess.TimeoutExpired):
            return ""
        return _block("$ " + shlex.join(shown), ANSI_RE.sub("", r.stdout or ""))
    return Step(title or shlex.join(argv), run)


def diagnostic_steps(d, ts):
    """Read-only checks of the thing an event names (an event_detail() dict): the USB port, the unit, the disk or the
    network interface, else a general overview for the category. Commands run without a shell, and a unit name that
    starts with a dash is ignored, so nothing from the journal can pass for an option."""
    msg, cat = d.get("message") or "", d.get("category")
    low, raw = msg.lower(), d.get("raw") or {}
    steps = []
    units = [u for u in UNIT_RE.findall(msg) + [d.get("unit") or ""] if u and not u.startswith("-") and u not in GENERIC_UNITS]
    if units:
        u, f = units[0], lambda t: datetime.fromtimestamp(t).strftime("%Y-%m-%d %H:%M:%S")
        flag = ["--user-unit", u] if raw.get("_SYSTEMD_USER_UNIT") == u else ["-u", u]
        steps.append(_command(["journalctl", "--no-pager", "-o", "short-iso", "--since", f(ts - 120), "--until", f(ts + 5),
                               "-n", "30", *flag] + (["-b", d["boot_id"]] if d.get("boot_id") else []),
                              f"journalctl -u {u} around the event"))
        steps.append(_command(["systemctl", "status", "--no-pager", "-n", "0", u]))
    if port := usb_port(low):
        head = f"USB port {port[0]} (hub {port[1]})"
        hint = ["Often a loose or damaged cable, a failing device or too little power on that port: try another port or cable."]
        steps.append(Step(head, lambda runner, p=port: _block(head, "\n".join(
            usb_port_lines(*p, seen=usb_last_seen(p[0], runner)) + (hint if USB_FAIL_RE.search(low) else [])))))
    if cat == "disk":
        disk = DISK_RE.search(low)
        if disk and (info := disk_lines(disk[1])):
            steps.append(Step(f"Which drive is {disk[1]}", lambda runner, i=info, n=disk[1]: _block(f"Drive {n}", "\n".join(i))))
        steps.append(_command(["lsblk", "-o", "NAME,SIZE,TYPE,FSTYPE,MOUNTPOINTS"] + ([f"/dev/{disk[1]}"] if disk else [])))
        if not disk:
            steps.append(_command(["df", "-h", "-x", "tmpfs", "-x", "devtmpfs"]))
    if cat == "gpu":
        steps += [_command(["lspci", "-nnk", "-d", f"::{c}"]) for c in ("0300", "0302", "0380")]
    if cat == "thermal":
        steps.append(_command(["sensors"]))
    if cat == "oom" and (info := oom_lines(msg)):
        steps.append(Step("What was recorded about the kill", lambda runner, i=info: "\n".join(i)))
    if net := NET_RE.search(low):
        if info := net_lines(net[1]):
            steps.append(Step(f"Which adapter is {net[1]}", lambda runner, i=info, n=net[1]: _block(f"Adapter {n}", "\n".join(i))))
        steps += [_command(["ip", "-br", "addr", "show", "dev", net[1]]),
                  _command(["nmcli", "-f", "GENERAL.STATE,GENERAL.REASON,GENERAL.CONNECTION", "device", "show", net[1]])]
    if cat in ("hardware", "hang"):
        pci = PCI_RE.search(low)
        steps.append(_command(["lspci", "-nnk", "-s", pci[1]] if pci else ["lspci", "-k"]))
    return steps


def run_diagnostics(steps, runner=subprocess.run):
    """The output of the steps right now, as one text. Steps that print nothing or whose command is missing are left out."""
    return "\n\n".join(b for s in steps if (b := s.run(runner)))


def related_terms(d):
    """What ties journal lines to an event dict: (name stems, pid). Units named in the message count too
    ("Failed to start foo.service" -> "foo"). PID 1 (systemd) and generic sources are ignored: they match everything."""
    names = set()
    for u in [d.get("unit")] + UNIT_RE.findall(d.get("message") or ""):
        if u and u not in GENERIC_UNITS:
            names.add(u.rsplit(".", 1)[0] if "." in u else u)
    if d.get("source") not in GENERIC_SOURCES:
        names.add(d["source"])
    pid = d.get("pid")
    return {n for n in names if n and len(n) >= 3}, (pid if pid not in (None, "0", "1") else None)


def filter_lines(lines, errors_only=False, terms=(), pid=None):
    """Lines for the log view. The event line is always kept; errors_only keeps warnings and worse;
    terms/pid (see related_terms) keep only lines that mention one of the names or come from that pid."""
    out = []
    for l in lines:
        if not l.hit:
            if errors_only and l.prio > 4:
                continue
            if (terms or pid) and not ((pid and l.pid == str(pid)) or any(t in l.body or t in (l.unit or "") for t in terms)):
                continue
        out.append(l)
    return out


def _shape(body):
    return NUM_RE.sub("#", body.lower())


def collapse(lines):
    """Merge consecutive lines that differ only in numbers into one with a repeat count; the event line is never merged."""
    out = []
    for l in lines:
        p = out[-1] if out else None
        if p and not l.hit and not p.hit and (p.prio, _shape(p.body)) == (l.prio, _shape(l.body)):
            out[-1] = p._replace(n=p.n + l.n)
        else:
            out.append(l)
    return out


def first_warning(lines):
    """Index of the first warning or error in lines, or None."""
    return next((i for i, l in enumerate(lines) if l.prio <= 4), None)


def one_line(text, limit=200):
    """Message for a list row: colour codes gone, whitespace collapsed, cut at limit, so all rows get the same height."""
    t = " ".join(ANSI_RE.sub("", text or "").split())
    return t if len(t) <= limit else t[:limit] + "\u2026"


def display_line(l):
    """One log line as shown in the UI: severity word (not just colour), time from the event, message.
    Continuation lines (stack traces) are indented under the message; long ones are folded or cut."""
    tag = "ERR " if l.prio <= 3 else "WARN" if l.prio == 4 else "    "
    rel = "event" if l.hit else f"{l.rel * 1000:+.0f}ms" if abs(l.rel) < 1 else f"{l.rel:+.1f}s"
    head = f"{tag} {rel:>7} "
    rows = l.body.split("\n")
    if not l.hit:
        rows = [r for r in rows if r.strip()] or rows[:1]   # blank rows would use up the visible ones
        if len(rows) > MAX_ROWS:
            n = len(rows) - MAX_ROWS
            rows = rows[:MAX_ROWS] + [f"\u2026 {n} more line" + ("s" if n > 1 else "")]
        rows = [r if len(r) <= MAX_COLS else r[:MAX_COLS] + "\u2026" for r in rows]
    return head + ("\n" + " " * len(head)).join(rows) + (f"  \u00d7{l.n}" if l.n > 1 else "")


def from_container(e):
    """True for a journal entry written by a container's log driver (Docker/Podman set CONTAINER_NAME / CONTAINER_ID).
    What runs inside a container says nothing about the reliability of this machine, and every container name
    would otherwise show up as a separate source."""
    return bool(e.get("CONTAINER_NAME") or e.get("CONTAINER_ID"))


def _text(m):
    # journald sends binary messages as byte arrays
    if isinstance(m, list):
        try:
            return bytes(m).decode("utf-8", "replace")
        except (TypeError, ValueError):
            return str(m)
    return "" if m is None else m if isinstance(m, str) else str(m)


def _src_msg(e):
    return e.get("SYSLOG_IDENTIFIER") or e.get("_COMM") or e.get("_SYSTEMD_UNIT") or "unknown", _text(e.get("MESSAGE"))


def _ts(e):
    try:
        return int(e["__REALTIME_TIMESTAMP"]) / 1e6
    except (KeyError, TypeError, ValueError):
        return None


def _prio(e, default=3):
    try:
        return max(0, min(7, int(e.get("PRIORITY", default))))
    except (TypeError, ValueError):
        return default


def purge_containers(db):
    """Once per database: delete container events that were recorded before from_container() skipped them.
    The journal still knows which entries came from a container, so each row is matched exactly (time,
    fingerprint, boot); nothing is guessed from names. If the journal cannot be read, it is retried next run."""
    if db.execute("SELECT 1 FROM meta WHERE k='purged_containers'").fetchone():
        return
    try:
        for line in _journal(["--since", f"{RETENTION_DAYS} days ago"]):
            try:
                e = json.loads(line)
            except ValueError:
                continue
            if not from_container(e):
                continue
            ts = _ts(e)
            if ts is None:
                continue
            src, msg = _src_msg(e)
            db.execute("DELETE FROM events WHERE ts=? AND fingerprint=? AND boot_id=?",
                       (ts, fingerprint(src, msg), e.get("_BOOT_ID") or ""))
    except JournalError:
        return
    db.execute("INSERT OR REPLACE INTO meta VALUES('purged_containers','1')")


def _ingest(db, lines):
    last = None
    for line in lines:
        try:
            e = json.loads(line)
        except ValueError:
            continue
        if from_container(e):
            last = e.get("__CURSOR", last)   # still move the cursor past it
            continue
        last = e.get("__CURSOR", last)
        ts = _ts(e)
        if ts is None:
            continue
        src, msg = _src_msg(e)
        cat = classify(msg, e.get("_TRANSPORT"), "UNIT_RESULT" in e or "JOB_RESULT" in e)
        _add(db, ts, cat, _prio(e), src, msg, e.get("_BOOT_ID"),
             {k: v for k, v in e.items() if k.startswith(("_SYSTEMD", "_PID", "UNIT"))})
    return last


def collect_journal(db):
    purge_containers(db)
    cur = db.execute("SELECT v FROM meta WHERE k='cursor'").fetchone()
    # first run, or saved cursor is gone (journal rotated); duplicates are ignored by UNIQUE
    attempts = ([["--after-cursor", cur[0]]] if cur else []) + [["--since", f"{RETENTION_DAYS} days ago"]]
    for args in attempts:
        try:
            last = _ingest(db, _journal(args))
            break
        except JournalError:
            continue
    else:
        return
    if last:
        db.execute("INSERT OR REPLACE INTO meta VALUES('cursor',?)", (last,))


def collect_coredumps(db):
    try:
        out = subprocess.run(["coredumpctl", "list", "--json=short", "--no-pager"],
                             capture_output=True, text=True, timeout=60).stdout
        items = json.loads(out or "[]")
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return
    cut = retention_cutoff()
    for c in items if isinstance(items, list) else []:
        try:
            t = c["time"] / 1e6
        except (KeyError, TypeError):
            continue
        if t < cut:
            continue   # older than we keep; skipping avoids re-adding what prune() removes
        exe = c.get("exe") or "unknown"
        _add(db, t, "crash", 2, os.path.basename(exe),
             f"{exe} crashed (signal {c.get('sig')})", None, c)


def _failed_at(run, scope, unit):
    try:
        out = run(["systemctl", *scope, "show", unit, "--property=StateChangeTimestampMonotonic,InactiveEnterTimestampMonotonic"],
                  capture_output=True, text=True, timeout=30).stdout
    except (OSError, subprocess.TimeoutExpired):
        return None
    vals = dict(l.split("=", 1) for l in (out or "").splitlines() if "=" in l)
    for k in ("StateChangeTimestampMonotonic", "InactiveEnterTimestampMonotonic"):
        try:
            us = int(vals.get(k, 0))
        except ValueError:
            continue
        if us > 0:   # systemd stamps CLOCK_MONOTONIC, same clock as time.monotonic()
            now = time.time()
            return min(now, now - (time.monotonic() - us / 1e6))
    return None


def collect_failed(db, run=subprocess.run, boot=None):
    """`systemctl --failed` (system + user): one 'service' event per failed unit per boot, stamped when it failed (first seen if systemd doesn't say).
    Skipped when the journal already recorded a failure of that unit in this boot."""
    if boot is None:
        try:
            boot = open("/proc/sys/kernel/random/boot_id").read().strip().replace("-", "")
        except OSError:
            return
    for scope in ([], ["--user"]):
        try:
            out = run(["systemctl", *scope, "list-units", "--failed", "--output=json", "--no-pager"],
                      capture_output=True, text=True, timeout=30).stdout
        except (OSError, subprocess.TimeoutExpired):
            continue
        for unit, desc in parse_failed(out):
            msg = f"Unit {unit} is in failed state"
            fp = fingerprint(unit, msg)
            if db.execute("SELECT 1 FROM events WHERE category='service' AND boot_id=? "
                          "AND (fingerprint=? OR instr(raw_json, ?)>0) LIMIT 1", (boot, fp, f'"{unit}"')).fetchone():
                continue
            _add(db, _failed_at(run, scope, unit) or time.time(), "service", 3, unit, msg, boot,
                 {"UNIT": unit, "description": desc}, fp=fp)


def _kernel(bid):
    try:
        p = subprocess.Popen(["journalctl", "-b", bid, "-k", "-o", "cat", "--no-pager"],
                             stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    except OSError:
        return None
    try:
        for line in p.stdout:
            if line.startswith("Linux version"):
                return line.split()[2]
    finally:
        p.kill(); p.wait()


CLEAN_IDS = {"d93fb3c9c24d451a97cea615ce59c00b", "98268866d1d54a499c4e98921d93bc40"}   # journal stopped, system shutdown initiated
CLEAN_TEXT = {"Journal stopped", "Shutting down."}
CLEAN_WINDOW = 120


SYSRQ_TEXT = ("sysrq: Emergency Sync", "sysrq: Emergency Remount", "sysrq: Resetting")
SLEEP_IN = ("PM: suspend entry", "PM: hibernation: hibernation entry")
SLEEP_OUT = ("PM: suspend exit", "PM: hibernation: hibernation exit")
ENDINGS = {0: ("unclean", 3, "Boot ended without a clean shutdown"),
           2: ("change", 6, "Boot ended with a sysrq reset"),
           3: ("unclean", 3, "Boot ended while the machine was asleep")}


def parse_clean(out, last, window=CLEAN_WINDOW):
    """How a boot ended, judged from the entries within `window` s of its last one: 1 clean shutdown, 2 sysrq reset,
    3 went to sleep and never woke, 0 none of those, None if there was nothing to read."""
    seen = reset = asleep = False
    for line in out.splitlines():
        try:
            e = json.loads(line)
        except ValueError:
            continue
        seen = True
        ts = _ts(e)
        if ts is None or last - ts > window:
            continue
        text = _text(e.get("MESSAGE")).strip()
        if e.get("MESSAGE_ID") in CLEAN_IDS or text in CLEAN_TEXT:
            return 1
        reset = reset or text.startswith(SYSRQ_TEXT)
        if text.startswith(SLEEP_IN):
            asleep = True
        elif text.startswith(SLEEP_OUT):
            asleep = False
    if not seen:
        return None
    return 2 if reset else 3 if asleep else 0


def _clean(bid, last):
    try:
        r = subprocess.run(["journalctl", "-b", bid, "-n", "300", "-o", "json", "--no-pager"],
                           capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return parse_clean(r.stdout, last) if r.returncode == 0 else None


def collect_boots(db):
    try:
        out = subprocess.run(["journalctl", "--list-boots", "-o", "json", "--no-pager"],
                             capture_output=True, text=True, timeout=60).stdout
        boots = sorted(json.loads(out or "[]"), key=lambda b: b["first_entry"])
    except (OSError, ValueError, KeyError, subprocess.TimeoutExpired):
        return
    recheck = not db.execute("SELECT 1 FROM meta WHERE k='clean_v3'").fetchone()
    prev = None
    for i, b in enumerate(boots):
        bid, first, last = b["boot_id"], b["first_entry"] / 1e6, b["last_entry"] / 1e6
        current = i == len(boots) - 1
        if last < retention_cutoff():
            continue
        row = db.execute("SELECT kernel, clean FROM boots WHERE boot_id=?", (bid,)).fetchone()
        kernel = platform.release() if current else ((row[0] if row and row[0] else None) or _kernel(bid))
        old = row[1] if row else None
        clean = None if current else (_clean(bid, last) if recheck or old is None else old)
        if clean is None:
            clean = old
        db.execute("INSERT OR REPLACE INTO boots VALUES(?,?,?,?,?)", (bid, first, last, kernel, clean))
        if recheck:
            db.execute("DELETE FROM events WHERE boot_id=? AND source='system' AND category IN ('unclean','change')", (bid,))
        if clean in ENDINGS:
            cat, sev, msg = ENDINGS[clean]
            fp = hashlib.sha1(f"{msg}|{bid}".encode()).hexdigest()[:16] if cat == "change" else None
            _add(db, last, cat, sev, "system", msg, bid, {}, fp=fp)
        if kernel and prev and kernel != prev:
            msg = f"Kernel changed: {prev} -> {kernel}"
            _add(db, first, "change", 6, "kernel", msg, bid, {}, fp=hashlib.sha1(msg.encode()).hexdigest()[:16])
        prev = kernel or prev
    if recheck:
        db.execute("INSERT OR REPLACE INTO meta VALUES('clean_v3','1')")


def prune_old(db):
    prune(db)


DESKTOP_ID = integration.DESKTOP.removesuffix(".desktop")   # lets the shell open the app when the popup is clicked


def send_desktop(summary, body, alert=None, run=subprocess.run):
    """Start popup() in its own unit so it outlives this run. True once the notification is up."""
    payload = base64.urlsafe_b64encode(json.dumps([summary, body, alert]).encode()).decode()   # no $ for systemd to expand
    try:
        r = run(["systemd-run", "--user", "--quiet", "--collect", "--service-type=notify", "--", sys.executable,
                 os.path.join(integration.HERE, "collector.py"), "--popup", payload], capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return r.returncode == 0


def _ready():
    addr = os.environ.pop("NOTIFY_SOCKET", "")   # popped so the app doesn't inherit it
    if addr:
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sock:
            sock.sendto(b"READY=1", "\0" + addr[1:] if addr.startswith("@") else addr)


def popup(payload):
    """Show the notification and wait, because only its sender hears the click."""
    from gi.repository import Gio, GLib
    summary, body, alert = json.loads(base64.urlsafe_b64decode(payload))
    name = "org.freedesktop.Notifications"
    path = "/org/freedesktop/Notifications"
    bus = Gio.bus_get_sync(Gio.BusType.SESSION, None)
    loop = GLib.MainLoop()
    nid, token, clicked = None, None, False

    def on_signal(_bus, _sender, _path, _iface, event, params):
        nonlocal token, clicked
        ident, value = params.unpack()
        if ident != nid:
            return
        if event == "ActivationToken":
            token = value
            return
        clicked = event == "ActionInvoked"
        loop.quit()

    bus.signal_subscribe(name, name, None, path, None, Gio.DBusSignalFlags.NONE, on_signal)
    args = ("Reliability Monitor", 0, "dialog-warning", summary, body, ["default", "Open"],
            {"desktop-entry": GLib.Variant("s", DESKTOP_ID)}, -1)
    nid = bus.call_sync(name, path, name, "Notify", GLib.Variant("(susssasa{sv}i)", args), GLib.VariantType("(u)"),
                        Gio.DBusCallFlags.NONE, 10000, None).unpack()[0]
    _ready()
    GLib.timeout_add_seconds(86400, loop.quit)
    loop.run()
    if clicked:
        if token:
            os.environ["XDG_ACTIVATION_TOKEN"] = token   # lets Wayland focus the window
        argv = [sys.executable, os.path.join(integration.HERE, "app.py")]
        if alert:
            argv += ["--alert", alert[0], str(alert[1])]
        os.execv(sys.executable, argv)
    return 0


def notify_new(db, send=None):
    """Announce new panics/crashes through send(summary, body, alert). send=None only moves the marker
    (the app window collects too, and you are already looking at it)."""
    prev = db.execute("SELECT v FROM meta WHERE k='notified'").fetchone()
    msg = new_alerts(db)
    if msg and send and send(*msg, newest_alert(db, prev[0])) is False:
        db.execute("INSERT OR REPLACE INTO meta VALUES('notified',?)", prev); db.commit()   # not delivered: retry next pass


def run_once(db, lock_path=LOCK_PATH, notify=False):
    """Collect once, unless another collector (the app or the systemd timer) holds the lock.
    Returns True if it ran. flock is released automatically on close/crash, so it can't go stale."""
    with open(lock_path, "w") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            return False
        failed = None
        for step in (collect_boots, collect_journal, collect_coredumps, collect_failed, prune_old,
                     lambda d: notify_new(d, send_desktop if notify else None)):
            try:
                step(db)
            except Exception as e:   # a locked db shouldn't stop the other sources
                getattr(db, "rollback", lambda: None)()
                failed = failed or e
            db.commit()   # keep write transactions short
        if failed:
            raise failed
    return True


def debug(db):
    print("persistent journal:", os.path.isdir("/var/log/journal"))
    print("groups:", subprocess.run(["id", "-nG"], capture_output=True, text=True).stdout.strip())
    for r in db.execute("SELECT boot_id, datetime(first_ts,'unixepoch','localtime'), kernel, clean "
                        "FROM boots ORDER BY first_ts"):
        print("boot", r)
    print("events by category:", db.execute("SELECT category, COUNT(*) FROM events GROUP BY category").fetchall())


def _days(s):
    try:
        return max(1, min(90, int(s)))
    except ValueError:
        raise argparse.ArgumentTypeError("needs a number (1-90)")


def _seconds(s):
    try:
        n = int(s)
    except ValueError:
        n = 0
    if n < 5:
        raise argparse.ArgumentTypeError("needs a number of seconds (5 or more)")
    return n


def make_parser():
    ap = argparse.ArgumentParser(description="Collect journal errors, coredumps and failed units into the relmon database.")
    ap.add_argument("--popup", help=argparse.SUPPRESS)
    ap.add_argument("--follow", action="store_true", help="keep collecting until interrupted")
    ap.add_argument("--interval", type=_seconds, default=60, metavar="SEC", help="seconds between passes with --follow (default 60)")
    ap.add_argument("--debug", action="store_true", help="print journal, boot and category diagnostics after collecting")
    ap.add_argument("--md", action="store_true", help="with --report: Markdown output")
    ap.add_argument("--days", type=_days, default=7, metavar="N", help="with --report: days to cover, 1-90 (default 7)")
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--report", action="store_true", help="print the summary from the database instead of collecting")
    mode.add_argument("--status", action="store_true", help="show whether background collection and the app-menu entry are enabled")
    mode.add_argument("--doctor", action="store_true", help="check that this machine lets relmon see journal errors and crashes")
    for name, verb in (("install", "enable"), ("uninstall", "disable")):
        mode.add_argument(f"--{name}", nargs="?", const="all", choices=TARGETS, metavar="{timer,menu,all}",
                          help=f"{verb} background collection (timer), the app-menu entry, or all (default)")
    return ap


def main_setup(args):
    on = bool(args.install)
    what = args.install or args.uninstall
    code = 0
    for target, name, fn in (("timer", "background collection", integration.set_background),
                             ("menu", "app-menu entry", integration.set_menu_entry)):
        if what not in (target, "all"):
            continue
        err = fn(on)
        if err:
            print(f"{name}: {err}", file=sys.stderr)
            code = 1
        else:
            print(f"{name}: {'enabled' if on else 'disabled'}")
    return code


def main_status():
    for name, on in (("background collection", integration.background_enabled()),
                     ("app-menu entry", integration.menu_entry_enabled())):
        print(f"{name}: {'enabled' if on else 'disabled'}")
    return 0


def doctor(run=subprocess.run, isdir=os.path.isdir, read=lambda p: open(p).read()):
    """[(ok, text)]: what decides whether relmon can see anything on this machine."""
    try:
        r = run(["journalctl", "-n", "1", "--no-pager"], capture_output=True, text=True, timeout=30)
        seen = r.returncode == 0 and "not seeing messages" not in (r.stderr or "") + (r.stdout or "")
    except (OSError, subprocess.TimeoutExpired):
        seen = False
    kept = isdir("/var/log/journal")
    try:
        pattern = read("/proc/sys/kernel/core_pattern").strip()
    except OSError:
        pattern = ""
    dumps = "systemd-coredump" in pattern
    return [
        (seen, "the journal is readable" if seen else
         "the journal cannot be read: is journalctl installed, and is your user in the systemd-journal group?"),
        (kept, "the journal is kept across reboots" if kept else
         "the journal lives in memory only, so events from before the last boot are lost "
         "(create /var/log/journal or set Storage=persistent in journald.conf)"),
        (dumps, "crashes are collected by systemd-coredump" if dumps else
         f"crashes are not collected by systemd-coredump (core_pattern: {pattern or 'unreadable'}), so app crashes will not show up"),
    ]


def main_doctor():
    checks = doctor()
    for ok, text in checks:
        print(("ok:      " if ok else "problem: ") + text)
    return 0 if all(ok for ok, _ in checks) else 1


def _pass(db):
    try:
        run_once(db, notify=True)
    except Exception as e:
        print(f"collector: {e}", file=sys.stderr)
        return 1
    return 0


def main(argv=None):
    args = make_parser().parse_args(argv)
    if args.popup:
        return popup(args.popup)
    if args.report:
        print(report(connect(), args.days, md=args.md), end="")
        return 0
    if args.install or args.uninstall:
        return main_setup(args)
    if args.status:
        return main_status()
    if args.doctor:
        return main_doctor()
    db = connect()
    code = _pass(db)   # timer / command line: notify; the app window does not
    if args.debug:
        debug(db)
    try:
        while args.follow:
            time.sleep(args.interval)
            _pass(db)
    except KeyboardInterrupt:
        pass
    return code


if __name__ == "__main__":
    sys.exit(main())
