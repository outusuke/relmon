# SPDX-License-Identifier: GPL-3.0-or-later
"""Optional readers for crash reports that ABRT (Fedora/RHEL) and Apport (Ubuntu) keep. Missing or unreadable dirs give nothing."""
import glob, os
from datetime import datetime

ABRT_DIRS = ("/var/spool/abrt", "/var/tmp/abrt", os.path.expanduser("~/.cache/abrt/spool"))
APPORT_DIR = "/var/crash"
SLACK = 120   # seconds between the coredump time and the report's own timestamp
APPORT_KEYS = ("Date", "ExecutablePath", "Package", "Signal", "StacktraceTop")


def can_read(path):
    return os.access(path, os.R_OK)


def _read(path, limit=4000):
    try:
        with open(path, errors="replace") as f:
            return f.read(limit).strip()
    except OSError:
        return ""


def abrt_reports(exe, ts, dirs=ABRT_DIRS):
    """Lines about the ABRT problem directory that matches a crash of exe at ts (same executable, time within SLACK)."""
    blocked = []
    for base in dirs:
        if os.path.isdir(base) and not can_read(base):
            blocked.append(base)
        for d in sorted(glob.glob(os.path.join(base, "*"))):
            try:
                if abs(float(_read(os.path.join(d, "time"))) - ts) > SLACK or _read(os.path.join(d, "executable")) != exe:
                    continue
            except ValueError:
                continue
            pkg, count = _read(os.path.join(d, "package")), _read(os.path.join(d, "count"))
            frames = [l for l in _read(os.path.join(d, "backtrace")).splitlines() if l.startswith("#")][:5]
            if not (pkg or frames or (count.isdigit() and int(count) > 1)):
                return []   # the reason and path alone repeat what systemd already shows
            out = [f"ABRT: {_read(os.path.join(d, 'reason')) or os.path.basename(d)}"]
            out += ([f"Package: {pkg}"] if pkg else []) + ([f"Occurrences: {count}"] if count.isdigit() and int(count) > 1 else [])
            return out + (["Backtrace:"] + frames if frames else []) + [f"Report: {d}"]
    return [f"ABRT keeps reports in {b}, but this user can't read it" for b in blocked]


def apport_fields(path):
    """Plain-text header fields of an Apport .crash file (the binary parts after them are skipped)."""
    out, key = {}, None
    try:
        with open(path, errors="replace") as f:
            for i, line in enumerate(f):
                if i > 5000:
                    break
                if line[:1] in " \t" and key in APPORT_KEYS:
                    out[key] += "\n" + line.strip()
                elif ":" in line and not line[:1].isspace():
                    key, _, v = line.partition(":")
                    if key in APPORT_KEYS:
                        out[key] = v.strip()
    except OSError:
        pass
    return {k: v.strip() for k, v in out.items()}


def apport_reports(exe, ts, folder=APPORT_DIR):
    """Lines about the Apport report that matches a crash of exe at ts."""
    blocked = []
    for path in sorted(glob.glob(os.path.join(folder, exe.replace("/", "_") + ".*.crash"))):
        if not can_read(path):
            blocked.append(path)
            continue
        f = apport_fields(path)
        try:
            when = datetime.strptime(" ".join(f.get("Date", "").split()), "%a %b %d %H:%M:%S %Y").timestamp()
        except ValueError:
            continue
        if abs(when - ts) > SLACK:
            continue
        out = ["Apport report:"] + [f"{k}: {f[k]}" for k in ("Package", "Signal") if f.get(k)]
        top = f.get("StacktraceTop", "").splitlines()[:5]
        return out + (["Stack (top):"] + top if top else []) + [f"Report: {path}"]
    return [f"Apport report {p} exists, but this user can't read it" for p in blocked[-1:]]


def crash_reports(exe, ts, abrt_dirs=ABRT_DIRS, apport_dir=APPORT_DIR):
    return (abrt_reports(exe, ts, abrt_dirs) + apport_reports(exe, ts, apport_dir)) if exe else []
