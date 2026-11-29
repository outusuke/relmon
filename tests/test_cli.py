# SPDX-License-Identifier: GPL-3.0-or-later
import contextlib, io, os, subprocess, sys, tempfile
import collector, integration

def parse(*a):
    return collector.make_parser().parse_args(list(a))
def fails(*a):
    with contextlib.redirect_stderr(io.StringIO()):
        try: parse(*a)
        except SystemExit as e: return e.code
    return None

d = parse()
assert (d.days, d.interval, d.follow, d.report, d.install, d.uninstall, d.status) == (7, 60, False, False, None, None, False)
assert parse("--days", "0").days == 1 and parse("--days", "500").days == 90
assert fails("--days", "x") == 2 and fails("--interval", "1") == 2
assert parse("--install").install == "all" and parse("--install", "timer").install == "timer"
assert parse("--uninstall", "menu").uninstall == "menu"
assert fails("--install", "bogus") == 2 and fails("--install", "--uninstall") == 2 and fails("--report", "--status") == 2

calls = []
integration.set_background = lambda on: calls.append(("timer", on))
integration.set_menu_entry = lambda on: calls.append(("menu", on))
def run(*a):
    calls.clear(); out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        return collector.main(list(a)), out.getvalue(), err.getvalue()

assert run("--install")[0] == 0 and calls == [("timer", True), ("menu", True)]
assert run("--install", "timer")[0] == 0 and calls == [("timer", True)]
assert run("--uninstall", "menu")[0] == 0 and calls == [("menu", False)]
integration.set_background = lambda on: "systemctl failed"
code, out, err = run("--install")
assert code == 1 and "background collection: systemctl failed" in err and "app-menu entry: enabled" in out

integration.background_enabled = lambda: True
integration.menu_entry_enabled = lambda: False
assert run("--status") == (0, "background collection: enabled\napp-menu entry: disabled\n", "")

here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
env = dict(os.environ, HOME=tempfile.mkdtemp(), PATH=tempfile.mkdtemp())
r = subprocess.run([sys.executable, os.path.join(here, "collector.py"), "--status"], capture_output=True, text=True, env=env)
assert r.returncode == 0 and r.stdout == "background collection: disabled\napp-menu entry: disabled\n", (r.stdout, r.stderr)
r = subprocess.run([sys.executable, os.path.join(here, "app.py"), "--status"], capture_output=True, text=True, env=env)
assert r.returncode == 0 and r.stdout == "background collection: disabled\napp-menu entry: disabled\n", (r.stdout, r.stderr)
r = subprocess.run([sys.executable, os.path.join(here, "collector.py"), "--help"], capture_output=True, text=True, env=env)
assert r.returncode == 0 and "--install" in r.stdout and "--follow" in r.stdout
print("cli ok")
