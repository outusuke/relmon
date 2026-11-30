# SPDX-License-Identifier: GPL-3.0-or-later
import os, sys, tempfile
os.environ["HOME"] = tempfile.mkdtemp()
try:
    import gi
    gi.require_version("Gtk", "4.0"); gi.require_version("Adw", "1")
    from gi.repository import Adw, GLib
    import app, collector
except (ImportError, ValueError):
    print("window size skipped (no GTK)"); sys.exit(0)

collector.run_once = lambda d: None
LIMIT = 600   # must fit a 768 px screen once panels and the title bar are counted
result = []

def go(a):
    w = app.Window(a); w.present()
    def measure():
        result.append(w.get_child().measure(1, -1)[0]); a.quit(); return False
    GLib.timeout_add(500, measure)

a = Adw.Application(application_id="io.github.outusuke.RelMon.Test"); a.connect("activate", go); a.run([])
if not result: print("window size skipped (no display)"); sys.exit(0)
assert result[0] <= LIMIT, f"window needs {result[0]} px of height"
print("window size ok")
