# SPDX-License-Identifier: GPL-3.0-or-later
import os, tempfile, time
from datetime import datetime
from core import connect, event_history, history_lines

db = connect(os.path.join(tempfile.mkdtemp(), "t.db"))
t = lambda m, d, h=12: datetime(2026, m, d, h).timestamp()
for b, (m, d), k in (("b1", (11, 1), "7.3.4"), ("b2", (11, 5), "7.3.5"), ("b3", (11, 10), "7.3.5"), ("b4", (11, 15), "7.3.6"),
                     ("b5", (11, 20), "7.3.6"), ("b6", (11, 25), "7.3.6")):
    db.execute("INSERT INTO boots VALUES(?,?,?,?,1)", (b, t(m, d), t(m, d, 20), k))
def ev(fp, boot, m, d, msg="usb 1-1-port4: unable to enumerate USB device", hour=13):
    db.execute("INSERT INTO events(ts,category,source,message,fingerprint,boot_id) VALUES(?,?,?,?,?,?)",
               (t(m, d, hour), "kernel", "kernel", msg, fp, boot)); db.commit()

assert event_history(db, "none") is None
ev("a", "b4", 11, 15); ev("a", "b4", 11, 15, "usb 1-1-port3: unable to enumerate USB device", 14)
ev("a", "b5", 11, 20); ev("a", "b6", 11, 25)
h = event_history(db, "a", "usb 1-1-port4: unable to enumerate USB device")
assert (h["n"], h["days"], h["exact"], h["earlier"], h["since"], h["seen_on"]) == (4, 3, 3, 3, 3, 3), h
assert history_lines(h) == [
    "Seen 4 times on 3 days, first Nov 15, latest Nov 25.",
    "This exact message: 3 times; the rest differ in a number or name.",
    "It first showed up on the boot of Nov 15 (kernel 7.3.6). Before that, 3 recorded boots did not log it, "
    "and the kernel changed from 7.3.5 to 7.3.6 on that boot.",
    "Since then it appeared on every one of the 3 boots."]

ev("b", "b2", 11, 5); ev("b", "b4", 11, 15)
l = history_lines(event_history(db, "b", None))
assert l[1] == "It first showed up on the boot of Nov 5 (kernel 7.3.5). Before that, 1 recorded boot did not log it, " \
       "and the kernel changed from 7.3.4 to 7.3.5 on that boot." and \
       l[2] == "Since then it appeared on 2 of the 5 boots.", l

ev("c", "b1", 11, 1)
assert history_lines(event_history(db, "c"))[:2] == ["Seen once, on Nov 1.", "It is there from the oldest boot relmon has recorded, so it may be older than that."]
ev("d", None, 11, 3)
assert history_lines(event_history(db, "d")) == ["Seen once, on Nov 3."]
print("history ok")
