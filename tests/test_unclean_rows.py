# SPDX-License-Identifier: GPL-3.0-or-later
import os, tempfile, time
import collector
from core import connect, list_events, category_counts, mute

db = connect(os.path.join(tempfile.mkdtemp(), "t.db"))
now = time.time()
for i, b in enumerate("abc"):
    collector._add(db, now - 1000 * (i + 1), "unclean", 3, "system", "Boot ended without a clean shutdown", b, {})
for i in range(2):
    collector._add(db, now - 10 - i, "error", 3, "app", "boom", "c", {})
db.commit()

rows, _ = list_events(db, "unclean")
assert [r[4] for r in rows] == [1, 1, 1]
assert [r[4] for r in list_events(db, "error")[0]] == [2]
assert category_counts(db)["unclean"] == 3 and category_counts(db)["error"] == 1
mute(db, rows[0][5], "system", "x")
assert list_events(db, "unclean")[0] == [] and "unclean" not in category_counts(db)
print("unclean rows ok")
