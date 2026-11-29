# SPDX-License-Identifier: GPL-3.0-or-later
from collector import LogLine, collapse, first_warning

L = lambda prio, body, hit=False: LogLine(prio, "00:00:00.000 " + body, hit, 0.0, None, None, body, 1)
pair = lambda ls: [(l.body, l.n) for l in ls]

c = collapse([L(4, "wlan0: beacon loss, missed 7 beacons"), L(4, "wlan0: beacon loss, missed 12 beacons"),
              L(4, "wlan0: beacon loss, missed 3 beacons"), L(6, "other")])
assert pair(c) == [("wlan0: beacon loss, missed 7 beacons", 3), ("other", 1)]   # first line is kept, numbers may differ

assert len(collapse([L(4, "x 1"), L(3, "x 2")])) == 2                          # different severity stays apart
assert len(collapse([L(6, "x"), L(6, "y"), L(6, "x")])) == 3                   # only consecutive runs merge
assert pair(collapse([L(6, "ERR x 1"), L(6, "err x 2")])) == [("ERR x 1", 2)]
assert pair(collapse([L(6, "at 0x7f12ab"), L(6, "at 0x55d0")])) == [("at 0x7f12ab", 2)]
assert [l.hit for l in collapse([L(3, "e 1"), L(3, "e 2", hit=True), L(3, "e 3")])] == [False, True, False]

once = collapse([L(6, "a 1"), L(6, "a 2"), L(6, "b"), L(6, "a 3"), L(6, "a 4")])
assert pair(once) == [("a 1", 2), ("b", 1), ("a 3", 2)]
assert pair(collapse(once)) == pair(once)                                      # folding twice changes nothing
assert pair(collapse([once[0], once[0]])) == [("a 1", 4)]                      # counts add up

assert first_warning([]) is None and first_warning([L(6, "a"), L(7, "b")]) is None
assert first_warning([L(6, "a"), L(4, "w"), L(3, "e")]) == 1 and first_warning([L(3, "e"), L(4, "w")]) == 0
print("fold ok")
