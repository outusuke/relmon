# relmon

A reliability monitor for Linux, in the spirit of the Windows Reliability Monitor. It reads the systemd journal
and coredumps into a local SQLite database and shows a 30-day score chart with a grouped timeline of
crashes, kernel/hardware errors (OOM, GPU, disk, thermal, hardware faults such as machine checks, memory and PCIe errors, hangs and lockups), failed services and unclean shutdowns.

Works on any systemd distribution. Nothing depends on a particular distro or package manager.

![relmon window](docs/screenshot.png)

![Event details: plain-words summary and the journal around a crash](docs/details.png)

*Screenshots use sample data.*

## Features
- Daily score chart with legend and summary, per-category and per-day filtering (with a visible day banner), search with "show more", live counts per category
- Undo toast when hiding an event; shortcuts: Ctrl+F filter, F5 / Ctrl+R refresh
- Journal context (±30 s) for each event, copy as a Markdown bug report
- Repeated log lines folded into one with a count, jump to the first warning
- What systemd itself knows about an event: message catalog text, result and exit status, unit state, man pages; for crashes the command line, stack top, the package (from systemd's own coredump record; if that has none, from rpm (also openSUSE), dpkg or pacman, whichever is installed; rpm and pacman also say when it was installed or updated) and a plain-words summary of where it crashed, plus error numbers by name
- ABRT and Apport crash reports are an optional extra: they show up only when those tools are present
- Mute noisy events, per-app crash trends, per-kernel score comparison
- Desktop notifications for new panics and crashes (background timer)
- Headless text/Markdown report, light and dark themes, keyboard and screen-reader support

## Install
Packages for Debian/Ubuntu, Fedora and Arch are attached to each [release](https://github.com/outusuke/relmon/releases). They need libadwaita 1.5 or newer (Ubuntu 24.04, Debian 13, Fedora 40).

    sudo apt install ./relmon_*_all.deb
    sudo dnf install ./relmon-*.noarch.rpm
    sudo pacman -U ./relmon-*-any.pkg.tar.zst

They add `relmon`, `relmon-collector` and the app-menu entry. If you enabled background collection or the menu entry from a source copy, run `relmon --uninstall` once, then `relmon --install timer`.

## Run
From a source copy:

Needs Python 3, PyGObject, GTK 4 and libadwaita (e.g. `python3-gi`, `gir1.2-adw-1`).
Your user must be allowed to read the journal (group `systemd-journal`).

    python3 app.py                       # GUI
    python3 collector.py [--follow]      # collect once / keep collecting (--interval SEC, --debug)
    python3 collector.py --report --md   # last 7 days as Markdown (--days N)
    python3 collector.py --install       # background timer + app-menu entry (or: --install timer|menu)
    python3 collector.py --uninstall     # remove them again
    python3 collector.py --status        # what is enabled
    python3 collector.py --doctor        # can this machine show relmon anything? (journal access, persistence, coredumps)

`app.py` accepts `--report`, `--install`, `--uninstall`, `--status` and `--doctor` too.

The setup menu in the app can enable background collection (a systemd user timer) and an app-menu entry.

## Tests
    for t in tests/test_*.py; do PYTHONPATH=. python3 $t; done

`core.py` is pure logic with no GTK imports, so it can be ported on its own.

## License
GPL-3.0-or-later. See [LICENSE](LICENSE).
