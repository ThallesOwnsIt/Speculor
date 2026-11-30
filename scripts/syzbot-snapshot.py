#!/usr/bin/env python3
"""Counts the bugs syzbot found in each surface of the catalogue (ADR 0008).

syzbot (syzkaller.appspot.com) is the kernel's continuous fuzzer. Its public
lists of upstream bugs, open and fixed, give each bug a title, subsystem
labels and the age of its first report. This script matches them against
crates/speculor-agent/data/surfaces.toml and writes a dated snapshot,
crates/speculor-agent/data/syzbot.toml, that ships with the agent: nothing
is fetched at run time. Bugs closed as invalid and duplicates are left out.

Usage:
  scripts/syzbot-snapshot.py                    # download now, write the snapshot
  scripts/syzbot-snapshot.py --from-dir D --taken 2026-11-30
                                                # pages saved earlier in D
  scripts/syzbot-snapshot.py --as-of 2024-01-01 --out /tmp/x.toml
                                                # only bugs reported by then
                                                # (blind backtest, ADR 0008)
  ... --dump-bugs bugs.tsv                      # also every bug, one per line

Only the standard library; Python 3.11 or newer (tomllib).
"""

import argparse
import datetime as dt
import fnmatch
import html
import pathlib
import re
import sys
import tempfile
import tomllib
import urllib.request

BASE = "https://syzkaller.appspot.com"
PAGES = {"open": "/upstream", "fixed": "/upstream/fixed"}
REPO = pathlib.Path(__file__).resolve().parent.parent
CATALOGUE = REPO / "crates/speculor-agent/data/surfaces.toml"
OUT = REPO / "crates/speculor-agent/data/syzbot.toml"

ROW = re.compile(r'<tr>\s*<td class="title">(.*?)</tr>', re.S)
TITLE = re.compile(r'<a href="/bug\?[^"]*">(.*?)</a>', re.S)
LABEL = re.compile(r'(?:label=subsystems%3A|href="/upstream/s/)([A-Za-z0-9_.-]+)"')
STAT = re.compile(r'<td class="stat[^"]*"[^>]*>(.*?)</td>', re.S)
TAG = re.compile(r"<[^>]+>")
AGE = re.compile(r"^(?:(\d+)d)?(?:(\d+)h)?(?:(\d+)m)?$")


def age_days(text):
    """'104d', '7d22h', '1h41m', '5m', 'now' -> days (float); None otherwise."""
    if text == "now":
        return 0.0
    m = AGE.match(text)
    if not m or not any(m.groups()):
        return None
    d, h, mins = (int(g) if g else 0 for g in m.groups())
    return d + h / 24 + mins / 1440


def crash_function(title):
    """'KASAN: use-after-free Read in tipc_conn_close (2)' -> 'tipc_conn_close'."""
    title = re.sub(r"\s+\(\d+\)$", "", title.strip())
    if " in " not in title:
        return ""
    rest = title.rsplit(" in ", 1)[1].strip()
    return rest.split()[0] if rest else ""


def parse(page, status, taken):
    """Bugs of one list page: dicts with title, function, labels, reported, status."""
    bugs = []
    for row in ROW.findall(page):
        t = TITLE.search(row)
        if not t:
            continue
        title = html.unescape(TAG.sub("", t.group(1))).strip()
        cells = [TAG.sub("", c).strip() for c in STAT.findall(row)]
        # Columns: rank, repro, count, last, reported[, closed]. The reported
        # cell is the fifth stat cell on both lists.
        if len(cells) < 5:
            continue
        days = age_days(cells[4])
        if days is None:
            continue
        bugs.append(
            {
                "title": title,
                "function": crash_function(title),
                "labels": sorted(set(LABEL.findall(row))),
                "reported": taken - dt.timedelta(days=days),
                "status": status,
            }
        )
    return bugs


def matches(surface, bug, catalogue):
    if any(matches(catalogue[x], bug, catalogue) for x in surface.get("exclude", [])):
        return False
    if set(surface.get("subsystems", [])) & set(bug["labels"]):
        return True
    globs = surface.get("functions", [])
    if not globs or not bug["function"]:
        return False
    scope = surface.get("functions_in")
    if scope and not set(scope) & set(bug["labels"]):
        return False
    return any(fnmatch.fnmatchcase(bug["function"], g) for g in globs)


def fetch(directory):
    for name, path in PAGES.items():
        req = urllib.request.Request(
            BASE + path, headers={"User-Agent": "speculor-snapshot/1 (research)"}
        )
        with urllib.request.urlopen(req, timeout=180) as r:
            (directory / f"{name}.html").write_bytes(r.read())


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--from-dir", type=pathlib.Path, help="pages saved earlier (open.html, fixed.html)")
    ap.add_argument("--taken", type=dt.date.fromisoformat, help="date the pages were saved")
    ap.add_argument("--as-of", type=dt.date.fromisoformat, help="ignore bugs reported after this date")
    ap.add_argument("--years", type=int, default=3, help="window, in years before --as-of (default 3)")
    ap.add_argument("--out", type=pathlib.Path, default=OUT)
    ap.add_argument("--dump-bugs", type=pathlib.Path, help="also write every bug as TSV (for backtests)")
    a = ap.parse_args()

    catalogue = tomllib.loads(CATALOGUE.read_text())["surface"]
    by_slug = {s["slug"]: s for s in catalogue}
    if a.from_dir:
        directory = a.from_dir
        taken = a.taken or dt.date.fromtimestamp((directory / "fixed.html").stat().st_mtime)
    else:
        directory = pathlib.Path(tempfile.mkdtemp(prefix="syzbot-"))
        taken = dt.datetime.now(dt.timezone.utc).date()
        fetch(directory)
    taken_dt = dt.datetime.combine(taken, dt.time())
    as_of = a.as_of or taken
    as_of_dt = dt.datetime.combine(as_of, dt.time(23, 59))
    window_from = as_of.replace(year=as_of.year - a.years)
    window_dt = dt.datetime.combine(window_from, dt.time())

    bugs = []
    for status in PAGES:
        page = (directory / f"{status}.html").read_text(encoding="utf-8", errors="replace")
        bugs += parse(page, status, taken_dt)
    bugs = [b for b in bugs if b["reported"] <= as_of_dt]
    if len(bugs) < 1000:
        sys.exit(f"only {len(bugs)} bugs parsed: the page format probably changed")

    def counts(selected):
        return {
            "window": sum(b["reported"] >= window_dt for b in selected),
            "open": sum(b["status"] == "open" for b in selected),
            "total": len(selected),
        }

    lines = [
        "# Generated by scripts/syzbot-snapshot.py from syzbot's public lists of",
        "# upstream bugs (open and fixed; invalid and duplicates left out). Do not",
        "# edit: rerun the script. window = reported in the window; open = still",
        "# open when the pages were saved; total = reported by as_of.",
        f'source = "{BASE}/upstream"',
        f'taken = "{taken.isoformat()}"',
        f'as_of = "{as_of.isoformat()}"',
        f'window_from = "{window_from.isoformat()}"',
        f"bugs = {len(bugs)}",
        "",
    ]
    for s in catalogue:
        c = counts([b for b in bugs if matches(s, b, by_slug)])
        lines.append(f'[surface.{s["slug"]}]')
        lines += [f"{k} = {v}" for k, v in c.items()]
        lines.append("")
    labels = sorted({label for b in bugs for label in b["labels"]})
    lines.append("[subsystem]")
    for label in labels:
        c = counts([b for b in bugs if label in b["labels"]])
        key = label if re.fullmatch(r"[A-Za-z0-9_-]+", label) else f'"{label}"'
        lines.append(f"{key} = {{ window = {c['window']}, open = {c['open']}, total = {c['total']} }}")
    a.out.write_text("\n".join(lines) + "\n")
    if a.dump_bugs:
        with open(a.dump_bugs, "w") as f:
            f.write("reported\tstatus\tlabels\tfunction\ttitle\n")
            for b in sorted(bugs, key=lambda b: b["reported"]):
                title = b["title"].replace("\t", " ")
                f.write(f"{b['reported'].date()}\t{b['status']}\t{','.join(b['labels'])}\t{b['function']}\t{title}\n")

    print(f"{len(bugs)} bugs, window {window_from}..{as_of}, written to {a.out}")
    rows = sorted(
        ((counts([b for b in bugs if matches(s, b, by_slug)]), s) for s in catalogue),
        key=lambda r: -r[0]["window"],
    )
    for c, s in rows:
        print(f"  {s['slug']:<18} {s['reach']:<7} window {c['window']:4}  open {c['open']:3}  total {c['total']:4}")


if __name__ == "__main__":
    main()
