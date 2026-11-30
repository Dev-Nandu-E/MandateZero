"""Build the self-contained MandateZero dashboard.

Joins tools/dashboard_head.html + tools/dashboard_body.html and injects the
real run artifacts (data/events.json) as the EVENTS object, so the dashboard
replays genuine tokens, signatures, receipts and Merkle leaves.

    python tools/build_dashboard.py
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

HEAD = ROOT / "tools" / "dashboard_head.html"
BODY = ROOT / "tools" / "dashboard_body.html"
EVENTS = ROOT / "data" / "events.json"
OUT_MAIN = ROOT / "dashboard" / "index.html"


def build(out_paths: list[Path]) -> None:
    events_json = EVENTS.read_text(encoding="utf-8")
    # keep embedded JSON from terminating the <script> block early
    events_json = events_json.replace("</", "<\\/")
    html = HEAD.read_text(encoding="utf-8") + BODY.read_text(encoding="utf-8")
    html = html.replace("__EVENTS__", events_json)
    for out in out_paths:
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(html, encoding="utf-8")
        print(f"wrote {out}  ({out.stat().st_size / 1024:.1f} KB)")


if __name__ == "__main__":
    # second copy lives one level above the repo for one-click access
    copies = [OUT_MAIN]
    if len(sys.argv) > 1:
        copies.append(Path(sys.argv[1]))
    build(copies)
