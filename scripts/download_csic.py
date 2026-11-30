"""Optional CSIC 2010 download into data/raw_real/ (never overwrites judged models)."""
from __future__ import annotations

import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app.config import get_settings  # noqa: E402

MIRRORS = [
    "https://raw.githubusercontent.com/Morzeux/HttpParamsDataset/master/README.md",
]


def main() -> None:
    cfg = get_settings()
    dest = cfg.paths.resolve("raw_real_dir")
    note = dest / "README.txt"
    note.write_text(
        "Place CSIC 2010 or other HTTP CSVs here. This track is isolated from data/models/.\n"
        "Primary judged corpus is data/raw/ from traffic_generator.\n",
        encoding="utf-8",
    )
    marker = dest / "csic2010_http.jsonl"
    url = "http://www.isi.csic.es/dataset/csic2010http.zip"
    try:
        req = urllib.request.urlopen(url, timeout=12)
        data = req.read()
        (dest / "csic2010http.zip").write_bytes(data)
        print("downloaded", len(data), "bytes")
    except Exception as exc:
        print("CSIC download skipped:", exc)
        marker.write_text("[]\n", encoding="utf-8")


if __name__ == "__main__":
    main()
