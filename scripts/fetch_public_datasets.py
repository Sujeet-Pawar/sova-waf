"""Optional public corpora; download archives into data/raw_real only."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import urllib.error
import urllib.request

ROOT = Path(__file__).resolve().parent.parent
SOURCES = {
    "csic": "https://github.com/msudol/Web-Application-Attack-Datasets/archive/refs/heads/master.zip",
    "httpparams": "https://github.com/Morzeux/HttpParamsDataset/archive/refs/heads/master.zip",
    "payloads": "https://github.com/swisskyrepo/PayloadsAllTheThings/archive/refs/heads/master.zip",
    "fuzzdb": "https://github.com/fuzzdb-project/fuzzdb/archive/refs/heads/master.zip",
    "crs": "https://github.com/coreruleset/coreruleset/archive/refs/heads/main.zip",
}


def fetch(name: str, destination: Path) -> dict:
    destination.mkdir(parents=True, exist_ok=True)
    target = destination / (name + ".zip")
    temp = destination / (name + ".part")
    result = {"dataset": name, "source": SOURCES[name]}
    try:
        if not target.exists():
            with urllib.request.urlopen(SOURCES[name], timeout=20) as response, temp.open("wb") as out:
                while chunk := response.read(1024 * 1024):
                    out.write(chunk)
            import zipfile
            if not zipfile.is_zipfile(temp):
                raise ValueError("Response was not a ZIP archive")
            temp.replace(target)
        result.update(status="downloaded", sha256=hashlib.sha256(target.read_bytes()).hexdigest())
    except (OSError, ValueError, urllib.error.URLError) as exc:
        temp.unlink(missing_ok=True)
        result.update(status="skipped", reason=str(exc))
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("datasets", nargs="*", choices=list(SOURCES), default=["csic", "httpparams"])
    args = parser.parse_args()
    destination = ROOT / "data" / "raw_real"
    results = [fetch(name, destination) for name in args.datasets]
    destination.mkdir(parents=True, exist_ok=True)
    (destination / "download_manifest.json").write_text(json.dumps(results, indent=2), encoding="utf-8")
    print(json.dumps(results, indent=2))
