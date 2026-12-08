"""Optional public corpora; download archives into data/raw_real only."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import tempfile
import urllib.error
import urllib.request
import zipfile

ROOT = Path(__file__).resolve().parent.parent
SOURCES = {
    "csic": "https://github.com/msudol/Web-Application-Attack-Datasets/archive/refs/heads/master.zip",
    "httpparams": "https://github.com/Morzeux/HttpParamsDataset/archive/refs/heads/master.zip",
    "payloads": "https://github.com/swisskyrepo/PayloadsAllTheThings/archive/refs/heads/master.zip",
    "fuzzdb": "https://github.com/fuzzdb-project/fuzzdb/archive/refs/heads/master.zip",
    "crs": "https://github.com/coreruleset/coreruleset/archive/refs/heads/main.zip",
}

CSIC_FILES = {
    "normal_train": ("csic_2010_normalTrafficTraining.txt", "d3344377d4721b03b906ca232ab44bfd81b9c1356f967ec9d348532ec420f000"),
    "normal_test": ("csic_2010_normalTrafficTest.txt", "f4526669566789be7fd99f79e1bc2989ab39e74ab7ed5d667621fe23dce4ea6f"),
    "attacks": ("csic_2010_anomalousTrafficTest.txt", "ec77d784966896330869c5b596ede6a716101c14b5f139144915bb10822a03e1"),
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


def prepare_csic(archive: Path, destination: Path) -> dict:
    """Extract only the three expected CSIC text files and verify their hashes."""
    output = destination / "csic_2010"
    output.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(archive) as bundle:
        by_name = {Path(member).name: member for member in bundle.namelist() if not member.endswith("/")}
        files = {}
        for key, (filename, expected_hash) in CSIC_FILES.items():
            member = by_name.get(filename)
            if member is None:
                raise ValueError(f"CSIC archive is missing {filename}")
            payload = bundle.read(member)
            actual_hash = hashlib.sha256(payload).hexdigest()
            if actual_hash != expected_hash:
                raise ValueError(f"SHA-256 mismatch for {filename}: {actual_hash}")
            (output / filename).write_bytes(payload)
            files[key] = {"filename": filename, "bytes": len(payload), "sha256": actual_hash}
    manifest = {
        "name": "HTTP DATASET CSIC 2010",
        "original_url": "http://www.isi.csic.es/dataset/",
        "mirror_url": "https://github.com/msudol/Web-Application-Attack-Datasets/tree/master/OriginalDataSets/csic_2010",
        "license_note": "Academic research dataset. Consult the original terms before redistribution.",
        "files": files,
    }
    manifest_path = output / "csic_2010_manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return {"status": "prepared", "path": str(output), "manifest": str(manifest_path)}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("datasets", nargs="*", choices=list(SOURCES), default=["csic", "httpparams"])
    args = parser.parse_args()
    destination = ROOT / "data" / "raw_real"
    results = [fetch(name, destination) for name in args.datasets]
    for result in results:
        if result["dataset"] == "csic" and result["status"] == "downloaded":
            try:
                result.update(prepare_csic(destination / "csic.zip", destination))
            except (OSError, ValueError, zipfile.BadZipFile) as exc:
                result.update(status="invalid", reason=str(exc))
    destination.mkdir(parents=True, exist_ok=True)
    (destination / "download_manifest.json").write_text(json.dumps(results, indent=2), encoding="utf-8")
    print(json.dumps(results, indent=2))
