"""Start the hosted gateway with persistent state and a trained initial model."""
import os
from pathlib import Path
import shutil

for key, default in {
    "SOVA_SECRET_KEY": "change-me-in-production",
    "SOVA_API_KEY": "sova-inspect-key",
    "SOVA_ADMIN_PASSWORD": "sova-admin",
}.items():
    value = os.environ.get(key, "")
    if len(value) < 16 or value == default:
        raise SystemExit(f"Set {key} to a private value of at least 16 characters")

data = Path("data")
data.mkdir(exist_ok=True)
if not (data / "registry/current.json").exists():
    seed = Path("/opt/sova-seed")
    for name in ("models", "evaluation", "raw", "normalized"):
        shutil.copytree(seed / name, data / name, dirs_exist_ok=True)
    for version in (seed / "registry").glob("v*"):
        shutil.copytree(version, data / "registry" / version.name, dirs_exist_ok=True)
    pointer = data / "registry/current.tmp"
    shutil.copyfile(seed / "registry/current.json", pointer)
    pointer.replace(data / "registry/current.json")

os.execvp("uvicorn", ["uvicorn", "app.main:app", "--host", "0.0.0.0",
                      "--port", os.environ.get("PORT", "8444")])
