"""Validate built distribution metadata, then exercise isolated wheel and source installs."""

from __future__ import annotations

import argparse
import hashlib
import json
import venv
import email
from email.policy import default
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import zipfile

root = Path(__file__).resolve().parents[1]
project = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))["project"]
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--ev", required=True, type=Path)
parser.add_argument("--tag")
parser.add_argument("--output-dir", required=True, type=Path)
parser.add_argument("--receipt", required=True, type=Path)
args = parser.parse_args()
if args.tag and args.tag != "v" + project["version"]:
    parser.error("Tag not matched to version")
if args.output_dir.exists() and any(args.output_dir.iterdir()):
    parser.error("Output directory must be empty")
subprocess.run([str(args.ev), "build", "--backend", "declared", "--dist",
                str(args.output_dir), "."], check=True, cwd=root)
artifacts = sorted([*(args.output_dir).glob("*.whl"), *(args.output_dir).glob("*.tar.gz")])
assert len(artifacts) == 2, f"Expected exactly one wheel and one sdist, found {artifacts}"
assert sum(p.suffix == ".whl" for p in artifacts) == 1
assert sum(p.name.endswith(".tar.gz") for p in artifacts) == 1

for artifact in artifacts:
    if artifact.suffix == ".whl":
        with zipfile.ZipFile(artifact) as archive:
            metadata = archive.read(next(n for n in archive.namelist() if n.endswith(".dist-info/METADATA")))
    else:
        with tarfile.open(artifact) as archive:
            names = archive.getnames()
            assert any(n.endswith("/LICENSE") for n in names)
            assert any("/tests/" in n for n in names)
            metadata = archive.extractfile(next(n for n in names if n.endswith("/PKG-INFO"))).read()

    parsed = email.message_from_bytes(metadata, policy=default)
    assert parsed["Name"] == project["name"]
    assert parsed["Version"] == project["version"]
    assert parsed["Requires-Python"] == project["requires-python"]
    assert parsed["License-Expression"] == "MIT"
    requires = parsed.get_all("Requires-Dist") or []
    assert any(r.startswith("serve-gateway") for r in requires), f"Missing serve-gateway in {requires}"
    assert any(r.startswith("serve-asgi") for r in requires), f"Missing serve-asgi in {requires}"
    assert any(r.startswith("auth-crypto") for r in requires), f"Missing auth-crypto in {requires}"
    assert parsed["Keywords"]
    assert parsed.get_payload(decode=True).decode("utf-8").strip() == (root / project["readme"]).read_text().strip()


    with tempfile.TemporaryDirectory(prefix="anemones-installed-") as directory:
        env = Path(directory) / "env"
        python = env / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
        venv.EnvBuilder(with_pip=True).create(env)
        # Some Windows wheel entries require the ZIP filename codec during installation.
        pip = [str(python), "-I", "-c",
               "import encodings.cp437; import runpy; runpy.run_module('pip', run_name='__main__')",
               "--isolated", "--disable-pip-version-check"]
        subprocess.run([*pip, "install", "--index-url", "https://pypi.org/simple/",
                        "--only-binary=:all:", "--require-hashes", "-r",
                        str(root / ".ci/runtime.txt")], check=True, cwd=directory)
        subprocess.run([*pip, "install", "--index-url", "https://pypi.org/simple/",
                        "--no-deps", str(artifact)], check=True, cwd=directory)
        subprocess.run([*pip, "check"], check=True, cwd=directory)
        subprocess.run([str(python), "-I", str(root / "scripts/smoke_installed.py")], cwd=directory, check=True)
        subprocess.run(
            [
                str(python),
                "-I",
                "-W",
                "error",
                "-m",
                "unittest",
                "discover",
                "-s",
                str(root / "tests"),
                "-p",
                "test_*.py",
                "-v",
            ],
            cwd=directory,
            check=True,
            env={k: v for k, v in os.environ.items() if k != "PYTHONPATH"},
        )
        executable = env / ("Scripts" if os.name == "nt" else "bin") / (project["name"] + (".exe" if os.name == "nt" else ""))
        subprocess.run([str(executable), "--help"], cwd=directory, check=True, stdout=subprocess.DEVNULL)
    print(f"Verified installed {artifact.name}", flush=True)

args.receipt.write_text(json.dumps({
    "commit": subprocess.check_output(["git", "rev-parse", "HEAD"], text=True, cwd=root).strip(),
    "version": project["version"],
    "sha256": {path.name: hashlib.sha256(path.read_bytes()).hexdigest() for path in artifacts},
}, indent=2) + "\n", encoding="utf-8")
