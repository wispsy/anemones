"""Run the same locked Evok/Peaches checks locally and on both forges."""
import argparse
import hashlib
import json
import os
import platform
import subprocess
import sys
import tempfile
import venv
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def run(*args, stdout=None):
    subprocess.run([str(arg) for arg in args], cwd=ROOT, check=True, stdout=stdout)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def platform_lock():
    system = {"Darwin": "macos", "Linux": "linux", "Windows": "windows"}.get(platform.system())
    machine = platform.machine().lower()
    aliases = {"amd64": "x86_64", "aarch64": "aarch64" if system == "linux" else "arm64",
               "arm64": "aarch64" if system == "linux" else "arm64"}
    lock = ROOT / ".ci" / "locks" / f"{system}-{aliases.get(machine, machine)}.lock"
    if not lock.is_file():
        raise SystemExit(f"No checked-in wheel lock for {system}/{machine}")
    return lock


def verify_tests(ev, lock, reports):
    run(ev, "install", "--group", "native", "--locked-wheels", lock)
    resolved = ROOT / "evok.lock"
    snapshot = resolved.read_bytes()
    run(ev, "sync")
    if snapshot != resolved.read_bytes():
        raise SystemExit("Evok sync changed the resolved lock")
    (reports / "evok.lock").write_bytes(snapshot)
    run(ev, "env", "verify")
    steps = {
        "syntax": ("check", "src", "tests"),
        "lint": ("lint", "--profile", "wispsy-core-v1", "src", "tests"),
        "tests": ("test", "tests", "--backend", "unittest", "--timeout", "300"),
    }
    for name, command in steps.items():
        with (reports / f"{name}.json").open("wb") as output:
            if name == "lint":
                completed = subprocess.run([str(ev), "exec", "peaches", *command, "--json"],
                                           cwd=ROOT, stdout=output, check=False)
                if completed.returncode not in {0, 1}:
                    raise SystemExit(f"Peaches lint exited {completed.returncode}")
            else:
                run(ev, "exec", "peaches", *command, "--json", stdout=output)
        if name == "lint":
            report = json.loads((reports / "lint.json").read_text(encoding="utf-8"))
            existing = {tuple(row) for row in json.loads((ROOT / ".ci/lint-baseline.json").read_text(encoding="utf-8"))}
            actual = [(file["path"], item["code"], item["message"])
                      for file in report["files"] for item in file["diagnostics"]]
            if len(actual) != len(set(actual)) or set(actual) - existing:
                raise SystemExit(f"Unexpected Peaches lint findings: {set(actual) - existing}")
    report = json.loads((reports / "tests.json").read_bytes())
    if not (report["passed"] and len(report["test_ids"]) == report["counts"]["passed"] > 0
            and not report["blocked_test_ids"] and not report["incomplete_test_ids"]
):
        raise SystemExit("Peaches test evidence is incomplete")
    print(f"Peaches: {report['counts']}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reports", type=Path, default=Path(".pilot-reports"))
    parser.add_argument("--mode", choices=("all", "tests", "distribution"), default="all")
    parser.add_argument("--tag", help="Verify the distribution version against this tag")
    args = parser.parse_args()
    if args.tag and args.mode == "tests":
        parser.error("--tag requires distribution verification")
    if sys.version_info[:2] != (3, 14) or platform.python_implementation() != "CPython":
        parser.error("Use CPython 3.14 for this locked verification profile")
    reports = args.reports.resolve()
    reports.mkdir(parents=True, exist_ok=True)
    status = subprocess.check_output(["git", "status", "--porcelain", "--untracked-files=all"], cwd=ROOT, text=True)
    if status:
        parser.error("Use a clean checkout; put outputs in .pilot-reports or outside the checkout")
    sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    lock = platform_lock()
    with tempfile.TemporaryDirectory(prefix="anemones-tools-") as temp:
        tools = Path(temp) / "venv"
        venv.EnvBuilder(with_pip=True).create(tools)
        windows = os.name == "nt"
        bin_dir = tools / ("Scripts" if windows else "bin")
        python = bin_dir / ("python.exe" if windows else "python")
        ev = bin_dir / ("ev.exe" if windows else "ev")
        bootstrap = ROOT / ".ci" / "bootstrap.txt"
        run(python, "-m", "pip", "--isolated", "--disable-pip-version-check", "install",
            "--index-url", "https://pypi.org/simple/", "--only-binary=:all:", "--require-hashes", "-r", bootstrap)
        if args.mode != "distribution":
            run(sys.executable, "-W", "error", "-m", "compileall", "-q", "src", "tests", "scripts")
            verify_tests(ev, lock, reports)
        if args.mode != "tests":
            tag = ["--tag", args.tag] if args.tag else []
            run(python, "scripts/check_distributions.py", "--ev", ev, "--output-dir", reports / "dist",
                "--receipt", reports / "distribution-receipt.json", *tag)
        evidence = {
            "commit": sha, "platform": platform.platform(), "machine": platform.machine(),
            "python": platform.python_version(), "mode": args.mode, "bootstrap_sha256": digest(bootstrap),
            "wheel_lock": lock.name, "wheel_lock_sha256": digest(lock),
        }
        (reports / "verification.json").write_text(json.dumps(evidence, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
