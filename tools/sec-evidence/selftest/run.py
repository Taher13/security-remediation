#!/usr/bin/env python3
"""Self-test for sec-evidence: each scenario is a PR against the toy service."""

import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
TOOL = HERE.parent / "sec_evidence.py"
GIT_ID = ["-c", "user.name=sec-evidence-selftest", "-c", "user.email=selftest@example.invalid", "-c", "commit.gpgsign=false"]


def git(repo, *args):
    subprocess.run(["git", *GIT_ID, "-C", str(repo), *args], check=True, capture_output=True)


def run_scenario(name, expected, root):
    repo = root / name
    shutil.copytree(HERE / "toy", repo)
    git(repo, "init", "-q", "-b", "main")
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "toy service")
    git(repo, "checkout", "-q", "-b", "fix")
    shutil.copytree(HERE / "scenarios" / name, repo, dirs_exist_ok=True)
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", name)
    proc = subprocess.run(
        [sys.executable, str(TOOL), "--repo", str(repo), "--base", "main", "--scanners", "off"],
        capture_output=True,
        text=True,
    )
    report = json.loads((repo / "reports" / "sec-evidence.json").read_text())
    failing = [g["check"] for g in report["gates"] if not g["ok"]]
    ok = proc.returncode == expected["exit"] and (
        not failing if expected["failing_gate"] is None else expected["failing_gate"] in failing
    )
    return ok, proc.returncode, failing, proc.stdout + proc.stderr


def main():
    scenarios = json.loads((HERE / "scenarios.json").read_text())
    root = Path(tempfile.mkdtemp(prefix="sec-evidence-selftest-"))
    results = []
    try:
        for name, expected in scenarios.items():
            ok, code, failing, output = run_scenario(name, expected, root)
            results.append(ok)
            print(f"{'ok  ' if ok else 'FAIL'} {name}: exit {code}, failing gates: {failing or 'none'}")
            if not ok:
                print(output)
    finally:
        shutil.rmtree(root, ignore_errors=True)
    print(f"\n{sum(results)}/{len(results)} scenarios behaved as expected")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
