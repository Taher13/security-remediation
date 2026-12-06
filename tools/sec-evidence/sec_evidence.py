#!/usr/bin/env python3
"""Build the evidence that a security fix is real and safe.

Runs the PR's security and characterization tests against the base and the
head application code, the full suite on head, and the pinned scanners on
both, then writes reports/SECURITY_EVIDENCE.md. Exits non-zero when any gate
fails. Configuration lives in the service's .sec-evidence.toml.
"""

from __future__ import annotations

import argparse
import ast
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path

TOOL_DIR = Path(__file__).resolve().parent
REQUIRED_KEYS = ["language", "security_dir", "characterization_dir", "security_cmd", "characterization_cmd", "full_test_cmd"]
HIGH = 7.0
CRITICAL = 9.0


def load_toml(path: Path) -> dict:
    try:
        import tomllib

        return tomllib.loads(path.read_text())
    except ModuleNotFoundError:
        out = {}
        for raw in path.read_text().splitlines():
            line = raw.split("#", 1)[0].strip() if not raw.strip().startswith(("'", '"')) else raw.strip()
            if not line or "=" not in line:
                continue
            key, value = line.split("=", 1)
            out[key.strip()] = ast.literal_eval(value.strip())
        return out


def load_versions() -> dict:
    out = {}
    for line in (TOOL_DIR / "versions.env").read_text().splitlines():
        if "=" in line and not line.startswith("#"):
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def git(repo: Path, *args: str) -> str:
    return subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True).stdout.strip()


@dataclass
class Run:
    name: str
    tree: str
    command: str
    exit_code: int
    seconds: float
    outcome: str  # passed | failed | error | skipped
    log: str = ""


@dataclass
class Gate:
    check: str
    base: str
    head: str
    ok: bool
    note: str = ""


@dataclass
class Evidence:
    repo: str
    base_ref: str
    base_sha: str
    head_sha: str
    findings: list[str]
    runs: list[Run] = field(default_factory=list)
    gates: list[Gate] = field(default_factory=list)
    timings: dict[str, float] = field(default_factory=dict)
    versions: dict[str, str] = field(default_factory=dict)
    security_tests: list[str] = field(default_factory=list)
    characterization_tests: list[str] = field(default_factory=list)


def classify(language: str, code: int, output: str) -> str:
    """Tell a test failure apart from a build or collection error."""
    if code == 0:
        return "passed"
    if language == "go":
        if re.search(r"\[(setup|build) failed\]|^# \S+|cannot find package|undefined:", output, re.M):
            return "error"
        return "failed" if "--- FAIL" in output else "error"
    if language == "python":
        if re.search(r"unittest\.loader\._FailedTest|ImportError while importing|^E\s+ModuleNotFoundError", output, re.M):
            return "error"
        if code != 1:
            return "error"
        # unittest: "FAILED (errors=1)"; pytest: "1 error in" with no failures
        if re.search(r"FAILED \((errors=\d+)\)", output) or (re.search(r"^=*\s*(\d+ \w+, )*\d+ errors? in [\d.]+s\b", output, re.M) and not re.search(r"^=*\s*(\d+ \w+, )*\d+ failed", output, re.M)):
            return "error"
        return "failed"
    if language == "java":
        if "COMPILATION ERROR" in output or "cannot find symbol" in output:
            return "error"
        return "failed" if re.search(r"Tests run: \d+, Failures: [1-9]|Tests run: \d+, Failures: \d+, Errors: [1-9]", output) else "error"
    if language == "typescript":
        if "Test suite failed to run" in output or re.search(r"Failed to (load|collect)|Error: Cannot find module|error TS\d+", output):
            return "error"
        if re.search(r"Tests:\s+\d+ failed|Tests\s+\d+ failed", output):
            return "failed"
        return "error"
    return "failed"


def run_cmd(language: str, name: str, tree: str, cwd: Path, command: str, log_dir: Path) -> Run:
    start = time.monotonic()
    proc = subprocess.run(command, shell=True, cwd=cwd, capture_output=True, text=True, env={**os.environ, "CI": "true"})
    seconds = time.monotonic() - start
    output = proc.stdout + proc.stderr
    log = log_dir / f"{tree}-{name}.log"
    log.write_text(f"$ {command}\n(exit {proc.returncode}, {seconds:.1f}s)\n\n{output}")
    return Run(name, tree, command, proc.returncode, seconds, classify(language, proc.returncode, output), str(log))


def changed_files(repo: Path, base_sha: str, head_sha: str, directory: str) -> list[str]:
    out = git(repo, "diff", "--name-only", "--diff-filter=AM", f"{base_sha}...{head_sha}", "--", directory)
    return [line for line in out.splitlines() if line]


def files_in(repo: Path, sha: str, directory: str) -> list[str]:
    out = git(repo, "ls-tree", "-r", "--name-only", sha, "--", directory)
    return [line for line in out.splitlines() if line]


TEST_FILE = re.compile(r"(_test\.go|Test\.java|Tests\.java|IT\.java|\.test\.[cm]?[jt]s|\.spec\.[cm]?[jt]s|^test_.*\.py|.*_test\.py)$")


def is_test_file(path: str) -> bool:
    return bool(TEST_FILE.search(Path(path).name))


def targets(style: str, files: list[str]) -> str:
    tests = [f for f in files if is_test_file(f)]
    if style == "go-packages":
        return " ".join(sorted({"./" + str(Path(f).parent) for f in tests}))
    if style == "java-classes":
        return ",".join(sorted({Path(f).stem for f in tests}))
    return " ".join(shlex.quote(f) for f in sorted(tests))


def overlay(head_tree: Path, base_tree: Path, paths: list[str]) -> None:
    """Copy the head version of the test paths onto the base tree."""
    for rel in paths:
        src = head_tree / rel
        dst = base_tree / rel
        if not src.exists():
            continue
        if src.is_dir():
            shutil.copytree(src, dst, dirs_exist_ok=True)
        else:
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dst)


SUPPORT_FILES = ("conftest.py", "__init__.py")


def support_files(head_tree: Path, base_tree: Path, paths: list[str]) -> list[str]:
    """Test fixtures in parent dirs (e.g. tests/conftest.py) that base lacks, such as in a repo with no tests yet."""
    out = []
    for rel in paths:
        for parent in Path(rel).parents:
            if str(parent) == ".":
                break
            for name in SUPPORT_FILES:
                f = parent / name
                if (head_tree / f).is_file() and not (base_tree / f).exists():
                    out.append(str(f))
    return sorted(set(out))


# Scanners -----------------------------------------------------------------


def tool_version(cmd: list[str]) -> str:
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        text = (out.stdout or out.stderr).strip().splitlines()
        return text[0] if text else "unknown"
    except (OSError, subprocess.TimeoutExpired):
        return "missing"


def run_semgrep(tree: Path, out_dir: Path, label: str, configs: list[str]) -> tuple[list[dict], float, str]:
    sarif = out_dir / f"semgrep-{label}.sarif"
    js = out_dir / f"semgrep-{label}.json"
    cmd = ["semgrep", "scan", "--metrics=off", "--disable-version-check", "--quiet"]
    for c in configs:
        cmd += ["--config", c]
    cmd += [f"--sarif-output={sarif}", f"--json-output={js}", "--exclude", "node_modules", "--exclude", ".venv", "--exclude", "target", "."]
    start = time.monotonic()
    proc = subprocess.run(cmd, cwd=tree, capture_output=True, text=True)
    seconds = time.monotonic() - start
    if proc.returncode not in (0, 1) or not js.exists():
        raise RuntimeError(f"semgrep failed on {label}: {proc.stderr[-2000:]}")
    results = json.loads(js.read_text()).get("results", [])
    findings = []
    for r in results:
        sev = r.get("extra", {}).get("severity", "INFO")
        findings.append(
            {
                "tool": "semgrep",
                "id": r["check_id"],
                "aliases": [],
                "location": r["path"],
                "severity": {"ERROR": "High", "WARNING": "Medium"}.get(sev, "Low"),
            }
        )
    return findings, seconds, " ".join(shlex.quote(c) for c in cmd)


def osv_severity(score: str | None) -> str:
    try:
        value = float(score)
    except (TypeError, ValueError):
        return "Unknown"
    if value >= CRITICAL:
        return "Critical"
    if value >= HIGH:
        return "High"
    if value >= 4.0:
        return "Medium"
    return "Low"


def run_osv(tree: Path, out_dir: Path, label: str) -> tuple[list[dict], float, str]:
    sarif = out_dir / f"osv-{label}.sarif"
    js = out_dir / f"osv-{label}.json"
    base_cmd = ["osv-scanner", "scan", "source", "-r"]
    start = time.monotonic()
    procs = [
        subprocess.run([*base_cmd, "--format", "json", "--output", str(js), "."], cwd=tree, capture_output=True, text=True),
        subprocess.run([*base_cmd, "--format", "sarif", "--output", str(sarif), "."], cwd=tree, capture_output=True, text=True),
    ]
    seconds = time.monotonic() - start
    for p in procs:
        # 0: clean, 1: vulnerabilities found, 128: no packages found
        if p.returncode not in (0, 1, 128):
            raise RuntimeError(f"osv-scanner failed on {label}: {p.stderr[-2000:]}")
    findings = []
    if js.exists() and js.stat().st_size:
        data = json.loads(js.read_text())
        for res in data.get("results") or []:
            for pkg in res.get("packages") or []:
                groups = {tuple(g.get("ids", [])): g for g in pkg.get("groups") or []}
                for vuln in pkg.get("vulnerabilities") or []:
                    group = next((g for ids, g in groups.items() if vuln["id"] in ids), {})
                    findings.append(
                        {
                            "tool": "osv-scanner",
                            "id": vuln["id"],
                            "aliases": vuln.get("aliases", []) + list(group.get("aliases", [])),
                            "location": f"{pkg['package']['name']}@{pkg['package']['version']} ({res['source']['path'].replace(str(tree) + '/', '')})",
                            "severity": osv_severity(group.get("max_severity")),
                        }
                    )
    return findings, seconds, " ".join(shlex.quote(c) for c in [*base_cmd, "--format", "sarif", "."])


def finding_key(f: dict) -> tuple:
    loc = f["location"]
    if f["tool"] == "osv-scanner":
        loc = loc.split(" (", 1)[0].rsplit("@", 1)[0]
    return (f["tool"], f["id"], loc)


def matches(f: dict, finding_id: str) -> bool:
    fid = finding_id.lower()
    return fid == f["id"].lower() or fid in (a.lower() for a in f["aliases"]) or f["id"].lower().endswith("." + fid)


# Main ---------------------------------------------------------------------


def parse_findings(values: list[str]) -> list[str]:
    out = []
    for v in values:
        out += [x.strip() for x in re.split(r"[,\s]+", v) if x.strip()]
    body = os.environ.get("PR_BODY", "")
    out += re.findall(r"^\s*Finding-ID:\s*(\S+)", body, re.M | re.I)
    return list(dict.fromkeys(out))


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--repo", default=".", help="service repository (default: .)")
    ap.add_argument("--base", default="origin/main", help="base ref of the PR")
    ap.add_argument("--head", default="HEAD", help="head ref of the PR")
    ap.add_argument("--finding", action="append", default=[], help="target finding id (scanner rule id, GHSA, CVE); also read from 'Finding-ID:' lines in $PR_BODY")
    ap.add_argument("--scanners", choices=["on", "off"], default=os.environ.get("SEC_EVIDENCE_SCANNERS", "on"))
    ap.add_argument("--out", default="reports", help="output directory, relative to the repo")
    ap.add_argument("--keep", action="store_true", help="keep the base/head worktrees")
    args = ap.parse_args(argv)

    total_start = time.monotonic()
    repo = Path(args.repo).resolve()
    cfg_path = repo / ".sec-evidence.toml"
    if not cfg_path.exists():
        print(f"sec-evidence: {cfg_path} not found", file=sys.stderr)
        return 2
    cfg = load_toml(cfg_path)
    missing = [k for k in REQUIRED_KEYS if k not in cfg]
    if missing:
        print(f"sec-evidence: .sec-evidence.toml is missing {', '.join(missing)}", file=sys.stderr)
        return 2
    language = cfg["language"]
    overlay_paths = cfg.get("overlay", [cfg["security_dir"], cfg["characterization_dir"]])

    head_sha = git(repo, "rev-parse", args.head)
    base_sha = git(repo, "merge-base", args.base, head_sha)
    ev = Evidence(repo.name, args.base, base_sha, head_sha, parse_findings(args.finding))
    versions = load_versions()
    ev.versions["sec-evidence"] = git(TOOL_DIR, "rev-parse", "--short", "HEAD") if (TOOL_DIR / ".." / ".." / ".git").exists() else "local"
    out_dir = repo / args.out
    out_dir.mkdir(parents=True, exist_ok=True)
    log_dir = out_dir / "sec-evidence-logs"
    log_dir.mkdir(exist_ok=True)

    ev.security_tests = [f for f in changed_files(repo, base_sha, head_sha, cfg["security_dir"]) if is_test_file(f)]
    ev.characterization_tests = [f for f in files_in(repo, head_sha, cfg["characterization_dir"]) if is_test_file(f)]
    if not ev.security_tests:
        ev.gates.append(Gate("PR adds or changes security tests", "-", "none found", False, f"no test files changed under {cfg['security_dir']}"))
        return finish(ev, out_dir, total_start)

    work = Path(tempfile.mkdtemp(prefix="sec-evidence-"))
    trees = {"base": work / "base", "head": work / "head"}
    try:
        for label, sha in (("base", base_sha), ("head", head_sha)):
            git(repo, "worktree", "add", "--detach", "-q", str(trees[label]), sha)
        overlay(trees["head"], trees["base"], overlay_paths + support_files(trees["head"], trees["base"], overlay_paths))
        sec_targets = targets(cfg.get("target_style", "files"), ev.security_tests)

        def timed(label: str, fn):
            start = time.monotonic()
            result = fn()
            ev.timings[label] = ev.timings.get(label, 0) + time.monotonic() - start
            return result

        runs: dict[tuple[str, str], Run] = {}
        for tree in ("base", "head"):
            if cfg.get("setup"):
                r = timed(f"setup ({tree})", lambda: run_cmd(language, "setup", tree, trees[tree], cfg["setup"], log_dir))
                ev.runs.append(r)
                if r.outcome != "passed":
                    ev.gates.append(Gate(f"setup on {tree}", "", r.outcome, False, f"see {Path(r.log).name}"))
                    return finish(ev, out_dir, total_start)
            for name, cmd in (("security", cfg["security_cmd"].replace("{targets}", sec_targets)), ("characterization", cfg["characterization_cmd"])):
                r = timed(f"{name} tests ({tree})", lambda: run_cmd(language, name, tree, trees[tree], cmd, log_dir))
                ev.runs.append(r)
                runs[(name, tree)] = r
        full = timed("full suite (head)", lambda: run_cmd(language, "full-suite", "head", trees["head"], cfg["full_test_cmd"], log_dir))
        ev.runs.append(full)

        sb, sh = runs[("security", "base")], runs[("security", "head")]
        sec_ok = sb.outcome == "failed" and sh.outcome == "passed"
        note = ""
        if sb.outcome == "passed":
            note = "security tests pass on base: they do not demonstrate the vulnerability"
        elif sb.outcome == "error":
            note = "security tests did not run on base (build or collection error); test the existing interface"
        ev.gates.append(Gate("Security tests fail on base, pass on head", sb.outcome, sh.outcome, sec_ok, note))
        cb, ch = runs[("characterization", "base")], runs[("characterization", "head")]
        ev.gates.append(
            Gate(
                "Characterization tests pass on base and head",
                cb.outcome,
                ch.outcome,
                cb.outcome == "passed" and ch.outcome == "passed",
                "" if ev.characterization_tests else f"no characterization tests under {cfg['characterization_dir']}",
            )
        )
        if not ev.characterization_tests:
            ev.gates[-1].ok = False
        ev.gates.append(Gate("Full existing suite passes on head", "-", full.outcome, full.outcome == "passed"))

        if args.scanners == "on":
            scan(ev, trees, out_dir, versions, timed)
        else:
            ev.gates.append(Gate("Scanners", "skipped", "skipped", True, "--scanners off"))
    finally:
        if not args.keep:
            for t in trees.values():
                subprocess.run(["git", "-C", str(repo), "worktree", "remove", "--force", str(t)], capture_output=True)
            shutil.rmtree(work, ignore_errors=True)
    return finish(ev, out_dir, total_start)


def scan(ev: Evidence, trees: dict, out_dir: Path, versions: dict, timed) -> None:
    ev.versions["semgrep"] = tool_version(["semgrep", "--version"])
    ev.versions["osv-scanner"] = tool_version(["osv-scanner", "--version"])
    for tool, key in (("semgrep", "SEMGREP_VERSION"), ("osv-scanner", "OSV_SCANNER_VERSION")):
        if versions.get(key) and versions[key] not in ev.versions[tool]:
            ev.gates.append(Gate(f"{tool} version pinned", versions[key], ev.versions[tool], False, "install the pinned version"))
            return
    configs = versions.get("SEMGREP_CONFIGS", "p/default").split(",")
    found: dict[str, list[dict]] = {}
    for tree in ("base", "head"):
        sem, sem_s, sem_cmd = run_semgrep(trees[tree], out_dir, tree, configs)
        osv, osv_s, osv_cmd = run_osv(trees[tree], out_dir, tree)
        ev.timings[f"semgrep ({tree})"] = sem_s
        ev.timings[f"osv-scanner ({tree})"] = osv_s
        ev.runs.append(Run("semgrep", tree, sem_cmd, 0, sem_s, f"{len(sem)} findings"))
        ev.runs.append(Run("osv-scanner", tree, osv_cmd, 0, osv_s, f"{len(osv)} findings"))
        found[tree] = sem + osv

    def summary(items):
        counts = {}
        for f in items:
            counts[f["severity"]] = counts.get(f["severity"], 0) + 1
        return ", ".join(f"{counts[s]} {s}" for s in ("Critical", "High", "Medium", "Low", "Unknown") if s in counts) or "0"

    base_f, head_f = found["base"], found["head"]
    ev.gates.append(Gate("Scanner findings (informational)", summary(base_f), summary(head_f), True))
    for fid in ev.findings:
        b = [f for f in base_f if matches(f, fid)]
        h = [f for f in head_f if matches(f, fid)]
        if b:
            ev.gates.append(Gate(f"Target finding {fid} gone on head", f"{len(b)} present", f"{len(h)} present", not h))
        else:
            ev.gates.append(
                Gate(f"Target finding {fid} gone on head", "not reported", f"{len(h)} present", not h, "scanners do not report this finding on base; the security tests are the proof")
            )
    if not ev.findings:
        ev.gates.append(Gate("Target finding gone on head", "-", "-", True, "no Finding-ID given; nothing to match"))
    base_keys: dict[tuple, int] = {}
    for f in base_f:
        base_keys[finding_key(f)] = base_keys.get(finding_key(f), 0) + 1
    new_high = []
    for f in head_f:
        k = finding_key(f)
        if base_keys.get(k, 0) > 0:
            base_keys[k] -= 1
        elif f["severity"] in ("High", "Critical"):
            new_high.append(f)
    ev.gates.append(
        Gate(
            "No new High/Critical findings on head",
            "-",
            f"{len(new_high)} new",
            not new_high,
            "; ".join(f"{f['tool']} {f['id']} {f['location']}" for f in new_high[:10]),
        )
    )


def fmt_s(seconds: float) -> str:
    return f"{seconds:.1f}s"


def finish(ev: Evidence, out_dir: Path, total_start: float) -> int:
    total = time.monotonic() - total_start
    ok = all(g.ok for g in ev.gates)
    lines = [
        "# Security evidence",
        "",
        f"**Verdict: {'PASS' if ok else 'FAIL'}**  ",
        f"Repo `{ev.repo}` · base `{ev.base_ref}` @ `{ev.base_sha[:10]}` · head `{ev.head_sha[:10]}` · total {fmt_s(total)}",
        "",
        "| Check | Base | Head | Verdict | Note |",
        "|---|---|---|---|---|",
    ]
    for g in ev.gates:
        lines.append(f"| {g.check} | {g.base} | {g.head} | {'pass' if g.ok else '**FAIL**'} | {g.note} |")
    lines += ["", "## Tests", ""]
    lines.append("Security tests changed in this PR: " + (", ".join(f"`{t}`" for t in ev.security_tests) or "none"))
    lines.append("")
    lines.append("Characterization tests: " + (", ".join(f"`{t}`" for t in ev.characterization_tests) or "none"))
    lines.append("")
    lines.append("Base runs use the base application code with the head versions of the security and characterization tests.")
    lines += ["", "## Commands", "", "| Step | Tree | Command | Exit | Outcome | Time |", "|---|---|---|---|---|---|"]
    for r in ev.runs:
        cmd = r.command.replace("|", "\\|")
        lines.append(f"| {r.name} | {r.tree} | `{cmd}` | {r.exit_code} | {r.outcome} | {fmt_s(r.seconds)} |")
    lines += ["", "## Tool versions", ""]
    for k, v in ev.versions.items():
        lines.append(f"- {k}: `{v}`")
    lines += ["", "## Timings", "", "| Phase | Time |", "|---|---|"]
    for k, v in ev.timings.items():
        lines.append(f"| {k} | {fmt_s(v)} |")
    lines.append(f"| **total** | **{fmt_s(total)}** |")
    lines.append("")
    (out_dir / "SECURITY_EVIDENCE.md").write_text("\n".join(lines))
    (out_dir / "sec-evidence.json").write_text(
        json.dumps(
            {
                "verdict": "pass" if ok else "fail",
                "total_seconds": round(total, 1),
                "gates": [g.__dict__ for g in ev.gates],
                "runs": [r.__dict__ for r in ev.runs],
                "timings": {k: round(v, 1) for k, v in ev.timings.items()},
                "versions": ev.versions,
            },
            indent=2,
        )
    )
    print("\n".join(lines[:8 + len(ev.gates)]))
    print(f"\nreport: {out_dir / 'SECURITY_EVIDENCE.md'}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
