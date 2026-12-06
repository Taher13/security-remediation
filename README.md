# security-remediation

> **Fictional control repo.** This repository is part of a security remediation demo. The company, teams, services, vehicles, data and secrets it refers to are all synthetic. No real company policy is described here.

Control repository for remediating security findings across the service fleet. Owner: Product Security (`#product-security`).

| Path | What it is |
|---|---|
| `fleet.yaml` | Every service repo: language, owning team, contact channel, whether tests exist |
| `.agents/skills/remediate-finding/SKILL.md` | The remediation procedure an agent follows for one finding |
| `templates/security-fix-pr.md` | Required body for security fix PRs |
| `tools/sec-evidence/` | Builds the evidence that a fix is real and safe (`make sec-evidence` in each service) |
| `.github/workflows/sec-evidence.yml` | Reusable workflow that runs sec-evidence on PRs labelled `security-fix` |
| `scans/baseline/` | Semgrep and OSV-Scanner SARIF for every service |

## sec-evidence

Given a service checkout and a base ref, `tools/sec-evidence/sec_evidence.py`:

1. Finds the security tests the PR adds or changes (under `security_dir` in the service's `.sec-evidence.toml`) and fails if there are none.
2. Checks out base and head into separate worktrees and copies the head test directories onto base, so both trees run the same tests against different application code.
3. Runs the security tests (must **fail** on base and **pass** on head; a build or collection error on base does not count as a failure), the characterization tests (must pass on both), and the full suite on head.
4. Runs the pinned Semgrep and OSV-Scanner (`tools/sec-evidence/versions.env`) on both trees: the target finding (`Finding-ID:` in the PR body or `FINDING=`) must be gone, and head must add no new High or Critical finding.
5. Writes `reports/SECURITY_EVIDENCE.md` (result table, commands, tool versions, timings) and `reports/sec-evidence.json`, and exits non-zero if any gate fails.

In CI the reusable workflow uploads `reports/` as an artifact and posts the report as a PR comment.

```sh
make selftest        # toy service: a correct fix passes, a wrong fix and others fail
make scan-baseline   # regenerate scans/baseline from sibling checkouts (CHECKOUTS=..)
```
