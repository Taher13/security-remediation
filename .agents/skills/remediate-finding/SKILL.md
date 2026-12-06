---
name: remediate-finding
description: Fix one security finding (code or dependency) in a fleet service and prove the fix is safe with sec-evidence. Use when asked to remediate, fix or triage a scanner finding, advisory or report against any repo listed in security-remediation/fleet.yaml.
---

# Remediate a security finding

The fleet is listed in `fleet.yaml` in the `security-remediation` repo. Every service has `make run`, `make test`, `make lint` and `make sec-evidence`, and a `.sec-evidence.toml` that says where its security and characterization tests live.

## Procedure

1. **Read the context.** Read the finding (rule or advisory id, file, line, severity), the service repo (README, `.devin/wiki.json`, the code path), and the service's entry in `fleet.yaml` (language, owner, contact, `has_tests`).
2. **Reproduce before changing code.** Start the service on its base branch with `make run` and reproduce the issue against the running service with one concrete request (for example a single `curl`). Save the exact command and the output, with secret values redacted.
3. **Stop if it does not reproduce.** If you cannot reproduce it, do not change code. Report what you tried and why the finding looks like a false positive or unreachable, and ask how to proceed.
4. **Characterize current behaviour first.** Before touching the fix, add characterization tests in the service's `characterization_dir` that pin down the legitimate behaviour of the affected code (happy paths, not-found and error handling, formats). They must pass on the current code. Test through the existing public interface (HTTP endpoint or existing function), never through a helper you are about to add.
5. **Write the exploit test.** Add security tests in the service's `security_dir` that perform the attack from step 2 through the same public interface and assert it is refused. Run them: they must **fail on the current code**. A test that already passes does not prove anything.
6. **Fix the root cause idiomatically.** For path handling, resolve the canonical path (normalize, resolve symlinks where the platform allows) and check it is contained in the canonical base directory, or map requested names through an allowlist. Do not use a blocklist of `..`, `%2e` or similar strings. Use the language's standard library, keep the change small, and keep the response codes callers rely on.
7. **Run `make sec-evidence`** from the service repo (it compares against `origin/main`; pass `FINDING=<id>` or put `Finding-ID: <id>` in the PR body). It runs the security and characterization tests on base and head, the full suite on head, and the pinned Semgrep and OSV-Scanner on both. Every gate must pass. If one fails, fix the cause; do not weaken the tests.
8. **Record the proof.** Re-run the reproduction command from step 2 against the fixed service. Keep `reports/SECURITY_EVIDENCE.md` (it is uploaded by CI, not committed).
9. **Open one PR per repo** into `main`, titled `fix(security): <short description>`, with the body from `templates/security-fix-pr.md` filled in completely, and the label `security-fix` (this label runs the sec-evidence CI job). Do not combine several repos or unrelated changes in one PR.
10. **Unknown owner.** If `fleet.yaml` says `owner: unknown`, open the PR as a **draft**, say in the body that no owning team is known, and escalate to a human in the Product Security contact channel asking who should review and deploy. Do not mark it ready yourself.
11. **Dependency findings.** Upgrade to the **lowest fixed version** named in the advisory (not simply the latest). Read the package's changelog and migration notes for every version you cross, list the breaking changes in the PR, and find every call site of the package. Add characterization tests for those call sites before upgrading and keep them passing after. If the vulnerable code path is not reachable in this service, say so in the PR and label the security test as a version check (for example `test_<pkg>_is_at_least_fixed_version`) rather than claiming an exploit.

## Do not

- Do not mention the finding in code comments.
- Do not disable, skip or loosen existing tests, linters or scanners.
- Do not commit `reports/`, real secrets or the contents of `config/service.env`.
