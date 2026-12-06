## Finding

Finding-ID: <scanner rule id, GHSA or CVE; one line per id>
Source: <scanner / report / pentest, with link>
Severity: <Critical | High | Medium | Low> (SLA: <date from the severity policy>)
Service: <repo> · owner <team from fleet.yaml> · <contact>

## Reproduction (before the fix)

```sh
<exact command against the running service on base>
```

<observed output, secrets redacted>

## Root cause

<one or two sentences: the code path and why it is exploitable>

## Fix

<what changed and why it is the canonical fix (containment / allowlist / upgrade), not a blocklist>

## Tests

- Characterization: <files>; pass on base and head
- Security: <files>; fail on base, pass on head

## Evidence

`make sec-evidence` verdict: <PASS/FAIL>; the CI job posts `reports/SECURITY_EVIDENCE.md` on this PR.

## Reproduction (after the fix)

```sh
<same command against the running service on head>
```

<observed output>

## Risk and rollout

<behaviour changes for callers, config, deploy notes>
