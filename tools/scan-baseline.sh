#!/usr/bin/env bash
# Scan each fleet service checkout with the pinned scanners and write SARIF to scans/baseline/<repo>/.
# Usage: tools/scan-baseline.sh <dir containing the service checkouts>
set -euo pipefail
here="$(cd "$(dirname "$0")/.." && pwd)"
src="${1:?usage: scan-baseline.sh <checkouts dir>}"
# shellcheck disable=SC1091
source "$here/tools/sec-evidence/versions.env"
summary="$here/scans/baseline/SUMMARY.md"
{
  echo "# Baseline scan summary"
  echo
  echo "semgrep \`$(semgrep --version)\` (\`$SEMGREP_CONFIGS\`), osv-scanner \`$(osv-scanner --version | head -1)\`"
  echo
  echo "| Repo | Commit | Semgrep results | OSV results |"
  echo "|---|---|---|---|"
} > "$summary"
for repo in $(awk '/^  - name:/ {print $3}' "$here/fleet.yaml"); do
  dir="$src/$repo"
  out="$here/scans/baseline/$repo"
  mkdir -p "$out"
  sha="$(git -C "$dir" rev-parse --short HEAD)"
  (cd "$dir" && semgrep scan --metrics=off --disable-version-check --quiet --config "$SEMGREP_CONFIGS" \
      --exclude node_modules --exclude .venv --exclude target --sarif-output="$out/semgrep.sarif" . >/dev/null) || true
  (cd "$dir" && osv-scanner scan source -r \
      --format sarif --output "$out/osv-scanner.sarif" . >/dev/null 2>&1) || true
  count() { python3 -c "import json,sys; print(sum(len(r.get('results', [])) for r in json.load(open(sys.argv[1]))['runs']))" "$1"; }
  echo "| $repo | \`$sha\` | $(count "$out/semgrep.sarif") | $(count "$out/osv-scanner.sarif") |" >> "$summary"
done
cat "$summary"
