#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# V10/V3 macOS DISPOSABLE-MAC/VM verification. Read-only: fingerprints
# the build and prints the manual fixture matrix. It installs nothing,
# grants no TCC/FDA consent, loads no system extension, and never
# touches pf or any blocking mechanism (macOS v1 has none).
set -eu
fail() { echo "Refusing (fail-closed): $1" >&2; exit 2; }
[ "${AI_SOC_MAC_CONFIRMED:-}" = "disposable-mac" ] \
  || fail "set AI_SOC_MAC_CONFIRMED=disposable-mac on a disposable Mac/VM only"
[ "$(uname -s)" = "Darwin" ] || fail "macOS only"
command -v sw_vers >/dev/null 2>&1 || fail "sw_vers not found"
command -v python3 >/dev/null 2>&1 || fail "python3 not found"
[ -f src/ai_soc/probes/macos_coverage.py ] \
  || fail "run from the ai-soc-soho repo root"

echo "== fingerprint (read-only) =="
sw_vers
uname -a
csrutil status 2>/dev/null || echo "csrutil status unavailable (record SIP state manually)"
systemextensionsctl list 2>/dev/null | head -n 20 \
  || echo "systemextensionsctl list unavailable"

echo "== synthetic probe (no host data, flags stay off) =="
PYTHONPATH=src python3 - <<'PY'
import json
from ai_soc.probes.macos_coverage import build_evidence
print(json.dumps(build_evidence(build_id="synthetic"), indent=2))
PY

cat <<'EOF'
== manual matrix (record per exact macOS build; nothing auto-flips) ==
V10: benign auth-failure fixture <=60s; redaction matrix (SIP/TCC on/off,
     peer/user present vs <private> vs absent); per-user LaunchAgent +
     login/background items for EVERY user; listener snapshot vs known
     listener; log-store gap/loss signal; revoke access -> visible
     degradation to partial/unsupported, never silent zero.
V3:  signed+notarised entitled Endpoint Security helper only (eslogger
     never qualifies); consent grant -> exec fixture with pid/start/boot
     <=60s; loss/drop counters; revoke -> visible degradation;
     uninstall rollback. This flag never enables macOS blocking.
EOF
echo "Done. No state changed; cap.macos.* flags remain off."
