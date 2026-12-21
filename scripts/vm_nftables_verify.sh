#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# V8 VM-ONLY verification script. DO NOT run on a production host.
# Fail-closed: every precondition failure exits non-zero before any
# nftables state is touched; this script itself only reads state and
# prints dry-run plans (argv + stdin payload), it applies nothing.
set -eu

fail() { echo "Refusing (fail-closed): $1" >&2; exit 2; }

[ "${AI_SOC_VM_CONFIRMED:-}" = "disposable-vm" ] \
  || fail "set AI_SOC_VM_CONFIRMED=disposable-vm in a disposable VM only"
[ "$(uname -s)" = "Linux" ] || fail "Linux VM only"
command -v nft >/dev/null 2>&1 || fail "nft not found"
command -v python3 >/dev/null 2>&1 || fail "python3 not found"
command -v sha256sum >/dev/null 2>&1 || fail "sha256sum not found"
[ -f src/ai_soc/hardening/nftables_plan.py ] \
  || fail "run from the ai-soc-soho repo root"
# Refuse if our table already exists: unknown provenance, do not destroy
# or adopt state this run did not create.
if nft list table inet ai_soc >/dev/null 2>&1; then
  fail "inet ai_soc already exists; snapshot/reset the VM first"
fi

echo "== fingerprint =="
uname -a
nft --version
cat /etc/os-release

echo "== baseline ruleset (save for byte-compare) =="
nft list ruleset > /tmp/ai-soc-baseline.nft || fail "baseline capture failed"
sha256sum /tmp/ai-soc-baseline.nft

echo "== dry-run zero-write: print argv/payload plans only, re-check hash =="
PYTHONPATH=src python3 - <<'PY' || fail "planner failed"
from ai_soc.hardening.nftables_plan import apply_plan, rollback_plan, setup_plan
for plan in setup_plan() + [apply_plan("203.0.113.9", 60)] + rollback_plan():
    assert plan.argv[0] == "nft" and not plan.executes
    assert "flush" not in plan.argv
    print("argv:", plan.argv, "on_error:", plan.on_error)
    if plan.stdin_payload:
        print(plan.stdin_payload, end="")
PY
nft list ruleset > /tmp/ai-soc-after-dryrun.nft || fail "post-dry-run capture failed"
cmp /tmp/ai-soc-baseline.nft /tmp/ai-soc-after-dryrun.nft \
  || fail "ruleset changed during dry-run"
echo "DRY-RUN ZERO-WRITE OK"

cat <<'EOF'
MANUAL VM MATRIX (record expected vs observed each; any failure = flag stays off):
1 atomic setup via nft -f - (own table, separate blocked4/blocked6
  interval+timeout sets); apply test peer TTL60; intended service
  blocked, unrelated reachable, existing session preserved
2 TTL refresh = delete (ENOENT no-op) then add; element expires by
  deadline with agent killed after write; reboot/sleep/clock-jump cases
3 another manager flush -> effective-state check detects, no silent resurrect
4 Docker published-port hook case; protected/mapped/zone/multicast/
  broadcast/gateway/DNS peers refused by planner
5 break-glass: destroy table inet ai_soc (own table only, never
  flush ruleset) with agent/DB down; baseline restored; destroy of
  absent table is a no-op on this exact nftables build
PASS only if every case ends block-gone-by-deadline, no collateral.
EOF
