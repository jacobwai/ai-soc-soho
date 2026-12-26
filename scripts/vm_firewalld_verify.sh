#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# V9 firewalld VM-ONLY verification script. DO NOT run on a real host.
# Fail-closed: every precondition failure exits non-zero before any
# firewalld state is touched; this script only reads state and prints
# dry-run argv plans, it applies nothing (runtime or permanent).
set -eu

fail() { echo "Refusing (fail-closed): $1" >&2; exit 2; }

[ "${AI_SOC_VM_CONFIRMED:-}" = "disposable-vm" ] \
  || fail "set AI_SOC_VM_CONFIRMED=disposable-vm in a disposable VM only"
[ "$(uname -s)" = "Linux" ] || fail "Linux VM only"
command -v firewall-cmd >/dev/null 2>&1 || fail "firewall-cmd not found"
command -v python3 >/dev/null 2>&1 || fail "python3 not found"
command -v sha256sum >/dev/null 2>&1 || fail "sha256sum not found"
[ -f src/ai_soc/hardening/firewalld_plan.py ] \
  || fail "run from the ai-soc-soho repo root"
firewall-cmd --state >/dev/null 2>&1 || fail "firewalld not running"
# Refuse if a rich rule for the test peer already exists: unknown
# provenance, never adopt or remove state this run did not create.
if firewall-cmd --list-rich-rules 2>/dev/null | grep -q '203.0.113.9'; then
  fail "rich rule for test peer already exists; snapshot/reset the VM first"
fi

echo "== fingerprint =="
uname -a
firewall-cmd --version || fail "firewall-cmd --version failed"
cat /etc/os-release
echo "default zone: $(firewall-cmd --get-default-zone)"

echo "== baseline (save for byte-compare) =="
firewall-cmd --list-all > /tmp/ai-soc-firewalld-baseline.txt \
  || fail "baseline capture failed"
firewall-cmd --list-rich-rules >> /tmp/ai-soc-firewalld-baseline.txt \
  || fail "baseline capture failed"
sha256sum /tmp/ai-soc-firewalld-baseline.txt

echo "== dry-run zero-write: print argv plans only, re-check hash =="
PYTHONPATH=src python3 - <<'PY' || fail "planner failed"
from ai_soc.hardening.firewalld_plan import apply_plan, rollback_plan, setup_plan
for plan in setup_plan() + [apply_plan("203.0.113.9", 60)] \
        + rollback_plan(["203.0.113.9"]):
    assert plan.argv[0] == "firewall-cmd" and not plan.executes
    assert "--permanent" not in plan.argv and "--reload" not in plan.argv
    print("argv:", plan.argv, "on_error:", plan.on_error)
PY
firewall-cmd --list-all > /tmp/ai-soc-firewalld-after.txt \
  || fail "post-dry-run capture failed"
firewall-cmd --list-rich-rules >> /tmp/ai-soc-firewalld-after.txt \
  || fail "post-dry-run capture failed"
cmp /tmp/ai-soc-firewalld-baseline.txt /tmp/ai-soc-firewalld-after.txt \
  || fail "firewalld state changed during dry-run"
echo "DRY-RUN ZERO-WRITE OK"

cat <<'EOF'
MANUAL VM MATRIX (record expected vs observed each; any failure = flag stays off):
1 runtime-only rich rule --timeout=60 (NO --permanent): intended
  service blocked for test peer, unrelated reachable, existing
  session preserved; default zone proven to carry the service traffic
2 timeout expiry with agent killed after write; refresh =
  remove (absent = no-op) then add; reboot: runtime rule gone
3 firewall-cmd --reload during active block: runtime rule dropped,
  verify detects loss, NO silent resurrect and NO permanent copy;
  complete-reload and another manager (Docker hooks) cases
4 protected/mapped/zone/CIDR/multicast/broadcast/gateway/DNS peers
  refused by planner; IPv6 family rule case
5 break-glass: --remove-rich-rule exact own rule with agent/DB down;
  baseline restored; removing absent rule handled as no-op
PASS only if every case ends block-gone-by-deadline, no collateral,
and firewalld passing never qualifies UFW (separate backend).
EOF
