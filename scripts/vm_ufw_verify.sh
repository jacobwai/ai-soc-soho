#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# V9 UFW VM-ONLY verification script. DO NOT run on a real host.
# Fail-closed: every precondition failure exits non-zero before any
# UFW state is touched; this script only reads state and prints
# dry-run argv plans, it applies nothing. UFW has NO native TTL and
# rules persist across reboot: supervised expiry + boot cleanup must
# be proven in the manual matrix or this backend stays NO-GO.
set -eu

fail() { echo "Refusing (fail-closed): $1" >&2; exit 2; }

[ "${AI_SOC_VM_CONFIRMED:-}" = "disposable-vm" ] \
  || fail "set AI_SOC_VM_CONFIRMED=disposable-vm in a disposable VM only"
[ "$(uname -s)" = "Linux" ] || fail "Linux VM only"
command -v ufw >/dev/null 2>&1 || fail "ufw not found"
command -v python3 >/dev/null 2>&1 || fail "python3 not found"
command -v sha256sum >/dev/null 2>&1 || fail "sha256sum not found"
[ -f src/ai_soc/hardening/ufw_plan.py ] \
  || fail "run from the ai-soc-soho repo root"
# ufw status normally needs root; failure here is fail-closed.
ufw status >/dev/null 2>&1 || fail "ufw status failed (root in VM?)"
# Refuse if our comment tag already exists: unknown provenance, never
# adopt or delete state this run did not create.
if ufw status numbered 2>/dev/null | grep -q 'ai-soc-owned'; then
  fail "ai-soc-owned UFW rule already exists; snapshot/reset the VM first"
fi

echo "== fingerprint =="
uname -a
ufw version || fail "ufw version failed"
cat /etc/os-release
grep -i '^IPV6=' /etc/default/ufw 2>/dev/null \
  || echo "IPV6 setting not found in /etc/default/ufw (v6 = NO-GO until proven)"

echo "== baseline (save for byte-compare) =="
ufw status verbose > /tmp/ai-soc-ufw-baseline.txt \
  || fail "baseline capture failed"
ufw status numbered >> /tmp/ai-soc-ufw-baseline.txt \
  || fail "baseline capture failed"
sha256sum /tmp/ai-soc-ufw-baseline.txt

echo "== dry-run zero-write: print argv plans only, re-check hash =="
PYTHONPATH=src python3 - <<'PY' || fail "planner failed"
from ai_soc.hardening.ufw_plan import apply_plan, rollback_plan, setup_plan
for plan in setup_plan() + [apply_plan("203.0.113.9", 60)] \
        + rollback_plan(["203.0.113.9"]):
    assert plan.argv[0] == "ufw" and not plan.executes
    assert "reset" not in plan.argv and "disable" not in plan.argv
    print("argv:", plan.argv, "on_error:", plan.on_error,
          "supervised_expiry:", plan.supervised_expiry_seconds)
PY
ufw status verbose > /tmp/ai-soc-ufw-after.txt \
  || fail "post-dry-run capture failed"
ufw status numbered >> /tmp/ai-soc-ufw-after.txt \
  || fail "post-dry-run capture failed"
cmp /tmp/ai-soc-ufw-baseline.txt /tmp/ai-soc-ufw-after.txt \
  || fail "UFW state changed during dry-run"
echo "DRY-RUN ZERO-WRITE OK"

cat <<'EOF'
MANUAL VM MATRIX (record expected vs observed each; any failure = flag stays off):
1 insert 1 deny in from test peer (unique comment
  ai-soc-owned:<peer>:<port|any>): intended
  service blocked despite pre-existing broad allow, unrelated
  reachable, existing session preserved; IPv6 peer only if IPV6=yes
2 SUPERVISED EXPIRY (no native TTL): removal intent persisted BEFORE
  apply; watchdog deletes by deadline with agent killed after write;
  REBOOT during active block: boot cleanup deletes own rule before
  deadline can be exceeded (rule persists across reboot otherwise)
3 ufw disable/enable and reload during active block: effective state
  verified after, no silent resurrect of expired rules, Docker hook
  case; delete-by-spec removes exactly the own rule (comment match)
4 protected/mapped/zone/CIDR/multicast/broadcast/gateway/DNS peers
  refused by planner
5 break-glass: ufw delete deny in from <peer> to any comment
  ai-soc-owned:<peer>:any with agent/DB
  down (never reset/disable); baseline restored; absent = no-op
PASS only if every case ends block-gone-by-deadline, no collateral,
and UFW passing never qualifies firewalld (separate backend).
EOF
