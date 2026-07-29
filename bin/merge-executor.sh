#!/bin/bash
# merge-executor.sh — Performs the actual merge for gate-approved PRs.
#
# Reads /var/run/hive-metrics/merge-eligible.json (produced by merge-gate.sh,
# which enforces CI-green + not-held + AI-authored-or-approved) and merges each
# listed PR. This is the ONLY component that executes merges: agents are never
# instructed to merge, and gh-wrapper.sh blocks the agent-side merge paths
# (F6). Keeping execution here means no credential-holding agent ever runs the
# merge itself.
#
# Enablement (fail-closed — merges nothing unless one of these is true):
#   HIVE_MERGE_EXECUTOR=1            explicit opt-in
#   HIVE_ACMM_LEVEL >= 6             full-autonomy level
#   merge_executor.enabled: true     in hive-project.yaml
#
# Safety properties:
#   - Merges ONLY PRs listed in merge-eligible.json (CI + F9 hold-gate already
#     applied by merge-gate.sh).
#   - Refuses to run on a stale gate artifact (default max age 15 min,
#     override with MERGE_EXECUTOR_MAX_AGE_S).
#   - Re-checks hold labels at execution time (defense in depth against a
#     label added between gate and merge).
#   - Tries a plain squash merge first; falls back to --admin only when the
#     plain merge fails (branch protection on bot-authored PRs). Every attempt
#     is logged.
set -euo pipefail

MERGE_FILE="/var/run/hive-metrics/merge-eligible.json"
LOG="/var/log/kick-agents.log"
MAX_AGE_S="${MERGE_EXECUTOR_MAX_AGE_S:-900}"

log() { echo "[$(date -Is)] MERGE-EXECUTOR $*" >> "$LOG"; }

# Prefer the real gh binary — the gate was already applied by merge-gate.sh,
# and the pipeline must not depend on wrapper PATH ordering.
if [ -x /usr/bin/gh ]; then
  GH=/usr/bin/gh
else
  GH=gh
fi

# ── Enablement check (fail closed) ──
enabled=false
if [ "${HIVE_MERGE_EXECUTOR:-}" = "1" ] || [ "${HIVE_MERGE_EXECUTOR:-}" = "true" ]; then
  enabled=true
elif [ "${HIVE_ACMM_LEVEL:-0}" -ge 6 ] 2>/dev/null; then
  enabled=true
else
  cfg="${HIVE_PROJECT_CONFIG:-/etc/hive/hive-project.yaml}"
  if [ -f "$cfg" ]; then
    cfg_enabled=$(python3 -c "
import yaml, sys
try:
    with open(sys.argv[1]) as f:
        d = yaml.safe_load(f) or {}
    print('true' if (d.get('merge_executor') or {}).get('enabled') else 'false')
except Exception:
    print('false')
" "$cfg" 2>/dev/null || echo false)
    [ "$cfg_enabled" = "true" ] && enabled=true
  fi
fi

if ! $enabled; then
  log "SKIP — merge executor not enabled (set HIVE_MERGE_EXECUTOR=1, ACMM L6, or merge_executor.enabled in hive-project.yaml)"
  exit 0
fi

if [ ! -f "$MERGE_FILE" ]; then
  log "SKIP — $MERGE_FILE not found, run merge-gate.sh first"
  exit 0
fi

# ── Freshness check — never merge on stale gate output ──
age_s=$(python3 -c "
import json, sys
from datetime import datetime, timezone
try:
    with open(sys.argv[1]) as f:
        d = json.load(f)
    ts = d.get('generated_at', '')
    dt = datetime.fromisoformat(ts.replace('Z', '+00:00'))
    print(int((datetime.now(timezone.utc) - dt).total_seconds()))
except Exception:
    print(-1)
" "$MERGE_FILE" 2>/dev/null || echo -1)

if [ "$age_s" = "-1" ] || [ "$age_s" -gt "$MAX_AGE_S" ]; then
  log "SKIP — $MERGE_FILE is stale or unreadable (age=${age_s}s, max=${MAX_AGE_S}s)"
  exit 0
fi

# ── Extract the eligible PR list ──
prs=$(python3 -c "
import json
with open('$MERGE_FILE') as f:
    d = json.load(f)
for p in d.get('merge_eligible', []):
    print(f\"{p['repo']}:{p['number']}\")
" 2>/dev/null)

if [ -z "$prs" ]; then
  log "DONE — no merge-eligible PRs"
  exit 0
fi

# Hold labels — MUST stay in sync with merge-gate.sh (F9 gate). A PR carrying
# any of these is never merged, even if it somehow appears in the eligible list.
HOLD_LABELS_CSV="${HOLD_LABELS:-hold,on-hold,hold/review,do-not-merge,dont-merge,wip}"

merged=0
failed=0
for entry in $prs; do
  repo="${entry%%:*}"
  num="${entry##*:}"

  # Defense in depth: re-check hold labels at execution time.
  held=$( "$GH" pr view "$num" --repo "$repo" --json labels 2>/dev/null | HOLD_LABELS_CSV="$HOLD_LABELS_CSV" python3 -c "
import json, os, sys
hold = {l.strip().lower() for l in os.environ['HOLD_LABELS_CSV'].split(',') if l.strip()}
try:
    labels = {l.get('name', '').lower() for l in json.load(sys.stdin).get('labels', [])}
except Exception:
    labels = set()
print('yes' if labels & hold else 'no')
" 2>/dev/null || echo "error" )
  if [ "$held" != "no" ]; then
    log "SKIP $repo#$num — hold label present at execution time (or label check failed: $held)"
    failed=$((failed + 1))
    continue
  fi

  # Plain squash merge first; fall back to --admin only when branch
  # protection rejects the plain merge (bot-authored PRs, no Tide/Prow).
  if out=$("$GH" pr merge "$num" --squash --repo "$repo" 2>&1); then
    log "MERGED $repo#$num (squash)"
    merged=$((merged + 1))
  elif out_admin=$("$GH" pr merge "$num" --squash --admin --repo "$repo" 2>&1); then
    log "MERGED $repo#$num (squash, --admin fallback; plain merge said: $(echo "$out" | head -1))"
    merged=$((merged + 1))
  else
    log "FAIL $repo#$num — $(echo "$out_admin" | head -1)"
    failed=$((failed + 1))
  fi
done

log "DONE — merged=$merged failed=$failed"
