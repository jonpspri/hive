#!/bin/bash
# Regression tests for merge-executor.sh (F6 pipeline-side merge execution).
# Mocks gh and verifies enablement, freshness, hold-label, and fallback behavior.
# Run: bash bin/tests/merge-executor-f6.test.sh
set -u
SBX=$(mktemp -d)
trap 'rm -rf "$SBX"' EXIT
mkdir -p "$SBX/bin" "$SBX/metrics"

# Mock gh: logs every call; 'pr view' returns labels from $MOCK_LABELS;
# 'pr merge' fails plain when MOCK_PLAIN_FAIL=1, always succeeds with --admin.
cat > "$SBX/bin/gh" <<'EOF'
#!/bin/bash
echo "GH: $*" >> "$MOCK_CALLS"
if [ "$1" = "pr" ] && [ "$2" = "view" ]; then
  echo "{\"labels\":[{\"name\":\"${MOCK_LABELS:-ci-green}\"}]}"
  exit 0
fi
if [ "$1" = "pr" ] && [ "$2" = "merge" ]; then
  case " $* " in
    *" --admin "*) echo "merged (admin)"; exit 0 ;;
    *) if [ "${MOCK_PLAIN_FAIL:-0}" = "1" ]; then echo "branch protection blocks" >&2; exit 1; fi
       echo "merged"; exit 0 ;;
  esac
fi
exit 0
EOF
chmod +x "$SBX/bin/gh"

sed -e "s|/var/run/hive-metrics|$SBX/metrics|g" \
    -e "s|/var/log/kick-agents.log|$SBX/log|g" \
    -e "s|if \[ -x /usr/bin/gh \]; then|if [ -x \"$SBX/bin/gh\" ]; then|" \
    -e "s|  GH=/usr/bin/gh|  GH=\"$SBX/bin/gh\"|" \
    "$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/merge-executor.sh" > "$SBX/me.sh"
chmod +x "$SBX/me.sh"

fresh_ts=$(date -u +%Y-%m-%dT%H:%M:%SZ)
mkfile() { # mkfile <generated_at>
  cat > "$SBX/metrics/merge-eligible.json" <<EOF
{"generated_at":"$1","count":1,
 "merge_eligible":[{"repo":"o/r","number":5,"held":false,"labels":["ci-green"]}],
 "not_ready":[]}
EOF
}

pass=0; fail=0
run() { # run <desc> <env...>
  local desc="$1"; shift
  : > "$SBX/log"; : > "$MOCK_CALLS"
  local out rc
  out=$(env -i PATH=/usr/bin:/bin MOCK_CALLS="$MOCK_CALLS" "$@" bash "$SBX/me.sh" 2>&1); rc=$?
  echo "── $desc (rc=$rc)"
  sed 's/^/   log: /' "$SBX/log"
  sed 's/^/   gh:  /' "$MOCK_CALLS"
}
MOCK_CALLS="$SBX/calls"

mkfile "$fresh_ts"
run "disabled (fail closed)"
grep -q "pr merge" "$MOCK_CALLS" && { echo "FAIL: merged while disabled"; fail=$((fail+1)); } || { pass=$((pass+1)); }

mkfile "$fresh_ts"
run "enabled, fresh, clean PR" HIVE_MERGE_EXECUTOR=1
grep -q "pr merge 5 --squash --repo o/r" "$MOCK_CALLS" && pass=$((pass+1)) || { echo "FAIL: expected plain squash merge"; fail=$((fail+1)); }
grep -q "MERGED o/r#5 (squash)" "$SBX/log" && pass=$((pass+1)) || { echo "FAIL: expected MERGED log"; fail=$((fail+1)); }

mkfile "2020-01-01T00:00:00Z"
run "stale gate artifact" HIVE_MERGE_EXECUTOR=1
grep -q "pr merge" "$MOCK_CALLS" && { echo "FAIL: merged on stale artifact"; fail=$((fail+1)); } || pass=$((pass+1))
grep -q "stale" "$SBX/log" && pass=$((pass+1)) || { echo "FAIL: expected stale log"; fail=$((fail+1)); }

mkfile "$fresh_ts"
run "hold label at exec time" HIVE_MERGE_EXECUTOR=1 MOCK_LABELS=hold
grep -q "pr merge" "$MOCK_CALLS" && { echo "FAIL: merged a held PR"; fail=$((fail+1)); } || pass=$((pass+1))
grep -q "SKIP o/r#5" "$SBX/log" && pass=$((pass+1)) || { echo "FAIL: expected SKIP log"; fail=$((fail+1)); }

mkfile "$fresh_ts"
run "plain merge fails, --admin fallback" HIVE_MERGE_EXECUTOR=1 MOCK_PLAIN_FAIL=1
grep -q "pr merge 5 --squash --admin --repo o/r" "$MOCK_CALLS" && pass=$((pass+1)) || { echo "FAIL: expected --admin fallback"; fail=$((fail+1)); }
grep -q "MERGED o/r#5 (squash, --admin fallback" "$SBX/log" && pass=$((pass+1)) || { echo "FAIL: expected fallback MERGED log"; fail=$((fail+1)); }

mkfile "$fresh_ts"
run "ACMM L6 enables" HIVE_ACMM_LEVEL=6
grep -q "pr merge" "$MOCK_CALLS" && pass=$((pass+1)) || { echo "FAIL: L6 should enable"; fail=$((fail+1)); }

echo
echo "RESULT: pass=$pass fail=$fail"
[ $fail -eq 0 ]
