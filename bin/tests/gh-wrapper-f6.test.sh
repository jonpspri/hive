#!/bin/bash
# Regression tests for gh-wrapper.sh F6 hardening (merge-path disarmament).
# Mocks the real gh binary and exercises the wrapper in a sandbox. Run: bash bin/tests/gh-wrapper-f6.test.sh
set -u
SBX=$(mktemp -d)
trap 'rm -rf "$SBX"; rm -f /tmp/.hive-mode-f6test-*' EXIT

# Mock real gh
mkdir -p "$SBX/bin"
cat > "$SBX/bin/gh" <<'EOF'
#!/bin/bash
echo "MOCK-GH-EXEC: $*"
exit 0
EOF
chmod +x "$SBX/bin/gh"

# Sandbox copy of the wrapper with paths redirected
mkdir -p "$SBX/metrics" "$SBX/restrictions"
sed -e "s|REAL_GH=\"/usr/bin/gh\"|REAL_GH=\"$SBX/bin/gh\"|" \
    -e "s|/var/run/hive-metrics|$SBX/metrics|g" \
    -e "s|/etc/hive/restrictions|$SBX/restrictions|g" \
    "$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/gh-wrapper.sh" > "$SBX/gh-wrapper.sh"
chmod +x "$SBX/gh-wrapper.sh"

# merge-eligible.json with PR 5 eligible (not held), PR 6 held-flagged
cat > "$SBX/metrics/merge-eligible.json" <<'EOF'
{"generated_at":"2026-07-29T00:00:00Z","count":1,
 "merge_eligible":[{"repo":"o/r","number":5,"held":false,"labels":["ci-green"]}],
 "not_ready":[]}
EOF

pass=0; fail=0
t() { # t <desc> <expect: block|allow> <env...> -- <args...>
  local desc="$1" expect="$2"; shift 2
  local envs=() a
  while [ "$1" != "--" ]; do envs+=("$1"); shift; done
  shift
  local out rc
  out=$(env -i PATH=/usr/bin:/bin "${envs[@]}" bash "$SBX/gh-wrapper.sh" "$@" 2>&1)
  rc=$?
  local got=allow
  if [ $rc -ne 0 ] || printf '%s' "$out" | grep -q "BLOCKED"; then got=block; fi
  if [ "$got" = "$expect" ]; then
    pass=$((pass+1)); echo "PASS  [$expect] $desc"
  else
    fail=$((fail+1)); echo "FAIL  [want $expect, got $got rc=$rc] $desc"; echo "      out: $(printf '%s' "$out" | head -2)"
  fi
}

FULL_ENV="HIVE_AGENT=f6test-full"
echo "ISSUES_PRS_MERGE" > /tmp/.hive-mode-f6test-full
echo "ISSUES_AND_PRS" > /tmp/.hive-mode-f6test-hold
HOLD_ENV="HIVE_AGENT=f6test-hold"
NOMODE_ENV="HIVE_AGENT=f6test-nomode"

# ── gh pr merge ──
t "no-mode agent: gh pr merge"                 block "$NOMODE_ENV" -- pr merge 5 --repo o/r
t "holdgated agent: gh pr merge"               block "$HOLD_ENV"  -- pr merge 5 --repo o/r
t "no-mode agent: gh pr merge --admin"         block "$NOMODE_ENV" -- pr merge 5 --admin --squash --repo o/r
t "full agent: gh pr merge --admin"            block "$FULL_ENV"  -- pr merge 5 --admin --squash --repo o/r
t "full agent: merge eligible PR 5"            allow "$FULL_ENV"  -- pr merge 5 --squash --repo o/r
t "full agent: merge non-eligible PR 7"        block "$FULL_ENV"  -- pr merge 7 --squash --repo o/r
t "contributor: gh pr merge"                   block HIVE_CONTRIBUTOR_MODE=true HIVE_AGENT=f6test-full -- pr merge 5 --repo o/r
t "non-agent (pipeline): merge eligible PR 5"  allow -- pr merge 5 --squash --repo o/r

# ── gh api method allowlist ──
t "non-full agent: api GET issue"              allow "$NOMODE_ENV" -- api repos/o/r/issues/5/comments
# ^ listing block? no — issues/5/comments is not a listing pattern; but GET should be allowed.
t "non-full agent: api GET rate_limit"         allow "$NOMODE_ENV" -- api rate_limit
t "non-full agent: api -X POST"                block "$NOMODE_ENV" -- api -X POST repos/o/r/issues/5/comments -f body=x
t "non-full agent: api --method POST"          block "$NOMODE_ENV" -- api --method POST repos/o/r/issues/5/comments
t "non-full agent: api --method=PATCH"         block "$NOMODE_ENV" -- api --method=PATCH repos/o/r/issues/5
t "non-full agent: api -XPOST"                 block "$NOMODE_ENV" -- api -XPOST repos/o/r/issues/5/comments
t "non-full agent: api implicit POST via -f"   block "$NOMODE_ENV" -- api repos/o/r/issues/5/comments -f body=x
t "non-full agent: api --input"                block "$NOMODE_ENV" -- api repos/o/r/labels --input /tmp/x.json
t "non-full agent: api listing GET"            block "$NOMODE_ENV" -- api repos/o/r/issues
t "full agent: api non-merge write"            allow "$FULL_ENV"  -- api -X POST repos/o/r/issues/5/comments -f body=x
t "full agent: api GET"                        allow "$FULL_ENV"  -- api repos/o/r/pulls/5

# ── merge-button bypasses (all callers) ──
t "full agent: api PUT pulls/N/merge"          block "$FULL_ENV"  -- api -X PUT repos/o/r/pulls/5/merge
t "full agent: api -X POST pulls/N/merge"      block "$FULL_ENV"  -- api -X POST repos/o/r/pulls/5/merge
t "non-agent: api PUT pulls/N/merge"           block -- api -X PUT repos/o/r/pulls/5/merge
t "full agent: graphql mutation"               block "$FULL_ENV"  -- api graphql -f query='mutation { mergePullRequest(input:{pullRequestId:"X"}) { clientMutationId } }'
t "full agent: graphql --field=query mutation" block "$FULL_ENV"  -- api graphql --field=query='mutation{addComment(input:{}){clientMutationId}}'
t "full agent: graphql read query"             allow "$FULL_ENV"  -- api graphql -f query='query { viewer { login } }'
t "non-full agent: graphql read query"         block "$NOMODE_ENV" -- api graphql -f query='query { viewer { login } }'
# ^ graphql is POST-only; non-full agents lose it per the method allowlist.

echo
echo "RESULT: pass=$pass fail=$fail"
[ $fail -eq 0 ]
