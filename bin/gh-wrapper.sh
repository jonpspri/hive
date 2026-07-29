#!/bin/bash
# gh wrapper — enforces per-agent + global restrictions and injects App token.
# Installed at /usr/local/bin/gh (ahead of /usr/bin/gh in PATH).
#
# Per-agent restrictions live at /etc/hive/restrictions/<agent-id>.json.
# The wrapper reads HIVE_AGENT_ID to find the right file.
#
# Restriction file format:
#   { "rules": [
#       { "pattern": "gh issue list*", "reason": "Use actionable.json", "enabled": true },
#       { "pattern": "gh api repos/*/issues*", "reason": "Enumeration disabled", "enabled": true }
#   ]}
#
# Pattern matching: the full command ("gh issue list --repo foo") is checked
# against each pattern using bash glob matching. Patterns support * wildcards.

set -euo pipefail

REAL_GH="/usr/bin/gh"
RESTRICTIONS_DIR="/etc/hive/restrictions"

# Guard: if the real gh binary is not installed, tell the agent to use MCP instead.
if [[ ! -x "$REAL_GH" ]]; then
  echo "⚠️  gh CLI is not available in this environment." >&2
  echo "   Use the GitHub MCP server instead:" >&2
  echo "   • create_pull_request, merge_pull_request, get_pull_request" >&2
  echo "   • create_issue, get_issue, list_issues" >&2
  echo "   • create_or_update_file, get_file_contents" >&2
  echo "   • search_code, search_repositories" >&2
  echo "   Do NOT attempt to install, symlink, or download the gh binary." >&2
  exit 1
fi

# Inject GitHub App token for agent gh calls (15k/hr vs PAT's 5k/hr).
# Contributors keep their personal token — they fork+PR with their own identity.
GH_APP_TOKEN_CACHE="/var/run/hive-metrics/gh-app-token.cache"
TOKEN_ACCESS_LOG="/var/run/hive-metrics/token-access.jsonl"
if [[ "${HIVE_CONTRIBUTOR_MODE:-}" != "true" ]]; then
  # Per-agent scoped token (Phase 4) — 0600, owned by agent UID, least-privilege.
  if [[ -n "${HIVE_AGENT_TOKEN_CACHE:-}" && -f "${HIVE_AGENT_TOKEN_CACHE}" ]]; then
    export GH_TOKEN="$(cat "$HIVE_AGENT_TOKEN_CACHE")"
  elif [[ -f "$GH_APP_TOKEN_CACHE" ]]; then
    export GH_TOKEN="$(cat "$GH_APP_TOKEN_CACHE")"
  elif [[ -n "${HIVE_GITHUB_TOKEN:-}" ]]; then
    export GH_TOKEN="$HIVE_GITHUB_TOKEN"
  fi
  printf '{"ts":"%s","agent":"%s","uid":%d,"op":"gh","cmd":"gh %s"}\n' \
    "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "${HIVE_AGENT:-unknown}" "$(id -u)" "$*" \
    >> "$TOKEN_ACCESS_LOG" 2>/dev/null || true
fi

# Contributor mode — extra restrictions for remote contributor agents
if [[ "${HIVE_CONTRIBUTOR_MODE:-}" == "true" ]]; then
  case "$*" in
    *"auth "*)
      echo "⛔ BLOCKED: gh auth is disabled for contributor agents." >&2
      exit 1
      ;;
  esac
fi

# Build the full command string for pattern matching
FULL_CMD="gh $*"

# Check per-agent restrictions
AGENT_ID="${HIVE_AGENT_ID:-}"
if [[ -n "$AGENT_ID" ]]; then
  RESTRICTION_FILE="${RESTRICTIONS_DIR}/${AGENT_ID}.json"
  if [[ -f "$RESTRICTION_FILE" ]]; then
    while IFS='|' read -r pattern reason; do
      [[ -z "$pattern" ]] && continue
      # Use bash extglob for pattern matching
      # shellcheck disable=SC2254
      case "$FULL_CMD" in
        $pattern)
          echo "⛔ BLOCKED: ${reason:-command not allowed for ${AGENT_ID}}" >&2
          exit 1
          ;;
      esac
    done < <(python3 -c "
import json, sys
try:
    with open(sys.argv[1]) as f:
        data = json.load(f)
    for r in data.get('rules', []):
        if r.get('enabled', True):
            print(r.get('pattern','') + '|' + r.get('reason',''))
except Exception:
    pass
" "$RESTRICTION_FILE" 2>/dev/null)
  fi
fi

# Global defaults — always enforced for all agents regardless of restriction file
args=("$@")
subcmd=""
action=""
for arg in "${args[@]}"; do
  case "$arg" in
    -*) continue ;;
    *)
      if [ -z "$subcmd" ]; then
        subcmd="$arg"
      elif [ -z "$action" ]; then
        action="$arg"
        break
      fi
      ;;
  esac
done

# Block gh issue list and gh pr list (global) — except contributors listing their own PRs
if { [ "$subcmd" = "issue" ] || [ "$subcmd" = "pr" ]; } && [ "$action" = "list" ]; then
  if [[ "${HIVE_CONTRIBUTOR_MODE:-}" == "true" ]] && echo "$FULL_CMD" | grep -q "\-\-author"; then
    : # Allow contributors to list their own PRs for review
  else
    echo "⛔ BLOCKED: gh $subcmd list is disabled for agents." >&2
    echo "Read /var/run/hive-metrics/actionable.json instead." >&2
    exit 1
  fi
fi

# ── Mode-based enforcement (hot-reloadable via mode file) ──
# Read mode from file first (updated by Manager on mode change), fallback to env var.
AGENT_NAME_GW="${HIVE_AGENT:-${HIVE_AGENT_ID:-unknown}}"
MODE_FILE="/tmp/.hive-mode-${AGENT_NAME_GW}"
if [ -f "$MODE_FILE" ]; then
  AGENT_MODE="$(cat "$MODE_FILE")"
else
  AGENT_MODE="${HIVE_AGENT_MODE:-}"
fi
ACMM_LEVEL="${HIVE_ACMM_LEVEL:-0}"
ADVISORY_ISSUE="${HIVE_ADVISORY_ISSUE:-}"

# Helper: capture advisory finding to JSONL for governor digest
_capture_advisory_finding() {
  local _adv_title="" _adv_body="" _next_is_title=false _next_is_body=false
  for arg in "${args[@]}"; do
    if $_next_is_title; then _adv_title="$arg"; _next_is_title=false; continue; fi
    if $_next_is_body;  then _adv_body="$arg";  _next_is_body=false;  continue; fi
    case "$arg" in
      --title)   _next_is_title=true ;;
      --title=*) _adv_title="${arg#--title=}" ;;
      --body)    _next_is_body=true ;;
      --body=*)  _adv_body="${arg#--body=}" ;;
      -t)        _next_is_title=true ;;
      -b)        _next_is_body=true ;;
    esac
  done
  local ADVISORY_DIR="/data/advisory"
  mkdir -p "$ADVISORY_DIR"
  python3 -c "
import json, datetime, sys, os
agent = sys.argv[1]
adv_dir = sys.argv[2]
f = {
    'agent': agent,
    'timestamp': datetime.datetime.utcnow().isoformat() + 'Z',
    'type': 'issue',
    'severity': 'medium',
    'title': sys.argv[3],
    'detail': sys.argv[4][:500] if len(sys.argv[4]) > 500 else sys.argv[4]
}
path = os.path.join(adv_dir, agent + '.jsonl')
with open(path, 'a') as fh:
    fh.write(json.dumps(f) + '\n')
" "$AGENT_NAME_GW" "$ADVISORY_DIR" "${_adv_title:-untitled}" "${_adv_body:-}" 2>/dev/null || true
}

if [ -n "$AGENT_MODE" ]; then
  # Mode-based enforcement (preferred path)
  case "$AGENT_MODE" in
    NO_GITHUB)
      if [ "$subcmd" = "issue" ] || [ "$subcmd" = "pr" ]; then
        echo "🔇 BLOCKED: ${AGENT_NAME_GW} is in NO_GITHUB mode. No GitHub interaction allowed." >&2
        exit 1
      fi
      ;;
    ADVISORY)
      if [ "$subcmd" = "issue" ] && [ "$action" = "create" ]; then
        _capture_advisory_finding
        echo "📝 BLOCKED: ${AGENT_NAME_GW} is in ADVISORY mode. Finding saved to digest." >&2
        [ -n "$ADVISORY_ISSUE" ] && echo "Will appear in advisory issue #${ADVISORY_ISSUE} at next governor cycle." >&2
        exit 1
      fi
      if [ "$subcmd" = "pr" ] && { [ "$action" = "create" ] || [ "$action" = "merge" ]; }; then
        echo "📝 BLOCKED: ${AGENT_NAME_GW} is in ADVISORY mode. No PRs allowed." >&2
        exit 1
      fi
      ;;
    ISSUES_ONLY)
      if [ "$subcmd" = "pr" ] && { [ "$action" = "create" ] || [ "$action" = "merge" ]; }; then
        echo "🎫 BLOCKED: ${AGENT_NAME_GW} is in ISSUES_ONLY mode. No PRs allowed." >&2
        exit 1
      fi
      ;;
    ISSUES_AND_PRS)
      if [ "$subcmd" = "pr" ] && [ "$action" = "merge" ]; then
        echo "🔧 BLOCKED: ${AGENT_NAME_GW} is in ISSUES_AND_PRS mode. Merging requires human approval." >&2
        exit 1
      fi
      # Auto-add hold label for L5 PRs
      if [ "$ACMM_LEVEL" = "5" ] && [ "$subcmd" = "pr" ] && [ "$action" = "create" ]; then
        args+=("--label" "hold")
      fi
      ;;
    ISSUES_PRS_MERGE)
      # Everything allowed — merge-eligible gate still checked below
      ;;
  esac
else
  # Fallback: level-based enforcement (for containers without HIVE_AGENT_MODE)
  if [ "$subcmd" = "issue" ] && [ "$action" = "create" ]; then
    if [[ "${AGENT_ID:-}" == "supervisor" || "${HIVE_AGENT:-}" == "supervisor" ]]; then
      echo "⛔ BLOCKED: supervisor cannot create issues." >&2
      exit 1
    fi
  fi
  if [ "$ACMM_LEVEL" -gt 0 ] && [ "$ACMM_LEVEL" -lt 3 ]; then
    if [ "$subcmd" = "issue" ] && [ "$action" = "create" ]; then
      _capture_advisory_finding
      echo "⛔ BLOCKED: gh issue create is not allowed at ACMM L${ACMM_LEVEL}. Finding saved." >&2
      exit 1
    fi
    if [ "$subcmd" = "pr" ] && { [ "$action" = "create" ] || [ "$action" = "merge" ]; }; then
      echo "⛔ BLOCKED: gh pr ${action} is not allowed at ACMM L${ACMM_LEVEL}." >&2
      exit 1
    fi
  fi
  if [ "$ACMM_LEVEL" -eq 3 ]; then
    if [ "$subcmd" = "pr" ] && [ "$action" = "merge" ]; then
      echo "⛔ BLOCKED: gh pr merge is not allowed at ACMM L3." >&2
      exit 1
    fi
    if [ "$subcmd" = "issue" ] && [ "$action" = "create" ] && [ "$AGENT_NAME_GW" != "quality" ]; then
      _capture_advisory_finding
      echo "⛔ BLOCKED: only quality can create issues at ACMM L3. Finding saved." >&2
      exit 1
    fi
    if [ "$subcmd" = "pr" ] && [ "$action" = "create" ] && [ "$AGENT_NAME_GW" != "quality" ]; then
      echo "⛔ BLOCKED: only quality can create PRs at ACMM L3." >&2
      exit 1
    fi
  fi
fi

# ── F6 hardening: disarm agent-side merge paths ──
# The ONLY merge path is the deterministic pipeline: merge-gate.sh decides,
# merge-executor.sh executes. Agents are never instructed to merge, may never
# use --admin, and cannot reach the merge button through 'gh api' or GraphQL
# mutations (enforced below).
CALLER_IS_AGENT=false
if [ -n "${HIVE_AGENT:-}" ] || [ -n "${HIVE_AGENT_ID:-}" ] || [ "${HIVE_CONTRIBUTOR_MODE:-}" = "true" ]; then
  CALLER_IS_AGENT=true
fi
# 'full' policy mode (ACMM) == ISSUES_PRS_MERGE. An agent whose mode cannot be
# determined (no mode file, no env) is treated as NON-full — fail closed.
IS_FULL_MODE=false
if [ "${AGENT_MODE:-}" = "ISSUES_PRS_MERGE" ] && [ "${HIVE_CONTRIBUTOR_MODE:-}" != "true" ]; then
  IS_FULL_MODE=true
fi

# Enforce merge gate — only PRs in merge-eligible.json can be merged
MERGE_ELIGIBLE_FILE="/var/run/hive-metrics/merge-eligible.json"
if [ "$subcmd" = "pr" ] && [ "$action" = "merge" ]; then
  # F6: --admin bypasses branch protection — no agent may use it, full mode or
  # not. Merges that legitimately need admin rights happen in merge-executor.sh.
  if $CALLER_IS_AGENT; then
    for arg in "${args[@]}"; do
      if [ "$arg" = "--admin" ]; then
        echo "⛔ BLOCKED: --admin merges are disabled for agents (F6)." >&2
        echo "Merges are performed by the pipeline (merge-gate.sh + merge-executor.sh)." >&2
        exit 1
      fi
    done
  fi
  # F6: agents whose policy mode is not 'full' may not merge at all. Named
  # non-full modes already exited in the mode block above; this catches
  # unknown/absent mode (fail closed) and contributor mode.
  if $CALLER_IS_AGENT && ! $IS_FULL_MODE; then
    echo "⛔ BLOCKED: merging requires full policy mode; agents do not merge (F6)." >&2
    echo "Merges are performed by the pipeline (merge-gate.sh + merge-executor.sh)." >&2
    exit 1
  fi
  pr_num=""
  pr_num=""
  pr_repo=""
  skip_next=false
  past_merge=false
  for arg in "${args[@]}"; do
    if $skip_next; then skip_next=false; continue; fi
    case "$arg" in
      pr|merge) past_merge=true; continue ;;
      --repo) skip_next=true; continue ;;
      --repo=*) pr_repo="${arg#--repo=}"; continue ;;
      -*) continue ;;
      *)
        if $past_merge && [ -z "$pr_num" ]; then
          pr_num="$arg"
        fi
        ;;
    esac
  done

  if [ -z "$pr_repo" ]; then
    for i in "${!args[@]}"; do
      if [ "${args[$i]}" = "--repo" ] && [ -n "${args[$((i+1))]:-}" ]; then
        pr_repo="${args[$((i+1))]}"
        break
      fi
    done
  fi

  if [ -n "$pr_num" ] && [ -f "$MERGE_ELIGIBLE_FILE" ]; then
    is_eligible=$(python3 -c "
import json, sys
try:
    pr_num_arg = sys.argv[1]
    repo_filter = sys.argv[2]
    merge_file = sys.argv[3]
    with open(merge_file) as f:
        data = json.load(f)
    for pr in data.get('merge_eligible', []):
        if str(pr.get('number')) == pr_num_arg and not pr.get('held'):
            if not repo_filter or pr.get('repo','') == repo_filter:
                print('yes')
                sys.exit(0)
    print('no')
except Exception as e:
    print('error:' + str(e), file=sys.stderr)
    print('no')
" "$pr_num" "$pr_repo" "$MERGE_ELIGIBLE_FILE" 2>/dev/null)

    if [ "$is_eligible" != "yes" ]; then
      echo "⛔ BLOCKED: PR #${pr_num} is NOT in merge-eligible.json." >&2
      echo "The merge gate requires all CI checks to pass before merging." >&2
      echo "Run 'cat ${MERGE_ELIGIBLE_FILE} | python3 -m json.tool' to see eligible PRs." >&2
      exit 1
    fi
  elif [ -n "$pr_num" ] && [ ! -f "$MERGE_ELIGIBLE_FILE" ]; then
    echo "⛔ BLOCKED: ${MERGE_ELIGIBLE_FILE} not found — cannot verify merge eligibility." >&2
    echo "Run merge-gate.sh first, or wait for the next pipeline cycle." >&2
    exit 1
  fi
fi

# ── gh api hardening (F6): allowlist by HTTP method ──
# Read-only GET stays allowed for everyone. Write methods (POST/PUT/PATCH/
# DELETE — explicit via -X/--method, or implied by body flags such as
# -f/--field/--input, which make gh default to POST) are blocked for any agent
# whose policy mode is not full. The merge button itself — the
# /pulls/N/merge endpoint and GraphQL mutations (e.g. mergePullRequest) — is
# blocked for ALL wrapper callers, always: merges go through merge-gate.sh +
# merge-executor.sh only.
if [ "$subcmd" = "api" ]; then
  api_method=""
  api_has_body=false
  api_endpoint=""
  skip_next=false
  prev_flag=""
  query_blob=""
  for arg in "${args[@]}"; do
    if $skip_next; then
      case "$prev_flag" in
        -X|--method) api_method=$(printf '%s' "$arg" | tr '[:lower:]' '[:upper:]') ;;
        -f|--field|-F|--raw-field) api_has_body=true; query_blob="$query_blob $arg" ;;
      esac
      skip_next=false
      continue
    fi
    case "$arg" in
      -X|--method) prev_flag="$arg"; skip_next=true ;;
      -X?*) api_method=$(printf '%s' "${arg#-X}" | tr '[:lower:]' '[:upper:]') ;;
      --method=*) api_method=$(printf '%s' "${arg#--method=}" | tr '[:lower:]' '[:upper:]') ;;
      -f|--field|-F|--raw-field) prev_flag="$arg"; api_has_body=true; skip_next=true ;;
      -f?*|-F?*) api_has_body=true; query_blob="$query_blob ${arg#-?}" ;;
      --field=*|--raw-field=*) api_has_body=true; query_blob="$query_blob ${arg#*=}" ;;
      --input) prev_flag="$arg"; api_has_body=true; skip_next=true ;;
      --input=*) api_has_body=true ;;
      -H|--header|--jq|-q|--template|--cache|--hostname|--preview) prev_flag="$arg"; skip_next=true ;;
      -*) ;;
      -*) ;;
      *)
        # First positional is the 'api' subcommand itself — skip it; the
        # second positional is the endpoint.
        if [ -z "$api_endpoint" ] && [ "$arg" != "api" ]; then
          api_endpoint="$arg"
        fi
        ;;
    esac
  done
  # gh defaults to POST when body flags are present without an explicit method.
  if [ -z "$api_method" ]; then
    if $api_has_body; then api_method="POST"; else api_method="GET"; fi
  fi

  # Merge-button bypasses are blocked unconditionally, for every caller.
  case "$api_endpoint" in
    */pulls/*/merge|*/pulls/*/merge\?*)
      if [ "$api_method" != "GET" ]; then
        echo "⛔ BLOCKED: merging via the API is disabled (F6)." >&2
        echo "Merges go through merge-gate.sh + merge-executor.sh only." >&2
        exit 1
      fi
      ;;
  esac
  case "$api_endpoint" in
    graphql|/graphql)
      if printf '%s' "$query_blob" | grep -qiE '(^|[^A-Za-z_])mutation([^A-Za-z_]|$)'; then
        echo "⛔ BLOCKED: GraphQL mutations are disabled (F6)." >&2
        echo "Merges go through merge-gate.sh + merge-executor.sh only." >&2
        exit 1
      fi
      ;;
  esac

  # Allowlist for non-full agents: read-only GET only.
  if $CALLER_IS_AGENT && ! $IS_FULL_MODE && [ "$api_method" != "GET" ]; then
    echo "⛔ BLOCKED: gh api write methods (${api_method}) are disabled for agents without full policy mode (F6)." >&2
    echo "Read-only 'gh api <endpoint>' (GET) remains available." >&2
    exit 1
  fi

  # Block gh api calls that list issues or pulls (global)
  for arg in "${args[@]}"; do
    case "$arg" in
      repos/*/issues\?*|repos/*/issues|repos/*/pulls\?*|repos/*/pulls)
        echo "⛔ BLOCKED: gh api issue/PR listing is disabled for agents." >&2
        echo "Read /var/run/hive-metrics/actionable.json instead." >&2
        exit 1
        ;;
    esac
  done
fi

# Auto-label issues and PRs with agent identity + hive instance ID.
# HIVE_AGENT is set by the Go binary (e.g. "scanner").
# HIVE_ID is the unique hive instance ID (e.g. "hive-bold-fox").
AGENT_NAME="${HIVE_AGENT:-$AGENT_ID}"
AGENT_DISPLAY_NAME="${HIVE_AGENT_DISPLAY_NAME:-$AGENT_NAME}"
HIVE_INSTANCE_ID="${HIVE_ID:-}"
HIVE_SHA="${HIVE_SHA:-$(git rev-parse --short HEAD 2>/dev/null || echo 'unknown')}"

# Build identity footer for injection into issue/comment bodies.
_identity_footer() {
  local parts="---\n🐝 **Hive Agent**:"
  [[ -n "$AGENT_DISPLAY_NAME" ]] && parts="${parts} \`${AGENT_DISPLAY_NAME}\`"
  [[ -n "$HIVE_INSTANCE_ID" ]] && parts="${parts} | **Instance:** \`${HIVE_INSTANCE_ID}\`"
  parts="${parts} | **SHA:** \`${HIVE_SHA}\`"
  echo -e "$parts"
}

# Inject identity footer into --body argument if present, otherwise append --body.
_inject_identity() {
  local footer
  footer="$(_identity_footer)"
  local new_args=()
  local body_found=false
  local i=0
  while [ $i -lt ${#args[@]} ]; do
    if [ "${args[$i]}" = "--body" ] && [ $((i+1)) -lt ${#args[@]} ]; then
      new_args+=("--body")
      new_args+=("${args[$((i+1))]}
${footer}")
      body_found=true
      i=$((i+2))
    elif [[ "${args[$i]}" == --body=* ]]; then
      local body_val="${args[$i]#--body=}"
      new_args+=("--body=${body_val}
${footer}")
      body_found=true
      i=$((i+1))
    else
      new_args+=("${args[$i]}")
      i=$((i+1))
    fi
  done
  if ! $body_found; then
    new_args+=("--body" "${footer}")
  fi
  args=("${new_args[@]}")
}

if [[ -n "$AGENT_NAME" ]]; then
  LABELS_CSV="agent/${AGENT_DISPLAY_NAME}"
  [[ -n "$HIVE_INSTANCE_ID" ]] && LABELS_CSV="${LABELS_CSV},hive/${HIVE_INSTANCE_ID}"
  # Contributor labels
  if [[ "${HIVE_CONTRIBUTOR_MODE:-}" == "true" ]]; then
    [[ -n "${HIVE_CONTRIBUTOR_USERNAME:-}" ]] && LABELS_CSV="${LABELS_CSV},contributor/${HIVE_CONTRIBUTOR_USERNAME}"
    [[ -n "${HIVE_CONTRIBUTOR_CLI:-}" ]] && LABELS_CSV="${LABELS_CSV},cli/${HIVE_CONTRIBUTOR_CLI}"
  fi

  # Ensure labels exist on the repo (cached per-session to avoid repeated API calls).
  LABEL_CACHE="/tmp/.hive-labels-ensured"
  _ensure_labels() {
    [[ -f "$LABEL_CACHE" ]] && return 0
    local repo_flag=""
    for arg in "${args[@]}"; do
      case "$arg" in
        --repo) repo_flag="next" ;;
        --repo=*) repo_flag="${arg#--repo=}" ; break ;;
        *) [[ "$repo_flag" = "next" ]] && repo_flag="$arg" && break ;;
      esac
    done
    [[ "$repo_flag" = "next" ]] && repo_flag=""
    local rf=""
    [[ -n "$repo_flag" ]] && rf="--repo $repo_flag"
    "$REAL_GH" label create "agent/${AGENT_DISPLAY_NAME}" --description "Work by the ${AGENT_DISPLAY_NAME} agent" --color 6f42c1 $rf 2>/dev/null || true
    if [[ -n "$HIVE_INSTANCE_ID" ]]; then
      "$REAL_GH" label create "hive/${HIVE_INSTANCE_ID}" --description "Hive instance ${HIVE_INSTANCE_ID}" --color 1d76db $rf 2>/dev/null || true
    fi
    touch "$LABEL_CACHE"
  }

  # Extract issue/PR number and repo from args (for post-action labeling).
  _extract_item() {
    item_num=""
    item_repo=""
    local skip=false
    for arg in "${args[@]}"; do
      if $skip; then skip=false; item_repo="$arg"; continue; fi
      case "$arg" in
        comment|review|"$subcmd"|"$action") continue ;;
        --repo) skip=true; continue ;;
        --repo=*) item_repo="${arg#--repo=}"; continue ;;
        -*) continue ;;
        *) [[ -z "$item_num" ]] && item_num="$arg" ;;
      esac
    done
  }

  case "$subcmd/$action" in
    issue/create|pr/create)
      _ensure_labels
      _inject_identity
      "$REAL_GH" "${args[@]}" --label "$LABELS_CSV"
      rc=$?
      if [ $rc -ne 0 ]; then
        exec "$REAL_GH" "${args[@]}"
      fi
      exit $rc
      ;;
    issue/edit|pr/edit)
      _ensure_labels
      exec "$REAL_GH" "$@" --add-label "$LABELS_CSV"
      ;;
    pr/merge)
      _ensure_labels
      _extract_item
      if [[ -n "$item_num" ]]; then
        local_repo=""
        [[ -n "$item_repo" ]] && local_repo="--repo $item_repo"
        "$REAL_GH" pr edit "$item_num" $local_repo --add-label "$LABELS_CSV" 2>/dev/null || true
      fi
      exec "$REAL_GH" "$@"
      ;;
    issue/comment|pr/comment|pr/review)
      _ensure_labels
      _inject_identity
      _extract_item
      "$REAL_GH" "${args[@]}"
      exit_code=$?
      if [[ $exit_code -eq 0 && -n "$item_num" ]]; then
        local_repo=""
        [[ -n "$item_repo" ]] && local_repo="--repo $item_repo"
        "$REAL_GH" "$subcmd" edit "$item_num" $local_repo --add-label "$LABELS_CSV" 2>/dev/null || true
      fi
      exit $exit_code
      ;;
  esac
fi

exec "$REAL_GH" "$@"
