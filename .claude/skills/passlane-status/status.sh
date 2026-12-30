#!/usr/bin/env bash
# Gather the raw status of the passlane + passlane-ios roadmap from GitHub, and every open
# issue of the three repositories (passlane, passlane-ios, northernpeaks.dev).
# Usage: status.sh [days]   — how far back to list merged PRs (default 14)
set -euo pipefail

DAYS="${1:-14}"
OWNER="Northern-Peaks-Development"
REPOS=(passlane passlane-ios northernpeaks.dev)
# Where the takeoff skill records the issues that have a session; absent on other machines.
TAKEOFF_STATE="${TAKEOFF_STATE:-$HOME/.agents/state/takeoff}"
SINCE="$(date -v-"${DAYS}"d +%F 2>/dev/null || date -d "${DAYS} days ago" +%F)"

for repo in "${REPOS[@]}"; do
  R="$OWNER/$repo"
  echo "################ $R"

  echo "== open PRs (CI, review decision, unresolved review threads)"
  open="$(gh pr list -R "$R" --state open --limit 50 \
    --json number,title,headRefName,isDraft,mergeable,reviewDecision,updatedAt,statusCheckRollup,url,closingIssuesReferences)"
  if [ "$(jq length <<<"$open")" = 0 ]; then
    echo "(none)"
  else
    jq -r '.[] | "#\(.number) \(.title)\n   branch=\(.headRefName) draft=\(.isDraft) mergeable=\(.mergeable) review=\(if .reviewDecision == "" then "none" else .reviewDecision end) updated=\(.updatedAt)\n   checks: \([.statusCheckRollup[]? | "\(.name // .context)=\(.conclusion // .state // .status)"] | if length == 0 then "none" else join(", ") end)\n   \(.url)"' <<<"$open"
    for n in $(jq -r '.[].number' <<<"$open"); do
      gh api graphql -F owner="$OWNER" -F name="$repo" -F number="$n" -f query='
        query($owner:String!,$name:String!,$number:Int!){
          repository(owner:$owner,name:$name){pullRequest(number:$number){
            reviewThreads(first:100){nodes{isResolved}}
            latestReviews(first:10){nodes{author{login} state submittedAt}}}}}' \
        --jq '.data.repository.pullRequest
              | "   #'"$n"' threads: \([.reviewThreads.nodes[] | select(.isResolved | not)] | length) unresolved of \(.reviewThreads.nodes | length); latest reviews: \([.latestReviews.nodes[] | "\(.author.login) \(.state) \(.submittedAt)"] | if length == 0 then "none" else join("; ") end)"'
    done
  fi

  echo "== PRs merged since $SINCE"
  gh pr list -R "$R" --state merged --search "merged:>=$SINCE" --limit 100 \
    --json number,title,mergedAt \
    --jq 'if length == 0 then "(none)" else (sort_by(.mergedAt) | reverse | .[] | "#\(.number) \(.mergedAt[0:10]) \(.title)") end'

  # Every open issue, oldest first, with what shows whether somebody works on it: the open PRs
  # that close it, and the takeoff session recorded for it on this machine.
  issues="$(gh issue list -R "$R" --state open --limit 500 \
    --json number,title,labels,milestone,assignees,createdAt,updatedAt,comments,body)"
  echo "== open issues: $(jq length <<<"$issues")"
  if [ "$(jq length <<<"$issues")" = 0 ]; then
    echo "(none)"
  else
    # issue number -> "PR #a, PR #b" for the open PRs that close it
    closing="$(jq -c '[.[] | .number as $pr | .closingIssuesReferences[]? | {issue: .number, pr: $pr}]
      | group_by(.issue) | map({key: (.[0].issue | tostring), value: (map("PR #\(.pr)") | join(", "))}) | from_entries' <<<"$open")"
    # issue number -> the status the takeoff skill recorded (in-progress, pr-open, blocked, ...)
    takeoff='{}'
    if [ -d "$TAKEOFF_STATE" ]; then
      for f in "$TAKEOFF_STATE"/*.json; do
        [ -e "$f" ] || continue
        takeoff="$(jq -c --arg r "$R" --slurpfile s "$f" \
          'if ($s[0].repo // "") == $r then . + {(($s[0].issue // 0) | tostring): "\($s[0].status // "?")\(if $s[0].pr then " PR #\($s[0].pr)" else "" end)"} else . end' \
          <<<"$takeoff" 2>/dev/null || echo "$takeoff")"
      done
    fi
    jq -r --argjson closing "$closing" --argjson takeoff "$takeoff" '
      sort_by(.number) | .[] | (.number | tostring) as $n
      | "#\(.number) \(.title)\n   labels=\([.labels[].name] | if length == 0 then "-" else join(",") end) milestone=\(.milestone.title // "-") assignees=\([.assignees[].login] | if length == 0 then "-" else join(",") end) created=\(.createdAt[0:10]) updated=\(.updatedAt[0:10]) comments=\(.comments | length)\n   work: open PRs=\($closing[$n] // "none") takeoff=\($takeoff[$n] // "none")\n   says: \((.body // "") | gsub("[\r\n]+"; " ") | .[0:240])\n   last comment: \(if (.comments | length) == 0 then "-" else (.comments[-1] | "\(.createdAt[0:10]) \(.body | gsub("[\r\n]+"; " ") | .[0:240])") end)"' <<<"$issues"
  fi

  echo "== all issues, state by number (to resolve the plan's milestone references)"
  gh issue list -R "$R" --state all --limit 500 --json number,title,state,stateReason,closedAt \
    --jq 'sort_by(.number) | .[] | "#\(.number) \(.state)\(if .stateReason and .stateReason != "" and .stateReason != "COMPLETED" then "(" + .stateReason + ")" else "" end) \(.closedAt // "" | .[0:10]) \(.title)"'
  echo
done
