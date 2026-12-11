#!/usr/bin/env bash
# Gather the raw status of the passlane + passlane-ios roadmap from GitHub.
# Usage: status.sh [days]   — how far back to list merged PRs (default 14)
set -euo pipefail

DAYS="${1:-14}"
OWNER="Northern-Peaks-Development"
REPOS=(passlane passlane-ios)
SINCE="$(date -v-"${DAYS}"d +%F 2>/dev/null || date -d "${DAYS} days ago" +%F)"

for repo in "${REPOS[@]}"; do
  R="$OWNER/$repo"
  echo "################ $R"

  echo "== open PRs (CI, review decision, unresolved review threads)"
  open="$(gh pr list -R "$R" --state open --limit 50 \
    --json number,title,headRefName,isDraft,mergeable,reviewDecision,updatedAt,statusCheckRollup,url)"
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

  echo "== open issues"
  gh issue list -R "$R" --state open --limit 100 --json number,title,labels,milestone,updatedAt \
    --jq 'if length == 0 then "(none)" else (.[] | "#\(.number) \(.title) [labels: \([.labels[].name] | join(",")); milestone: \(.milestone.title // "-"); updated \(.updatedAt[0:10])]") end'

  echo "== all issues, state by number (to resolve the plan's milestone references)"
  gh issue list -R "$R" --state all --limit 300 --json number,title,state,stateReason,closedAt \
    --jq 'sort_by(.number) | .[] | "#\(.number) \(.state)\(if .stateReason and .stateReason != "" and .stateReason != "COMPLETED" then "(" + .stateReason + ")" else "" end) \(.closedAt // "" | .[0:10]) \(.title)"'
  echo
done
