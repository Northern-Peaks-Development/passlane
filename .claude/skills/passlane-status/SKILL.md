---
name: passlane-status
description: Report where the passlane + passlane-ios roadmap stands — open PRs in both repos (CI, Copilot review, unresolved threads), what merged recently, and every PLAN.md milestone marked done / in progress / not started, ending with what is left for v1. Use when the user asks for the status, progress, "where are we", what is open or left, or to check the PRs in the passlane and passlane-ios repositories against the plan.
allowed-tools: Bash(gh:*), Bash(.claude/skills/passlane-status/status.sh:*), Read
---

# passlane-status

A read-only status report for the work planned in passlane-ios's `PLAN.md` and implemented across
`Northern-Peaks-Development/passlane` (CLI, core, FFI, approval protocol) and `Northern-Peaks-Development/passlane-ios` (the app). Nothing
here edits, comments, merges or closes anything.

## 1. Gather

Run both in the same turn:

1. **The plan** — read `../passlane-ios/PLAN.md` relative to the passlane repo root
   (`/Users/anssi/projects/passlane-ios/PLAN.md`). If that checkout is missing, fetch it instead:
   `gh api repos/Northern-Peaks-Development/passlane-ios/contents/PLAN.md -H "Accept: application/vnd.github.raw"`.
   Section 10 (Milestones) is the list to report against; section 5 (Roadmap) says what each
   release contains.
2. **GitHub** — `.claude/skills/passlane-status/status.sh [days]` from the passlane repo root.
   `days` is how far back merged PRs are listed (default 14; pass more if the user asks about a
   longer period). For each repo it prints open PRs with checks, review decision and
   unresolved-thread counts, the PRs merged in the window, open issues, and the state of every
   issue by number.

Go deeper only where the report needs it: `gh pr view <n> -R Northern-Peaks-Development/<repo>` for an open PR whose
state is unclear, `gh issue view <n> -R Northern-Peaks-Development/<repo> --comments` for an open milestone issue
whose scope may have moved (the latest comment often says so).

## 2. Map milestones to state

The plan names an issue for each milestone (`passlane#NN`, `passlane-ios#N`). Take the state from
the issue list, not from the plan text — PLAN.md's header and milestone list are not kept ticked.

- **Done** — the issue is closed as completed. Cite the PR(s) that delivered it when the merged
  list or the issue shows them.
- **In progress** — the issue is open and has an open PR, or recent merged PRs that reference it.
- **Not started** — the issue is open with no PR activity.
- A milestone that bundles several issues (e.g. milestone 13) is done only when all of them are.
- Read the milestone and issue numbers from the plan each time; do not assume the numbering from
  an earlier run.

Work that maps to no milestone (polish passes, bug fixes, design tasks, follow-up issues) is
summarized in a line or two per repo, not listed PR by PR.

## 3. Report

Lead with one or two sentences: which phases are done, and how many PRs are open. Then:

1. **Open PRs** — per repo. For each: number and title as a link, CI result, mergeable or not,
   the latest Copilot review time, unresolved threads out of total, and whether it is approved.
   Say "none" for a repo without any.
2. **Status against PLAN.md milestones** — a table of milestone → status, grouped by the plan's
   phases. Collapse a fully done phase into one row; give every open milestone its own row.
3. **Recent work** — the short per-repo summary of what merged outside the milestones.
4. **What's left for v1** — a numbered list in the order it has to happen, starting with whatever
   unblocks the open PRs. Then one line for open issues that are outside v1.

Rules for the report:

- Every number comes from this run's output. Nothing is carried over from an earlier report.
- Mark inference as inference — for example work that the plan implies but that no issue tracks.
- Point out drift between the plan and reality: a status header that is out of date, an open
  issue the shipped work has overtaken, a milestone without an issue.
- Dates are absolute (`Nov 30`), never "yesterday".
- Do not offer to fix what the report finds unless the user asks; recommendations belong in
  "What's left".
