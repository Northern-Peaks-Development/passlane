---
name: passlane-status
description: Report where the passlane + passlane-ios roadmap stands — open PRs in the passlane, passlane-ios and northernpeaks.dev repositories (CI, Copilot review, unresolved threads), what merged recently, every PLAN.md milestone marked done / in progress / not started, and every open issue of the three repositories with what it waits for, ending with what is left for the release. Use when the user asks for the status, progress, "where are we", what is open or left, which issues are open, or to check the PRs and issues of these repositories against the plan.
allowed-tools: Bash(gh:*), Bash(.claude/skills/passlane-status/status.sh:*), Read
---

# passlane-status

A read-only status report for the work planned in passlane-ios's `PLAN.md` and implemented across
`Northern-Peaks-Development/passlane` (CLI, core, FFI, approval protocol), `Northern-Peaks-Development/passlane-ios` (the app) and
`Northern-Peaks-Development/northernpeaks.dev` (the website and the docs). It accounts for every open issue of the
three repositories, not only the ones the plan names. Nothing here edits, comments, merges or
closes anything.

## 1. Gather

Run both in the same turn:

1. **The plan** — read `../passlane-ios/PLAN.md` relative to the passlane repo root
   (`/Users/anssi/projects/passlane-ios/PLAN.md`). If that checkout is missing, fetch it instead:
   `gh api repos/Northern-Peaks-Development/passlane-ios/contents/PLAN.md -H "Accept: application/vnd.github.raw"`.
   Section 10 (Milestones) is the list to report against; section 5 (Roadmap) says what each
   release contains.
2. **GitHub** — `.claude/skills/passlane-status/status.sh [days]` from the passlane repo root.
   `days` is how far back merged PRs are listed (default 14; pass more if the user asks about a
   longer period). For each of the three repos it prints open PRs with checks, review decision
   and unresolved-thread counts, the PRs merged in the window, **every open issue** (with its
   labels, dates, the open PRs that close it, the takeoff session recorded for it on this
   machine, the start of its text and its last comment), and the state of every issue by number.

Go deeper only where the report needs it: `gh pr view <n> -R Northern-Peaks-Development/<repo>` for an open PR whose
state is unclear, `gh issue view <n> -R Northern-Peaks-Development/<repo> --comments` for an open milestone issue
whose scope may have moved (the latest comment often says so), and for an open issue whose
printed lines do not say what it waits for.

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

Merged work that maps to no milestone (polish passes, bug fixes, design tasks) is summarized in
a line or two per repo, not listed PR by PR. Open issues are never summarized away: section 3.

## 3. Sort every open issue

Each open issue of the three repositories goes into exactly one group. The count per repo in the
report must equal the script's `== open issues: N` line; an issue that fits nowhere is listed
under "Not started" rather than left out.

- **In work** — an open PR closes it, or a takeoff session is recorded for it (`work:` line).
  Name the PR and its state.
- **Waits for the owner** — its text or last comment asks for a decision, a deploy, a release,
  a device check or another step only the owner can take. Say which, in a few words.
- **Held** — it waits for something else: another issue or PR, an upstream release, a later
  phase. Name what, and say when that has already happened (then it can start).
- **Not started** — nothing above applies and it could be started today.
- **Idea / later** — recorded for after the release, or an idea without a decision to build it.

An issue that tracks other issues (a release checklist, an owner's question list) is listed once,
in the group of its own state, with its open points counted when its text has checkboxes.

## 4. Report

Lead with one or two sentences: which phases are done, and how many PRs are open. Then:

1. **Open PRs** — per repo. For each: number and title as a link, CI result, mergeable or not,
   the latest Copilot review time, unresolved threads out of total, and whether it is approved.
   Say "none" for a repo without any.
2. **Status against PLAN.md milestones** — a table of milestone → status, grouped by the plan's
   phases. Collapse a fully done phase into one row; give every open milestone its own row.
3. **Recent work** — the short per-repo summary of what merged outside the milestones.
4. **Open issues** — per repo, a heading with the count, then the groups of section 3 in that
   order, one line per issue: number as a link, a short title, and what it waits for. Empty
   groups are left out. Issues of the private repositories keep their wording in the report
   only: nothing from them is copied into the public passlane repo.
5. **What's left for the release** — a numbered list in the order it has to happen, starting with
   whatever unblocks the open PRs, and naming the owner's steps as the owner's. Every issue it
   names is one of the open issues above.

Rules for the report:

- Every number comes from this run's output. Nothing is carried over from an earlier report.
- Mark inference as inference — for example work that the plan implies but that no issue tracks.
- Point out drift between the plan and reality: a status header that is out of date, an open
  issue the shipped work has overtaken (its PR merged, or a later issue replaced it), a
  milestone without an issue, a takeoff session recorded for an issue with no sign of work.
- Dates are absolute (`Nov 30`), never "yesterday".
- Do not offer to fix what the report finds unless the user asks; recommendations belong in
  "What's left".
