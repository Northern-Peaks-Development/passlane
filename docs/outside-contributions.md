# Outside contributions and signed agreements

The record behind the [contributor agreement](contributor-agreement.md): which merged changes came
from outside the organization, whether any of them is in the code the iOS app links, and who has
signed the agreement. This repository is published under the GPL; the iOS app, which contains its
core, is proprietary and not under the GPL. [CONTRIBUTING.md](../CONTRIBUTING.md) says why this
matters.

The three crates the app links are `crates/passlane-core`, `crates/passlane-approval` and
`crates/passlane-ffi`. They depend on each other and on no other crate of this workspace, and they
include no file from outside their own directories.

## Merged outside contributions

As of 2026-12-29 (master at `134a589`):

| Commit | Pull request | Author | Merged | Files | Touches the three crates |
| --- | --- | --- | --- | --- | --- |
| `ee77e49` | [#137](https://github.com/Northern-Peaks-Development/passlane/pull/137) Fix Ctrl+C after timed clipboard copies | Ashwath-001 | 2026-12-11 | `src/actions/{add,generate,mod,show}.rs`, `Cargo.toml` (the CLI package's dependencies), `Cargo.lock`, `CHANGELOG.md` | No: CLI only |
| `afeac93` | [#140](https://github.com/Northern-Peaks-Development/passlane/pull/140) Lock session secrets in memory, best-effort | mortezashojaei | 2026-12-13 | `crates/passlane-agent/{Cargo.toml,src/lib.rs,src/locked.rs,src/server.rs,src/session.rs}`, `docs/features/session-agent.md`, `Cargo.lock`, `CHANGELOG.md` | No: `passlane-agent`, which the app does not link |

Both are licensed under GPL-3.0-or-later like the rest of the repository, and neither needs an
agreement. `passlane-agent` depends on `passlane-approval`, not the other way round, so nothing of
`afeac93` is compiled into the three crates.

Every commit that touches the three crates was authored by the project's maintainer. Some carry
`Co-Authored-By` lines of the AI tools the maintainer worked with; no commit there has an outside
author or co-author.

Those commits are authored by a person. The project's owner is preparing a written assignment of the
code to Northern Peaks Development Oy, the company that distributes the iOS app.

### How to check this again

```bash
# Authors of every commit that touches the three crates
git log --format='%an <%ae>' -- crates/passlane-core crates/passlane-approval crates/passlane-ffi | sort | uniq -c

# Co-authors named in those commits
git log --format='%(trailers:key=Co-authored-by,valueonly)' -- crates/passlane-core crates/passlane-approval crates/passlane-ffi | sort | uniq -c

# Merged pull requests that came from a fork
gh pr list --state merged --limit 1000 --json number,author,isCrossRepository,title \
  --jq '.[] | select(.isCrossRepository) | "\(.number) \(.author.login) \(.title)"'

# Workspace crates the three crates depend on (expect only the three themselves)
grep -n 'path = ' crates/passlane-core/Cargo.toml crates/passlane-approval/Cargo.toml crates/passlane-ffi/Cargo.toml
```

## Signed agreements

The agreement can be signed since version 1.0 (2026-12-30). Nobody has signed yet.

| GitHub account | Full name | Agreement version | Signing comment | Date |
| --- | --- | --- | --- | --- |
| | | | | |

A maintainer adds a row when a contributor signs (the link goes to the comment itself). A pull
request is labelled `agreement-signed` only when every person from outside the organization among
the authors and co-authors of its commits has a row here; the `Contributor agreement` check lists
them. The same holds for a member's pull request that brings outside code into the three crates (a
cherry-pick from a fork, a contributor's branch reopened): the check fails until a member adds the
label. Who counts as a member is listed in `.github/scripts/organization-identities.txt`; keep it up
to date.

### Did the check run?

`Contributor agreement` must be among the checks of the pull request. When it is not there, nothing
was checked, and the maintainer compares the authors with the table by hand. The workflow's runs:

```bash
gh run list --workflow contributor-agreement.yml --limit 10
```

`success` and `failure` are answers of the check. `startup_failure` means that the run never started;
the run's page on GitHub, not `gh run view`, says why.

The workflow needs one repository setting. GitHub blocks the `pull_request_target` event in public
repositories [by default](https://docs.github.com/en/actions/reference/security/securely-using-pull_request_target#default-policy-for-pull_request_target),
and an Actions policy has to allow it. An administrator adds it under Settings → Actions → Policies:

- enforcement status: Active;
- target workflows: only `.github/workflows/contributor-agreement.yml`;
- Restrict events: allow only `pull_request_target`;
- Restrict actors and Require lockfile: off.

`gh api repos/Northern-Peaks-Development/passlane/actions/policies` lists the policies that exist.
The policy applies to new runs: push to an open pull request, or edit it, to start one.
