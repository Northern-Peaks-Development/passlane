---
name: passlane-release
description: Publish a new version of passlane — determine the next semantic version, update CHANGELOG.md, the README and the crate versions, dry-run the publish of the workspace's four crates, commit, create the git tag (vX.Y.Z) that triggers the GitHub release build, and publish the crates to crates.io in dependency order once the build succeeds. Use when the user wants to release, publish, ship, cut, or tag a new version of passlane, or bump its version.
allowed-tools: Bash(git:*), Bash(cargo:*), Bash(gh:*), Bash(make yanked-check), Bash(grep:*), Bash(.claude/skills/passlane-release/check-crates.sh:*), Read, Edit
---

# passlane-release

Cut and publish a new passlane release. A pushed tag that matches `v[0-9]+.*` starts
`.github/workflows/release.yml`: it builds and checks one archive per system, then creates a GitHub
Release with the notes of that version from `CHANGELOG.md`, and uploads the archives to it. crates.io is a separate step, by hand.

The order: preflight → version → changelog, README, manifests → package check and dry run → commit
and push → CI green → tag → archives checked → crates.io → after the release.

**Three steps cannot be taken back, and each needs the user's go-ahead at that moment: the push of
the release commit, the push of the tag, and the publish to crates.io** (a version there can be
yanked, never replaced). Preparing a release is not a go-ahead for any of them.

## What is released

| Crate | Where | Version | On crates.io |
| ----- | ----- | ------- | ------------ |
| `passlane-core` | `crates/passlane-core` | the release's | 1st |
| `passlane-approval` | `crates/passlane-approval` | its own | 1st |
| `passlane-agent` | `crates/passlane-agent` | its own | after `passlane-approval` |
| `passlane` | the repository root | the release's | last: it depends on the other three |
| `passlane-ffi` | `crates/passlane-ffi` | the release's | no (`publish = false`) |
| `uniffi-bindgen`, `uniffi-bindgen-swift` | `crates/` | UniFFI's | no (`publish = false`) |

The manifests decide, not this table. `.claude/skills/passlane-release/check-crates.sh --names`
prints the crates that would be published; if it prints others than these four, find out why first.

The archives: `passlane` and `passlane-agent` for macOS and Linux, `passlane` alone for Windows,
where the agent does not run.

## 1. Preflight

```bash
git fetch origin --tags
git rev-parse --abbrev-ref HEAD               # master
git status --short                            # nothing
git log --oneline HEAD..origin/master         # nothing
gh run list --workflow=ci.yml --commit "$(git rev-parse HEAD)"   # completed, success
gh pr list                                    # anything held for the release day lands first
make yanked-check
```

If the branch is not `master` or the tree has other changes, stop and say so.

## 2. The changes since the last release

```bash
LATEST=$(git tag --sort=-v:refname | head -1)
git log "$LATEST"..HEAD --oneline
grep '^version' Cargo.toml                    # $LATEST without the v
```

## 3. The versions

**The release** (`vMAJOR.MINOR.PATCH`; `passlane`, `passlane-core`, `passlane-ffi`):

- **patch**: only fixes and internal changes.
- **minor**: new features, and nothing a user has to change.
- **major**: something a user has to change: the CLI, its output that scripts read, the vault format.
  An "Upgrading" list in the changelog with work for the reader means major.

Use the version or level the user named; otherwise propose one and **confirm it before changing files**.

**`passlane-approval` and `passlane-agent`** have versions of their own (0.x). For each:

- Not on crates.io yet (`cargo info <crate> --registry crates-io` finds nothing): publish the version
  it has.
- Changed since the last release (`git diff --stat "$LATEST" -- crates/<crate>`), or its dependency's
  requirement changed: raise it. In 0.x a breaking change raises the middle number, anything else the
  last one.
- Unchanged: leave it, and leave it out of the publish.

## 4. CHANGELOG.md

The entries are written with each change, under `## [Unreleased]`. Rename that heading to
`## [X.Y.Z]` (square brackets, no `v`): the release workflow looks the notes up by the version of the
tag, and fails without the heading. Then read the entry as a user of the last release would:

- What they have to do is first, under `### Upgrading from A.B.C`.
- Entries say what changed since the **last release**. A fix to something that was never released is
  part of that feature's entry.
- Commits a user does not notice have no entry.

## 5. README.md

`## Latest release` is a short text, **not a copy of the changelog**. Put the version heading under it:

```markdown
### [X.Y.Z](https://github.com/Northern-Peaks-Development/passlane/releases/tag/vX.Y.Z)
```

Below it, at most about five one-line bullets with what matters most to a user, one sentence on
upgrading if the changelog has an upgrade list, and the link to the full changelog. When the section
was already written for this release, add the heading and keep the text. When it still describes the
last release, replace it.

Read the installation section against what this release holds: the archives' programs per system, and
the crates `cargo install` finds.

## 6. The manifests and the lock file

- `version` in `Cargo.toml`, `crates/passlane-core/Cargo.toml` and `crates/passlane-ffi/Cargo.toml`.
- The requirement on `passlane-core` in `Cargo.toml` and in `crates/passlane-ffi/Cargo.toml`.
- If `passlane-approval` or `passlane-agent` got a new version: its `version`, and the requirement on
  it in every manifest that has one (`grep -n 'passlane-approval = \|passlane-agent = ' Cargo.toml crates/*/Cargo.toml`).

`cargo publish` replaces each `path` with the requirement next to it, so a requirement that was
forgotten is one that crates.io cannot satisfy, or one that takes an older crate.

```bash
cargo update --workspace                      # writes the new versions into Cargo.lock, moves nothing else
git diff --stat Cargo.lock
```

## 7. Check the packages, and publish nothing

What each crate would hold:

```bash
.claude/skills/passlane-release/check-crates.sh
```

Run it after the pull request with the release texts is in (#219 for the release after 4.0.0): that
one brings the `include` list of the `passlane` crate, and without it the script fails for that crate.

It fails on a file that does not belong in a crate: only sources, tests and documents do. Fix the
manifest's `include`; do not widen the script to make it pass. Look at the full list too
(`cargo package --list -p <crate>`) for anything that should not be public.

Then the dry run, which packs every crate and builds it from its package, in a fresh target
directory every time:

```bash
CARGO_TARGET_DIR="$(mktemp -d)" cargo publish --dry-run --locked --allow-dirty \
  -p passlane-core -p passlane-approval -p passlane-agent -p passlane
```

All in **one** command: `passlane-agent` and `passlane` need crates that are not on crates.io yet,
and cargo finds them only among the packages of the same call. Leave out a crate whose version is
already published. `--allow-dirty` is for this dry run before the commit, never for the publish.
The target directory is fresh because one from an earlier dry run can hold a build of
`passlane-core` with the same version number and older code, and `passlane` then fails to compile
against it.

Then the gate of `AGENTS.md`: `cargo fmt --all -- --check`, the build with warnings denied, and
`cargo test --locked --workspace`.

## 8. Commit and push — ask first

```bash
git add README.md CHANGELOG.md Cargo.toml Cargo.lock crates/*/Cargo.toml
git status --short                            # nothing else
git commit -m "Release vX.Y.Z"
git push origin master
gh run list --workflow=ci.yml --commit "$(git rev-parse HEAD)"   # the run of this commit; then:
gh run watch <id> --exit-status
```

No tag before that run is `completed` and `success`. An empty list means it has not started yet.

## 9. Tag — ask first

The push of the tag makes the release public. Tags are lightweight and point at the release commit:

```bash
git tag vX.Y.Z
git push origin vX.Y.Z
```

## 10. Check the release

```bash
gh run list --workflow=release.yml -L 1       # then: gh run watch <id>
gh release view vX.Y.Z
```

The workflow opens each archive and starts its programs before it creates the release, so a failed
build leaves a tag without a release. Three archives have to be there:
`passlane-aarch64-apple-darwin.tar.gz`, `passlane-x86_64-unknown-linux-gnu.tar.gz` and
`passlane-x86_64-pc-windows-msvc.zip`.

If a job failed for a reason outside the repository, run it again (`gh run rerun <id> --failed`). If
the repository has to change, the fix is a patch release: the tag is public and does not move.

If the user has a text to put above the changelog entry, add it with `gh release edit vX.Y.Z --notes-file <file>`.

## 11. Publish to crates.io — ask first

**Only after step 10 is complete.** From the release commit, with a clean tree:

```bash
git status --short                            # nothing
git describe --tags --exact-match             # vX.Y.Z
cargo publish --locked \
  -p passlane-core -p passlane-approval -p passlane-agent -p passlane
```

cargo sorts the crates by dependency and waits until each is available before the next. Leave out a
crate whose version is already published. If the command stops halfway, run it again with the crates
that are missing, in this order: `passlane-core`, `passlane-approval`, `passlane-agent`, `passlane`.

If it fails on authentication, the user runs `cargo login` themselves. Do not ask for the token.

## 12. After the release

- `cargo info <crate> --registry crates-io` shows the new version of each published crate.
- The documentation website describes released features only, so what this release added can go there
  now (`AGENTS.md` says where it lives).
- Tell the user what was published, with the links, and what was not checked.
