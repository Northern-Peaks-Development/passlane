# Contributing to Passlane

Bug reports, ideas and pull requests are welcome. This page says how a change gets in, and which
changes need a signed contributor agreement first.

## Reporting

- A bug or an idea: open an [issue](https://github.com/Northern-Peaks-Development/passlane/issues).
- A vulnerability: report it privately, as [SECURITY.md](SECURITY.md) describes. Do not open a public
  issue or pull request for it.

## Making a change

1. For anything larger than a small fix, open an issue first, so the approach is agreed before you
   write the code.
2. Fork the repository and work on a branch. One pull request per issue.
3. Add unit tests for what you change, in the same pull request.
4. Before you push:
   ```bash
   cargo fmt --all
   cargo build --locked --workspace --all-targets
   cargo test --locked --workspace
   ```
   A change to `passlane-core` must also pass `cargo test -p passlane-core --no-default-features`
   (the configuration the iOS app uses).
5. Run the commands you changed with the built binary, against a scratch vault, and say in the pull
   request what you ran. Never test against a vault you care about.
6. Open the pull request and describe what changed and why. Write `Fixes #<issue>` when it closes one.

What happens next: a maintainer reads the change before CI runs on a pull request from a fork, GitHub
Copilot reviews every pull request, and review comments are settled before the merge. Pull requests
are squash-merged; your commit keeps you as its author.

[AGENTS.md](https://github.com/Northern-Peaks-Development/passlane/blob/master/AGENTS.md) describes the architecture and the conventions of the code and of the CLI's
texts.

## Licence of your contribution

Passlane is licensed under [GPL-3.0-or-later](LICENSE). A contribution is made under the same
licence: by opening a pull request you state that you wrote the change, or otherwise have the right to
submit it, and that it may be distributed under GPL-3.0-or-later.

For most of the repository that is all. For three crates it is not enough.

## The contributor agreement for the core crates

The Passlane iOS app links three crates of this repository:

| Crate | Path |
| --- | --- |
| `passlane-core` | `crates/passlane-core/` |
| `passlane-approval` | `crates/passlane-approval/` |
| `passlane-ffi` | `crates/passlane-ffi/` |

This repository (the command line tool and its core) is published under the GPL. The iOS app, which
contains the core, is proprietary: Northern Peaks Development Oy distributes it through the App Store
under its own terms, not under the GPL. That is possible only while the rights to the code of these
crates are in one hand, which can also license it under other terms (the project's owner, who wrote
it, is preparing its written assignment to Northern Peaks Development Oy). Code that somebody else
contributed under GPL-3.0-or-later alone could not be shipped in the app.

So a pull request from outside the organization that changes a file under these three paths can be
merged only after its author has signed the
[contributor agreement](docs/contributor-agreement.md). The same holds for any file that these crates
compile in, should one ever live outside the three paths. In the agreement you keep the copyright of
your contribution and grant Northern Peaks Development Oy a licence that allows relicensing it.

**Everything else needs no agreement**: the CLI (`src/`), `crates/passlane-agent`, the binding
generators (`crates/uniffi-bindgen*`), the approval page (`page/`), tests, documentation and CI. Those
contributions stay GPL-3.0-or-later like the rest.

The agreement is for individuals. A company that contributes as a company needs a corporate agreement,
which is not available yet.

### How to sign

Signing is one comment on your pull request, from the GitHub account that authored the commits:

> I have read the Passlane Contributor License Agreement, version 1.0, and I agree to it for this
> and my future contributions to Passlane. My full name is ______________.

You sign once; the agreement covers your later contributions too. If several people wrote the change,
each of them signs with a comment of their own: the authors of all commits and everybody named in a
`Co-authored-by` line. A maintainer records the signatures in
[docs/outside-contributions.md](docs/outside-contributions.md) and labels the pull request
`agreement-signed` when nobody is missing.

If you make the contribution as part of your job, or your employer has rights to what you write,
read section 4 of the agreement first: you need your employer's permission. Add to the comment that
you have it.

### The check

The `Contributor agreement` workflow runs on every pull request. It fails when the pull request
changes a file under the three paths and either comes from outside the organization or, whoever
opened it, has a commit with an outside author or co-author. It passes when a maintainer adds the
`agreement-signed` label. A failed check is not a judgement of the change. It tells the maintainer
and you that a signature is needed.

The check lists the authors and co-authors of the commits but cannot tell who of them has signed, so
the maintainer compares the list with the recorded signatures before adding the label. The label
counts only for the commits it was added on: after a push, an edit of the pull request or a change
of another label the check fails until the maintainer has looked again, removed the label and added
it again. On a pull request from outside, a label that its own author added does not count; on a
member's, any member can add it, the author included, as a deliberate statement that the outside
authors have signed. The check also fails for more than 250 commits, because GitHub does not list
the rest. The names are what the commits say: the check does not prove them. It does not replace the
maintainer's own look in other ways either: it does not see a change that reaches the three crates
in another way (a file they include from elsewhere, code copied from a third party).
