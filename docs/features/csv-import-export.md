# CSV import and export

`passlane export` writes the entries of one type to a CSV file, and
`passlane csv` reads such a file into a vault. Every type that is
exported is imported, so an export can be brought back, or moved to
another vault:

```
$ passlane export -p cards.csv
$ passlane --vault work csv -p cards.csv
Imported 3 entries
```

| Entries | Export | Import | REPL |
|---|---|---|---|
| Credentials | `export <file>` | `csv <file>` | `export <file>`, `import <file>` |
| Payment cards | `export -p <file>` | `csv -p <file>` | `export cards <file>`, `import cards <file>` |
| Secure notes | `export -n <file>` | `csv -n <file>` | `export notes <file>`, `import notes <file>` |
| One-time passwords | `export -o <file>` | `csv -o <file>` | `export otp <file>`, `import otp <file>` |

`-p`, `-n` and `-o` exclude each other. `--payments`, `--notes` and
`--otp` are their long forms.

## The columns

The first row of a file names its columns; their order is free, and
columns that passlane does not know are ignored.

| Entries | Required | Optional |
|---|---|---|
| Credentials | `username`, `password`, and `title` (or `service`, or `url` alone as in a Firefox export) | `url`, `note`, `tags`, `expires`, `expiry_time`, `custom_attributes`, `uuid`, `last_modified` |
| Payment cards | `name`, `number`, `expiry` (`MM/YYYY`) | `name_on_card`, `cvv`, `color`, `billing_street`, `billing_zip`, `billing_city`, `billing_state`, `billing_country`, `billing_address` |
| Secure notes | `title`, `note` (or `content`) | |
| One-time passwords | `label`, `secret` | `issuer`, `algorithm`, `period`, `digits`, `website` (or `url`) |

### A card's billing address

`export -p` writes the address twice: field by field in the five
`billing_…` columns, and on one line in `billing_address`
(`Street, Zip, City, Country`), which is the only form earlier versions
wrote. The line has no state, and a comma in the street looks like a
separator, so the import reads the five columns when any of them has a
value. A file with only the line (an earlier export) is read from the
right: the last three commas separate the zip, the city and the country,
and what is before them is the street.

## A file is imported whole or not at all

The file is read and checked before the vault is opened. A file that is
missing, or has a row that cannot be imported, ends the command with an
error that names the row, and nobody is asked for a master password, a
touch or an approval:

```
$ passlane csv -p cards.csv
row 3 (card 'Broken'): the expiry 'soon' is not MM/YYYY
```

A row must be an entry that the vault will list as that type:

- a card needs a number and an expiry as `MM/YYYY`, with a month from 1
  to 12 and a year of four digits (`4/2031` and `04/2031` are both
  read; `4/31` is refused). It is the rule of the `add -p` and
  `edit -p` prompts. A card that an earlier version saved with another
  month or year still exports, and its row is the one the import names:
  correct it with `edit -p` or in the file;
- a note needs content (an entry with a title only is not listed as a
  note);
- a one-time-password entry must give codes: a period of 1 second or
  more and 1 to 10 digits (the rule of the `add -o` and `edit -o`
  prompts; `row 2 (label 'bank:alice'): A period of 0 seconds gives no
  code: the period is 1 second or more. The usual period is 30.`), an
  algorithm that is SHA1, SHA256 or SHA512 in either case (the same
  rule; a row without one has SHA1) and a secret that is base32.

A row whose cells are all empty is skipped; a card row with a value in
any column is checked as a card.

## Rows that are already in the vault

A row whose entry is already in the vault is skipped, so a file can be
imported again, and an export can be imported into a vault that has some
of its entries:

| Entries | The same entry when these are equal |
|---|---|
| Credentials | title and username |
| Payment cards | name and number |
| Secure notes | title and content |
| One-time passwords | label and issuer |

The comparison is exact: case matters, and nothing is trimmed. A skipped
row changes nothing in the vault. A credential that the file gives
another password keeps the password it has, and a card keeps its
security code and expiry; there is no update by import. A note is
different: its title does not say which note it is, so a note with the
same title and other content is imported next to the one in the vault,
and only an exact copy is skipped.

Rows are compared with the vault as it was before the import, not with
each other: two rows of one file with the same key are both imported
the first time.

```
$ passlane csv -n notes.csv
2 rows are already in the vault (same title and content) and were skipped. Import them anyway with --duplicates.
Imported 1 entry, skipped 2 already in the vault
```

`--duplicates` (`-d`; `import [type] --duplicates <file>` in the REPL)
imports every row whatever the vault holds.

An import saves the vault once, and not at all when it adds nothing: a
vault with a hardware key or a phone-held key asks for the touch or the
approval that opens it, and not for a second one.

## What a file does not carry

- The `agent` attribute. Imported entries have the default policy
  (`never`): an agent reads none of them until the owner says so. See
  [agent-approvals.md](agent-approvals.md).
- An entry's history, its times (a credential's `last_modified` is the
  exception) and, for cards, notes and one-time passwords, its id: an
  imported entry is a new entry.

## The exported file

An export checks first that it can write its file, before the vault is
opened and before anything is asked: `Could not write '<file>': …`.
The file is created owner-only (mode 0600 on macOS and Linux). A path
that is a folder, or anything else that is not a regular file, is
refused; on macOS and Linux so is a symbolic link. Without a terminal an
export holds only the entries whose `agent` attribute is `allow`; at a
terminal it asks whether to include the others.

The file holds secrets in plain text. Delete it when it has been
imported.
