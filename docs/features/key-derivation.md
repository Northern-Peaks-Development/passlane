# A vault's key derivation

Every open and every save of a KeePass vault turns the master password (with
the keyfile and the second factor, when the vault has them) into the key of
the file. How much memory and work that takes is stated in the vault file
itself, and every KeePass app that opens the file follows it.

## New vaults

A vault that passlane creates (`init`, `vault add`) uses **Argon2id with
32 MiB of memory, 6 passes and 2 lanes**. The memory is chosen so that the
vault also opens within the memory an iOS AutoFill extension gets.

The settings are one constant, `NEW_VAULT_KDF` in
`crates/passlane-core/src/vault/kdf_params.rs`. A test pins them.

## Existing vaults

Nothing changes the settings of an existing vault by itself: a save keeps
what the file has. `passlane vault kdf` shows them, and needs no password,
because the file's header states them in the clear:

```
➜ passlane vault kdf
Vault:   work
Current: AES-KDF, 60000 rounds
Default: Argon2id, 32 MiB of memory, 6 passes, 2 lanes
The settings are below the default. 'passlane vault kdf --upgrade' raises them.
```

`passlane vault kdf --upgrade` sets the default and saves the vault:

```bash
# The active vault, or another one by name
passlane vault kdf --upgrade
passlane vault kdf work --upgrade

# Other values; what is left out is the default's
passlane vault kdf --upgrade --memory 64 --passes 4 --lanes 2
```

It is a save like any other. The master password, the keyfile and the second
factor stay the same and take part as they always do: a hardware key is
touched, and a phone-held key approves the open and the save. If the save
fails, the file keeps its settings.

- `--memory` is in MiB. The values have to be within what passlane opens (at
  most 1 GiB of memory, 1000 passes and 64 lanes) and not below the default.
- Without values, a vault whose settings are not below the default is left as
  it is. That, a vault that already has the settings, and values that are
  refused are all found out before the password is asked for.
- More memory than the default may keep the vault from opening in an app
  extension with a small memory budget, such as AutoFill on an iPhone.
- The vault has to be a KDBX 4 file, the format passlane saves. Save a KDB or
  KDBX 3 file as KDBX 4 with a KeePass app first.
- Any KeePass app that supports Argon2id opens the vault afterwards.

`passlane vault info` shows the settings on its `KDF:` line.

## What counts as below the default

- AES-KDF, whatever its rounds.
- Argon2d or Argon2id with no more memory than the default and less work,
  which is memory times passes.

A vault with more memory than the default is not below it, and neither is one
that makes up for less memory with more passes.

## The hint

`unlock`, and every command that reads or changes entries, says so in one line
on stderr when the vault it opened is below the default:

```
Tip: the key derivation settings of vault 'work' are below the current default. 'passlane vault kdf --upgrade' raises them.
```

It is shown at most once in 24 hours for each vault, and only when both stdin
and stderr are a terminal, so scripts and agents never see it. The time it was
last shown is the modification time of the empty file
`~/.passlane/.kdf_hint.<vault>`. A vault that is not a KDBX 4 file gets no
hint. The commands that change how a vault is protected (`vault kdf --upgrade`,
`hwkey`, `passwd`) and `vault add` do not show it: they have their own prompts
and messages.
