//! What a vault's key derivation costs, read from the file's header
//! before the derivation runs.
//!
//! A KeePass file states its own key derivation settings in its outer
//! header: Argon2's memory, passes and lanes, or the AES-KDF round count.
//! Opening runs the derivation with those numbers before the key can be
//! checked, so the header alone decides how much memory and time an open
//! takes. A vault whose settings are larger than the device can run
//! (a 1 GiB vault in a process that has 64 MiB) used to end in a hang or
//! in the process being stopped; with the numbers read first, the open
//! ends at once with a message that names the setting and the limit.
//!
//! keepass-ng has no public read of the header, so this module reads it:
//! the KDBX 4 outer header and its variant dictionaries, the KDBX 3
//! header fields and the fixed KDB header. It reads exactly what
//! keepass-ng will read (a field given twice counts as its last value)
//! and never fails on a file it does not understand: where the header
//! ends early or is not a KeePass header, [`read_kdf_params`] answers
//! `None` and keepass-ng's own error for that file is the one reported.
//! The one thing it reports itself is a number field that is shorter than
//! the number it holds, which keepass-ng does not expect.
//!
//! The settings passlane writes are here too: [`NEW_VAULT_KDF`] is the
//! one place that says what a new vault gets and what
//! `passlane vault kdf --upgrade` sets.

use crate::vault::entities::Error;
use keepass_ng::{Argon2Version, KdfConfig};
use std::fmt;

/// The four bytes every KeePass file starts with.
const KEEPASS_IDENTIFIER: [u8; 4] = [0x03, 0xd9, 0xa2, 0x9a];
/// The format word of a KeePass 1 (KDB) file.
const FORMAT_KDB: u32 = 0xb54b_fb65;
/// The format word of the KDBX 3 and KDBX 4 formats.
const FORMAT_KDBX: u32 = 0xb54b_fb67;

/// Header field ids, shared by KDBX 3 and KDBX 4.
const FIELD_END: u8 = 0;
const FIELD_COMPRESSION: u8 = 3;
const FIELD_TRANSFORM_ROUNDS: u8 = 6;
const FIELD_INNER_STREAM: u8 = 10;
const FIELD_KDF_PARAMS: u8 = 11;
const FIELD_PUBLIC_CUSTOM_DATA: u8 = 12;

/// Where the round count sits in the fixed KDB header.
const KDB_ROUNDS_OFFSET: usize = 120;

/// The version word of a variant dictionary, and its value types.
const DICTIONARY_VERSION: u16 = 0x0100;
const TYPE_U32: u8 = 0x04;
const TYPE_U64: u8 = 0x05;
const TYPE_BOOL: u8 = 0x08;
const TYPE_I32: u8 = 0x0c;
const TYPE_I64: u8 = 0x0d;
const TYPE_STRING: u8 = 0x18;
const TYPE_BYTES: u8 = 0x42;

/// The key derivations KDBX 4 names in its `$UUID` parameter.
const KDF_AES_KDBX3: [u8; 16] = [
    0xc9, 0xd9, 0xf3, 0x9a, 0x62, 0x8a, 0x44, 0x60, 0xbf, 0x74, 0x0d, 0x08, 0xc1, 0x8a, 0x4f, 0xea,
];
const KDF_AES_KDBX4: [u8; 16] = [
    0x7c, 0x02, 0xbb, 0x82, 0x79, 0xa7, 0x4a, 0xc0, 0x92, 0x7d, 0x11, 0x4a, 0x00, 0x64, 0x82, 0x38,
];
const KDF_ARGON2D: [u8; 16] = [
    0xef, 0x63, 0x6d, 0xdf, 0x8c, 0x29, 0x44, 0x4b, 0x91, 0xf7, 0xa9, 0xa4, 0x03, 0xe3, 0x0a, 0x0c,
];
const KDF_ARGON2ID: [u8; 16] = [
    0x9e, 0x29, 0x8b, 0x19, 0x56, 0xdb, 0x47, 0x73, 0xb2, 0x3d, 0xfc, 0x3e, 0xc6, 0xf0, 0xa1, 0xe6,
];

const KIB: u64 = 1024;
const MIB: u64 = 1024 * KIB;
const GIB: u64 = 1024 * MIB;

/// The key derivation of a new vault, and the target of
/// `passlane vault kdf --upgrade`: Argon2id with 32 MiB of memory, 6
/// passes and 2 lanes. To change the default, change this constant.
///
/// The memory is chosen so that the vault also opens in the small memory
/// budget an iOS AutoFill extension gets; the passes then set the work,
/// and two lanes let a phone and a computer both use two cores for it.
pub const NEW_VAULT_KDF: Argon2idSettings = Argon2idSettings::new(32, 6, 2);

/// Argon2id settings to write to a vault.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Argon2idSettings {
    /// The memory the derivation fills, in bytes.
    pub memory_bytes: u64,
    /// How many times it goes over that memory.
    pub passes: u64,
    /// The number of lanes: one thread each.
    pub lanes: u32,
}

impl Argon2idSettings {
    /// Settings with the memory given in MiB.
    pub const fn new(memory_mib: u64, passes: u64, lanes: u32) -> Self {
        Self {
            memory_bytes: memory_mib.saturating_mul(MIB),
            passes,
            lanes,
        }
    }

    /// Whether these settings may be written to a vault. They have to be
    /// within [`KdfLimits::default`], or the vault would not open again,
    /// and not below [`NEW_VAULT_KDF`] (see [`KdfParams::is_below_default`]).
    pub fn check(&self) -> Result<(), Error> {
        let limits = KdfLimits::default();
        let refuse = |what: String| Err(Error::new(&format!("{what} Nothing was changed.")));
        if self.lanes == 0 || self.lanes > limits.argon2_lanes {
            return refuse(format!(
                "The number of lanes has to be from 1 to {}, not {}.",
                limits.argon2_lanes, self.lanes
            ));
        }
        if self.passes == 0 || self.passes > limits.argon2_passes {
            return refuse(format!(
                "The number of passes has to be from 1 to {}, not {}.",
                limits.argon2_passes, self.passes
            ));
        }
        // Argon2 needs 8 KiB for each lane.
        let least = 8 * KIB * u64::from(self.lanes);
        if self.memory_bytes < least || self.memory_bytes > limits.argon2_memory_bytes {
            return refuse(format!(
                "The memory has to be from {} to {}, not {}.",
                size(least),
                size(limits.argon2_memory_bytes),
                size(self.memory_bytes)
            ));
        }
        if KdfParams::from(*self).is_below_default() {
            return refuse(format!(
                "These settings are below the default ({}): with less memory, use more passes.",
                KdfParams::from(NEW_VAULT_KDF)
            ));
        }
        Ok(())
    }
}

impl From<Argon2idSettings> for KdfParams {
    fn from(settings: Argon2idSettings) -> Self {
        KdfParams::Argon2 {
            variant: Argon2Variant::Argon2id,
            memory_bytes: settings.memory_bytes,
            passes: settings.passes,
            lanes: settings.lanes,
        }
    }
}

impl From<Argon2idSettings> for KdfConfig {
    fn from(settings: Argon2idSettings) -> Self {
        KdfConfig::Argon2id {
            memory: settings.memory_bytes,
            iterations: settings.passes,
            parallelism: settings.lanes,
            version: Argon2Version::Version13,
        }
    }
}

/// Which Argon2 a vault uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Argon2Variant {
    Argon2d,
    Argon2id,
}

/// The key derivation settings a vault file states in its header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KdfParams {
    /// AES-KDF: the composite key is encrypted `rounds` times.
    Aes { rounds: u64 },
    /// Argon2d or Argon2id.
    Argon2 {
        variant: Argon2Variant,
        /// The memory the derivation fills, in bytes (the header's unit).
        memory_bytes: u64,
        /// How many times it goes over that memory ("iterations").
        passes: u64,
        /// The number of lanes ("parallelism"): one thread each.
        lanes: u32,
    },
}

impl KdfParams {
    /// Whether [`NEW_VAULT_KDF`] would raise these settings: AES-KDF, or
    /// an Argon2 with less work (memory times passes) than the default
    /// and no more memory. Settings with more memory than the default are
    /// not below it, whatever their passes: the default would lower one of
    /// the two. The variant and the lanes do not count.
    pub fn is_below_default(&self) -> bool {
        let work = |memory: u64, passes: u64| u128::from(memory) * u128::from(passes);
        match *self {
            KdfParams::Aes { .. } => true,
            KdfParams::Argon2 {
                memory_bytes,
                passes,
                ..
            } => {
                memory_bytes <= NEW_VAULT_KDF.memory_bytes
                    && work(memory_bytes, passes)
                        < work(NEW_VAULT_KDF.memory_bytes, NEW_VAULT_KDF.passes)
            }
        }
    }
}

impl From<&KdfConfig> for KdfParams {
    fn from(config: &KdfConfig) -> Self {
        let argon2 = |variant, memory_bytes, passes, lanes| KdfParams::Argon2 {
            variant,
            memory_bytes,
            passes,
            lanes,
        };
        match *config {
            KdfConfig::Aes { rounds } => KdfParams::Aes { rounds },
            KdfConfig::Argon2 {
                memory,
                iterations,
                parallelism,
                ..
            } => argon2(Argon2Variant::Argon2d, memory, iterations, parallelism),
            KdfConfig::Argon2id {
                memory,
                iterations,
                parallelism,
                ..
            } => argon2(Argon2Variant::Argon2id, memory, iterations, parallelism),
        }
    }
}

/// `Argon2id, 32 MiB of memory, 6 passes, 2 lanes`.
impl fmt::Display for KdfParams {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let counted = |n: u64, one: &str, many: &str| {
            if n == 1 {
                format!("1 {one}")
            } else {
                format!("{n} {many}")
            }
        };
        match *self {
            KdfParams::Aes { rounds } => {
                write!(f, "AES-KDF, {}", counted(rounds, "round", "rounds"))
            }
            KdfParams::Argon2 {
                variant,
                memory_bytes,
                passes,
                lanes,
            } => write!(
                f,
                "{}, {} of memory, {}, {}",
                match variant {
                    Argon2Variant::Argon2d => "Argon2d",
                    Argon2Variant::Argon2id => "Argon2id",
                },
                size(memory_bytes),
                counted(passes, "pass", "passes"),
                counted(u64::from(lanes), "lane", "lanes")
            ),
        }
    }
}

/// One key derivation setting, as an error names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KdfParameter {
    /// Argon2's memory, in bytes.
    Argon2Memory,
    /// Argon2's passes.
    Argon2Passes,
    /// Argon2's lanes.
    Argon2Lanes,
    /// The AES-KDF round count.
    AesRounds,
}

/// The largest key derivation settings an open runs. A vault that asks for
/// more is not opened; the error says which setting and by how much.
///
/// [`KdfLimits::default`] is meant for a computer and for an app with a
/// full memory budget. A process with less (an app extension) lowers the
/// memory with [`KdfLimits::with_argon2_memory`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfLimits {
    /// Argon2's memory, in bytes.
    pub argon2_memory_bytes: u64,
    /// Argon2's passes.
    pub argon2_passes: u64,
    /// Argon2's lanes.
    pub argon2_lanes: u32,
    /// AES-KDF rounds.
    pub aes_rounds: u64,
}

impl Default for KdfLimits {
    /// 1 GiB of Argon2 memory, 1000 passes, 64 lanes, and four thousand
    /// million AES-KDF rounds: well above what KeePass clients set (their
    /// defaults are 64 MiB or less, a handful of passes, and a round count
    /// tuned to about a second), and still an open that ends.
    fn default() -> Self {
        Self {
            argon2_memory_bytes: GIB,
            argon2_passes: 1000,
            argon2_lanes: 64,
            aes_rounds: 4_000_000_000,
        }
    }
}

impl KdfLimits {
    /// These limits with another ceiling for Argon2's memory, in bytes.
    pub fn with_argon2_memory(mut self, bytes: u64) -> Self {
        self.argon2_memory_bytes = bytes;
        self
    }

    /// Whether `params` fit; the first setting that does not is the error.
    /// Memory is checked first: it is the one a device cannot wait out.
    pub fn check(&self, params: &KdfParams) -> Result<(), KdfLimitExceeded> {
        let over = |parameter, asked: u64, limit: u64| {
            if asked > limit {
                Err(KdfLimitExceeded {
                    parameter,
                    asked,
                    limit,
                })
            } else {
                Ok(())
            }
        };
        match *params {
            KdfParams::Aes { rounds } => over(KdfParameter::AesRounds, rounds, self.aes_rounds),
            KdfParams::Argon2 {
                memory_bytes,
                passes,
                lanes,
                ..
            } => {
                over(
                    KdfParameter::Argon2Memory,
                    memory_bytes,
                    self.argon2_memory_bytes,
                )?;
                over(KdfParameter::Argon2Passes, passes, self.argon2_passes)?;
                over(
                    KdfParameter::Argon2Lanes,
                    u64::from(lanes),
                    u64::from(self.argon2_lanes),
                )
            }
        }
    }
}

/// A vault's key derivation asks for more than the open's [`KdfLimits`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfLimitExceeded {
    /// The setting that is too large.
    pub parameter: KdfParameter,
    /// What the vault's header asks for (bytes for the memory).
    pub asked: u64,
    /// The most this open runs, in the same unit.
    pub limit: u64,
}

impl fmt::Display for KdfLimitExceeded {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (asked, limit) = (self.asked, self.limit);
        match self.parameter {
            KdfParameter::Argon2Memory => write!(
                f,
                "This vault's key derivation asks for {} of memory, and at most {} can be \
                 used here.",
                size(asked),
                size(limit)
            )?,
            KdfParameter::Argon2Passes => write!(
                f,
                "This vault's key derivation asks for {asked} Argon2 passes, and at most \
                 {limit} are run here."
            )?,
            KdfParameter::Argon2Lanes => write!(
                f,
                "This vault's key derivation asks for {asked} Argon2 lanes (parallelism), and \
                 at most {limit} are run here."
            )?,
            KdfParameter::AesRounds => write!(
                f,
                "This vault's key derivation asks for {asked} AES-KDF rounds, and at most \
                 {limit} are run here."
            )?,
        }
        write!(
            f,
            " Lower it in the vault's key derivation settings with a KeePass app, then open \
             the vault again."
        )
    }
}

/// A byte count in the largest binary unit that shows it exactly.
fn size(bytes: u64) -> String {
    if bytes >= MIB && bytes % MIB == 0 {
        format!("{} MiB", bytes / MIB)
    } else if bytes >= KIB && bytes % KIB == 0 {
        format!("{} KiB", bytes / KIB)
    } else {
        format!("{bytes} bytes")
    }
}

/// Why a vault did not open, for a caller that shows the key derivation
/// limit in its own words: [`OpenError::KdfLimit`] carries the numbers,
/// everything else is the message it always was.
#[derive(Debug)]
pub enum OpenError {
    /// The vault's key derivation is above the open's limits. Nothing was
    /// derived and no key was tried.
    KdfLimit(KdfLimitExceeded),
    /// Any other failure, with its user-facing message.
    Other(Error),
}

impl From<Error> for OpenError {
    fn from(e: Error) -> Self {
        OpenError::Other(e)
    }
}

impl From<OpenError> for Error {
    fn from(e: OpenError) -> Self {
        match e {
            OpenError::KdfLimit(exceeded) => Error::new(&exceeded.to_string()),
            OpenError::Other(e) => e,
        }
    }
}

impl fmt::Display for OpenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            OpenError::KdfLimit(exceeded) => write!(f, "{exceeded}"),
            OpenError::Other(e) => write!(f, "{}", e.message),
        }
    }
}

/// Check the key derivation settings in `vault_bytes` against `limits`.
/// A file whose settings cannot be read passes: keepass-ng refuses it
/// before it derives anything, with its own message.
pub(crate) fn check_kdf_limits(vault_bytes: &[u8], limits: &KdfLimits) -> Result<(), OpenError> {
    match read_kdf_params(vault_bytes)? {
        Some(params) => limits.check(&params).map_err(OpenError::KdfLimit),
        None => Ok(()),
    }
}

/// The key derivation settings in the header of a vault file, read without
/// a key. `None` for bytes that are not a KeePass file this crate opens,
/// or whose header ends early or lacks the settings: opening such a file
/// fails in keepass-ng before any derivation, and its error says why.
///
/// The error is a header whose number field is too short for its number
/// (a 2-byte round count): the file is damaged, and the message names the
/// field.
pub fn read_kdf_params(vault_bytes: &[u8]) -> Result<Option<KdfParams>, Error> {
    let mut header = Reader::new(vault_bytes);
    if header.take(4) != Some(&KEEPASS_IDENTIFIER[..]) {
        return Ok(None);
    }
    let (Some(format), Some(_minor), Some(major)) = (header.u32(), header.u16(), header.u16())
    else {
        return Ok(None);
    };
    match (format, major) {
        // KDB has no major version: its header is one fixed block.
        (FORMAT_KDB, _) => Ok(kdb_params(vault_bytes)),
        (FORMAT_KDBX, 3) => kdbx3_params(header),
        (FORMAT_KDBX, 4) => kdbx4_params(header),
        _ => Ok(None),
    }
}

/// Whether `vault_bytes` start as a KDBX 4 file: the one format passlane
/// saves, so the only one whose key derivation it can change.
pub fn is_kdbx4(vault_bytes: &[u8]) -> bool {
    let mut header = Reader::new(vault_bytes);
    header.take(4) == Some(&KEEPASS_IDENTIFIER[..])
        && header.u32() == Some(FORMAT_KDBX)
        && header.u16().is_some()
        && header.u16() == Some(4)
}

/// KDB: a 32-bit round count at a fixed place.
fn kdb_params(vault_bytes: &[u8]) -> Option<KdfParams> {
    let mut at_rounds = Reader {
        bytes: vault_bytes,
        pos: KDB_ROUNDS_OFFSET,
    };
    at_rounds.u32().map(|rounds| KdfParams::Aes {
        rounds: u64::from(rounds),
    })
}

/// KDBX 3: fields of (id: u8, length: u16, value); the rounds are field 6.
fn kdbx3_params(mut header: Reader) -> Result<Option<KdfParams>, Error> {
    let mut rounds = None;
    loop {
        let (Some(id), Some(length)) = (header.u8(), header.u16()) else {
            return Ok(None);
        };
        let Some(value) = header.take(usize::from(length)) else {
            return Ok(None);
        };
        match id {
            FIELD_END => break,
            FIELD_COMPRESSION => {
                number(value, 4, || "compression field".to_string())?;
            }
            FIELD_INNER_STREAM => {
                number(value, 4, || "inner stream field".to_string())?;
            }
            FIELD_TRANSFORM_ROUNDS => {
                let bytes = number(value, 8, || "transform rounds field".to_string())?;
                rounds = Some(u64_le(bytes));
            }
            _ => {}
        }
    }
    Ok(rounds.map(|rounds| KdfParams::Aes { rounds }))
}

/// KDBX 4: fields of (id: u8, length: u32, value); the settings are a
/// variant dictionary in field 11.
fn kdbx4_params(mut header: Reader) -> Result<Option<KdfParams>, Error> {
    let mut params = None;
    loop {
        let (Some(id), Some(length)) = (header.u8(), header.u32()) else {
            return Ok(None);
        };
        let Some(value) = usize::try_from(length).ok().and_then(|n| header.take(n)) else {
            return Ok(None);
        };
        match id {
            FIELD_END => break,
            FIELD_COMPRESSION => {
                number(value, 4, || "compression field".to_string())?;
            }
            FIELD_KDF_PARAMS => {
                let Some(dictionary) = Dictionary::read(value, "key derivation parameter")? else {
                    return Ok(None);
                };
                // A header that names a derivation this cannot read is
                // one keepass-ng refuses at this field.
                let Some(read) = dictionary.kdf_params() else {
                    return Ok(None);
                };
                params = Some(read);
            }
            FIELD_PUBLIC_CUSTOM_DATA => {
                if Dictionary::read(value, "custom data value")?.is_none() {
                    return Ok(None);
                }
            }
            _ => {}
        }
    }
    Ok(params)
}

/// The values of a variant dictionary this module asks for, by name.
/// A name given twice keeps its last value, as in keepass-ng's map.
#[derive(Default)]
struct Dictionary<'a> {
    uuid: Option<Value<'a>>,
    memory: Option<Value<'a>>,
    passes: Option<Value<'a>>,
    lanes: Option<Value<'a>>,
    rounds: Option<Value<'a>>,
}

#[derive(Clone, Copy)]
struct Value<'a> {
    value_type: u8,
    bytes: &'a [u8],
}

impl<'a> Dictionary<'a> {
    /// Walk a variant dictionary: a version word, then entries of (type:
    /// u8, name length: u32, name, value length: u32, value). `None` where
    /// keepass-ng's parser returns an error (a version it does not know, an
    /// entry that runs past the end, a type it does not know). The error
    /// is a number value shorter than its type; `what` names the
    /// dictionary's values in it.
    fn read(buffer: &'a [u8], what: &str) -> Result<Option<Self>, Error> {
        let mut reader = Reader::new(buffer);
        if reader.u16() != Some(DICTIONARY_VERSION) {
            return Ok(None);
        }
        let mut dictionary = Dictionary::default();
        // keepass-ng's loop condition: an entry is at least nine bytes.
        while reader.pos + 9 < buffer.len() {
            let (Some(value_type), Some(name_length)) = (reader.u8(), reader.u32()) else {
                return Ok(None);
            };
            let Some(name) = usize::try_from(name_length)
                .ok()
                .and_then(|n| reader.take(n))
            else {
                return Ok(None);
            };
            let Some(value_length) = reader.u32() else {
                return Ok(None);
            };
            let Some(bytes) = usize::try_from(value_length)
                .ok()
                .and_then(|n| reader.take(n))
            else {
                return Ok(None);
            };
            let width = match value_type {
                TYPE_U32 | TYPE_I32 => 4,
                TYPE_U64 | TYPE_I64 => 8,
                TYPE_BOOL | TYPE_STRING | TYPE_BYTES => 0,
                _ => return Ok(None),
            };
            number(bytes, width, || {
                format!("{what} '{}'", String::from_utf8_lossy(name))
            })?;
            let value = Some(Value { value_type, bytes });
            match name {
                b"$UUID" => dictionary.uuid = value,
                b"M" => dictionary.memory = value,
                b"I" => dictionary.passes = value,
                b"P" => dictionary.lanes = value,
                b"R" => dictionary.rounds = value,
                _ => {}
            }
        }
        Ok(Some(dictionary))
    }

    /// The settings of the derivation `$UUID` names. `None` when the
    /// derivation is unknown, or a setting is missing or of another type
    /// than keepass-ng reads it as.
    fn kdf_params(&self) -> Option<KdfParams> {
        let uuid = self.uuid.filter(|v| v.value_type == TYPE_BYTES)?.bytes;
        let u64_of = |value: Option<Value>| {
            value
                .filter(|v| v.value_type == TYPE_U64)
                .map(|v| u64_le(v.bytes))
        };
        if uuid == KDF_ARGON2D || uuid == KDF_ARGON2ID {
            Some(KdfParams::Argon2 {
                variant: if uuid == KDF_ARGON2ID {
                    Argon2Variant::Argon2id
                } else {
                    Argon2Variant::Argon2d
                },
                memory_bytes: u64_of(self.memory)?,
                passes: u64_of(self.passes)?,
                lanes: self
                    .lanes
                    .filter(|v| v.value_type == TYPE_U32)
                    .map(|v| u32_le(v.bytes))?,
            })
        } else if uuid == KDF_AES_KDBX4 || uuid == KDF_AES_KDBX3 {
            Some(KdfParams::Aes {
                rounds: u64_of(self.rounds)?,
            })
        } else {
            None
        }
    }
}

/// `value` when it holds a number of `width` bytes. A longer value is
/// read from its first bytes, as keepass-ng reads it.
fn number(value: &[u8], width: usize, name: impl FnOnce() -> String) -> Result<&[u8], Error> {
    if value.len() < width {
        return Err(Error::new(&format!(
            "The vault file's header is damaged: its {} is {} bytes long, and the number it \
             holds takes {width}.",
            name(),
            value.len()
        )));
    }
    Ok(value)
}

/// The little-endian number in the first four bytes (checked by `number`).
fn u32_le(bytes: &[u8]) -> u32 {
    u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

/// The little-endian number in the first eight bytes (checked by `number`).
fn u64_le(bytes: &[u8]) -> u64 {
    let mut number = [0u8; 8];
    number.copy_from_slice(&bytes[..8]);
    u64::from_le_bytes(number)
}

/// A reader over a byte slice that answers `None` past the end.
struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(n)?;
        let out = self.bytes.get(self.pos..end)?;
        self.pos = end;
        Some(out)
    }

    fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|b| b[0])
    }

    fn u16(&mut self) -> Option<u16> {
        self.take(2).map(|b| u16::from_le_bytes([b[0], b[1]]))
    }

    fn u32(&mut self) -> Option<u32> {
        self.take(4).map(u32_le)
    }
}

/// Header bytes for tests, here and in the vault's own tests: real vault
/// files with one header value changed, and headers built field by field.
#[cfg(test)]
pub(crate) mod fixtures {
    use super::*;

    /// One variant dictionary entry.
    pub(crate) fn entry(value_type: u8, name: &str, value: &[u8]) -> Vec<u8> {
        let mut out = vec![value_type];
        out.extend((name.len() as u32).to_le_bytes());
        out.extend(name.as_bytes());
        out.extend((value.len() as u32).to_le_bytes());
        out.extend(value);
        out
    }

    /// A variant dictionary of `entries`, with its version and terminator.
    pub(crate) fn dictionary(entries: &[Vec<u8>]) -> Vec<u8> {
        let mut out = DICTIONARY_VERSION.to_le_bytes().to_vec();
        for entry in entries {
            out.extend(entry);
        }
        out.push(0);
        out
    }

    /// The Argon2d settings dictionary of a KDBX 4 header.
    pub(crate) fn argon2_dictionary(memory: u64, passes: u64, lanes: u32) -> Vec<u8> {
        dictionary(&[
            entry(TYPE_BYTES, "$UUID", &KDF_ARGON2D),
            entry(TYPE_U64, "M", &memory.to_le_bytes()),
            entry(TYPE_U64, "I", &passes.to_le_bytes()),
            entry(TYPE_U32, "P", &lanes.to_le_bytes()),
            entry(TYPE_U32, "V", &0x13u32.to_le_bytes()),
            entry(TYPE_BYTES, "S", &[7u8; 32]),
        ])
    }

    /// The AES-KDF settings dictionary of a KDBX 4 header.
    pub(crate) fn aes_dictionary(rounds: u64) -> Vec<u8> {
        dictionary(&[
            entry(TYPE_BYTES, "$UUID", &KDF_AES_KDBX4),
            entry(TYPE_U64, "R", &rounds.to_le_bytes()),
            entry(TYPE_BYTES, "S", &[7u8; 32]),
        ])
    }

    /// The twelve bytes every KDBX file starts with.
    pub(crate) fn kdbx_start(major: u16) -> Vec<u8> {
        let mut out = KEEPASS_IDENTIFIER.to_vec();
        out.extend(FORMAT_KDBX.to_le_bytes());
        out.extend(1u16.to_le_bytes());
        out.extend(major.to_le_bytes());
        out
    }

    /// A KDBX 4 file's header with `fields` (id, value), ended by field 0.
    pub(crate) fn kdbx4(fields: &[(u8, Vec<u8>)]) -> Vec<u8> {
        let mut out = kdbx_start(4);
        for (id, value) in fields.iter().chain(&[(FIELD_END, b"\r\n\r\n".to_vec())]) {
            out.push(*id);
            out.extend((value.len() as u32).to_le_bytes());
            out.extend(value);
        }
        out
    }

    /// A KDBX 3 file's header with `fields` (id, value), ended by field 0.
    pub(crate) fn kdbx3(fields: &[(u8, Vec<u8>)]) -> Vec<u8> {
        let mut out = kdbx_start(3);
        for (id, value) in fields.iter().chain(&[(FIELD_END, b"\r\n\r\n".to_vec())]) {
            out.push(*id);
            out.extend((value.len() as u16).to_le_bytes());
            out.extend(value);
        }
        out
    }

    /// The fields of a complete KDBX 4 outer header around `kdf`, in the
    /// order KeePass writes them.
    pub(crate) fn kdbx4_fields(kdf: Vec<u8>) -> Vec<(u8, Vec<u8>)> {
        // The AES-256 cipher id.
        let cipher = vec![
            0x31, 0xc1, 0xf2, 0xe6, 0xbf, 0x71, 0x43, 0x50, 0xbe, 0x58, 0x05, 0x21, 0x6a, 0xfc,
            0x5a, 0xff,
        ];
        vec![
            (2, cipher),
            (FIELD_COMPRESSION, 1u32.to_le_bytes().to_vec()),
            (4, vec![1u8; 32]),
            (7, vec![2u8; 16]),
            (FIELD_KDF_PARAMS, kdf),
        ]
    }

    /// A whole KDBX 4 file around `kdf`: a complete outer header with its
    /// hash, then bytes that stand in for the rest. keepass-ng reads such
    /// a file up to the key derivation, runs it, and then finds that the
    /// key does not fit.
    pub(crate) fn kdbx4_file(kdf: Vec<u8>) -> Vec<u8> {
        use sha2::{Digest, Sha256};
        let mut out = kdbx4(&kdbx4_fields(kdf));
        // The header's hash, which is checked before the derivation, and
        // then the header's HMAC, which is checked with the derived key.
        let hash = Sha256::digest(&out);
        out.extend(hash);
        out.extend([0u8; 32 + 128]);
        out
    }

    /// A whole KDBX 3 file with `rounds` as its transform rounds field.
    pub(crate) fn kdbx3_file(rounds: &[u8]) -> Vec<u8> {
        let cipher = kdbx4_fields(Vec::new()).remove(0).1;
        let mut out = kdbx3(&[
            (2, cipher),
            (FIELD_COMPRESSION, 1u32.to_le_bytes().to_vec()),
            (4, vec![1u8; 32]),
            (5, vec![3u8; 32]),
            (FIELD_TRANSFORM_ROUNDS, rounds.to_vec()),
            (7, vec![2u8; 16]),
            (8, vec![4u8; 32]),
            (9, vec![5u8; 32]),
            (FIELD_INNER_STREAM, 2u32.to_le_bytes().to_vec()),
        ]);
        out.extend([0u8; 128]);
        out
    }

    pub(crate) const U32: u8 = TYPE_U32;
    pub(crate) const U64: u8 = TYPE_U64;
    pub(crate) const BYTES: u8 = TYPE_BYTES;
    pub(crate) const ARGON2D: [u8; 16] = KDF_ARGON2D;
    pub(crate) const COMPRESSION: u8 = FIELD_COMPRESSION;
    pub(crate) const KDF_PARAMS: u8 = FIELD_KDF_PARAMS;
    pub(crate) const PUBLIC_CUSTOM_DATA: u8 = FIELD_PUBLIC_CUSTOM_DATA;
}

#[cfg(test)]
mod tests {
    use super::fixtures::*;
    use super::*;
    use keepass_ng::db::Database;
    use keepass_ng::{DatabaseConfig, DatabaseKey, KdfConfig};

    /// A real vault file written by keepass-ng with `kdf`.
    fn written_with(kdf: KdfConfig) -> Vec<u8> {
        let config = DatabaseConfig {
            kdf_config: kdf,
            ..DatabaseConfig::default()
        };
        let mut bytes = Vec::new();
        Database::new(config)
            .save(&mut bytes, DatabaseKey::new().with_password("pw"))
            .unwrap();
        bytes
    }

    #[test]
    fn reads_the_settings_keepass_ng_writes() {
        let version = keepass_ng::Argon2Version::Version13;
        assert_eq!(
            read_kdf_params(&written_with(KdfConfig::Argon2 {
                memory: 3 * MIB,
                iterations: 5,
                parallelism: 2,
                version,
            }))
            .unwrap(),
            Some(KdfParams::Argon2 {
                variant: Argon2Variant::Argon2d,
                memory_bytes: 3 * MIB,
                passes: 5,
                lanes: 2
            })
        );
        assert_eq!(
            read_kdf_params(&written_with(KdfConfig::Argon2id {
                memory: 2 * MIB,
                iterations: 3,
                parallelism: 1,
                version,
            }))
            .unwrap(),
            Some(KdfParams::Argon2 {
                variant: Argon2Variant::Argon2id,
                memory_bytes: 2 * MIB,
                passes: 3,
                lanes: 1
            })
        );
        assert_eq!(
            read_kdf_params(&written_with(KdfConfig::Aes { rounds: 1234 })).unwrap(),
            Some(KdfParams::Aes { rounds: 1234 })
        );
    }

    /// Pinned: a change of the default is a decision, not a side effect.
    #[test]
    fn a_new_vault_gets_argon2id_with_32_mib_6_passes_and_2_lanes() {
        assert_eq!(
            KdfParams::from(NEW_VAULT_KDF),
            KdfParams::Argon2 {
                variant: Argon2Variant::Argon2id,
                memory_bytes: 32 * MIB,
                passes: 6,
                lanes: 2
            }
        );
        assert_eq!(
            KdfParams::from(NEW_VAULT_KDF).to_string(),
            "Argon2id, 32 MiB of memory, 6 passes, 2 lanes"
        );
    }

    #[test]
    fn the_settings_of_a_new_vault_are_written_and_are_within_the_default_limits() {
        let bytes = written_with(NEW_VAULT_KDF.into());
        assert!(is_kdbx4(&bytes));
        let params = read_kdf_params(&bytes)
            .unwrap()
            .expect("a new vault states its settings");
        assert_eq!(params, NEW_VAULT_KDF.into());
        assert_eq!(KdfLimits::default().check(&params), Ok(()));
        NEW_VAULT_KDF.check().unwrap();
        assert!(!params.is_below_default());
    }

    #[test]
    fn settings_the_default_would_raise_are_below_it() {
        let below = |variant, mib: u64, passes| {
            KdfParams::Argon2 {
                variant,
                memory_bytes: mib * MIB,
                passes,
                lanes: 4,
            }
            .is_below_default()
        };
        let default_mib = NEW_VAULT_KDF.memory_bytes / MIB;
        let passes = NEW_VAULT_KDF.passes;
        for variant in [Argon2Variant::Argon2d, Argon2Variant::Argon2id] {
            assert!(below(variant, default_mib, passes - 1));
            assert!(below(variant, default_mib / 2, passes));
            assert!(!below(variant, default_mib, passes));
            // Less memory with the passes that make up for it.
            assert!(!below(variant, default_mib / 2, passes * 2));
            // The default would lower the memory of these.
            assert!(!below(variant, default_mib * 2, 1));
        }
        assert!(KdfParams::Aes { rounds: 100_000 }.is_below_default());
        assert!(
            !KdfParams::Argon2 {
                variant: Argon2Variant::Argon2d,
                memory_bytes: u64::MAX,
                passes: u64::MAX,
                lanes: 1
            }
            .is_below_default()
        );
    }

    #[test]
    fn settings_outside_the_limits_or_below_the_default_are_not_written() {
        let refusal = |mib, passes, lanes| {
            Argon2idSettings::new(mib, passes, lanes)
                .check()
                .unwrap_err()
                .message
        };
        assert!(refusal(1025, 6, 2).contains("The memory has to be from 16 KiB to 1024 MiB"));
        assert!(refusal(u64::MAX, 6, 2).contains("The memory has to be"));
        assert!(refusal(0, 6, 2).contains("The memory has to be"));
        assert!(refusal(64, 0, 2).contains("passes has to be from 1 to 1000, not 0"));
        assert!(refusal(64, 1001, 2).contains("passes has to be from 1 to 1000, not 1001"));
        assert!(refusal(64, 6, 0).contains("lanes has to be from 1 to 64, not 0"));
        assert!(refusal(64, 6, 65).contains("lanes has to be from 1 to 64, not 65"));
        let below = refusal(
            NEW_VAULT_KDF.memory_bytes / MIB,
            NEW_VAULT_KDF.passes - 1,
            2,
        );
        assert!(below.contains("below the default (Argon2id"), "{below}");
        assert!(below.ends_with("Nothing was changed."), "{below}");

        Argon2idSettings::new(1024, 1000, 64).check().unwrap();
        Argon2idSettings::new(64, 1, 1).check().unwrap();
    }

    #[test]
    fn settings_are_written_out_in_words() {
        assert_eq!(
            KdfParams::from(&KdfConfig::Argon2 {
                memory: 1536 * KIB,
                iterations: 1,
                parallelism: 1,
                version: Argon2Version::Version13,
            })
            .to_string(),
            "Argon2d, 1536 KiB of memory, 1 pass, 1 lane"
        );
        assert_eq!(
            KdfParams::from(&KdfConfig::Aes { rounds: 60000 }).to_string(),
            "AES-KDF, 60000 rounds"
        );
    }

    #[test]
    fn only_kdbx4_files_are_kdbx4() {
        assert!(is_kdbx4(&kdbx_start(4)));
        assert!(!is_kdbx4(&kdbx_start(3)));
        assert!(!is_kdbx4(&KEEPASS_IDENTIFIER));
        assert!(!is_kdbx4(b"not a vault"));
    }

    #[test]
    fn reads_kdbx3_and_kdb_round_counts() {
        assert_eq!(
            read_kdf_params(&kdbx3_file(&60_000u64.to_le_bytes())).unwrap(),
            Some(KdfParams::Aes { rounds: 60_000 })
        );

        let mut kdb = KEEPASS_IDENTIFIER.to_vec();
        kdb.extend(FORMAT_KDB.to_le_bytes());
        kdb.resize(KDB_ROUNDS_OFFSET, 0);
        kdb.extend(6000u32.to_le_bytes());
        assert_eq!(
            read_kdf_params(&kdb).unwrap(),
            Some(KdfParams::Aes { rounds: 6000 })
        );
        // A KDB header that ends before its round count.
        assert_eq!(
            read_kdf_params(&kdb[..KDB_ROUNDS_OFFSET + 3]).unwrap(),
            None
        );
    }

    #[test]
    fn a_setting_given_twice_counts_as_its_last_value() {
        // Twice in one dictionary, and the dictionary itself twice.
        let twice = dictionary(&[
            entry(BYTES, "$UUID", &ARGON2D),
            entry(U64, "M", &MIB.to_le_bytes()),
            entry(U64, "M", &(5 * MIB).to_le_bytes()),
            entry(U64, "I", &2u64.to_le_bytes()),
            entry(U32, "P", &1u32.to_le_bytes()),
        ]);
        assert_eq!(
            read_kdf_params(&kdbx4(&[(KDF_PARAMS, twice)])).unwrap(),
            Some(KdfParams::Argon2 {
                variant: Argon2Variant::Argon2d,
                memory_bytes: 5 * MIB,
                passes: 2,
                lanes: 1
            })
        );
        assert_eq!(
            read_kdf_params(&kdbx4(&[
                (KDF_PARAMS, argon2_dictionary(MIB, 2, 1)),
                (KDF_PARAMS, aes_dictionary(77)),
            ]))
            .unwrap(),
            Some(KdfParams::Aes { rounds: 77 })
        );
    }

    #[test]
    fn what_is_not_a_readable_header_has_no_settings() {
        let whole = kdbx4(&[(KDF_PARAMS, argon2_dictionary(MIB, 2, 1))]);
        // Every prefix of a header: none panics, none has settings.
        for end in 0..whole.len() {
            assert_eq!(read_kdf_params(&whole[..end]).unwrap(), None, "{end}");
        }
        assert_eq!(read_kdf_params(b"not a vault at all").unwrap(), None);
        // KDBX 2 and a major version nothing opens.
        assert_eq!(read_kdf_params(&kdbx_start(5)).unwrap(), None);
        // No settings field, an unknown derivation, a setting of another
        // type, a dictionary of another version.
        assert_eq!(read_kdf_params(&kdbx4(&[])).unwrap(), None);
        let unknown = dictionary(&[entry(BYTES, "$UUID", &[9u8; 16])]);
        assert_eq!(
            read_kdf_params(&kdbx4(&[(KDF_PARAMS, unknown)])).unwrap(),
            None
        );
        let mistyped = dictionary(&[
            entry(BYTES, "$UUID", &ARGON2D),
            entry(U32, "M", &1u32.to_le_bytes()),
            entry(U64, "I", &2u64.to_le_bytes()),
            entry(U32, "P", &1u32.to_le_bytes()),
        ]);
        assert_eq!(
            read_kdf_params(&kdbx4(&[(KDF_PARAMS, mistyped)])).unwrap(),
            None
        );
        let mut other_version = argon2_dictionary(MIB, 2, 1);
        other_version[1] = 2;
        assert_eq!(
            read_kdf_params(&kdbx4(&[(KDF_PARAMS, other_version)])).unwrap(),
            None
        );
    }

    #[test]
    fn a_number_field_that_is_too_short_is_named() {
        let message = |bytes: Vec<u8>| read_kdf_params(&bytes).unwrap_err().message;

        let short_memory =
            dictionary(&[entry(BYTES, "$UUID", &ARGON2D), entry(U64, "M", &[0, 0, 1])]);
        assert_eq!(
            message(kdbx4(&[(KDF_PARAMS, short_memory)])),
            "The vault file's header is damaged: its key derivation parameter 'M' is 3 bytes \
             long, and the number it holds takes 8."
        );
        let short_lanes = dictionary(&[entry(U32, "P", &[1])]);
        assert!(
            message(kdbx4(&[(KDF_PARAMS, short_lanes)]))
                .contains("key derivation parameter 'P' is 1 bytes long")
        );
        let short_custom = dictionary(&[entry(U64, "plugin", &[])]);
        assert!(
            message(kdbx4(&[(PUBLIC_CUSTOM_DATA, short_custom)]))
                .contains("custom data value 'plugin' is 0 bytes long")
        );
        assert!(
            message(kdbx4(&[(COMPRESSION, vec![1, 0])]))
                .contains("compression field is 2 bytes long, and the number it holds takes 4")
        );
        assert!(message(kdbx3_file(&[1, 2, 3])).contains("transform rounds field is 3 bytes long"));
    }

    #[test]
    fn limits_name_the_setting_that_is_over() {
        let limits = KdfLimits::default();
        let argon2 = |memory_bytes, passes, lanes| KdfParams::Argon2 {
            variant: Argon2Variant::Argon2d,
            memory_bytes,
            passes,
            lanes,
        };
        // At the limit is within it.
        assert_eq!(limits.check(&argon2(GIB, 1000, 64)), Ok(()));
        assert_eq!(
            limits.check(&KdfParams::Aes {
                rounds: 4_000_000_000
            }),
            Ok(())
        );

        let over = limits.check(&argon2(GIB + 1, 1, 1)).unwrap_err();
        assert_eq!(over.parameter, KdfParameter::Argon2Memory);
        assert_eq!((over.asked, over.limit), (GIB + 1, GIB));

        let over = limits
            .check(&argon2(MIB, u64::from(u32::MAX), 1))
            .unwrap_err();
        assert_eq!(over.parameter, KdfParameter::Argon2Passes);
        assert_eq!(
            over.to_string(),
            "This vault's key derivation asks for 4294967295 Argon2 passes, and at most 1000 \
             are run here. Lower it in the vault's key derivation settings with a KeePass app, \
             then open the vault again."
        );

        let over = limits.check(&argon2(MIB, 2, 1024)).unwrap_err();
        assert_eq!(over.parameter, KdfParameter::Argon2Lanes);
        assert!(over.to_string().contains("asks for 1024 Argon2 lanes"));

        let over = limits
            .check(&KdfParams::Aes { rounds: u64::MAX })
            .unwrap_err();
        assert_eq!(over.parameter, KdfParameter::AesRounds);
        assert!(
            over.to_string()
                .contains("asks for 18446744073709551615 AES-KDF rounds, and at most 4000000000")
        );
    }

    #[test]
    fn a_lower_memory_ceiling_is_named_in_its_unit() {
        let limits = KdfLimits::default().with_argon2_memory(64 * MIB);
        let params = KdfParams::Argon2 {
            variant: Argon2Variant::Argon2d,
            memory_bytes: 256 * MIB,
            passes: 2,
            lanes: 2,
        };
        assert_eq!(
            limits.check(&params).unwrap_err().to_string(),
            "This vault's key derivation asks for 256 MiB of memory, and at most 64 MiB can be \
             used here. Lower it in the vault's key derivation settings with a KeePass app, \
             then open the vault again."
        );
        assert_eq!(size(1536 * KIB), "1536 KiB");
        assert_eq!(size(1000), "1000 bytes");
        assert_eq!(size(0), "0 bytes");
    }

    #[test]
    fn check_kdf_limits_passes_what_it_cannot_read() {
        assert!(check_kdf_limits(b"garbage", &KdfLimits::default()).is_ok());
        let over = kdbx4_file(argon2_dictionary(2 * GIB, 2, 1));
        assert!(matches!(
            check_kdf_limits(&over, &KdfLimits::default()),
            Err(OpenError::KdfLimit(KdfLimitExceeded {
                parameter: KdfParameter::Argon2Memory,
                ..
            }))
        ));
    }
}
