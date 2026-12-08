//! The recovery sheet's secret as it arrives pasted (passlane#88).
//!
//! The sheet's QR carries the phone-held key's secret, and the natural
//! mistake at an approval-response prompt is pasting it there: both ends
//! of the ceremony paste long opaque strings, and nothing else tells
//! them apart. The shapes do. A scanned sheet value is either the bare
//! 40-hex secret — what the sheet's QR carries today — or the same hex
//! inside the versioned payload `passlane-vkey:v=1;k=<hex>` that
//! passlane#48 reserves for the QR, which makes every scanned value
//! self-describing. Wherever the CLI recognizes a secret, both shapes
//! are accepted.

/// The prefix that marks a versioned recovery-sheet payload: what a
/// scanner reads off a sheet's QR once the QR carries the format
/// passlane#48 reserves — `passlane-vkey:v=1;k=<40 hex chars>`.
pub(crate) const PAYLOAD_PREFIX: &str = "passlane-vkey:";

/// A recovery-sheet secret is a 20-byte HMAC-SHA1 key: 40 hex
/// characters, the shape `ChallengeFactor::from_secret_hex` enforces. A
/// test here pins the two rules together, so this cannot drift from
/// core's.
const SECRET_HEX_LEN: usize = 40;

/// Whether a pasted value is a recovery-sheet secret (passlane#88):
/// exactly the 20-byte secret in hex — bare, as the sheet's QR carries
/// it, or wrapped in the versioned payload a scan of a versioned QR
/// yields. Whitespace is ignored (pasted secrets carry line breaks),
/// either case passes. Never true of an approval response: a response
/// envelope is base64url over binary bytes and never forty hex
/// characters, so recognizing a sheet secret cannot shadow a real
/// response.
///
/// Recognition only, and the paste is secret material: nothing here
/// copies it.
pub(crate) fn looks_like_sheet_secret(paste: &str) -> bool {
    match paste.trim().strip_prefix(PAYLOAD_PREFIX) {
        // The wrapped form: v=<digits>;k=<the secret's hex>.
        Some(payload) => payload_secret(payload).is_some_and(is_secret_hex),
        // The bare form.
        None => is_secret_hex(paste),
    }
}

/// Whether what has been read so far is the beginning of a
/// recovery-sheet secret and not yet all of it (passlane#109): hex
/// digits, fewer than the secret has — bare, or inside the versioned
/// payload, which may itself be cut anywhere. Whitespace is ignored.
///
/// This is what lets a prompt read a secret pasted over two lines on a
/// terminal that does not mark its pastes: after such a beginning, a
/// line break with more input already waiting is a break inside the
/// paste, not Enter. Nothing but a beginning qualifies — not a finished
/// secret, not an empty line, not anything with a character a secret
/// cannot hold — so input meant for a later prompt is never drawn in
/// behind a finished or a hopeless answer. An approval response never
/// qualifies either: a response is hundreds of base64url characters,
/// never fewer than forty hex digits.
pub(crate) fn is_unfinished_sheet_secret(so_far: &str) -> bool {
    let mut compact = zeroize::Zeroizing::new(String::with_capacity(so_far.len()));
    compact.extend(so_far.chars().filter(|c| !c.is_whitespace()));
    if compact.is_empty() {
        return false;
    }
    let hex = match compact.strip_prefix(PAYLOAD_PREFIX) {
        Some(payload) => match unfinished_payload_hex(payload) {
            Some(hex) => hex,
            None => return false,
        },
        // Cut inside the prefix itself.
        None if PAYLOAD_PREFIX.starts_with(compact.as_str()) => return true,
        None => compact.as_str(),
    };
    hex.len() < SECRET_HEX_LEN && hex.bytes().all(|b| b.is_ascii_hexdigit())
}

/// The hex read so far of a versioned payload that may be cut anywhere:
/// empty while the cut is before the secret, `None` when what is there
/// cannot become `v=<digits>;k=<hex>`.
fn unfinished_payload_hex(payload: &str) -> Option<&str> {
    let Some((version, rest)) = payload.split_once(';') else {
        // Still inside `v=<digits>`.
        let ok = "v=".starts_with(payload)
            || payload
                .strip_prefix("v=")
                .is_some_and(|digits| digits.bytes().all(|b| b.is_ascii_digit()));
        return ok.then_some("");
    };
    let digits = version.strip_prefix("v=")?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if "k=".starts_with(rest) {
        return Some("");
    }
    rest.strip_prefix("k=")
}

/// The secret a pasted or scanned sheet value carries, with the
/// versioned payload wrapper removed when present: the hex secret
/// itself, borrowed from the input, so unwrapping copies nothing of the
/// secret. A value with no wrapper (or one that does not parse) is
/// returned as it came, so the existing normalization and validation of
/// the recovery path apply unchanged.
pub(crate) fn unwrap_sheet_payload(paste: &str) -> &str {
    paste
        .trim()
        .strip_prefix(PAYLOAD_PREFIX)
        .and_then(payload_secret)
        .unwrap_or(paste)
}

/// The `k=` field of a versioned sheet payload, or `None` when the
/// payload is not the reserved shape.
fn payload_secret(payload: &str) -> Option<&str> {
    // `v=<digits>;k=<hex>`: the version may be any number, so a future
    // one is still recognized as a sheet value; the secret must clear
    // `is_secret_hex` exactly as a bare one.
    let (version, rest) = payload.split_once(';')?;
    let digits = version.strip_prefix("v=")?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let secret = rest.strip_prefix("k=")?;
    Some(secret.trim_end())
}

/// Whether `paste` is exactly a 20-byte secret in hex: `SECRET_HEX_LEN`
/// hex digits, whitespace between them ignored, in either case.
fn is_secret_hex(paste: &str) -> bool {
    let mut digits = 0;
    for c in paste.chars().filter(|c| !c.is_whitespace()) {
        if !c.is_ascii_hexdigit() {
            return false;
        }
        digits += 1;
    }
    digits == SECRET_HEX_LEN
}

#[cfg(test)]
mod tests {
    use super::*;
    use passlane_core::challenge::ChallengeFactor;

    /// The sheet secret of passlane#88's desk verification, as pasted at
    /// the response prompt.
    const SHEET: &str = "7241754c592f2bcee9ced8b12e5966d8a967db12";

    fn wrapped(secret: &str) -> String {
        format!("{PAYLOAD_PREFIX}v=1;k={secret}")
    }

    #[test]
    fn the_secret_is_recognized_however_it_arrives() {
        // The photographed QR's payload, bare ...
        assert!(looks_like_sheet_secret(SHEET));
        // ... with the whitespace a typed paste carries, in either case,
        // with the line breaks a terminal adds ...
        assert!(looks_like_sheet_secret(&format!("  {SHEET}\n")));
        assert!(looks_like_sheet_secret(&format!(
            "{} ",
            SHEET.to_uppercase()
        )));
        assert!(looks_like_sheet_secret(&format!(
            "7241 754c\n{}\n",
            &SHEET[8..]
        )));
        // ... and wrapped in the versioned payload a scan of a versioned
        // QR yields.
        assert!(looks_like_sheet_secret(&wrapped(SHEET)));
        assert!(looks_like_sheet_secret(&format!("{}\n", wrapped(SHEET))));
        assert!(looks_like_sheet_secret(&wrapped(&SHEET.to_uppercase())));
    }

    #[test]
    fn nothing_else_is_recognized() {
        // Not a secret of another length ...
        for near in [
            String::new(),
            "ab".to_string(),
            SHEET[..39].to_string(),
            format!("{SHEET}0"),
            "ab".repeat(41),
        ] {
            assert!(!looks_like_sheet_secret(&near), "recognized: {near:?}");
        }
        // ... not a secret with a non-hex character (a fullwidth digit
        // included — case folding must not smuggle it past) ...
        assert!(!looks_like_sheet_secret(&format!(
            "{}\u{FF11}",
            &SHEET[..39]
        )));
        assert!(!looks_like_sheet_secret(&format!("0x{SHEET}")));
        // ... and not a payload that does not parse: no version, a
        // version that is not a number, no k field, a k that is not the
        // secret's hex, or just the prefix.
        for broken in [
            format!("{PAYLOAD_PREFIX}v=1"),
            format!("{PAYLOAD_PREFIX}v=1;k="),
            format!("{PAYLOAD_PREFIX}v=1;k={}", &SHEET[..39]),
            format!("{PAYLOAD_PREFIX}v=x;k={SHEET}"),
            format!("{PAYLOAD_PREFIX};k={SHEET}"),
            format!("{PAYLOAD_PREFIX}{SHEET}"),
            PAYLOAD_PREFIX.to_string(),
            format!("not{PAYLOAD_PREFIX}v=1;k={SHEET}"),
        ] {
            assert!(!looks_like_sheet_secret(&broken), "recognized: {broken:?}");
        }
    }

    #[test]
    fn the_beginning_of_a_secret_is_unfinished() {
        // The first line of a two-line sheet (passlane#109), grouped or
        // not, in either case ...
        assert!(is_unfinished_sheet_secret(&SHEET[..20]));
        assert!(is_unfinished_sheet_secret("7241 754c 592f 2bce e9ce"));
        assert!(is_unfinished_sheet_secret(&SHEET[..39].to_uppercase()));
        assert!(is_unfinished_sheet_secret("a"));
        // ... and a versioned payload cut anywhere: inside the prefix,
        // the version, the field name or the secret.
        let payload = wrapped(SHEET);
        for cut in 1..payload.len() {
            assert!(
                is_unfinished_sheet_secret(&payload[..cut]),
                "not unfinished: {:?}",
                &payload[..cut]
            );
        }
    }

    #[test]
    fn a_finished_or_hopeless_answer_is_not_unfinished() {
        // Finished: nothing more belongs to it.
        assert!(!is_unfinished_sheet_secret(SHEET));
        assert!(!is_unfinished_sheet_secret(&format!("{SHEET}\n")));
        assert!(!is_unfinished_sheet_secret(&wrapped(SHEET)));
        // Too long already, empty, or holding what no secret holds: more
        // input would not make a secret of it.
        assert!(!is_unfinished_sheet_secret(&format!("{SHEET}0")));
        assert!(!is_unfinished_sheet_secret(""));
        assert!(!is_unfinished_sheet_secret(" \n"));
        assert!(!is_unfinished_sheet_secret("7241 754z"));
        assert!(!is_unfinished_sheet_secret("master password"));
        assert!(!is_unfinished_sheet_secret("https://approve.example/#r"));
        for broken in [
            format!("{PAYLOAD_PREFIX}x"),
            format!("{PAYLOAD_PREFIX}v=x"),
            format!("{PAYLOAD_PREFIX}v=1;j"),
            format!("{PAYLOAD_PREFIX};k="),
            format!("{PAYLOAD_PREFIX}v=1;k=72zz"),
            format!("{PAYLOAD_PREFIX}v=1;k={SHEET}0"),
            format!("not{PAYLOAD_PREFIX}"),
        ] {
            assert!(
                !is_unfinished_sheet_secret(&broken),
                "unfinished: {broken:?}"
            );
        }
    }

    #[test]
    fn unwrapping_returns_the_secret_a_payload_carries() {
        // The wrapped form yields the hex after k=, trailing whitespace
        // gone; the input itself is never copied.
        assert_eq!(unwrap_sheet_payload(&wrapped(SHEET)), SHEET);
        assert_eq!(
            unwrap_sheet_payload(&format!("{}\n", wrapped(SHEET))),
            SHEET
        );
        // A bare secret is returned as it came — whitespace and all, for
        // the recovery path's own normalization to handle.
        let bare = format!("  {SHEET} ");
        assert_eq!(unwrap_sheet_payload(&bare), bare);
        // A payload that does not parse is likewise returned whole: the
        // recovery rules reject it with their own precise message.
        let broken = format!("{PAYLOAD_PREFIX}v=x;k={SHEET}");
        assert_eq!(unwrap_sheet_payload(&broken), broken);
    }

    #[test]
    fn the_recognized_shape_is_what_from_secret_hex_accepts() {
        // The recognizer's rule is core's rule, kept honest here: what
        // looks like a sheet secret is a secret from_secret_hex accepts,
        // and nothing one character off does.
        assert!(ChallengeFactor::from_secret_hex(SHEET).is_ok());
        assert!(ChallengeFactor::from_secret_hex(unwrap_sheet_payload(&wrapped(SHEET))).is_ok());
        assert!(ChallengeFactor::from_secret_hex(&SHEET[..39]).is_err());
        assert!(ChallengeFactor::from_secret_hex(&format!("{SHEET}0")).is_err());
        assert!(ChallengeFactor::from_secret_hex(&format!("{}\u{FF11}", &SHEET[..39])).is_err());
    }
}
