//! Reading a stored `otpauth://` URL with the defaults of the key-URI
//! format (passlane#177).
//!
//! The format makes three parameters optional: `digits` (6 when left out),
//! `period` (30) and `algorithm` (SHA1). Other KeePass clients, migration
//! tools and the websites' own QR codes leave them out all the time.
//! keepass-ng 0.12 reads a missing `digits` as 8, which gives codes of the
//! wrong length, so every read of a stored URL goes through
//! [`parse_otp_url`]. Nothing here changes the stored URL: an entry that
//! another client wrote is read as that client reads it and stays as it is.
//!
//! keepass-ng also hands on the label as it stands in the URL's path,
//! percent-encoded, while it decodes the issuer (passlane#222). The label
//! is decoded here, once, so everything above this module has it as text.

use keepass_ng::db::{TOTP, TOTPError};
use percent_encoding::percent_decode_str;
use std::str::FromStr;

/// The number of digits of a code when the URL has no `digits` parameter.
pub(crate) const DEFAULT_DIGITS: u32 = 6;

/// Parse an `otpauth://` URL into keepass-ng's `TOTP`, with the key-URI
/// defaults for the parameters the URL leaves out. A parameter the URL
/// does carry is taken as it is, valid or not: `digits=8` stays 8, and
/// `digits=` or `digits=six` is the parse error it always was.
///
/// The label is the text the URL's path encodes: `Example%20Mail` is
/// `Example Mail`, and `100%2525` is `100%25`.
///
/// The URL carries the seed. This reads the query in place and makes no
/// copy of it, so the caller's zeroization of the URL still covers
/// everything (the returned `TOTP` zeroizes itself on drop).
pub(crate) fn parse_otp_url(url: &str) -> Result<TOTP, TOTPError> {
    let mut totp = TOTP::from_str(url)?;
    if !has_query_parameter(url, "digits") {
        totp.digits = DEFAULT_DIGITS;
    }
    if let Some(label) = decoded_label(&totp.label) {
        totp.label = label;
    }
    Ok(totp)
}

/// The text of a percent-encoded label, decoded once. A `%` that no two
/// hex digits follow is a literal `%`, and a `+` is a plus: the label is a
/// path, not a query. `None` when the bytes are no UTF-8 text; the label
/// then stays as the URL has it.
fn decoded_label(encoded: &str) -> Option<String> {
    percent_decode_str(encoded)
        .decode_utf8()
        .ok()
        .map(|label| label.into_owned())
}

/// What a list shows of a stored `otpauth://` URL: everything but the seed.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct OtpMetadata {
    pub label: String,
    pub issuer: Option<String>,
}

impl OtpMetadata {
    fn of(totp: &TOTP) -> Self {
        Self {
            label: totp.label.clone(),
            issuer: totp.issuer.clone(),
        }
    }
}

/// The seed that stands in for the URL's own while its other parts are
/// parsed: 16 base32 characters, ten bytes, so it reads back as written.
const STAND_IN_SEED: &str = "PASSLANESTANDINA";
/// The stand-in for a `secret` parameter that a later one overrides.
const STAND_IN_OVERRIDDEN: &str = "PASSLANESTANDINB";

/// The label and the issuer of an `otpauth://` URL, for a list and for
/// deciding whether an entry is a one-time-password entry at all. It is
/// `Ok` exactly when [`parse_otp_url`] is, with the same label and issuer.
///
/// [`parse_otp_url`] hands the whole URL to a URL parser, which builds
/// its own copies of it, the seed included, and frees them as they are.
/// A list reads every entry and needs no seed, so this parses a copy of
/// the URL in which a stand-in has taken the seed's place, and checks the
/// seed itself where it lies: it is valid when each of its characters is
/// one of base32's.
///
/// The parser has the last word on what the URL's parameters are. When it
/// did not read the stand-in as the seed (a URL whose query this function
/// reads differently), the URL is parsed whole, as before.
pub(crate) fn parse_otp_url_metadata(url: &str) -> Result<OtpMetadata, TOTPError> {
    let whole = |url: &str| parse_otp_url(url).map(|totp| OtpMetadata::of(&totp));
    let Some(SeedReplaced {
        url: without_seed,
        seed_is_base32,
    }) = replace_seed(url)
    else {
        // No `secret` parameter was found: there is nothing to keep out
        // of the parser, and it says what the URL is.
        return whole(url);
    };
    match parse_otp_url(&without_seed) {
        Ok(totp) if totp.get_secret() == STAND_IN_SEED => {
            if seed_is_base32 {
                Ok(OtpMetadata::of(&totp))
            } else {
                Err(TOTPError::Base32)
            }
        }
        // The parser took something else for the seed, or found none.
        Ok(_) | Err(TOTPError::Base32 | TOTPError::MissingField(_)) => whole(url),
        // A URL that is none, another scheme, a period or a digit count
        // that is no number: none of these depends on the seed.
        Err(e) => Err(e),
    }
}

/// A URL with stand-ins for the values of its `secret` parameters.
struct SeedReplaced {
    url: String,
    /// Whether the value the parser takes for the seed, the last `secret`
    /// parameter's, is base32 text.
    seed_is_base32: bool,
}

/// `url` with the value of every `secret` parameter replaced, the last
/// one's by [`STAND_IN_SEED`]. `None` when the query has no such
/// parameter. The values are read in place; no copy of one is made.
fn replace_seed(url: &str) -> Option<SeedReplaced> {
    // The URL parser drops the spaces and control characters that end a
    // URL, so they are no part of the last parameter's value.
    let end = url.trim_end_matches(|c: char| c <= ' ').len();
    let end = url[..end].find('#').unwrap_or(end);
    let query_start = url[..end].find('?')? + 1;

    // The value of each `secret` parameter, as a range of `url`.
    let mut values = Vec::new();
    let mut pair_start = query_start;
    for pair in url[query_start..end].split('&') {
        if let Some((key, value)) = pair.split_once('=') {
            if component_bytes(key).eq("secret".bytes()) {
                let value_start = pair_start + key.len() + 1;
                values.push(value_start..value_start + value.len());
            }
        } else if component_bytes(pair).eq("secret".bytes()) {
            // A parameter without `=` has an empty value.
            values.push(pair_start + pair.len()..pair_start + pair.len());
        }
        pair_start += pair.len() + 1;
    }
    let seed = values.last()?.clone();
    let seed_is_base32 = component_bytes(&url[seed]).all(is_base32_byte);

    let mut replaced = String::with_capacity(url.len() + values.len() * STAND_IN_SEED.len());
    let mut copied = 0;
    for (index, value) in values.iter().enumerate() {
        replaced.push_str(&url[copied..value.start]);
        replaced.push_str(if index + 1 == values.len() {
            STAND_IN_SEED
        } else {
            STAND_IN_OVERRIDDEN
        });
        copied = value.end;
    }
    replaced.push_str(&url[copied..]);
    Some(SeedReplaced {
        url: replaced,
        seed_is_base32,
    })
}

/// The characters keepass-ng's seed decoding accepts (RFC 4648 base32
/// with padding): upper-case letters, the digits 2 to 7, and `=` in any
/// place. It accepts text of any length made of these.
fn is_base32_byte(byte: u8) -> bool {
    byte.is_ascii_uppercase() || (b'2'..=b'7').contains(&byte) || byte == b'='
}

/// The bytes of a query component as the URL parser hands them on: tabs
/// and line breaks are dropped (it removes them from the whole URL), `+`
/// is a space, and `%` with two hex digits is the byte they name.
fn component_bytes(raw: &str) -> impl Iterator<Item = u8> + '_ {
    let mut bytes = raw
        .bytes()
        .filter(|byte| !matches!(byte, b'\t' | b'\n' | b'\r'));
    std::iter::from_fn(move || match bytes.next()? {
        b'+' => Some(b' '),
        b'%' => {
            let mut ahead = bytes.clone();
            match (
                ahead.next().and_then(hex_value),
                ahead.next().and_then(hex_value),
            ) {
                (Some(high), Some(low)) => {
                    bytes = ahead;
                    Some(high << 4 | low)
                }
                _ => Some(b'%'),
            }
        }
        byte => Some(byte),
    })
}

/// Whether the URL's query has a parameter with this name, read the way
/// keepass-ng's parser reads it (a percent-encoded name is decoded, `+` is
/// a space), so the answer agrees with which parameters that parser saw.
fn has_query_parameter(url: &str, name: &str) -> bool {
    let without_fragment = url.split('#').next().unwrap_or(url);
    let Some((_, query)) = without_fragment.split_once('?') else {
        return false;
    };
    query
        .split('&')
        .map(|pair| pair.split_once('=').map_or(pair, |(key, _)| key))
        .any(|key| decoded_equals(key, name))
}

/// `encoded`, percent-decoded as a query component, equals `plain`.
/// Compared byte by byte without building the decoded text.
fn decoded_equals(encoded: &str, plain: &str) -> bool {
    let mut encoded = encoded.bytes();
    let mut plain = plain.bytes();
    loop {
        let byte = match encoded.next() {
            None => return plain.next().is_none(),
            Some(b'+') => b' ',
            Some(b'%') => {
                // Read the two digits from a copy: a `%` that no two hex
                // digits follow is a literal `%`, and what follows it is
                // read again as ordinary bytes.
                let mut ahead = encoded.clone();
                match (
                    ahead.next().and_then(hex_value),
                    ahead.next().and_then(hex_value),
                ) {
                    (Some(high), Some(low)) => {
                        encoded = ahead;
                        high << 4 | low
                    }
                    _ => b'%',
                }
            }
            Some(byte) => byte,
        };
        if plain.next() != Some(byte) {
            return false;
        }
    }
}

fn hex_value(byte: u8) -> Option<u8> {
    (byte as char).to_digit(16).map(|digit| digit as u8)
}

#[cfg(test)]
mod tests {
    use super::*;
    use keepass_ng::db::TOTPAlgorithm;

    /// The seed of the RFC 6238 test vectors for SHA1: the ASCII text
    /// `12345678901234567890`, in base32.
    const RFC_SECRET_SHA1: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    /// The SHA256 seed (`12345678901234567890123456789012`, 32 bytes).
    const RFC_SECRET_SHA256: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA====";

    /// RFC 6238, appendix B: the time and the 8-digit SHA1 code. A 6-digit
    /// code is the same number modulo 10^6: the last six digits.
    const RFC_SHA1_VECTORS: [(u64, &str); 6] = [
        (59, "94287082"),
        (1111111109, "07081804"),
        (1111111111, "14050471"),
        (1234567890, "89005924"),
        (2000000000, "69279037"),
        (20000000000, "65353130"),
    ];

    fn url(parameters: &str) -> String {
        format!("otpauth://totp/Example:alice@example.com?secret={RFC_SECRET_SHA1}{parameters}")
    }

    /// The codes of `url` are the 6-digit SHA1 codes of the RFC's vectors,
    /// which also pins the 30-second period: the vectors' times fall in
    /// the windows the RFC names only with that step.
    fn assert_six_digit_rfc_codes(url: &str) {
        let totp = parse_otp_url(url).unwrap_or_else(|e| panic!("{url}: {e:?}"));
        assert_eq!(totp.digits, 6, "{url}");
        assert_eq!(totp.period, 30, "{url}");
        assert_eq!(totp.algorithm, TOTPAlgorithm::Sha1, "{url}");
        for (time, eight_digits) in RFC_SHA1_VECTORS {
            assert_eq!(
                totp.value_at(time).code,
                &eight_digits[2..],
                "{url} at {time}"
            );
        }
    }

    #[test]
    fn a_url_without_digits_gives_six_digit_codes() {
        assert_six_digit_rfc_codes(&url("&issuer=Example&period=30&algorithm=SHA1"));
    }

    #[test]
    fn a_url_without_period_has_a_30_second_period() {
        assert_six_digit_rfc_codes(&url("&issuer=Example&digits=6&algorithm=SHA1"));
    }

    #[test]
    fn a_url_without_algorithm_is_sha1() {
        assert_six_digit_rfc_codes(&url("&issuer=Example&digits=6&period=30"));
    }

    #[test]
    fn a_url_with_none_of_the_three_has_all_the_defaults() {
        assert_six_digit_rfc_codes(&url("&issuer=Example"));
        // The shortest URL a client writes: the secret alone.
        assert_six_digit_rfc_codes(&url(""));
        // The secret is not the first parameter.
        assert_six_digit_rfc_codes(&format!(
            "otpauth://totp/Example:alice?issuer=Example&secret={RFC_SECRET_SHA1}"
        ));
    }

    #[test]
    fn a_digits_parameter_in_the_url_is_kept() {
        let totp = parse_otp_url(&url("&digits=8")).unwrap();
        assert_eq!(totp.digits, 8);
        for (time, eight_digits) in RFC_SHA1_VECTORS {
            assert_eq!(totp.value_at(time).code, eight_digits);
        }
        assert_eq!(parse_otp_url(&url("&digits=7")).unwrap().digits, 7);
        // A percent-encoded name is the same parameter to the parser.
        assert_eq!(parse_otp_url(&url("&%64igits=8")).unwrap().digits, 8);
    }

    #[test]
    fn the_other_parameters_in_the_url_are_kept() {
        // RFC 6238's SHA256 vector at 59 seconds, with no digits named.
        let totp = parse_otp_url(&format!(
            "otpauth://totp/x?secret={RFC_SECRET_SHA256}&algorithm=SHA256"
        ))
        .unwrap();
        assert_eq!(totp.algorithm, TOTPAlgorithm::Sha256);
        assert_eq!(totp.digits, 6);
        assert_eq!(totp.value_at(59).code, "119246");

        // A 60-second period: 59 is still in the first window, whose code
        // the RFC does not list, so compare with the window's start.
        let totp = parse_otp_url(&url("&period=60")).unwrap();
        assert_eq!(totp.period, 60);
        assert_eq!(totp.digits, 6);
        assert_eq!(totp.value_at(59).code, totp.value_at(0).code);
        assert_ne!(totp.value_at(59).code, totp.value_at(60).code);
    }

    #[test]
    fn a_digits_parameter_that_is_no_number_is_still_an_error() {
        for parameters in ["&digits=", "&digits=six", "&digits"] {
            assert!(
                matches!(
                    parse_otp_url(&url(parameters)),
                    Err(TOTPError::IntFormat(_))
                ),
                "{parameters}"
            );
        }
    }

    #[test]
    fn digits_elsewhere_in_the_url_is_not_the_parameter() {
        // In the label, in a value, as part of a longer name, in the
        // fragment: none of them is a `digits` parameter.
        for url in [
            format!("otpauth://totp/digits=8?secret={RFC_SECRET_SHA1}"),
            format!("otpauth://totp/x?secret={RFC_SECRET_SHA1}&issuer=digits=8"),
            format!("otpauth://totp/x?secret={RFC_SECRET_SHA1}&mydigits=8&digits2=8"),
            format!("otpauth://totp/x?secret={RFC_SECRET_SHA1}#digits=8"),
            format!("otpauth://totp/x?secret={RFC_SECRET_SHA1}#?digits=8"),
        ] {
            assert_eq!(parse_otp_url(&url).unwrap().digits, 6, "{url}");
        }
    }

    #[test]
    fn has_query_parameter_reads_names_as_the_parser_does() {
        assert!(has_query_parameter("otpauth://totp/x?digits=6", "digits"));
        assert!(has_query_parameter("otpauth://totp/x?a=1&digits", "digits"));
        assert!(has_query_parameter(
            "otpauth://totp/x?%64%69gits=6",
            "digits"
        ));
        assert!(!has_query_parameter("otpauth://totp/x", "digits"));
        assert!(!has_query_parameter("otpauth://totp/x?", "digits"));
        assert!(!has_query_parameter("otpauth://totp/x?Digits=6", "digits"));
        assert!(!has_query_parameter(
            "otpauth://totp/x?digit%73%=6",
            "digits"
        ));
        assert!(!has_query_parameter(
            "otpauth://totp/x?digits%2=6",
            "digits"
        ));
        assert!(decoded_equals("a+b", "a b"));
        assert!(decoded_equals("100%", "100%"));
        assert!(decoded_equals("%zz", "%zz"));
        assert!(!decoded_equals("digit", "digits"));
        assert!(!decoded_equals("digitss", "digits"));
    }

    // --- The label, decoded ---

    #[test]
    fn the_label_is_percent_decoded_once() {
        for (in_url, label) in [
            ("Example%20Mail", "Example Mail"),
            ("Example%20Mail:alice%20smith", "Example Mail:alice smith"),
            // The separator may be encoded too.
            ("Example%3A%20alice", "Example: alice"),
            ("a%2Fb%3Fc%23d", "a/b?c#d"),
            ("100%25", "100%"),
            ("100%2525", "100%25"),
            ("Example%2520Mail", "Example%20Mail"),
            ("K%C3%A4ytt%C3%A4j%C3%A4:%C3%85sa", "Käyttäjä:Åsa"),
            // Clients that write the label without encoding it.
            ("Example Mail:alice", "Example Mail:alice"),
            ("Käyttäjä:Åsa", "Käyttäjä:Åsa"),
            ("100%", "100%"),
            ("50% off", "50% off"),
            // The label is a path, where a plus is a plus.
            ("alice+work@example.com", "alice+work@example.com"),
            // No UTF-8 text: left as it is.
            ("caf%E9%20bar", "caf%E9%20bar"),
        ] {
            let url = format!("otpauth://totp/{in_url}?secret={RFC_SECRET_SHA1}&issuer=a%2520b");
            let totp = parse_otp_url(&url).unwrap();
            assert_eq!(totp.label, label, "{url}");
            assert_eq!(totp.issuer.as_deref(), Some("a%20b"), "{url}");
            assert_eq!(parse_otp_url_metadata(&url).unwrap().label, label, "{url}");
        }
    }

    // --- The label and the issuer, read without the seed ---

    /// The two reads agree on `url`: both fail, or both give the same
    /// label and issuer.
    fn assert_metadata_agrees(url: &str) {
        let whole = parse_otp_url(url).map(|totp| OtpMetadata::of(&totp));
        let metadata = parse_otp_url_metadata(url);
        assert_eq!(metadata.as_ref().ok(), whole.as_ref().ok(), "{url:?}");
        assert_eq!(metadata.is_ok(), whole.is_ok(), "{url:?}");
    }

    #[test]
    fn metadata_is_the_label_and_the_issuer_of_the_whole_parse() {
        let metadata = parse_otp_url_metadata(&url("&issuer=Example%20Inc")).unwrap();
        assert_eq!(metadata.label, "Example:alice@example.com");
        assert_eq!(metadata.issuer.as_deref(), Some("Example Inc"));
        let metadata = parse_otp_url_metadata(&url("")).unwrap();
        assert_eq!(metadata.issuer, None);
    }

    #[test]
    fn metadata_agrees_with_the_whole_parse_on_urls_of_every_shape() {
        let s = RFC_SECRET_SHA1;
        let urls = [
            url(""),
            url("&issuer=Example&digits=8&period=60&algorithm=SHA256"),
            // The seed in other places of the query, and more than once.
            format!("otpauth://totp/a?issuer=b&secret={s}"),
            format!("otpauth://totp/a?issuer=b&secret={s}&digits=6"),
            format!("otpauth://totp/a?secret=not-base32&secret={s}"),
            format!("otpauth://totp/a?secret={s}&secret=not-base32"),
            format!("otpauth://totp/a?secret={s}&secret"),
            format!("otpauth://totp/a?secret={s}&secret="),
            "otpauth://totp/a?secret".to_string(),
            "otpauth://totp/a?secret=".to_string(),
            // Names and values the parser decodes.
            format!("otpauth://totp/a?%73ecret={s}"),
            format!("otpauth://totp/a?se%63ret={s}&issuer=x"),
            format!("otpauth://totp/a?sec\tret={s}"),
            format!("otpauth://totp/a?secret={}%3D%3D", &s[..14]),
            format!("otpauth://totp/a?secret=%47EZDGNBVGY3TQOJQ"),
            format!("otpauth://totp/a?secret=GEZD+GNBV"),
            format!("otpauth://totp/a?secret=GEZD%20GNBV"),
            format!("otpauth://totp/a?secret=GEZD\nGNBV"),
            format!("otpauth://totp/a?secret=GEZD%"),
            format!("otpauth://totp/a?secret=GEZD%zz"),
            format!("otpauth://totp/a?Secret={s}"),
            format!("otpauth://totp/a?secrets={s}"),
            // Seeds that are no base32: lower case, other characters,
            // text that is not ASCII.
            "otpauth://totp/a?secret=gezdgnbv".to_string(),
            "otpauth://totp/a?secret=GEZD1NBV".to_string(),
            "otpauth://totp/a?secret=GEZD8NBV".to_string(),
            "otpauth://totp/a?secret=GEZDäNBV".to_string(),
            "otpauth://totp/a?secret=GEZ=DGNB".to_string(),
            "otpauth://totp/a?secret=A".to_string(),
            "otpauth://totp/a?secret=========".to_string(),
            // What ends the query, and what ends the URL.
            format!("otpauth://totp/a?secret={s}#fragment"),
            format!("otpauth://totp/a?secret={s}#?secret=no"),
            format!("otpauth://totp/a#?secret={s}"),
            format!("otpauth://totp/a?secret={s} "),
            format!("otpauth://totp/a?secret={s}\n"),
            format!("  otpauth://totp/a?secret={s}\t \n"),
            format!("otpauth://totp/a?secret={s} x"),
            format!("otpauth://totp/a?b?secret={s}"),
            format!("otpauth://totp/a?b=c?secret={s}"),
            format!("otpauth://totp/a?=&&secret={s}&"),
            // Failures that have nothing to do with the seed.
            format!("https://totp/a?secret={s}"),
            format!("otpauth://totp/a?secret={s}&period=soon"),
            format!("otpauth://totp/a?period=soon&secret={s}"),
            format!("otpauth://totp/a?secret={s}&digits="),
            format!("otpauth://totp/a?secret={s}&algorithm=MD5"),
            format!("otpauth://totp/a?secret=not-base32&algorithm=MD5"),
            format!("otpauth://to tp:x/a?secret={s}"),
            format!("no url at all, secret={s}"),
            format!("?secret={s}"),
            String::new(),
            // Other shapes of the part before the query.
            format!("otpauth:a?secret={s}"),
            format!("otpauth://totp?secret={s}"),
            format!("OTPAUTH://totp/a?secret={s}"),
            format!("otpauth://totp/a%3Fsecret=x?secret={s}"),
        ];
        for url in &urls {
            assert_metadata_agrees(url);
        }
        // Every byte as a character of the seed, written out and as a
        // percent escape.
        for byte in 0..=255u8 {
            assert_metadata_agrees(&format!("otpauth://totp/a?secret=GEZD%{byte:02X}NBV"));
            if byte.is_ascii() {
                let c = byte as char;
                assert_metadata_agrees(&format!("otpauth://totp/a?secret=GEZD{c}NBV"));
                assert_metadata_agrees(&format!("otpauth://totp/a?secret=GEZDGNBV{c}"));
                assert_metadata_agrees(&format!("otpauth://totp/a?secre{c}={s}"));
            }
        }
    }

    #[test]
    fn the_seed_is_replaced_before_the_url_is_parsed() {
        let s = RFC_SECRET_SHA1;
        let replaced =
            replace_seed(&format!("otpauth://totp/a?secret=old&x=1&secret={s}#f")).expect("a seed");
        assert_eq!(
            replaced.url,
            format!("otpauth://totp/a?secret={STAND_IN_OVERRIDDEN}&x=1&secret={STAND_IN_SEED}#f")
        );
        assert!(replaced.seed_is_base32);
        assert!(!replaced.url.contains(s));

        // Of two `secret` parameters the parser takes the last: with the
        // stand-ins in place it reads the seed's stand-in, so the URL is
        // not parsed a second time with its seeds in it.
        let twice = format!("otpauth://totp/a?secret={s}&secret=GEZDGNBVGY3TQOJQ");
        let replaced = replace_seed(&twice).expect("a seed");
        assert_eq!(
            parse_otp_url(&replaced.url).unwrap().get_secret(),
            STAND_IN_SEED
        );
        assert_eq!(
            parse_otp_url(&twice).unwrap().get_secret(),
            "GEZDGNBVGY3TQOJQ"
        );

        let replaced = replace_seed("otpauth://totp/a?secret=lower").expect("a seed");
        assert!(!replaced.seed_is_base32);
        assert!(replace_seed("otpauth://totp/a?issuer=x").is_none());
        assert!(replace_seed("otpauth://totp/a").is_none());
        // The stand-ins read back as written, which is how the parse is
        // known to have taken one for the seed.
        for stand_in in [STAND_IN_SEED, STAND_IN_OVERRIDDEN] {
            let totp = parse_otp_url(&format!("otpauth://totp/a?secret={stand_in}")).unwrap();
            assert_eq!(totp.get_secret(), stand_in);
        }
    }

    /// A seed that happens to be the stand-in is a seed like any other.
    #[test]
    fn a_url_whose_seed_is_the_stand_in_is_read_like_any_other() {
        assert_metadata_agrees(&format!("otpauth://totp/a?secret={STAND_IN_SEED}"));
        assert_metadata_agrees(&format!(
            "otpauth://totp/a?secret={STAND_IN_SEED}&%73ecret=lower"
        ));
    }
}
