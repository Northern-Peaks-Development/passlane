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

use keepass_ng::db::{TOTP, TOTPError};
use std::str::FromStr;

/// The number of digits of a code when the URL has no `digits` parameter.
pub(crate) const DEFAULT_DIGITS: u32 = 6;

/// Parse an `otpauth://` URL into keepass-ng's `TOTP`, with the key-URI
/// defaults for the parameters the URL leaves out. A parameter the URL
/// does carry is taken as it is, valid or not: `digits=8` stays 8, and
/// `digits=` or `digits=six` is the parse error it always was.
///
/// The URL carries the seed. This reads the query in place and makes no
/// copy of it, so the caller's zeroization of the URL still covers
/// everything (the returned `TOTP` zeroizes itself on drop).
pub(crate) fn parse_otp_url(url: &str) -> Result<TOTP, TOTPError> {
    let mut totp = TOTP::from_str(url)?;
    if !has_query_parameter(url, "digits") {
        totp.digits = DEFAULT_DIGITS;
    }
    Ok(totp)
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
}
