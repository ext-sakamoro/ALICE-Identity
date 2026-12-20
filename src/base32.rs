//! Base32 text for bytes a person or a QR code carries: RFC 4648 section 6 (upper case, no padding)
//! for whole artifacts, and the Crockford alphabet for short codes read aloud.
//!
//! The RFC 4648 alphabet is upper-case letters and digits, all inside the QR code alphanumeric mode
//! (which also holds the `:` and `-` of the text prefixes), so a contact card or an invite fits a QR
//! code at 5.5 bits per character. Decoding accepts only that alphabet in upper case, without padding,
//! and refuses trailing bits that are not zero, so every text has exactly one decoding and every byte
//! string exactly one text.

/// RFC 4648 section 6
const RFC4648: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// Crockford's base32 (no I, L, O, U, so a code read aloud is not misread)
const CROCKFORD: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// The RFC 4648 base32 text of `bytes`, upper case and without padding
#[must_use]
pub fn encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(5) * 8);
    let mut acc: u32 = 0;
    let mut bits = 0u32;
    for &b in bytes {
        acc = (acc << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(char::from(RFC4648[((acc >> bits) & 31) as usize]));
        }
    }
    if bits > 0 {
        out.push(char::from(RFC4648[((acc << (5 - bits)) & 31) as usize]));
    }
    out
}

/// The bytes of an RFC 4648 base32 text written by [`encode`]
///
/// `None` for any other text (a
/// character outside the upper-case alphabet, padding, a length no byte string encodes to, or
/// trailing bits that are not zero)
#[must_use]
pub fn decode(text: &str) -> Option<Vec<u8>> {
    // a byte string of n bytes encodes to ceil(8n / 5) characters; the lengths 1, 3 and 6 (mod 8)
    // are never produced
    if matches!(text.len() % 8, 1 | 3 | 6) {
        return None;
    }
    let mut out = Vec::with_capacity(text.len() * 5 / 8);
    let mut acc: u32 = 0;
    let mut bits = 0u32;
    for c in text.bytes() {
        let v = RFC4648.iter().position(|&a| a == c)?;
        acc = (acc << 5) | u32::try_from(v).expect("an index below 32");
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from((acc >> bits) & 0xff).expect("masked to a byte"));
        }
        acc &= (1 << bits) - 1;
    }
    (acc == 0).then_some(out)
}

/// The Crockford base32 text of the first `chars * 5` bits of `bytes`, most significant bit first
///
/// # Panics
/// When `bytes` holds fewer than `chars * 5` bits.
#[must_use]
pub fn crockford_prefix(bytes: &[u8], chars: usize) -> String {
    assert!(
        bytes.len() * 8 >= chars * 5,
        "not enough bits for {chars} characters"
    );
    (0..chars)
        .map(|i| {
            let start = i * 5;
            let mut v = 0usize;
            for bit in start..start + 5 {
                v = (v << 1) | usize::from((bytes[bit / 8] >> (7 - bit % 8)) & 1);
            }
            char::from(CROCKFORD[v])
        })
        .collect()
}

/// The symbols of a Crockford check symbol for the values 32 to 36 (values 0 to 31 use [`CROCKFORD`])
const CROCKFORD_CHECK_EXTRA: &[u8; 5] = b"*~$=U";

/// The value of one Crockford data symbol as decoding reads it: upper or lower case, `O` read as
/// `0`, `I` and `L` read as `1`; `None` for `U` and every other character
const fn crockford_value(c: u8) -> Option<u8> {
    let c = c.to_ascii_uppercase();
    match c {
        b'O' => Some(0),
        b'I' | b'L' => Some(1),
        b'0'..=b'9' => Some(c - b'0'),
        b'A'..=b'H' => Some(c - b'A' + 10),
        b'J' | b'K' => Some(c - b'J' + 18),
        b'M' | b'N' => Some(c - b'M' + 20),
        b'P'..=b'T' => Some(c - b'P' + 22),
        b'V'..=b'Z' => Some(c - b'V' + 27),
        _ => None,
    }
}

/// The Crockford base32 text of `bytes`: upper case, no padding, no `-`, bits most significant
/// first, and the last symbol completed with zero bits
///
/// This is the one text [`crockford_decode`] reads back to `bytes`; other spellings it accepts
/// (lower case, `O`, `I`, `L`, `-`) are never written.
#[must_use]
pub fn crockford_encode(bytes: &[u8]) -> String {
    crockford_text(&values_of_bytes(bytes))
}

/// The 5-bit values of `bytes`, most significant bit first, the last completed with zero bits
fn values_of_bytes(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len().div_ceil(5) * 8);
    let mut acc: u32 = 0;
    let mut bits = 0u32;
    for &b in bytes {
        acc = (acc << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(((acc >> bits) & 31).to_le_bytes()[0]);
        }
        acc &= (1 << bits) - 1;
    }
    if bits > 0 {
        out.push(((acc << (5 - bits)) & 31).to_le_bytes()[0]);
    }
    out
}

/// The Crockford text of a list of 5-bit values
fn crockford_text(values: &[u8]) -> String {
    values
        .iter()
        .map(|&v| char::from(CROCKFORD[usize::from(v & 31)]))
        .collect()
}

/// The values of the data symbols of a Crockford text, `-` skipped; `None` for any other character
fn crockford_values(text: &str) -> Option<Vec<u8>> {
    text.bytes()
        .filter(|&c| c != b'-')
        .map(crockford_value)
        .collect()
}

/// The bytes of a list of 5-bit values; `None` for a count no byte string encodes to or trailing
/// bits that are not zero
fn bytes_of_values(values: &[u8]) -> Option<Vec<u8>> {
    if matches!(values.len() % 8, 1 | 3 | 6) {
        return None;
    }
    let mut out = Vec::with_capacity(values.len() * 5 / 8);
    let mut acc: u32 = 0;
    let mut bits = 0u32;
    for &v in values {
        acc = (acc << 5) | u32::from(v);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits).to_le_bytes()[0]);
        }
        acc &= (1 << bits) - 1;
    }
    (acc == 0).then_some(out)
}

/// The bytes of a Crockford base32 text
///
/// Reads the text as Crockford's specification does: upper or lower case, `O` as `0`, `I` and `L`
/// as `1`, and `-` ignored anywhere. `None` for any other character (`U` included), a symbol count
/// no byte string encodes to, or trailing bits that are not zero.
#[must_use]
pub fn crockford_decode(text: &str) -> Option<Vec<u8>> {
    bytes_of_values(&crockford_values(text)?)
}

/// The Crockford check symbol of a list of data values: the number they spell in base 32,
/// modulo 37
fn crockford_check_value(values: &[u8]) -> u8 {
    // r < 37 and v < 32, so r * 32 + v < 1216 fits a u16 and the remainder fits a byte
    values.iter().fold(0u8, |r, &v| {
        ((u16::from(r) * 32 + u16::from(v)) % 37).to_le_bytes()[0]
    })
}

/// The symbol for a check value in `0..37`
fn crockford_check_char(value: u8) -> char {
    let v = usize::from(value % 37);
    char::from(if v < 32 {
        CROCKFORD[v]
    } else {
        CROCKFORD_CHECK_EXTRA[v - 32]
    })
}

/// [`crockford_encode`] followed by one check symbol: the number the data symbols spell in base 32,
/// modulo 37, written with the 32 data symbols and `*`, `~`, `$`, `=`, `U` for 32 to 36
///
/// 37 is prime and divides neither a symbol difference (1 to 31), 32, nor 31, so changing one data
/// symbol, or swapping two adjacent data symbols that differ, always changes the check symbol.
#[must_use]
pub fn crockford_encode_checked(bytes: &[u8]) -> String {
    let values = values_of_bytes(bytes);
    let mut text = crockford_text(&values);
    text.push(crockford_check_char(crockford_check_value(&values)));
    text
}

/// The bytes of a text written by [`crockford_encode_checked`]
///
/// The data symbols are read as in [`crockford_decode`]; the last symbol is the check symbol (the
/// same readings, plus `*`, `~`, `$`, `=`, and `U` or `u`). `None` when there is no check symbol,
/// a character is outside both alphabets, the check symbol does not match, or the data symbols
/// decode to no byte string.
#[must_use]
pub fn crockford_decode_checked(text: &str) -> Option<Vec<u8>> {
    let symbols: Vec<u8> = text.bytes().filter(|&c| c != b'-').collect();
    let (&check, data) = symbols.split_last()?;
    let check = if let Some(v) = crockford_value(check) {
        v
    } else {
        let upper = check.to_ascii_uppercase();
        CROCKFORD_CHECK_EXTRA
            .iter()
            .zip(32u8..)
            .find_map(|(&c, v)| (c == upper).then_some(v))?
    };
    let values: Vec<u8> = data
        .iter()
        .map(|&c| crockford_value(c))
        .collect::<Option<_>>()?;
    if crockford_check_value(&values) != check {
        return None;
    }
    bytes_of_values(&values)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 4648 section 10 test vectors (upper case, padding removed)
    #[test]
    fn rfc4648_vectors() {
        for (plain, text) in [
            ("", ""),
            ("f", "MY"),
            ("fo", "MZXQ"),
            ("foo", "MZXW6"),
            ("foob", "MZXW6YQ"),
            ("fooba", "MZXW6YTB"),
            ("foobar", "MZXW6YTBOI"),
        ] {
            assert_eq!(encode(plain.as_bytes()), text);
            assert_eq!(decode(text).as_deref(), Some(plain.as_bytes()));
        }
    }

    #[test]
    fn decode_refuses_other_texts() {
        for bad in ["my", "MY=", "M", "MZX", "MZXW6Y", "MZ", "MZ1W", "MZ W6"] {
            assert_eq!(decode(bad), None, "{bad:?}");
        }
        // "MZ" would be 0x66 with non-zero trailing bits
        assert_eq!(decode("MZ"), None);
    }

    #[test]
    fn every_length_round_trips() {
        let bytes: Vec<u8> = (0..=255).collect();
        for n in 0..64 {
            let t = encode(&bytes[..n]);
            assert_eq!(decode(&t).as_deref(), Some(&bytes[..n]));
        }
    }

    #[test]
    fn crockford_reads_bits_most_significant_first() {
        assert_eq!(
            crockford_prefix(&[0x00, 0x00, 0x00, 0x00, 0x00], 8),
            "00000000"
        );
        assert_eq!(
            crockford_prefix(&[0xff, 0xff, 0xff, 0xff, 0xff], 8),
            "ZZZZZZZZ"
        );
        // 0b00001_00010_00011_00100_00101_00110_00111_01000
        assert_eq!(
            crockford_prefix(&[0x08, 0x86, 0x42, 0x98, 0xe8], 8),
            "12345678"
        );
    }
}
