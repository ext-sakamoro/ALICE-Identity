//! Crockford base32 with the mod-37 check symbol
//!
//! Expected texts come from Crockford's specification (<https://www.crockford.com/base32.html>)
//! computed by hand and by an independent Python script (integer arithmetic over the bit string),
//! not from this crate.

use alice_identity::base32::{
    crockford_decode, crockford_decode_checked, crockford_encode, crockford_encode_checked,
    crockford_prefix, encode,
};

const ALPHABET: &str = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// 20 bytes whose 32 five-bit groups are 0, 1, ..., 31
const EVERY_SYMBOL: [u8; 20] = [
    0x00, 0x44, 0x32, 0x14, 0xc7, 0x42, 0x54, 0xb6, 0x35, 0xcf, 0x84, 0x65, 0x3a, 0x56, 0xd7, 0xc6,
    0x75, 0xbe, 0x77, 0xdf,
];

/// The existing alphabets are unchanged: RFC 4648 and the one-way Crockford prefix
#[test]
fn existing_alphabets_unchanged() {
    assert_eq!(encode(&EVERY_SYMBOL), "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567");
    assert_eq!(crockford_prefix(&EVERY_SYMBOL, 32), ALPHABET);
    assert_eq!(crockford_encode(&EVERY_SYMBOL), ALPHABET);
}

/// (bytes, text, checked text): hand-written
#[test]
fn known_texts() {
    let cases: [(&[u8], &str, &str); 11] = [
        (&[], "", "0"),
        (&[0xff], "ZW", "ZWN"),
        (&[0x08, 0x86, 0x42, 0x98, 0xe8], "12345678", "12345678V"),
        (&[0; 5], "00000000", "000000000"),
        (&[0xff; 5], "ZZZZZZZZ", "ZZZZZZZZF"),
        // the five check symbols beyond the data alphabet
        (&[0x08], "10", "10*"),
        (&[0x24], "4G", "4G~"),
        (&[0x1b], "3C", "3C$"),
        (&[0x12], "28", "28="),
        (&[0x09], "14", "14U"),
        (&EVERY_SYMBOL, ALPHABET, "0123456789ABCDEFGHJKMNPQRSTVWXYZ?"),
    ];
    for (bytes, text, checked) in cases {
        assert_eq!(crockford_encode(bytes), text);
        assert_eq!(crockford_decode(text).as_deref(), Some(bytes));
        if !checked.ends_with('?') {
            assert_eq!(crockford_encode_checked(bytes), checked);
            assert_eq!(crockford_decode_checked(checked).as_deref(), Some(bytes));
        }
    }
}

/// Decoding reads the spellings the specification allows
#[test]
fn decode_reads_lenient_spellings() {
    for t in ["14", "i4", "I4", "l4", "L4", "1-4", "-14-"] {
        assert_eq!(crockford_decode(t), Some(vec![0x09]), "{t:?}");
    }
    for t in ["10", "1o", "1O", "1-0"] {
        assert_eq!(crockford_decode(t), Some(vec![0x08]), "{t:?}");
    }
    assert_eq!(crockford_decode("zw"), Some(vec![0xff]));
    for t in ["14U", "14u", "14-u", "i4u", "1-4-U"] {
        assert_eq!(crockford_decode_checked(t), Some(vec![0x09]), "{t:?}");
    }
    assert_eq!(crockford_decode_checked("10*"), Some(vec![0x08]));
}

/// Texts that decode to nothing
#[test]
fn decode_refuses_other_texts() {
    // U is a check symbol only; ! and * are outside the data alphabet; Z and ZZZ have a symbol
    // count no byte string encodes to; 0, 000 and 000000 have that count with zero trailing bits,
    // so only the count refuses them; ZX has the trailing bits 01
    for t in [
        "U4", "1U", "1!", "1*", "Z", "ZZZ", "ZZZZZZ", "0", "000", "000000", "ZX", "1 4",
    ] {
        assert_eq!(crockford_decode(t), None, "{t:?}");
    }
    // no check symbol; wrong check symbol; data that decodes to nothing; check symbol outside
    // both alphabets
    for t in ["", "-", "14V", "14*", "ZXN", "14!", "U14U"] {
        assert_eq!(crockford_decode_checked(t), None, "{t:?}");
    }
}

#[test]
fn every_length_round_trips() {
    let bytes: Vec<u8> = (0u8..=255)
        .map(|b| b.wrapping_mul(37).wrapping_add(11))
        .collect();
    for n in 0..64 {
        let b = &bytes[..n];
        assert_eq!(crockford_decode(&crockford_encode(b)).as_deref(), Some(b));
        assert_eq!(
            crockford_decode_checked(&crockford_encode_checked(b)).as_deref(),
            Some(b)
        );
    }
}

/// A deterministic spread of inputs for the counts below
fn inputs() -> Vec<Vec<u8>> {
    let mut x: u32 = 0x9e37_79b9;
    let mut out = Vec::new();
    for len in 1..=12usize {
        for _ in 0..24 {
            let v: Vec<u8> = (0..len)
                .map(|_| {
                    x ^= x << 13;
                    x ^= x >> 17;
                    x ^= x << 5;
                    x.to_le_bytes()[0]
                })
                .collect();
            out.push(v);
        }
    }
    out
}

/// Every single change of one data symbol to another is refused
#[test]
fn every_single_substitution_is_refused() {
    let (mut compared, mut accepted) = (0u32, 0u32);
    for b in inputs() {
        let text = crockford_encode_checked(&b);
        let n = text.len() - 1;
        for i in 0..n {
            for c in ALPHABET.chars() {
                if text.as_bytes()[i] == c as u8 {
                    continue;
                }
                let mut t = text.clone();
                t.replace_range(i..=i, &c.to_string());
                compared += 1;
                accepted += u32::from(crockford_decode_checked(&t).is_some());
            }
        }
    }
    // 288 inputs of 1 to 12 bytes spell 3120 data symbols (24 x the sum of ceil(8n/5)), 31 changes each
    assert_eq!(compared, 96_720);
    assert_eq!(accepted, 0, "{accepted} of {compared} accepted");
}

/// Every change of the check symbol to another is refused
#[test]
fn every_check_symbol_substitution_is_refused() {
    let (mut compared, mut accepted) = (0u32, 0u32);
    for b in inputs() {
        let text = crockford_encode_checked(&b);
        let n = text.len() - 1;
        for c in "0123456789ABCDEFGHJKMNPQRSTVWXYZ*~$=U".chars() {
            if text.as_bytes()[n] == c as u8 {
                continue;
            }
            compared += 1;
            accepted +=
                u32::from(crockford_decode_checked(&format!("{}{c}", &text[..n])).is_some());
        }
    }
    // 288 inputs, 36 other check symbols each
    assert_eq!(compared, 10_368);
    assert_eq!(accepted, 0, "{accepted} of {compared} accepted");
}

/// Every swap of two adjacent, different data symbols is refused
#[test]
fn every_adjacent_swap_is_refused() {
    let (mut compared, mut accepted) = (0u32, 0u32);
    for b in inputs() {
        let text = crockford_encode_checked(&b);
        let n = text.len() - 1;
        for i in 0..n.saturating_sub(1) {
            let mut t = text.clone().into_bytes();
            if t[i] == t[i + 1] {
                continue;
            }
            t.swap(i, i + 1);
            compared += 1;
            let t = String::from_utf8(t).expect("ascii");
            accepted += u32::from(crockford_decode_checked(&t).is_some());
        }
    }
    assert!(compared > 1_000, "compared {compared}");
    assert_eq!(accepted, 0, "{accepted} of {compared} accepted");
}
