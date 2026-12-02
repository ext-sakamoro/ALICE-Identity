//! Oracle for `RevocationList` and `CertRevocations`. The expected bytes are assembled here from
//! the layout in the module documentation and signed with alice-sign over the context.

use alice_identity::cert_revocation::{
    Accepted, CertRevocations, RevocationList, RevocationListError, MAX_REVOCATION_LIST_LEN,
    MAX_REVOKED, REVOCATION_LIST_CONTEXT, REVOCATION_LIST_VERSION,
};
use alice_identity::device_cert::{DeviceCert, DeviceId};
use alice_identity::did::Did;
use alice_sign::{KeyError, KeyPair, PublicKey};

const AT: u64 = 1_800_000_000;

fn master() -> KeyPair {
    KeyPair::from_seed(&[7; 32])
}

fn id(n: u8) -> DeviceId {
    DeviceId::from_raw([n; 16])
}

fn expected_body(master: &KeyPair, sequence: u64, ids: &[DeviceId]) -> Vec<u8> {
    let mut b = vec![1u8];
    b.extend_from_slice(master.public().as_bytes());
    b.extend_from_slice(&sequence.to_be_bytes());
    b.extend_from_slice(&AT.to_be_bytes());
    b.extend_from_slice(&u32::try_from(ids.len()).unwrap().to_be_bytes());
    for i in ids {
        b.extend_from_slice(i.as_bytes());
    }
    b
}

fn signed_bytes(master: &KeyPair, body: &[u8]) -> Vec<u8> {
    let mut m = REVOCATION_LIST_CONTEXT.to_vec();
    m.extend_from_slice(body);
    let mut out = body.to_vec();
    out.extend_from_slice(&master.sign(&m).0);
    out
}

#[test]
fn the_encoding_is_the_documented_layout_with_ids_sorted_and_merged() {
    let m = master();
    let l = RevocationList::issue(&m, 3, AT, &[id(5), id(2), id(5), id(9)]).unwrap();
    let body = expected_body(&m, 3, &[id(2), id(5), id(9)]);
    let mut signed = REVOCATION_LIST_CONTEXT.to_vec();
    signed.extend_from_slice(&body);
    assert_eq!(
        REVOCATION_LIST_CONTEXT,
        b"alice-identity revocation-list v1"
    );
    assert_eq!(REVOCATION_LIST_VERSION, 1);
    assert_eq!(l.signed_message(), signed);
    assert_eq!(l.to_bytes(), signed_bytes(&m, &body));
    assert_eq!(l.revoked(), [id(2), id(5), id(9)]);
    assert_eq!(
        (l.version(), l.issuer_public(), l.sequence(), l.issued_at()),
        (1, m.public().as_bytes(), 3, AT)
    );
    assert_eq!(RevocationList::from_bytes(&l.to_bytes()).unwrap(), l);
    assert!(l.contains(&id(5)) && l.contains(&id(9)) && !l.contains(&id(3)));
}

#[test]
fn an_empty_list_is_a_list() {
    let m = master();
    let l = RevocationList::issue(&m, 0, AT, &[]).unwrap();
    assert_eq!(l.to_bytes(), signed_bytes(&m, &expected_body(&m, 0, &[])));
    assert_eq!(l.verify(&m.public()), Ok(()));
    assert!(!l.contains(&id(0)));
}

#[test]
fn verify_is_strict_and_checks_the_issuer_and_the_context() {
    let m = master();
    let l = RevocationList::issue(&m, 1, AT, &[id(1)]).unwrap();
    assert_eq!(l.verify(&m.public()), Ok(()));
    assert_eq!(
        l.verify(&KeyPair::from_seed(&[8; 32]).public()),
        Err(RevocationListError::IssuerMismatch)
    );
    // every byte of the body after the issuer, and of the signature
    let bytes = l.to_bytes();
    let mut checked = 0;
    for i in 33..bytes.len() {
        let mut b = bytes.clone();
        b[i] ^= 0x01;
        if let Ok(t) = RevocationList::from_bytes(&b) {
            assert_eq!(
                t.verify(&m.public()),
                Err(RevocationListError::BadSignature),
                "byte {i}"
            );
            checked += 1;
        }
    }
    assert!(checked >= 8 + 8 + 64, "{checked}");
    // the same body signed without the context
    let body = expected_body(&m, 1, &[id(1)]);
    let mut bare = body.clone();
    bare.extend_from_slice(&m.sign(&body).0);
    assert_eq!(
        RevocationList::from_bytes(&bare)
            .unwrap()
            .verify(&m.public()),
        Err(RevocationListError::BadSignature)
    );
}

#[test]
fn a_device_certificate_signature_is_not_a_list_signature() {
    // the master signs a device certificate; its signature over the certificate's message must
    // not verify as a list (different contexts)
    let m = master();
    let c = DeviceCert::issue(
        &m,
        &Did::parse("did:alice:p").unwrap(),
        [1; 32],
        [2; 32],
        AT,
        AT + 1,
    )
    .unwrap();
    let l = RevocationList::issue(&m, 1, AT, &[id(1)]).unwrap();
    let mut forged = l.to_bytes();
    let n = forged.len();
    forged[n - 64..].copy_from_slice(c.signature());
    assert_eq!(
        RevocationList::from_bytes(&forged)
            .unwrap()
            .verify(&m.public()),
        Err(RevocationListError::BadSignature)
    );
}

#[test]
fn a_weak_master_key_is_refused() {
    // identity point as the key, R = B and s = 1: the lax equation holds for any message
    let mut identity = [0u8; 32];
    identity[0] = 1;
    let mut body = vec![1u8];
    body.extend_from_slice(&identity);
    body.extend_from_slice(&1u64.to_be_bytes());
    body.extend_from_slice(&AT.to_be_bytes());
    body.extend_from_slice(&0u32.to_be_bytes());
    let mut b = [0x66u8; 32];
    b[0] = 0x58;
    let mut s = [0u8; 32];
    s[0] = 1;
    body.extend_from_slice(&b);
    body.extend_from_slice(&s);
    // the list still decodes, but its issuer key is refused as a public key (small order), so no
    // key to verify it under can be made
    let l = RevocationList::from_bytes(&body).unwrap();
    assert_eq!(l.issuer_public(), &identity);
    assert_eq!(PublicKey::from_bytes(&identity), Err(KeyError::SmallOrder));
}

#[test]
fn decoding_is_strict() {
    let m = master();
    let bytes = RevocationList::issue(&m, 1, AT, &[id(1), id(2)])
        .unwrap()
        .to_bytes();
    for n in 0..bytes.len() {
        assert!(
            RevocationList::from_bytes(&bytes[..n]).is_err(),
            "prefix of {n}"
        );
    }
    let mut long = bytes.clone();
    long.push(0);
    assert!(matches!(
        RevocationList::from_bytes(&long),
        Err(RevocationListError::Malformed(_))
    ));
    let mut v2 = bytes.clone();
    v2[0] = 2;
    assert_eq!(
        RevocationList::from_bytes(&v2),
        Err(RevocationListError::UnsupportedVersion(2))
    );
    // ids out of order, and a repeated id: not canonical
    for ids in [[id(2), id(1)], [id(1), id(1)]] {
        let raw = signed_bytes(&m, &expected_body(&m, 1, &ids));
        assert!(
            matches!(
                RevocationList::from_bytes(&raw),
                Err(RevocationListError::Malformed(_))
            ),
            "{ids:?}"
        );
    }
    // a count within the cap but past the end of the input (2 ids held, 3 named)
    let mut past = bytes.clone();
    past[1 + 32 + 8 + 8 + 3] = 3;
    assert_eq!(
        RevocationList::from_bytes(&past),
        Err(RevocationListError::Malformed("length for the count"))
    );
    // a count over the cap is refused as such, before the length
    let mut big = bytes.clone();
    big[1 + 32 + 8 + 8] = 0xff;
    assert!(matches!(
        RevocationList::from_bytes(&big),
        Err(RevocationListError::TooMany { .. })
    ));
}

#[test]
fn the_newest_list_wins_whatever_the_arrival_order() {
    let m = master();
    let pk = m.public();
    let l1 = RevocationList::issue(&m, 1, AT, &[id(1)]).unwrap();
    let l2 = RevocationList::issue(&m, 2, AT, &[id(1), id(2)]).unwrap();
    let mut a = CertRevocations::new();
    let mut b = CertRevocations::new();
    assert_eq!(a.sequence(&pk), None);
    assert!(!a.is_revoked(&pk, &id(1)));
    assert_eq!(a.accept(l1.clone(), &pk), Ok(Accepted::Replaced));
    assert_eq!(a.accept(l2.clone(), &pk), Ok(Accepted::Replaced));
    assert_eq!(b.accept(l2.clone(), &pk), Ok(Accepted::Replaced));
    assert_eq!(b.accept(l1, &pk), Ok(Accepted::Older));
    assert_eq!(b.accept(l2, &pk), Ok(Accepted::Unchanged));
    for r in [&a, &b] {
        assert_eq!(r.sequence(&pk), Some(2));
        assert!(r.is_revoked(&pk, &id(1)) && r.is_revoked(&pk, &id(2)));
        assert!(!r.is_revoked(&pk, &id(3)));
    }
}

#[test]
fn a_different_list_with_the_same_sequence_is_a_conflict_and_the_kept_one_stays() {
    let m = master();
    let pk = m.public();
    let mut r = CertRevocations::new();
    r.accept(RevocationList::issue(&m, 4, AT, &[id(1)]).unwrap(), &pk)
        .unwrap();
    assert_eq!(
        r.accept(RevocationList::issue(&m, 4, AT, &[id(2)]).unwrap(), &pk),
        Err(RevocationListError::Conflict { sequence: 4 })
    );
    assert!(r.is_revoked(&pk, &id(1)) && !r.is_revoked(&pk, &id(2)));
}

#[test]
fn an_unverified_list_is_not_kept() {
    let m = master();
    let other = KeyPair::from_seed(&[8; 32]);
    let mut r = CertRevocations::new();
    // signed by another key, offered under this master
    assert_eq!(
        r.accept(
            RevocationList::issue(&other, 9, AT, &[id(1)]).unwrap(),
            &m.public()
        ),
        Err(RevocationListError::IssuerMismatch)
    );
    assert_eq!(r.sequence(&m.public()), None);
    assert!(!r.is_revoked(&m.public(), &id(1)));
}

#[test]
fn lists_of_different_masters_are_kept_apart() {
    let a = master();
    let b = KeyPair::from_seed(&[8; 32]);
    let mut r = CertRevocations::new();
    r.accept(
        RevocationList::issue(&a, 1, AT, &[id(1)]).unwrap(),
        &a.public(),
    )
    .unwrap();
    r.accept(
        RevocationList::issue(&b, 1, AT, &[id(2)]).unwrap(),
        &b.public(),
    )
    .unwrap();
    assert!(r.is_revoked(&a.public(), &id(1)) && !r.is_revoked(&a.public(), &id(2)));
    assert!(r.is_revoked(&b.public(), &id(2)) && !r.is_revoked(&b.public(), &id(1)));
}

#[test]
fn a_certificate_is_revoked_by_its_issuers_list() {
    let m = master();
    let did = Did::parse("did:alice:p").unwrap();
    let c = DeviceCert::issue(&m, &did, [1; 32], [2; 32], AT, AT + 10).unwrap();
    let mut r = CertRevocations::new();
    assert!(!r.revokes(&c));
    r.accept(
        RevocationList::issue(&m, 1, AT, &[c.device_id()]).unwrap(),
        &m.public(),
    )
    .unwrap();
    assert!(r.revokes(&c));
    // the same id under another master's list does not revoke it
    let other = KeyPair::from_seed(&[8; 32]);
    let mut r2 = CertRevocations::new();
    r2.accept(
        RevocationList::issue(&other, 1, AT, &[c.device_id()]).unwrap(),
        &other.public(),
    )
    .unwrap();
    assert!(!r2.revokes(&c));
}

#[test]
fn errors_say_what_failed() {
    for (e, word) in [
        (RevocationListError::UnsupportedVersion(2), "version"),
        (RevocationListError::Malformed("order"), "order"),
        (RevocationListError::IssuerMismatch, "issuer"),
        (RevocationListError::BadSignature, "signature"),
        (RevocationListError::Conflict { sequence: 4 }, "sequence 4"),
    ] {
        assert!(e.to_string().contains(word), "{e:?} -> {e}");
    }
}

/// The list bytes for master seed [7; 32], sequence 3, issued_at AT and ids 2, 5, 9, recorded from
/// the hand-assembled layout and alice-sign's deterministic Ed25519: a change to the layout, the
/// context or the signature scheme changes these bytes
const GOLDEN: &str = "01ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c0000000000000003000000006b49d200000000030202020202020202020202020202020205050505050505050505050505050505090909090909090909090909090909093fb62db000efd5ad01d270e1b2e3c6d88447922b37372ae24f9ac28ebef1609cf05bf4f7c9653d0328fbe6fac543c46a2580905529623c33a000754e41cba80c";

#[test]
fn the_fixed_inputs_give_the_recorded_bytes() {
    let l = RevocationList::issue(&master(), 3, AT, &[id(9), id(2), id(5)]).unwrap();
    let hex: String = l.to_bytes().iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(hex.len(), 2 * (1 + 32 + 8 + 8 + 4 + 3 * 16 + 64));
    assert_eq!(hex, GOLDEN);
}

/// A revocation is never taken back: a newer list from the same master that leaves out a device the kept list
/// revokes is refused and the kept list stays (a master brought back without the latest list cannot undo it);
/// a newer list that keeps every revoked device and adds one is accepted. Oracle: the rule as stated, counted.
#[test]
fn a_newer_list_that_drops_a_revoked_device_is_refused_and_the_kept_one_stays() {
    let m = master();
    let pk = m.public();
    let mut r = CertRevocations::new();
    assert_eq!(
        r.accept(
            RevocationList::issue(&m, 3, AT, &[id(1), id(2)]).unwrap(),
            &pk
        ),
        Ok(Accepted::Replaced)
    );
    let mut compared = 0;
    for (seq, ids, dropped) in [
        (4u64, vec![id(2)], id(1)),
        (5, vec![id(1)], id(2)),
        (9, vec![id(3)], id(1)),
        (u64::MAX, vec![], id(1)),
    ] {
        assert_eq!(
            r.accept(RevocationList::issue(&m, seq, AT, &ids).unwrap(), &pk),
            Err(RevocationListError::DropsRevoked { device_id: dropped }),
            "sequence {seq}"
        );
        assert_eq!(r.sequence(&pk), Some(3));
        assert!(r.is_revoked(&pk, &id(1)) && r.is_revoked(&pk, &id(2)));
        compared += 1;
    }
    assert_eq!(
        r.accept(
            RevocationList::issue(&m, 4, AT, &[id(1), id(2), id(3)]).unwrap(),
            &pk
        ),
        Ok(Accepted::Replaced)
    );
    assert!(r.is_revoked(&pk, &id(3)));
    compared += 1;
    assert_eq!(compared, 5);
}

/// `n` distinct ids, ascending (the big-endian index in the last 4 bytes)
fn ids(n: usize) -> Vec<DeviceId> {
    (0..n)
        .map(|i| {
            let mut raw = [0u8; 16];
            raw[12..].copy_from_slice(&u32::try_from(i).unwrap().to_be_bytes());
            DeviceId::from_raw(raw)
        })
        .collect()
}

/// oracle: the constants are the derivation in the doc (4096 ids, head 53 + 16 B per id + 64 B signature)
#[test]
fn the_cap_is_4096_ids_and_a_list_of_the_cap_is_its_documented_length() {
    assert_eq!(MAX_REVOKED, 4096);
    assert_eq!(MAX_REVOCATION_LIST_LEN, 53 + 4096 * 16 + 64);
}

/// A list of exactly the cap is issued, encodes to the documented length, and decodes and verifies; one id more is
/// refused when issuing (counted after merging repeats) and when decoding
#[test]
fn a_list_of_the_cap_is_issued_and_read_and_one_id_more_is_refused() {
    let m = master();
    let full = ids(MAX_REVOKED);
    let l = RevocationList::issue(&m, 1, AT, &full).expect("a list of the cap");
    let bytes = l.to_bytes();
    assert_eq!(bytes.len(), MAX_REVOCATION_LIST_LEN);
    let back = RevocationList::from_bytes(&bytes).expect("decode");
    assert_eq!(back, l);
    back.verify(&m.public()).expect("verify");

    // repeats are merged before counting: the cap plus a repeat is still the cap
    let mut repeated = full.clone();
    repeated.push(full[0]);
    assert!(RevocationList::issue(&m, 1, AT, &repeated).is_ok());

    let over = ids(MAX_REVOKED + 1);
    assert_eq!(
        RevocationList::issue(&m, 1, AT, &over),
        Err(RevocationListError::TooMany {
            count: 4097,
            max: 4096
        })
    );
    // the bytes an issuer without the cap would sign, built from the documented layout
    let body = expected_body(&m, 1, &over);
    let over_bytes = signed_bytes(&m, &body);
    assert_eq!(over_bytes.len(), MAX_REVOCATION_LIST_LEN + 16);
    assert_eq!(
        RevocationList::from_bytes(&over_bytes),
        Err(RevocationListError::TooMany {
            count: 4097,
            max: 4096
        })
    );
}

/// A count over the cap is refused from the head alone, before the length is compared: a few bytes naming
/// `u32::MAX` ids are `TooMany`, not a length error
#[test]
fn a_count_over_the_cap_is_refused_before_the_length() {
    let m = master();
    let mut head = expected_body(&m, 1, &[]);
    let n = head.len();
    head[n - 4..].copy_from_slice(&u32::MAX.to_be_bytes());
    assert_eq!(
        RevocationList::from_bytes(&head),
        Err(RevocationListError::TooMany {
            count: u64::from(u32::MAX),
            max: 4096
        })
    );
}

/// Extending a list of the cap with a new id is refused (nothing is signed), with an id it already holds is not
#[test]
fn extending_past_the_cap_is_refused() {
    let m = master();
    let full = ids(MAX_REVOKED);
    let l = RevocationList::issue(&m, 1, AT, &full).unwrap();
    assert_eq!(
        l.extend(&m, AT, &[id(0xff)]),
        Err(RevocationListError::TooMany {
            count: 4097,
            max: 4096
        })
    );
    let same = l.extend(&m, AT, &[full[7]]).expect("no new id");
    assert_eq!(same.revoked().len(), MAX_REVOKED);
    assert_eq!(same.sequence(), 2);
}
