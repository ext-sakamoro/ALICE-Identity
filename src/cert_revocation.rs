//! Revocation of device keys: a master key signs a sequenced list of the device ids
//! ([`DeviceId`]) it has revoked, and [`CertRevocations`] keeps the newest list each master has published.
//!
//! The list is encoded as one canonical byte layout and signed with its own context prefix, so it
//! is never mistaken for a device certificate or any other statement under the same key:
//!
//! ```text
//! signed = REVOCATION_LIST_CONTEXT || body
//! body   = version (1) || issuer_public (32) || sequence (u64 BE) || issued_at (u64 BE)
//!          || count (u32 BE) || device_id (16) * count, strictly ascending
//! bytes  = body || signature (64)
//! ```
//!
//! A device id is derived from the subject and the device key, so revoking one revokes every
//! certificate of that key under that subject, renewals included.
//!
//! Members that receive lists in different orders converge: a higher sequence replaces a lower
//! one, a lower one is ignored, and two different lists with the same sequence are a conflict.

use crate::device_cert::{DeviceCert, DeviceId, MAX_CLOCK_SKEW_SECS};
use alice_sign::{KeyPair, PublicKey, Signature};
use std::collections::BTreeMap;
use std::fmt;

/// The only list layout this version reads and writes
pub const REVOCATION_LIST_VERSION: u8 = 1;

/// Prefixed to the body before signing (domain separation)
pub const REVOCATION_LIST_CONTEXT: &[u8] = b"alice-identity revocation-list v1";

/// The most device ids one list carries
///
/// Derivation: a master has at most [`crate::contact_card::MAX_CARD_CERTS`] (16) live device
/// certificates at a time, and a revocation is never taken back, so a list grows by the devices
/// retired over the master's lifetime. 4096 allows 256 complete replacements of a full set of 16
/// devices, the same order as `master_recovery::MAX_RECOVERY_SETS` (feature `recovery`); the ids then take
/// 4096 x 16 B = 64 KiB, and a whole list at most [`MAX_REVOCATION_LIST_LEN`] bytes. A reader can
/// bound what it accepts from that constant; [`RevocationList::issue`] and
/// [`RevocationList::from_bytes`] refuse a larger list ([`RevocationListError::TooMany`]).
pub const MAX_REVOKED: usize = 4096;

/// The most bytes one encoded list takes: the head, [`MAX_REVOKED`] ids and the signature
pub const MAX_REVOCATION_LIST_LEN: usize = HEAD + MAX_REVOKED * ID + SIGNATURE;

/// Bytes before the ids: version, issuer key, sequence, issued_at, count
const HEAD: usize = 1 + 32 + 8 + 8 + 4;
const ID: usize = 16;
const SIGNATURE: usize = 64;

/// A master key's signed list of the device ids it has revoked
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevocationList {
    version: u8,
    issuer_public: [u8; 32],
    sequence: u64,
    issued_at: u64,
    revoked: Vec<DeviceId>,
    signature: [u8; 64],
}

/// Why a list was not decoded or accepted
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RevocationListError {
    /// The layout version is not [`REVOCATION_LIST_VERSION`]
    UnsupportedVersion(u8),
    /// The bytes do not hold one whole list in canonical form (the reason names the part)
    Malformed(&'static str),
    /// The list names another issuer than the master key it is checked against
    IssuerMismatch,
    /// The signature does not verify (strictly) over the context and the body
    BadSignature,
    /// Another list from the same master has the same sequence and different content
    Conflict { sequence: u64 },
    /// A newer list from the same master leaves out a device the kept list revokes (a revocation is never taken
    /// back; the kept list stays)
    DropsRevoked { device_id: DeviceId },
    /// The list names more than [`MAX_REVOKED`] device ids (`count` after merging repeats when issuing, the
    /// encoded count when decoding)
    TooMany { count: u64, max: usize },
}

impl fmt::Display for RevocationListError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedVersion(v) => write!(f, "unsupported revocation list version {v}"),
            Self::Malformed(what) => write!(f, "malformed revocation list: {what}"),
            Self::IssuerMismatch => {
                write!(f, "revocation list issuer is not the expected master key")
            }
            Self::BadSignature => write!(f, "revocation list signature does not verify"),
            Self::Conflict { sequence } => write!(
                f,
                "a different revocation list with sequence {sequence} is already kept"
            ),
            Self::DropsRevoked { device_id } => write!(
                f,
                "a newer revocation list leaves out the revoked device {device_id}"
            ),
            Self::TooMany { count, max } => {
                write!(
                    f,
                    "revocation list names {count} device ids, more than {max}"
                )
            }
        }
    }
}

impl std::error::Error for RevocationListError {}

impl RevocationList {
    /// Sign the list of `revoked` ids (in any order, repeats allowed: they are sorted and merged)
    ///
    /// # Errors
    ///
    /// [`RevocationListError::TooMany`] when more than [`MAX_REVOKED`] distinct ids remain after merging
    /// repeats (nothing is signed).
    pub fn issue(
        master: &KeyPair,
        sequence: u64,
        issued_at: u64,
        revoked: &[DeviceId],
    ) -> Result<Self, RevocationListError> {
        let mut ids = revoked.to_vec();
        ids.sort_unstable();
        ids.dedup();
        if ids.len() > MAX_REVOKED {
            return Err(RevocationListError::TooMany {
                count: ids.len() as u64,
                max: MAX_REVOKED,
            });
        }
        let mut list = Self {
            version: REVOCATION_LIST_VERSION,
            issuer_public: *master.public().as_bytes(),
            sequence,
            issued_at,
            revoked: ids,
            signature: [0; SIGNATURE],
        };
        list.signature = master.sign(&list.signed_message()).0;
        Ok(list)
    }

    /// The body: everything the signature covers after the context
    fn body(&self) -> Vec<u8> {
        // a list is built only by `issue` and `from_bytes`, and both refuse more than MAX_REVOKED ids
        let count = u32::try_from(self.revoked.len()).expect("id count fits the u32 field");
        let mut b = Vec::with_capacity(HEAD + ID * self.revoked.len());
        b.extend_from_slice(&[self.version]);
        b.extend_from_slice(&self.issuer_public);
        b.extend_from_slice(&self.sequence.to_be_bytes());
        b.extend_from_slice(&self.issued_at.to_be_bytes());
        b.extend_from_slice(&count.to_be_bytes());
        for id in &self.revoked {
            b.extend_from_slice(id.as_bytes());
        }
        b
    }

    /// The next list from the same master: every device this list revokes and `more`, at the next sequence.
    ///
    /// # Errors
    ///
    /// [`RevocationListError::IssuerMismatch`] when `master` is not this list's issuer, [`RevocationListError::Malformed`]
    /// when the sequence is already `u64::MAX`, [`RevocationListError::TooMany`] when the merged list would name more
    /// than [`MAX_REVOKED`] ids.
    pub fn extend(
        &self,
        master: &KeyPair,
        issued_at: u64,
        more: &[DeviceId],
    ) -> Result<Self, RevocationListError> {
        if *master.public().as_bytes() != self.issuer_public {
            return Err(RevocationListError::IssuerMismatch);
        }
        let sequence = self
            .sequence
            .checked_add(1)
            .ok_or(RevocationListError::Malformed(
                "sequence: the last list cannot be extended",
            ))?;
        let mut ids = self.revoked.clone();
        ids.extend_from_slice(more);
        Self::issue(master, sequence, issued_at, &ids)
    }

    /// The bytes the signature covers: [`REVOCATION_LIST_CONTEXT`] followed by the body
    #[must_use]
    pub fn signed_message(&self) -> Vec<u8> {
        let mut m = REVOCATION_LIST_CONTEXT.to_vec();
        m.extend_from_slice(&self.body());
        m
    }

    /// The canonical encoding: the body followed by the signature
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut b = self.body();
        b.extend_from_slice(&self.signature);
        b
    }

    /// Decode a list (the signature is not checked here; see [`RevocationList::verify`])
    ///
    /// # Errors
    /// [`RevocationListError::Malformed`] for a wrong length or ids not strictly ascending,
    /// [`RevocationListError::UnsupportedVersion`], [`RevocationListError::TooMany`] for a count over
    /// [`MAX_REVOKED`] (checked before the length, whatever the input's length)
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, RevocationListError> {
        let (&version, _) = bytes
            .split_first()
            .ok_or(RevocationListError::Malformed("version"))?;
        if version != REVOCATION_LIST_VERSION {
            return Err(RevocationListError::UnsupportedVersion(version));
        }
        if bytes.len() < HEAD {
            return Err(RevocationListError::Malformed("header"));
        }
        let count = u32::from_be_bytes(bytes[HEAD - 4..HEAD].try_into().expect("4 bytes"));
        if usize::try_from(count).map_or(true, |c| c > MAX_REVOKED) {
            return Err(RevocationListError::TooMany {
                count: u64::from(count),
                max: MAX_REVOKED,
            });
        }
        let ids_len = usize::try_from(count)
            .ok()
            .and_then(|c| c.checked_mul(ID))
            .ok_or(RevocationListError::Malformed("count"))?;
        if bytes.len() - HEAD != ids_len + SIGNATURE {
            return Err(RevocationListError::Malformed("length for the count"));
        }
        let revoked: Vec<DeviceId> = bytes[HEAD..HEAD + ids_len]
            .as_chunks::<ID>()
            .0
            .iter()
            .map(|id| DeviceId::from_raw(*id))
            .collect();
        if revoked.windows(2).any(|w| w[0] >= w[1]) {
            return Err(RevocationListError::Malformed("order"));
        }
        let u64_at = |at: usize| u64::from_be_bytes(bytes[at..at + 8].try_into().expect("8 bytes"));
        Ok(Self {
            version,
            issuer_public: bytes[1..33].try_into().expect("32 bytes"),
            sequence: u64_at(33),
            issued_at: u64_at(41),
            revoked,
            signature: bytes[HEAD + ids_len..].try_into().expect("64 bytes"),
        })
    }

    /// Accept the list only if `master` issued it and its signature verifies strictly
    ///
    /// # Errors
    /// The first failing check, in this order: version, issuer, signature
    pub fn verify(&self, master: &PublicKey) -> Result<(), RevocationListError> {
        if self.version != REVOCATION_LIST_VERSION {
            return Err(RevocationListError::UnsupportedVersion(self.version));
        }
        if self.issuer_public != *master.as_bytes() {
            return Err(RevocationListError::IssuerMismatch);
        }
        if !master.verify_strict(&self.signed_message(), &Signature(self.signature)) {
            return Err(RevocationListError::BadSignature);
        }
        Ok(())
    }

    /// Whether the list is fresh at `now`: `now - window <= issued_at <= now + MAX_CLOCK_SKEW_SECS`
    ///
    /// A list older than `window` is stale, and a list dated beyond the clock-skew leeway is not fresh
    /// either (it is from the future). The arithmetic saturates, so a `window` larger than `now` makes
    /// every list up to the leeway fresh, and `now` near `u64::MAX` does not wrap.
    ///
    /// The answer is only as good as the caller's clock (this crate reads none):
    ///
    /// - a clock running ahead by more than the window minus a list's age makes that list look stale;
    ///   once it is ahead by more than the window minus the age of the newest list, every list looks
    ///   stale and a caller that requires a fresh list refuses everything until the clock is right;
    /// - a clock running behind makes an old list look fresh for as far as the clock is behind. On a
    ///   fresh install (nothing kept yet) nothing else bounds this: the (epoch, sequence) floor of
    ///   [`crate::delegated_revocation::DelegatedRevocations`] only refuses lists older than one already
    ///   kept. The certificate checks made under the same clock (the signer's validity window) are the
    ///   only other bound.
    #[must_use]
    pub const fn is_fresh(&self, now: u64, window: u64) -> bool {
        self.issued_at >= now.saturating_sub(window)
            && self.issued_at <= now.saturating_add(MAX_CLOCK_SKEW_SECS)
    }

    /// Whether `device_id` is on the list
    #[must_use]
    pub fn contains(&self, device_id: &DeviceId) -> bool {
        self.revoked.binary_search(device_id).is_ok()
    }

    #[must_use]
    pub const fn version(&self) -> u8 {
        self.version
    }

    #[must_use]
    pub const fn issuer_public(&self) -> &[u8; 32] {
        &self.issuer_public
    }

    #[must_use]
    pub const fn sequence(&self) -> u64 {
        self.sequence
    }

    #[must_use]
    pub const fn issued_at(&self) -> u64 {
        self.issued_at
    }

    /// The revoked ids, strictly ascending
    #[must_use]
    pub fn revoked(&self) -> &[DeviceId] {
        &self.revoked
    }

    #[must_use]
    pub const fn signature(&self) -> &[u8; 64] {
        &self.signature
    }
}

/// What [`CertRevocations::accept`] did with a verified list
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Accepted {
    /// The first list from this master, or a higher sequence: it is now the one kept
    Replaced,
    /// The same list as the one kept (same sequence, same bytes)
    Unchanged,
    /// A lower sequence than the one kept: ignored
    Older,
}

/// The newest verified revocation list of each master key, keyed by the master's public key
#[derive(Debug, Clone, Default)]
pub struct CertRevocations {
    lists: BTreeMap<[u8; 32], RevocationList>,
}

impl CertRevocations {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Verify `list` against `master` and keep it if it is newer than the one kept
    ///
    /// # Errors
    /// The list's own verification errors, or [`RevocationListError::Conflict`] when a different
    /// list with the same sequence is already kept (the kept one stays)
    pub fn accept(
        &mut self,
        list: RevocationList,
        master: &PublicKey,
    ) -> Result<Accepted, RevocationListError> {
        list.verify(master)?;
        match self.lists.get(master.as_bytes()) {
            Some(kept) if kept.sequence > list.sequence => Ok(Accepted::Older),
            Some(kept) if kept.sequence == list.sequence => {
                if *kept == list {
                    Ok(Accepted::Unchanged)
                } else {
                    Err(RevocationListError::Conflict {
                        sequence: list.sequence,
                    })
                }
            }
            Some(kept) => {
                // a revocation is never taken back: a newer list must keep every device the kept one revokes
                if let Some(dropped) = kept.revoked.iter().find(|id| !list.contains(id)) {
                    return Err(RevocationListError::DropsRevoked {
                        device_id: *dropped,
                    });
                }
                self.lists.insert(*master.as_bytes(), list);
                Ok(Accepted::Replaced)
            }
            None => {
                self.lists.insert(*master.as_bytes(), list);
                Ok(Accepted::Replaced)
            }
        }
    }

    /// The revocations that hold `list` as the newest list of `master`, whoever signed it (the caller
    /// has checked that `master` vouches for the signer); a view for [`crate::artifact::Revocation`]
    pub(crate) fn with_list(master: &PublicKey, list: RevocationList) -> Self {
        let mut lists = BTreeMap::new();
        lists.insert(*master.as_bytes(), list);
        Self { lists }
    }

    /// The sequence of the list kept for `master`, if any
    #[must_use]
    pub fn sequence(&self, master: &PublicKey) -> Option<u64> {
        self.lists
            .get(master.as_bytes())
            .map(RevocationList::sequence)
    }

    /// Whether the newest list of `master` revokes `device_id` (no list: not revoked)
    #[must_use]
    pub fn is_revoked(&self, master: &PublicKey, device_id: &DeviceId) -> bool {
        self.lists
            .get(master.as_bytes())
            .is_some_and(|l| l.contains(device_id))
    }

    /// Whether the newest list of the certificate's issuer revokes it
    #[must_use]
    pub fn revokes(&self, cert: &DeviceCert) -> bool {
        self.lists
            .get(cert.issuer_public())
            .is_some_and(|l| l.contains(&cert.device_id()))
    }
}
