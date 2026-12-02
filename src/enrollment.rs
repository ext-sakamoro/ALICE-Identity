//! Device enrollment: a new install asks the master for a device certificate without ever holding the
//! master seed.
//!
//! Three messages, each signed and fixed in layout:
//!
//! 1. **Ticket** ([`EnrollmentTicket`]): the master signs a single-use ticket naming the person's DID, its
//!    own public key, a 16-byte ticket id and a short window. It travels from the master's device to the new
//!    install out of band (a QR code or a code shown on one screen and typed on the other). The ticket is the
//!    new install's anchor: the master key in it is the key the grant must come from.
//! 2. **Request** ([`EnrollmentRequest`]): the new install signs, with its own device key, the subject, the
//!    master key and the ticket id of the ticket, its device public key and its Noise static key. The
//!    signature is the proof that the request comes from the holder of the device key it names; a request
//!    whose signature does not verify under that key is refused when decoded. The Noise static key is an
//!    X25519 key and cannot sign: the request binds it under the device key's signature, and its possession is
//!    shown at the first Noise handshake with it.
//! 3. **Grant**: the person types the code the new install shows; [`EnrollmentDesk::confirm`] compares it with
//!    the request's [`EnrollmentRequest::short_code`] and returns a [`ConfirmedRequest`], the only input of
//!    [`EnrollmentDesk::approve`]. The desk then checks the request against the ticket and issues an ordinary
//!    [`DeviceCert`] for the device key and Noise key. The new install accepts it with
//!    [`EnrollmentRequest::accept_grant`]: it must come from the ticket's master and name this request's
//!    subject and keys.
//!
//! The code is compared before any grant is issued, and the API admits no other order: a request swapped on its
//! way to the master has a different code, so its confirm fails and nothing is issued.
//! [`ENROLLMENT_CODE_MAX_MISMATCHES`] wrong codes cancel the ticket, so the code cannot be guessed by trying.
//!
//! ```text
//! ticket:  signed = ENROLLMENT_TICKET_CONTEXT || body
//!          body   = version (1) || subject length (u16 BE) || subject (UTF-8, `did:method:id`)
//!                   || master_public (32) || ticket_id (16) || issued_at (u64 BE) || not_after (u64 BE)
//!          bytes  = body || signature (64, by the master key)
//!          text   = ENROLLMENT_TICKET_TEXT_PREFIX || base32 (RFC 4648, upper case, no padding) of bytes
//! request: signed = ENROLLMENT_REQUEST_CONTEXT || body
//!          body   = version (1) || subject length (u16 BE) || subject || master_public (32) || ticket_id (16)
//!                   || device_public (32) || noise_static (32) || requested_at (u64 BE)
//!          bytes  = body || signature (64, by the device key)
//!          text   = ENROLLMENT_REQUEST_TEXT_PREFIX || base32 of bytes
//! short code = the first 10 Crockford base32 characters (50 bits) of
//!              SHA-256(ENROLLMENT_SHORT_CODE_CONTEXT || request bytes), as XXXXX-XXXXX
//! ```
//!
//! A ticket holds for `issued_at <= now + MAX_CLOCK_SKEW_SECS` and `now < not_after`, the window of a device
//! certificate, and for at most [`ENROLLMENT_TICKET_MAX_LIFETIME_SECS`]. The desk accepts a ticket id once
//! (the same kind of record [`crate::invite::InviteRedemptions`] keeps, one per desk) and refuses a request whose `requested_at`
//! lies outside the ticket's window. The ticket and the request are signed under their own contexts, so a
//! contact invite (the same field order) never reads as a ticket. A ticket for a subject of the method
//! reserved for services is not issued: services are certified by [`crate::service_cert`].
//!
//! The ticket id is chosen by the caller from the operating system's random source; this crate draws no
//! random numbers and reads no clock. Whether the ticket's master key is the one the subject's DID resolves
//! to is the product's check ([`crate::master_key::MasterKeyResolver`]); the new install has the ticket from
//! the person's own device, so the ticket is the anchor until it can resolve the DID.

use crate::base32;
use crate::device_cert::{
    is_service_subject, DeviceCert, DeviceCertError, MAX_CLOCK_SKEW_SECS, MAX_SUBJECT_LEN,
};
use crate::did::Did;
use crate::invite::{Spent, SpentIds};
use alice_crypto::sha256::digest;
use alice_sign::{KeyPair, PublicKey, Signature};
use std::fmt;

/// The only ticket and request layout this version reads and writes
pub const ENROLLMENT_VERSION: u8 = 1;

/// Prefixed to the ticket body before the master signs it (domain separation)
pub const ENROLLMENT_TICKET_CONTEXT: &[u8] = b"alice-identity enrollment-ticket v1";

/// Prefixed to the request body before the device signs it (domain separation)
pub const ENROLLMENT_REQUEST_CONTEXT: &[u8] = b"alice-identity enrollment-request v1";

/// Prefixed to the request bytes before hashing them into the short code
pub const ENROLLMENT_SHORT_CODE_CONTEXT: &[u8] = b"alice-identity enrollment-request short-code v1";

/// The text form of a ticket starts with this
pub const ENROLLMENT_TICKET_TEXT_PREFIX: &str = "ALICE-ENROLL:1:";

/// The text form of a request starts with this
pub const ENROLLMENT_REQUEST_TEXT_PREFIX: &str = "ALICE-ENROLL-REQ:1:";

/// The longest window a ticket may have (15 minutes): it is shown and used while both devices are at hand
pub const ENROLLMENT_TICKET_MAX_LIFETIME_SECS: u64 = 900;

/// How many wrong codes a ticket takes: at the last one the desk cancels the ticket, so the code (50 bits)
/// cannot be guessed by trying ([`EnrollmentDesk::confirm`])
pub const ENROLLMENT_CODE_MAX_MISMATCHES: u8 = 3;

/// Why a ticket or a request was not made, decoded or accepted, or a grant not issued or accepted
///
/// Made by this crate and read by callers; callers never build one.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnrollmentError {
    /// The layout version is not [`ENROLLMENT_VERSION`]
    UnsupportedVersion(u8),
    /// The bytes do not hold one whole ticket or request (the reason names the part)
    Malformed(&'static str),
    /// The subject is not a DID whose `did:method:id` text reads back as the same DID, or is too long
    InvalidSubject,
    /// The subject's method is the one reserved for services
    ReservedSubject,
    /// The signature does not verify (strictly) over the context and the body
    BadSignature,
    /// `not_after` is not after `issued_at`
    InvalidValidity,
    /// The ticket's window is longer than [`ENROLLMENT_TICKET_MAX_LIFETIME_SECS`]
    LifetimeTooLong,
    /// `now` is more than `MAX_CLOCK_SKEW_SECS` before the ticket's `issued_at`
    NotYetValid { now: u64, issued_at: u64 },
    /// `now` is at or after the ticket's `not_after`
    Expired { now: u64, not_after: u64 },
    /// The approving key, or the ticket's master key, is not this desk's master
    WrongMaster,
    /// The request names another ticket id or another master key than the ticket
    WrongTicket,
    /// The request names another subject than the ticket
    SubjectMismatch,
    /// The request's `requested_at` lies outside the ticket's window
    RequestOutsideTicket,
    /// The ticket was used already
    AlreadyUsed,
    /// The master cancelled the ticket before it was used
    Cancelled,
    /// The text is not the prefix followed by upper-case RFC 4648 base32
    BadText,
    /// The grant's certificate was not issued or does not verify
    Cert(DeviceCertError),
    /// The grant names another subject, device key or Noise key than the request (the part is named)
    GrantMismatch(&'static str),
    /// The code typed at the master is not the request's short code; `remaining` more wrong codes cancel
    /// the ticket (0: it is cancelled now)
    CodeMismatch { remaining: u8 },
}

impl fmt::Display for EnrollmentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedVersion(v) => write!(f, "enrollment version {v} is not supported"),
            Self::Malformed(what) => write!(f, "malformed enrollment message: {what}"),
            Self::InvalidSubject => f.write_str("the enrollment subject is not a canonical DID"),
            Self::ReservedSubject => {
                f.write_str("the enrollment subject has the method reserved for services")
            }
            Self::BadSignature => f.write_str("the enrollment message's signature does not verify"),
            Self::InvalidValidity => f.write_str("the ticket ends before it starts"),
            Self::LifetimeTooLong => write!(
                f,
                "the ticket's window is longer than {ENROLLMENT_TICKET_MAX_LIFETIME_SECS} s"
            ),
            Self::NotYetValid { now, issued_at } => {
                write!(f, "the ticket holds from {issued_at}, now is {now}")
            }
            Self::Expired { now, not_after } => {
                write!(f, "the ticket held until {not_after}, now is {now}")
            }
            Self::WrongMaster => f.write_str("the ticket is not this master's"),
            Self::WrongTicket => f.write_str("the request was made for another ticket"),
            Self::SubjectMismatch => {
                f.write_str("the request names another subject than the ticket")
            }
            Self::RequestOutsideTicket => {
                f.write_str("the request was made outside the ticket's window")
            }
            Self::AlreadyUsed => f.write_str("the ticket was used already"),
            Self::Cancelled => f.write_str("the ticket was cancelled"),
            Self::BadText => f.write_str("not the text form of this enrollment message"),
            Self::Cert(e) => write!(f, "the grant: {e}"),
            Self::GrantMismatch(what) => {
                write!(f, "the grant names another {what} than the request")
            }
            Self::CodeMismatch { remaining: 0 } => f.write_str(
                "the code is not the request's code, and the ticket is cancelled after too many wrong codes",
            ),
            Self::CodeMismatch { remaining } => write!(
                f,
                "the code is not the request's code ({remaining} more wrong code(s) cancel the ticket)"
            ),
        }
    }
}

impl std::error::Error for EnrollmentError {}

/// A subject whose `did:method:id` text reads back as the same DID and fits the u16 length field: made once,
/// so encoding it cannot fail
#[derive(Debug, Clone, PartialEq, Eq)]
struct Subject {
    did: Did,
    text: String,
    len: u16,
}

impl Subject {
    /// The subject, refusing one that does not fit or does not read back as itself
    fn new(did: &Did) -> Result<Self, EnrollmentError> {
        let text = did.to_string();
        if text.len() > MAX_SUBJECT_LEN || Did::parse(&text).as_ref() != Ok(did) {
            return Err(EnrollmentError::InvalidSubject);
        }
        let len = u16::try_from(text.len()).map_err(|_| EnrollmentError::InvalidSubject)?;
        Ok(Self {
            did: did.clone(),
            text,
            len,
        })
    }

    /// Length (u16 BE) and text
    fn push(&self, b: &mut Vec<u8>) {
        b.extend_from_slice(&self.len.to_be_bytes());
        b.extend_from_slice(self.text.as_bytes());
    }
}

/// Version and subject, and the rest after the subject, which must be `tail` bytes long
fn split_head(bytes: &[u8], tail: usize) -> Result<(Subject, &[u8]), EnrollmentError> {
    let (&version, rest) = bytes
        .split_first()
        .ok_or(EnrollmentError::Malformed("version"))?;
    if version != ENROLLMENT_VERSION {
        return Err(EnrollmentError::UnsupportedVersion(version));
    }
    let (len, rest) = rest
        .split_first_chunk::<2>()
        .ok_or(EnrollmentError::Malformed("subject length"))?;
    let len = usize::from(u16::from_be_bytes(*len));
    if len > MAX_SUBJECT_LEN || rest.len() < len {
        return Err(EnrollmentError::Malformed("subject"));
    }
    let (subject, rest) = rest.split_at(len);
    if rest.len() != tail {
        return Err(EnrollmentError::Malformed("length after the subject"));
    }
    let text = std::str::from_utf8(subject).map_err(|_| EnrollmentError::InvalidSubject)?;
    let subject = Did::parse(text).map_err(|_| EnrollmentError::InvalidSubject)?;
    Ok((Subject::new(&subject)?, rest))
}

/// The `N` bytes at `at`, or [`EnrollmentError::Malformed`] when they are not all there
fn array<const N: usize>(bytes: &[u8], at: usize) -> Result<[u8; N], EnrollmentError> {
    at.checked_add(N)
        .and_then(|end| bytes.get(at..end))
        .and_then(|field| field.try_into().ok())
        .ok_or(EnrollmentError::Malformed("field"))
}

fn u64_at(bytes: &[u8], at: usize) -> Result<u64, EnrollmentError> {
    array(bytes, at).map(u64::from_be_bytes)
}

fn decode_text(text: &str, prefix: &str) -> Result<Vec<u8>, EnrollmentError> {
    let body = text.strip_prefix(prefix).ok_or(EnrollmentError::BadText)?;
    if body.is_empty() {
        return Err(EnrollmentError::BadText);
    }
    base32::decode(body).ok_or(EnrollmentError::BadText)
}

/// A single-use ticket the master signs for one new install (see the module documentation)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnrollmentTicket {
    subject: Subject,
    master_public: [u8; 32],
    ticket_id: [u8; 16],
    issued_at: u64,
    not_after: u64,
    signature: [u8; 64],
}

impl EnrollmentTicket {
    /// Sign a ticket for `subject` with id `ticket_id`, holding from `issued_at` until before `not_after`
    ///
    /// # Errors
    /// In this order: [`EnrollmentError::ReservedSubject`], [`EnrollmentError::InvalidValidity`] when
    /// `not_after <= issued_at`, [`EnrollmentError::LifetimeTooLong`], [`EnrollmentError::InvalidSubject`]
    pub fn issue(
        master: &KeyPair,
        subject: &Did,
        ticket_id: [u8; 16],
        issued_at: u64,
        not_after: u64,
    ) -> Result<Self, EnrollmentError> {
        if is_service_subject(subject) {
            return Err(EnrollmentError::ReservedSubject);
        }
        if not_after <= issued_at {
            return Err(EnrollmentError::InvalidValidity);
        }
        if not_after - issued_at > ENROLLMENT_TICKET_MAX_LIFETIME_SECS {
            return Err(EnrollmentError::LifetimeTooLong);
        }
        let subject = Subject::new(subject)?;
        let mut ticket = Self {
            subject,
            master_public: *master.public().as_bytes(),
            ticket_id,
            issued_at,
            not_after,
            signature: [0; 64],
        };
        ticket.signature = master.sign(&ticket.signed_message()).0;
        Ok(ticket)
    }

    /// The bytes the master signs: the context and the body
    #[must_use]
    pub fn signed_message(&self) -> Vec<u8> {
        let mut m = ENROLLMENT_TICKET_CONTEXT.to_vec();
        m.extend_from_slice(&self.body());
        m
    }

    fn body(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(1 + 2 + self.subject.text.len() + 32 + 16 + 16);
        b.push(ENROLLMENT_VERSION);
        self.subject.push(&mut b);
        b.extend_from_slice(&self.master_public);
        b.extend_from_slice(&self.ticket_id);
        b.extend_from_slice(&self.issued_at.to_be_bytes());
        b.extend_from_slice(&self.not_after.to_be_bytes());
        b
    }

    /// The ticket's bytes: the body and the signature
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut b = self.body();
        b.extend_from_slice(&self.signature);
        b
    }

    /// Decode and accept a ticket: layout, subject, window and the master's signature (not the time; see
    /// [`EnrollmentTicket::verify`])
    ///
    /// # Errors
    /// The first failing check, in that order
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, EnrollmentError> {
        let (subject, rest) = split_head(bytes, 32 + 16 + 8 + 8 + 64)?;
        let ticket = Self {
            subject,
            master_public: array(rest, 0)?,
            ticket_id: array(rest, 32)?,
            issued_at: u64_at(rest, 48)?,
            not_after: u64_at(rest, 56)?,
            signature: array(rest, 64)?,
        };
        if ticket.to_bytes() != bytes {
            return Err(EnrollmentError::Malformed("not the canonical encoding"));
        }
        if ticket.not_after <= ticket.issued_at {
            return Err(EnrollmentError::InvalidValidity);
        }
        if ticket.not_after - ticket.issued_at > ENROLLMENT_TICKET_MAX_LIFETIME_SECS {
            return Err(EnrollmentError::LifetimeTooLong);
        }
        if !PublicKey::from_bytes(&ticket.master_public)
            .is_ok_and(|k| k.verify_strict(&ticket.signed_message(), &Signature(ticket.signature)))
        {
            return Err(EnrollmentError::BadSignature);
        }
        if is_service_subject(&ticket.subject.did) {
            return Err(EnrollmentError::ReservedSubject);
        }
        Ok(ticket)
    }

    /// Accept the ticket at `now`: `issued_at <= now + MAX_CLOCK_SKEW_SECS` and `now < not_after`
    ///
    /// # Errors
    /// [`EnrollmentError::NotYetValid`] or [`EnrollmentError::Expired`]
    pub const fn verify(&self, now: u64) -> Result<(), EnrollmentError> {
        if now.saturating_add(MAX_CLOCK_SKEW_SECS) < self.issued_at {
            return Err(EnrollmentError::NotYetValid {
                now,
                issued_at: self.issued_at,
            });
        }
        if now >= self.not_after {
            return Err(EnrollmentError::Expired {
                now,
                not_after: self.not_after,
            });
        }
        Ok(())
    }

    /// The text form: [`ENROLLMENT_TICKET_TEXT_PREFIX`] and the base32 of the bytes
    #[must_use]
    pub fn to_text(&self) -> String {
        format!(
            "{ENROLLMENT_TICKET_TEXT_PREFIX}{}",
            base32::encode(&self.to_bytes())
        )
    }

    /// Decode and accept the text form (as [`EnrollmentTicket::from_bytes`])
    ///
    /// # Errors
    /// [`EnrollmentError::BadText`], then the errors of [`EnrollmentTicket::from_bytes`]
    pub fn from_text(text: &str) -> Result<Self, EnrollmentError> {
        Self::from_bytes(&decode_text(text, ENROLLMENT_TICKET_TEXT_PREFIX)?)
    }

    #[must_use]
    pub const fn subject(&self) -> &Did {
        &self.subject.did
    }

    #[must_use]
    pub const fn master_public(&self) -> &[u8; 32] {
        &self.master_public
    }

    #[must_use]
    pub const fn ticket_id(&self) -> &[u8; 16] {
        &self.ticket_id
    }

    #[must_use]
    pub const fn issued_at(&self) -> u64 {
        self.issued_at
    }

    #[must_use]
    pub const fn not_after(&self) -> u64 {
        self.not_after
    }
}

/// A new install's request for a device certificate, signed by its device key (see the module
/// documentation)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnrollmentRequest {
    subject: Subject,
    master_public: [u8; 32],
    ticket_id: [u8; 16],
    device_public: [u8; 32],
    noise_static: [u8; 32],
    requested_at: u64,
    signature: [u8; 64],
}

impl EnrollmentRequest {
    /// Sign a request for `ticket` with the new install's `device` key and its Noise static key
    #[must_use]
    pub fn new(
        device: &KeyPair,
        ticket: &EnrollmentTicket,
        noise_static: [u8; 32],
        requested_at: u64,
    ) -> Self {
        let mut request = Self {
            subject: ticket.subject.clone(),
            master_public: ticket.master_public,
            ticket_id: ticket.ticket_id,
            device_public: *device.public().as_bytes(),
            noise_static,
            requested_at,
            signature: [0; 64],
        };
        request.signature = device.sign(&request.signed_message()).0;
        request
    }

    /// The bytes the device signs: the context and the body
    #[must_use]
    pub fn signed_message(&self) -> Vec<u8> {
        let mut m = ENROLLMENT_REQUEST_CONTEXT.to_vec();
        m.extend_from_slice(&self.body());
        m
    }

    fn body(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(1 + 2 + self.subject.text.len() + 32 + 16 + 32 + 32 + 8);
        b.push(ENROLLMENT_VERSION);
        self.subject.push(&mut b);
        b.extend_from_slice(&self.master_public);
        b.extend_from_slice(&self.ticket_id);
        b.extend_from_slice(&self.device_public);
        b.extend_from_slice(&self.noise_static);
        b.extend_from_slice(&self.requested_at.to_be_bytes());
        b
    }

    /// The request's bytes: the body and the signature
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut b = self.body();
        b.extend_from_slice(&self.signature);
        b
    }

    /// Decode and accept a request: layout, subject and the device key's signature (the proof of
    /// possession)
    ///
    /// # Errors
    /// The first failing check, in that order
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, EnrollmentError> {
        let (subject, rest) = split_head(bytes, 32 + 16 + 32 + 32 + 8 + 64)?;
        let request = Self {
            subject,
            master_public: array(rest, 0)?,
            ticket_id: array(rest, 32)?,
            device_public: array(rest, 48)?,
            noise_static: array(rest, 80)?,
            requested_at: u64_at(rest, 112)?,
            signature: array(rest, 120)?,
        };
        if request.to_bytes() != bytes {
            return Err(EnrollmentError::Malformed("not the canonical encoding"));
        }
        if !PublicKey::from_bytes(&request.device_public).is_ok_and(|k| {
            k.verify_strict(&request.signed_message(), &Signature(request.signature))
        }) {
            return Err(EnrollmentError::BadSignature);
        }
        Ok(request)
    }

    /// The text form: [`ENROLLMENT_REQUEST_TEXT_PREFIX`] and the base32 of the bytes
    #[must_use]
    pub fn to_text(&self) -> String {
        format!(
            "{ENROLLMENT_REQUEST_TEXT_PREFIX}{}",
            base32::encode(&self.to_bytes())
        )
    }

    /// Decode and accept the text form (as [`EnrollmentRequest::from_bytes`])
    ///
    /// # Errors
    /// [`EnrollmentError::BadText`], then the errors of [`EnrollmentRequest::from_bytes`]
    pub fn from_text(text: &str) -> Result<Self, EnrollmentError> {
        Self::from_bytes(&decode_text(text, ENROLLMENT_REQUEST_TEXT_PREFIX)?)
    }

    /// The code both screens show before the master approves (`XXXXX-XXXXX`, Crockford base32, 50 bits)
    ///
    /// The code is not a commitment: a party that intercepts the request on its way to the master can make
    /// requests of its own and search for one whose code matches, about 2^50 signatures within the ticket's
    /// window (at most 15 minutes) for an even chance
    #[must_use]
    pub fn short_code(&self) -> String {
        let mut m = ENROLLMENT_SHORT_CODE_CONTEXT.to_vec();
        m.extend_from_slice(&self.to_bytes());
        let code = base32::crockford_prefix(&digest(&m)[..7], 10);
        format!("{}-{}", &code[..5], &code[5..])
    }

    /// Accept the master's grant for this request at `now`: it verifies under the ticket's master key and
    /// names this request's subject, device key and Noise key
    ///
    /// # Errors
    /// [`EnrollmentError::Cert`] with [`DeviceCert::verify`]'s error, then
    /// [`EnrollmentError::GrantMismatch`] naming the first differing part
    pub fn accept_grant(&self, grant: &DeviceCert, now: u64) -> Result<(), EnrollmentError> {
        // (a master key that is not a valid public key verifies no grant)
        let master = PublicKey::from_bytes(&self.master_public)
            .map_err(|_| EnrollmentError::Cert(DeviceCertError::BadSignature))?;
        grant.verify(&master, now).map_err(EnrollmentError::Cert)?;
        if grant.subject() != &self.subject.did {
            return Err(EnrollmentError::GrantMismatch("subject"));
        }
        if grant.device_public() != &self.device_public {
            return Err(EnrollmentError::GrantMismatch("device key"));
        }
        if grant.noise_static() != &self.noise_static {
            return Err(EnrollmentError::GrantMismatch("noise key"));
        }
        Ok(())
    }

    #[must_use]
    pub const fn subject(&self) -> &Did {
        &self.subject.did
    }

    #[must_use]
    pub const fn master_public(&self) -> &[u8; 32] {
        &self.master_public
    }

    #[must_use]
    pub const fn ticket_id(&self) -> &[u8; 16] {
        &self.ticket_id
    }

    #[must_use]
    pub const fn device_public(&self) -> &[u8; 32] {
        &self.device_public
    }

    #[must_use]
    pub const fn noise_static(&self) -> &[u8; 32] {
        &self.noise_static
    }

    #[must_use]
    pub const fn requested_at(&self) -> u64 {
        self.requested_at
    }
}

/// The master's side: checks requests against the tickets it issued and records each ticket id once
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnrollmentDesk {
    master_public: [u8; 32],
    spent: SpentIds,
    mismatches: std::collections::BTreeMap<[u8; 16], u8>,
}

/// A request whose short code the desk compared with the code the person typed ([`EnrollmentDesk::confirm`])
///
/// It holds that ticket and that request, and it is the only input
/// [`EnrollmentDesk::approve`] takes, so no grant is issued for a request whose code was not compared, nor
/// for a request other than the one compared. It has no public constructor:
///
/// ```compile_fail
/// use alice_identity::enrollment::{ConfirmedRequest, EnrollmentRequest, EnrollmentTicket};
/// fn forge(ticket: EnrollmentTicket, request: EnrollmentRequest) -> ConfirmedRequest {
///     ConfirmedRequest { ticket, request }
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfirmedRequest {
    ticket: EnrollmentTicket,
    request: EnrollmentRequest,
}

impl ConfirmedRequest {
    /// The ticket the request was confirmed for
    #[must_use]
    pub const fn ticket(&self) -> &EnrollmentTicket {
        &self.ticket
    }

    /// The request whose code was compared
    #[must_use]
    pub const fn request(&self) -> &EnrollmentRequest {
        &self.request
    }
}

/// A typed code in the short code's form: dashes and white space dropped, upper case, and the Crockford
/// aliases read as their digits (O as 0, I and L as 1)
fn normalised_code(typed: &str) -> Vec<u8> {
    typed
        .bytes()
        .filter(|b| *b != b'-' && !b.is_ascii_whitespace())
        .map(|b| match b.to_ascii_uppercase() {
            b'O' => b'0',
            b'I' | b'L' => b'1',
            c => c,
        })
        .collect()
}

impl EnrollmentDesk {
    /// An empty desk for the tickets `master` signs
    #[must_use]
    pub fn new(master: PublicKey) -> Self {
        Self {
            master_public: *master.as_bytes(),
            spent: SpentIds::default(),
            mismatches: std::collections::BTreeMap::new(),
        }
    }

    /// Compare the code the person typed (read from the new install's screen) with `request`'s short code,
    /// in constant time after reading case, dashes, white space and the Crockford aliases (O as 0, I and L as 1) out of it: the step before [`EnrollmentDesk::approve`], which takes
    /// only the [`ConfirmedRequest`] this returns. A wrong code is counted against the ticket; at
    /// [`ENROLLMENT_CODE_MAX_MISMATCHES`] the ticket is cancelled, and every later confirm or approval of it
    /// is refused, the right code too.
    ///
    /// # Errors
    /// [`EnrollmentError::AlreadyUsed`] or [`EnrollmentError::Cancelled`] for a ticket this desk used or
    /// cancelled, then [`EnrollmentError::CodeMismatch`]
    pub fn confirm(
        &mut self,
        ticket: &EnrollmentTicket,
        request: &EnrollmentRequest,
        typed_code: &str,
    ) -> Result<ConfirmedRequest, EnrollmentError> {
        match self.spent.get(&ticket.ticket_id) {
            Some(Spent::Redeemed { .. }) => return Err(EnrollmentError::AlreadyUsed),
            Some(Spent::Cancelled) => return Err(EnrollmentError::Cancelled),
            None => {}
        }
        let want = normalised_code(&request.short_code());
        if alice_sign::ct_eq(&normalised_code(typed_code), &want) {
            return Ok(ConfirmedRequest {
                ticket: ticket.clone(),
                request: request.clone(),
            });
        }
        let count = self.mismatches.entry(ticket.ticket_id).or_insert(0);
        *count = count.saturating_add(1);
        let remaining = ENROLLMENT_CODE_MAX_MISMATCHES.saturating_sub(*count);
        if remaining == 0 {
            self.spent.cancel(ticket.ticket_id);
        }
        Err(EnrollmentError::CodeMismatch { remaining })
    }

    /// The wrong codes recorded against `ticket_id` (a caller that keeps the desk's state across runs reads
    /// this after a mismatch and gives it back with [`EnrollmentDesk::restore_mismatches`])
    #[must_use]
    pub fn mismatches(&self, ticket_id: &[u8; 16]) -> u8 {
        self.mismatches.get(ticket_id).copied().unwrap_or(0)
    }

    /// Restore `count` wrong codes recorded against `ticket_id` by an earlier run; at
    /// [`ENROLLMENT_CODE_MAX_MISMATCHES`] or more the ticket is cancelled
    pub fn restore_mismatches(&mut self, ticket_id: [u8; 16], count: u8) {
        if count >= ENROLLMENT_CODE_MAX_MISMATCHES {
            self.spent.cancel(ticket_id);
        }
        if count > 0 {
            self.mismatches.insert(ticket_id, count);
        }
    }

    /// Approve a request whose code was compared ([`EnrollmentDesk::confirm`]) for the ticket it was
    /// confirmed for, at `now`: issue a device certificate holding from `now` until before `not_after` and
    /// record the ticket as used. A refused request records nothing.
    ///
    /// # Errors
    /// In this order: [`EnrollmentError::WrongMaster`] (the key or the ticket is not this desk's master's),
    /// [`EnrollmentTicket::verify`]'s errors, [`EnrollmentError::WrongTicket`],
    /// [`EnrollmentError::SubjectMismatch`], [`EnrollmentError::RequestOutsideTicket`],
    /// [`EnrollmentError::AlreadyUsed`] or [`EnrollmentError::Cancelled`], [`EnrollmentError::Cert`]
    pub fn approve(
        &mut self,
        master: &KeyPair,
        confirmed: &ConfirmedRequest,
        now: u64,
        not_after: u64,
    ) -> Result<DeviceCert, EnrollmentError> {
        let (ticket, request) = (&confirmed.ticket, &confirmed.request);
        if *master.public().as_bytes() != self.master_public
            || ticket.master_public != self.master_public
        {
            return Err(EnrollmentError::WrongMaster);
        }
        ticket.verify(now)?;
        if request.ticket_id != ticket.ticket_id || request.master_public != ticket.master_public {
            return Err(EnrollmentError::WrongTicket);
        }
        if request.subject != ticket.subject {
            return Err(EnrollmentError::SubjectMismatch);
        }
        if request.requested_at.saturating_add(MAX_CLOCK_SKEW_SECS) < ticket.issued_at
            || request.requested_at >= ticket.not_after
        {
            return Err(EnrollmentError::RequestOutsideTicket);
        }
        match self.spent.get(&ticket.ticket_id) {
            Some(Spent::Redeemed { .. }) => return Err(EnrollmentError::AlreadyUsed),
            Some(Spent::Cancelled) => return Err(EnrollmentError::Cancelled),
            None => {}
        }
        let cert = DeviceCert::issue(
            master,
            &request.subject.did,
            request.device_public,
            request.noise_static,
            now,
            not_after,
        )
        .map_err(EnrollmentError::Cert)?;
        self.spent.redeem(ticket.ticket_id, ticket.not_after);
        Ok(cert)
    }

    /// Mark `ticket_id` as not to be accepted (a ticket already used stays refused as used)
    pub fn cancel(&mut self, ticket_id: [u8; 16]) {
        self.spent.cancel(ticket_id);
    }

    /// Drop the uses whose tickets have expired at `now` (cancellations stay)
    pub fn prune(&mut self, now: u64) {
        self.spent.prune(now);
    }

    /// The number of recorded ticket ids
    #[must_use]
    pub fn len(&self) -> usize {
        self.spent.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.spent.len() == 0
    }
}
