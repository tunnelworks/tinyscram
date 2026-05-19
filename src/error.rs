//! Errors surfaced by the SCRAM state machines.

use std::fmt;

/// All ways a SCRAM exchange can fail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// A SCRAM message wasn't valid UTF-8.
    NotUtf8,
    /// A message lacked an attribute the grammar requires.
    MissingAttribute(char),
    /// An attribute couldn't be base64-decoded.
    InvalidBase64,
    /// The GS2 header was malformed or used a reserved code point.
    MalformedGs2,
    /// The client requested channel binding (`p=...`) but this session was
    /// built without it.
    ChannelBindingNotSupported,
    /// The client supplied a non-empty SASL authzid (`a=...`); identity
    /// switching is rejected by default to avoid the confused-deputy footgun.
    AuthzidNotSupported,
    /// The client's echoed channel-binding bytes didn't match what the server
    /// sent.
    ChannelBindingMismatch,
    /// The combined nonce in `client-final` didn't match `server-first`, or
    /// (client-side) the server contributed no nonce of its own.
    NonceMismatch,
    /// The client proof didn't verify against the stored key.
    InvalidProof,
    /// `server-final` carried a signature that didn't match (client-side).
    InvalidServerSignature,
    /// A field had an unexpected length (e.g. proof not 32 bytes).
    InvalidLength,
    /// The `i=` iteration count was unparseable, zero, or below the RFC 7677
    /// §4 minimum of 4096. A zero would panic the underlying PBKDF2; a low
    /// value would help an active MITM downgrade offline-cracking cost.
    InvalidIterations,
    /// A message arrived after the exchange completed, or in the wrong order.
    OutOfOrder,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotUtf8 => f.write_str("message is not valid UTF-8"),
            Self::MissingAttribute(c) => write!(f, "missing attribute '{c}'"),
            Self::InvalidBase64 => f.write_str("attribute is not valid base64"),
            Self::MalformedGs2 => f.write_str("GS2 header is malformed"),
            Self::ChannelBindingNotSupported => {
                f.write_str("client requested channel binding but this session disallows it")
            }
            Self::AuthzidNotSupported => {
                f.write_str("authzid (identity switching) is not supported")
            }
            Self::ChannelBindingMismatch => f.write_str("channel-binding bytes mismatch"),
            Self::NonceMismatch => f.write_str("nonce mismatch in client-final"),
            Self::InvalidProof => f.write_str("client proof failed verification"),
            Self::InvalidServerSignature => f.write_str("server signature failed verification"),
            Self::InvalidLength => f.write_str("field has an unexpected length"),
            Self::InvalidIterations => {
                f.write_str("iteration count is unparseable, zero, or below RFC 7677 §4 minimum")
            }
            Self::OutOfOrder => f.write_str("message arrived out of order"),
        }
    }
}

impl std::error::Error for Error {}

pub type Result<T> = std::result::Result<T, Error>;
