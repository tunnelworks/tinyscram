//! Errors surfaced by the SCRAM state machines.

use std::fmt;

/// All ways a SCRAM exchange can fail.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// A SCRAM message wasn't valid UTF-8.
    NotUtf8,
    /// A message lacked an attribute at the position the grammar requires.
    MissingAttribute(char),
    /// An attribute couldn't be base64-decoded.
    InvalidBase64,
    /// A message broke the RFC 5802 grammar in another way.
    Malformed,
    /// The client requested channel binding (`p=...`), which this crate does not
    /// support.
    ChannelBindingNotSupported,
    /// The client's authzid (`a=...`) differed from its user name.
    AuthzidNotSupported,
    /// The GS2 header that `client-final` echoes didn't match the one in
    /// `client-first`.
    ChannelBindingMismatch,
    /// The combined nonce in `client-final` didn't match `server-first`, or
    /// (client-side) the server added no printable nonce to the client's.
    NonceMismatch,
    /// The client proof didn't verify against the stored key.
    InvalidProof,
    /// `server-final` carried a signature that didn't match (client-side).
    InvalidServerSignature,
    /// The server sent this error in `e=` (client-side).
    ServerError(String),
    /// A message was longer than 1,024 bytes, or a proof wasn't 32 bytes.
    InvalidLength,
    /// The `i=` iteration count was malformed or outside the range that the
    /// client accepts.
    InvalidIterations,
    /// The stored credential has zero iterations or a salt of fewer than two
    /// bytes (RFC 5802 erratum 2652).
    InvalidCredential,
    /// A message arrived after the exchange completed or failed, or in the wrong
    /// order.
    OutOfOrder,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotUtf8 => f.write_str("message is not valid UTF-8"),
            Self::MissingAttribute(c) => write!(f, "missing attribute '{c}'"),
            Self::InvalidBase64 => f.write_str("attribute is not valid base64"),
            Self::Malformed => f.write_str("message is malformed"),
            Self::ChannelBindingNotSupported => {
                f.write_str("client requested channel binding, which is not supported")
            }
            Self::AuthzidNotSupported => f.write_str("authzid differs from the user name"),
            Self::ChannelBindingMismatch => f.write_str("channel-binding bytes mismatch"),
            Self::NonceMismatch => f.write_str("nonce mismatch"),
            Self::InvalidProof => f.write_str("client proof failed verification"),
            Self::InvalidServerSignature => f.write_str("server signature failed verification"),
            Self::ServerError(error) => write!(f, "server error: {error:?}"),
            Self::InvalidLength => f.write_str("message or proof has an unexpected length"),
            Self::InvalidIterations => {
                f.write_str("iteration count is malformed or outside the accepted range")
            }
            Self::InvalidCredential => {
                f.write_str("stored credential has zero iterations or a salt under two bytes")
            }
            Self::OutOfOrder => f.write_str("message arrived out of order"),
        }
    }
}

impl std::error::Error for Error {}

pub type Result<T> = std::result::Result<T, Error>;
