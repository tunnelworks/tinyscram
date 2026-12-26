#![forbid(unsafe_code)]

//! Minimal sync SCRAM-SHA-256 state machines (RFC 5802 / RFC 7677).
//!
//! Server: [`ServerSession`]. Client: [`ClientSession`]. Both are
//! bytes-in/bytes-out; consumers supply the framing.
//!
//! Credential provisioning: [`crypto::DerivedKeys::from_password`]. Lazy
//! credential lookup (when the username comes from the SCRAM `client-first`):
//! [`peek_authcid`].
//!
//! Channel binding (`SCRAM-SHA-256-PLUS`) is rejected by the current
//! `ServerSession`; the [`Gs2Header`] / [`Gs2CbindFlag`] API surface leaves
//! room to add it without breaking changes.

mod client;
mod credential;
pub mod crypto;
mod error;
mod gs2;
mod messages;
mod server;
#[cfg(test)]
mod tests;

pub use client::{ClientSession, peek_authcid};
pub use credential::Credential;
pub use error::{Error, Result};
pub use gs2::{Gs2CbindFlag, Gs2Header};
pub use server::ServerSession;
