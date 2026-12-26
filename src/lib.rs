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
//! `ServerSession` rejects channel binding (`SCRAM-SHA-256-PLUS`).

mod client;
mod credential;
pub mod crypto;
mod error;
mod messages;
mod server;
#[cfg(test)]
mod tests;

pub use client::{ClientSession, peek_authcid};
pub use credential::Credential;
pub use error::{Error, Result};
pub use server::ServerSession;
