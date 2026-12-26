//! Server-side SCRAM-SHA-256 credential.

use std::fmt;

use zeroize::ZeroizeOnDrop;

use crate::crypto::hmac_sha256;

/// Pre-computed SCRAM-SHA-256 credential, RFC 5802 §3 server-storage shape.
///
/// A server holds only `(salt, iterations, StoredKey, ServerKey)` — never the
/// plaintext password or the salted-password intermediate. A leak still allows
/// offline password guesses and an impersonation of the server. With one
/// observed exchange, it also allows an impersonation of the user (RFC 5802 §9).
#[derive(Clone, PartialEq, Eq, ZeroizeOnDrop)]
pub struct Credential {
    /// PBKDF2 iteration count (RFC 7677 §4 recommends ≥ 4096).
    pub iterations: u32,
    /// PBKDF2 salt, raw bytes.
    pub salt: Vec<u8>,
    /// `H(ClientKey)` — 32 bytes.
    pub stored_key: [u8; 32],
    /// `HMAC(SaltedPassword, "Server Key")` — 32 bytes.
    pub server_key: [u8; 32],
}

impl Credential {
    /// Builds a credential for an unknown user, who then gets a challenge and
    /// fails at the proof, as with a wrong password.
    ///
    /// To hide which users exist:
    ///
    /// - Keep `secret` private, used for nothing else, and the same across restarts
    ///   and hosts.
    /// - Pass `authcid` in the form that the lookup compares, for example in lower
    ///   case, so that every spelling gets the same salt.
    /// - Give every real credential a 16-byte salt and the same `iterations`.
    #[must_use]
    pub fn mock(authcid: &str, secret: &[u8; 32], iterations: u32) -> Self {
        Self {
            iterations,
            salt: hmac_sha256(secret, authcid.as_bytes())[..16].to_vec(),
            // No known input of SHA-256 hashes to zero, so no proof matches.
            stored_key: [0; 32],
            server_key: [0; 32],
        }
    }
}

impl fmt::Debug for Credential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Credential")
            .field("iterations", &self.iterations)
            .finish_non_exhaustive()
    }
}
