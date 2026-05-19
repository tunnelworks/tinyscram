//! Server-side SCRAM-SHA-256 credential.

/// Pre-computed SCRAM-SHA-256 credential, RFC 5802 §3 server-storage shape.
///
/// A server holds only `(salt, iterations, StoredKey, ServerKey)` — never the
/// plaintext password or the salted-password intermediate. Compromise of these
/// values can replay against *this* server but cannot recover the password.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Credential {
    /// PBKDF2 iteration count (RFC 7677 §4 mandates ≥ 4096).
    pub iterations: u32,
    /// PBKDF2 salt, raw bytes.
    pub salt: Vec<u8>,
    /// `H(ClientKey)` — 32 bytes.
    pub stored_key: [u8; 32],
    /// `HMAC(SaltedPassword, "Server Key")` — 32 bytes.
    pub server_key: [u8; 32],
}
