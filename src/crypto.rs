//! SCRAM-SHA-256 crypto primitives.

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use hmac::{Hmac, Mac};
use pbkdf2::pbkdf2_hmac_array;
use sha2::{Digest, Sha256};

type HmacSha256 = Hmac<Sha256>;

pub(crate) fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key size");
    mac.update(data);
    mac.finalize().into_bytes().into()
}

pub(crate) fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

pub(crate) fn xor32(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = a[i] ^ b[i];
    }
    out
}

pub(crate) fn random_nonce() -> String {
    let mut bytes = [0u8; 18];
    getrandom::fill(&mut bytes).expect("the operating system supplies random bytes");
    B64.encode(bytes)
}

/// All three keys SCRAM-SHA-256 derives from a plaintext password (RFC 5802 §3).
///
/// One PBKDF2 call yields all three. The credential-provisioning path stores
/// `stored_key` + `server_key` and discards `client_key`; client authentication
/// uses all three.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DerivedKeys {
    pub client_key: [u8; 32],
    pub stored_key: [u8; 32],
    pub server_key: [u8; 32],
}

impl DerivedKeys {
    /// Derive all three keys from a plaintext password.
    ///
    /// `iterations` must be non-zero; RFC 7677 §4 mandates ≥ 4096. This
    /// function does not enforce a floor — that's the caller's policy choice.
    ///
    /// # Example
    ///
    /// ```
    /// use tinyscram::crypto::DerivedKeys;
    ///
    /// let salt = b"some random 16 bytes";
    /// let keys = DerivedKeys::from_password("hunter2", salt, 4096);
    /// // Store (salt, 4096, keys.stored_key, keys.server_key).
    /// ```
    #[must_use]
    pub fn from_password(password: &str, salt: &[u8], iterations: u32) -> Self {
        let salted_password: [u8; 32] =
            pbkdf2_hmac_array::<Sha256, 32>(password.as_bytes(), salt, iterations);
        let client_key = hmac_sha256(&salted_password, b"Client Key");
        let server_key = hmac_sha256(&salted_password, b"Server Key");
        let stored_key = sha256(&client_key);
        Self {
            client_key,
            stored_key,
            server_key,
        }
    }
}
