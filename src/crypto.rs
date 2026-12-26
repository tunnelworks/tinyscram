//! SCRAM-SHA-256 crypto primitives.

use std::borrow::Cow;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use hmac::{Hmac, Mac};
use pbkdf2::pbkdf2_hmac_array;
use sha2::{Digest, Sha256};
use zeroize::{ZeroizeOnDrop, Zeroizing};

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

/// Prepare a user name or a password with SASLprep (RFC 4013).
///
/// An input that SASLprep refuses comes back unchanged, as in PostgreSQL.
#[must_use]
pub fn saslprep(input: &str) -> Cow<'_, str> {
    // `stringprep` checks after the normalization, which replaces some unassigned characters.
    if input.contains(stringprep::tables::unassigned_code_point) {
        return input.into();
    }
    match stringprep::saslprep(input) {
        Ok(prepared) if !prepared.is_empty() => prepared,
        _ => input.into(),
    }
}

/// All three keys SCRAM-SHA-256 derives from a plaintext password (RFC 5802 §3).
///
/// One PBKDF2 call yields all three. The credential-provisioning path stores
/// `stored_key` + `server_key` and discards `client_key`; client authentication
/// uses all three.
#[derive(Clone, PartialEq, Eq, ZeroizeOnDrop)]
pub struct DerivedKeys {
    pub client_key: [u8; 32],
    pub stored_key: [u8; 32],
    pub server_key: [u8; 32],
}

impl DerivedKeys {
    /// Derive all three keys from a plaintext password.
    ///
    /// SASLprep (RFC 4013) prepares the password first. One that it refuses, or
    /// that is not valid UTF-8, is used unchanged.
    ///
    /// `iterations` must be non-zero; RFC 7677 §4 recommends ≥ 4096. This
    /// function does not enforce a floor — that's the caller's policy choice.
    ///
    /// # Example
    ///
    /// ```
    /// use tinyscram::crypto::DerivedKeys;
    ///
    /// let salt = b"16 random bytes!";
    /// let keys = DerivedKeys::from_password("hunter2", salt, 4096);
    /// // Store (salt, 4096, keys.stored_key, keys.server_key).
    /// ```
    #[must_use]
    pub fn from_password(password: impl AsRef<[u8]>, salt: &[u8], iterations: u32) -> Self {
        let password = password.as_ref();
        let prepared = Zeroizing::new(match std::str::from_utf8(password) {
            Ok(text) => saslprep(text).into_owned().into_bytes(),
            Err(_) => password.to_owned(),
        });
        let salted_password =
            Zeroizing::new(pbkdf2_hmac_array::<Sha256, 32>(&prepared, salt, iterations));
        let client_key = Zeroizing::new(hmac_sha256(&*salted_password, b"Client Key"));
        Self {
            client_key: *client_key,
            stored_key: sha256(&*client_key),
            server_key: hmac_sha256(&*salted_password, b"Server Key"),
        }
    }
}
