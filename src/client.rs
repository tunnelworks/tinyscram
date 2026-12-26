//! Client-side SCRAM-SHA-256 state machine.

use std::ops::RangeInclusive;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::crypto::{DerivedKeys, hmac_sha256, random_nonce, saslprep, xor32};
use crate::error::{Error, Result};
use crate::messages::{attributes, decode, escape, is_nonce, parse_client_first, unescape};

/// Client-side SCRAM-SHA-256 exchange.
///
/// Construct one per attempt; the client nonce is generated at construction
/// time.
pub struct ClientSession {
    nonce: String,
    client_first_bare: String,
    iterations: RangeInclusive<u32>,
    state: State,
}

enum State {
    AwaitServerFirst { password: Zeroizing<Vec<u8>> },
    AwaitServerFinal { expected_signature: [u8; 32] },
    Done,
}

impl ClientSession {
    /// Build a new client session.
    ///
    /// SASLprep (RFC 4013) prepares both values. One that it refuses is used
    /// unchanged, as is a password that is not valid UTF-8.
    #[must_use]
    pub fn new(authcid: &str, password: impl AsRef<[u8]>) -> Self {
        Self::with_nonce(authcid, password, &random_nonce())
    }

    pub(crate) fn with_nonce(authcid: &str, password: impl AsRef<[u8]>, nonce: &str) -> Self {
        Self {
            nonce: nonce.to_owned(),
            client_first_bare: format!("n={},r={nonce}", escape(&saslprep(authcid))),
            iterations: 4096..=1_000_000,
            state: State::AwaitServerFirst {
                password: Zeroizing::new(password.as_ref().to_owned()),
            },
        }
    }

    /// Set the range of iteration counts that the client accepts, by default
    /// `4096..=1_000_000`.
    ///
    /// A hostile server can ask for a low count, which makes the password cheap
    /// to guess from the proof, or for a high one, which keeps the client busy.
    #[must_use]
    pub fn accept_iterations(self, iterations: RangeInclusive<u32>) -> Self {
        Self { iterations, ..self }
    }

    /// Produce `client-first-message` bytes, the same on every call.
    pub fn client_first(&mut self) -> Vec<u8> {
        // Non-PLUS: GS2 header is "n,," — no channel binding, no authzid.
        format!("n,,{}", self.client_first_bare).into_bytes()
    }

    /// Process `server-first-message`; produce `client-final-message` bytes.
    pub fn handle_server_first(&mut self, data: &[u8]) -> Result<Vec<u8>> {
        let password = match std::mem::replace(&mut self.state, State::Done) {
            State::AwaitServerFirst { password } => password,
            _ => return Err(Error::OutOfOrder),
        };

        let msg = decode(data)?;
        let [combined_nonce, salt_b64, iter_str] = server_attributes(msg, ['r', 's', 'i'])?;

        let server_nonce = combined_nonce.strip_prefix(&self.nonce);
        if !server_nonce.is_some_and(is_nonce) {
            return Err(Error::NonceMismatch);
        }

        let salt = B64.decode(salt_b64).map_err(|_| Error::InvalidBase64)?;
        // `parse` takes a sign and leading zeros, and RFC 5802 allows neither.
        let iterations: u32 = iter_str
            .parse()
            .ok()
            .filter(|n| !iter_str.starts_with(['+', '0']) && self.iterations.contains(n))
            .ok_or(Error::InvalidIterations)?;

        let keys = DerivedKeys::from_password(&password, &salt, iterations);

        // Non-PLUS GS2 header was "n,,"; client-final's c= echo is base64 of it.
        let channel_binding_b64 = B64.encode(b"n,,");
        let client_final_without_proof = format!("c={channel_binding_b64},r={combined_nonce}");
        let auth_message = format!(
            "{},{msg},{client_final_without_proof}",
            self.client_first_bare
        );
        let client_signature = hmac_sha256(&keys.stored_key, auth_message.as_bytes());
        let client_proof = xor32(&keys.client_key, &client_signature);
        let client_final = format!(
            "{client_final_without_proof},p={}",
            B64.encode(client_proof)
        );

        self.state = State::AwaitServerFinal {
            expected_signature: hmac_sha256(&keys.server_key, auth_message.as_bytes()),
        };

        Ok(client_final.into_bytes())
    }

    /// Verify `server-final-message`. `Ok(())` means the server proved
    /// knowledge of `ServerKey` — the exchange is complete.
    pub fn handle_server_final(&mut self, data: &[u8]) -> Result<()> {
        let expected_signature = match std::mem::replace(&mut self.state, State::Done) {
            State::AwaitServerFinal { expected_signature } => expected_signature,
            _ => return Err(Error::OutOfOrder),
        };
        let [v_b64] = server_attributes(decode(data)?, ['v'])?;
        let server_signature = B64.decode(v_b64).map_err(|_| Error::InvalidBase64)?;
        if !bool::from(server_signature.ct_eq(&expected_signature)) {
            return Err(Error::InvalidServerSignature);
        }
        Ok(())
    }
}

fn server_attributes<const N: usize>(msg: &str, names: [char; N]) -> Result<[&str; N]> {
    match attributes(msg, ['e']) {
        Ok([error]) => Err(Error::ServerError(error.to_owned())),
        Err(_) => attributes(msg, names),
    }
}

/// Peek the `authcid` (username) out of a `client-first-message` without
/// committing to a session — for protocols that resolve credentials between
/// `client-first` and `server-first` (SMTP, IMAP SASL `AUTHENTICATE`).
///
/// The name comes back with `=2C` and `=3D` decoded, and prepared with SASLprep
/// (RFC 4013) unless that refuses it, for example for an emoji.
pub fn peek_authcid(client_first: &[u8]) -> Result<String> {
    let name = unescape(parse_client_first(decode(client_first)?)?.authcid)?;
    Ok(saslprep(&name).into_owned())
}
