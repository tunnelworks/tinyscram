//! Server-side SCRAM-SHA-256 state machine.

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use rand::RngCore;
use subtle::ConstantTimeEq;

use crate::credential::Credential;
use crate::crypto::{hmac_sha256, sha256, xor32};
use crate::error::{Error, Result};
use crate::gs2::{Gs2CbindFlag, Gs2Header, split_gs2};
use crate::messages::{
    ServerFirst, build_server_final, build_server_first, parse_client_final,
    parse_client_first_bare,
};

/// 18 bytes → 24-char base64 server nonce.
const SERVER_NONCE_LEN: usize = 18;

/// Server-side SCRAM-SHA-256 exchange.
///
/// Construct a fresh instance per attempt. The server nonce is generated
/// inside [`handle_client_first`](Self::handle_client_first) — constructor
/// calls do not consume randomness.
pub struct ServerSession {
    state: State,
}

enum State {
    AwaitClientFirst {
        credential: Credential,
    },
    AwaitClientFinal {
        credential: Credential,
        gs2_header: Gs2Header,
        client_first_bare: String,
        server_first: ServerFirst,
    },
    Done,
}

impl ServerSession {
    /// Build a non-PLUS server session bound to an already-resolved credential.
    ///
    /// Rejects `p=...` channel-binding requests with
    /// [`Error::ChannelBindingNotSupported`] and non-empty authzid with
    /// [`Error::AuthzidNotSupported`].
    #[must_use]
    pub fn new(credential: Credential) -> Self {
        Self {
            state: State::AwaitClientFirst { credential },
        }
    }

    /// Process `client-first-message`; produce `server-first-message` bytes.
    pub fn handle_client_first(&mut self, data: &[u8]) -> Result<Vec<u8>> {
        let credential = match std::mem::replace(&mut self.state, State::Done) {
            State::AwaitClientFirst { credential } => credential,
            _ => return Err(Error::OutOfOrder),
        };
        let msg = std::str::from_utf8(data).map_err(|_| Error::NotUtf8)?;
        let (gs2_header, bare) = split_gs2(msg)?;

        if matches!(gs2_header.cbind_flag, Gs2CbindFlag::Required(_)) {
            return Err(Error::ChannelBindingNotSupported);
        }
        if gs2_header.authzid.is_some() {
            return Err(Error::AuthzidNotSupported);
        }

        let parsed = parse_client_first_bare(bare)?;
        let server_nonce = generate_server_nonce();
        let server_first = build_server_first(
            parsed.client_nonce,
            &server_nonce,
            &B64.encode(&credential.salt),
            credential.iterations,
        );
        let response = server_first.bytes.as_bytes().to_vec();

        self.state = State::AwaitClientFinal {
            credential,
            gs2_header,
            client_first_bare: bare.to_owned(),
            server_first,
        };

        Ok(response)
    }

    /// Process `client-final-message`, verify the proof, produce
    /// `server-final-message` bytes.
    pub fn handle_client_final(&mut self, data: &[u8]) -> Result<Vec<u8>> {
        let (credential, gs2_header, client_first_bare, server_first) =
            match std::mem::replace(&mut self.state, State::Done) {
                State::AwaitClientFinal {
                    credential,
                    gs2_header,
                    client_first_bare,
                    server_first,
                } => (credential, gs2_header, client_first_bare, server_first),
                _ => return Err(Error::OutOfOrder),
            };

        let msg = std::str::from_utf8(data).map_err(|_| Error::NotUtf8)?;
        let parsed = parse_client_final(msg)?;

        // For non-PLUS, `cbind-data` is empty, so `c=` is just base64 of the GS2 header.
        let cb_decoded = B64
            .decode(parsed.channel_binding_b64)
            .map_err(|_| Error::InvalidBase64)?;
        if cb_decoded != gs2_header.raw.as_bytes() {
            return Err(Error::ChannelBindingMismatch);
        }

        if parsed.combined_nonce != server_first.combined_nonce {
            return Err(Error::NonceMismatch);
        }

        let client_proof = B64
            .decode(parsed.proof_b64)
            .map_err(|_| Error::InvalidBase64)?;
        let client_proof: [u8; 32] = client_proof.try_into().map_err(|_| Error::InvalidLength)?;

        let auth_message = format!(
            "{client_first_bare},{},{}",
            server_first.bytes, parsed.without_proof
        );
        let client_signature = hmac_sha256(&credential.stored_key, auth_message.as_bytes());
        let client_key = xor32(&client_proof, &client_signature);

        // Constant-time: variable-time compare would leak StoredKey one byte at
        // a time across repeated auth attempts (attacker controls the proof).
        let computed_stored_key = sha256(&client_key);
        if !bool::from(computed_stored_key.ct_eq(&credential.stored_key)) {
            return Err(Error::InvalidProof);
        }

        let server_signature = hmac_sha256(&credential.server_key, auth_message.as_bytes());
        let server_final = build_server_final(&B64.encode(server_signature));
        Ok(server_final.into_bytes())
    }
}

fn generate_server_nonce() -> String {
    let mut bytes = [0u8; SERVER_NONCE_LEN];
    rand::rng().fill_bytes(&mut bytes);
    B64.encode(bytes)
}
