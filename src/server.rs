//! Server-side SCRAM-SHA-256 state machine.

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::credential::Credential;
use crate::crypto::{hmac_sha256, random_nonce, sha256, xor32};
use crate::error::{Error, Result};
use crate::messages::{attributes, decode, parse_client_first};

/// Server-side SCRAM-SHA-256 exchange.
///
/// Construct one per attempt; the server nonce is generated at construction
/// time.
pub struct ServerSession {
    credential: Credential,
    nonce: String,
    state: State,
}

enum State {
    AwaitClientFirst,
    AwaitClientFinal {
        gs2_header: String,
        client_first_bare: String,
        combined_nonce: String,
        server_first: String,
    },
    Done,
}

impl ServerSession {
    /// Build a non-PLUS server session bound to an already-resolved credential.
    ///
    /// Rejects `p=...` channel-binding requests with
    /// [`Error::ChannelBindingNotSupported`] and an authzid other than the user
    /// name with [`Error::AuthzidNotSupported`].
    #[must_use]
    pub fn new(credential: Credential) -> Self {
        Self::with_nonce(credential, &random_nonce())
    }

    pub(crate) fn with_nonce(credential: Credential, nonce: &str) -> Self {
        Self {
            credential,
            nonce: nonce.to_owned(),
            state: State::AwaitClientFirst,
        }
    }

    /// Process `client-first-message`; produce `server-first-message` bytes.
    pub fn handle_client_first(&mut self, data: &[u8]) -> Result<Vec<u8>> {
        match std::mem::replace(&mut self.state, State::Done) {
            State::AwaitClientFirst => {}
            _ => return Err(Error::OutOfOrder),
        }
        if self.credential.iterations == 0 || self.credential.salt.len() < 2 {
            return Err(Error::InvalidCredential);
        }
        let client_first = parse_client_first(decode(data)?)?;
        let combined_nonce = format!("{}{}", client_first.nonce, self.nonce);
        let server_first = format!(
            "r={combined_nonce},s={},i={}",
            B64.encode(&self.credential.salt),
            self.credential.iterations
        );

        self.state = State::AwaitClientFinal {
            gs2_header: client_first.gs2_header.to_owned(),
            client_first_bare: client_first.bare.to_owned(),
            combined_nonce,
            server_first: server_first.clone(),
        };

        Ok(server_first.into_bytes())
    }

    /// Process `client-final-message`, verify the proof, produce
    /// `server-final-message` bytes.
    pub fn handle_client_final(&mut self, data: &[u8]) -> Result<Vec<u8>> {
        let State::AwaitClientFinal {
            gs2_header,
            client_first_bare,
            combined_nonce,
            server_first,
        } = std::mem::replace(&mut self.state, State::Done)
        else {
            return Err(Error::OutOfOrder);
        };

        let (without_proof, proof) = decode(data)?
            .rsplit_once(",p=")
            .ok_or(Error::MissingAttribute('p'))?;
        let [channel_binding, nonce] = attributes(without_proof, ['c', 'r'])?;

        // For non-PLUS, `cbind-data` is empty, so `c=` is just base64 of the GS2 header.
        if channel_binding != B64.encode(gs2_header) {
            return Err(Error::ChannelBindingMismatch);
        }

        if nonce != combined_nonce {
            return Err(Error::NonceMismatch);
        }

        let client_proof = B64.decode(proof).map_err(|_| Error::InvalidBase64)?;
        let client_proof: [u8; 32] = client_proof.try_into().map_err(|_| Error::InvalidLength)?;

        let auth_message = format!("{client_first_bare},{server_first},{without_proof}");
        let client_signature = hmac_sha256(&self.credential.stored_key, auth_message.as_bytes());
        let client_key = Zeroizing::new(xor32(&client_proof, &client_signature));
        let computed_stored_key = sha256(&*client_key);
        if !bool::from(computed_stored_key.ct_eq(&self.credential.stored_key)) {
            return Err(Error::InvalidProof);
        }

        let server_signature = hmac_sha256(&self.credential.server_key, auth_message.as_bytes());
        Ok(format!("v={}", B64.encode(server_signature)).into_bytes())
    }
}
