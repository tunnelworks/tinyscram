//! SCRAM message parsing and serialisation (RFC 5802 §5.1).
//!
//! Messages are comma-separated `<key>=<value>` lists. `split_once('=')`
//! matches the grammar: `=` may appear inside a value but only the first one
//! per attribute separates key from value.

use crate::error::{Error, Result};

/// Extract the value of attribute `key` from a SCRAM message body.
pub(crate) fn extract_attr(msg: &str, key: char) -> Result<&str> {
    let needle: [u8; 2] = [key as u8, b'='];
    for part in msg.split(',') {
        if part.as_bytes().starts_with(&needle) {
            return Ok(&part[2..]);
        }
    }
    Err(Error::MissingAttribute(key))
}

#[derive(Debug, Clone)]
pub(crate) struct ClientFirstBare<'a> {
    pub authcid: &'a str,
    pub client_nonce: &'a str,
}

pub(crate) fn parse_client_first_bare(bare: &str) -> Result<ClientFirstBare<'_>> {
    Ok(ClientFirstBare {
        authcid: extract_attr(bare, 'n')?,
        client_nonce: extract_attr(bare, 'r')?,
    })
}

#[derive(Debug, Clone)]
pub(crate) struct ServerFirst {
    pub bytes: String,
    pub combined_nonce: String,
}

pub(crate) fn build_server_first(
    client_nonce: &str,
    server_nonce: &str,
    salt_b64: &str,
    iterations: u32,
) -> ServerFirst {
    let combined_nonce = format!("{client_nonce}{server_nonce}");
    let bytes = format!("r={combined_nonce},s={salt_b64},i={iterations}");
    ServerFirst {
        bytes,
        combined_nonce,
    }
}

#[derive(Debug, Clone)]
pub(crate) struct ClientFinal<'a> {
    pub channel_binding_b64: &'a str,
    pub combined_nonce: &'a str,
    pub proof_b64: &'a str,
    /// Everything before `,p=<proof>` — feeds the `AuthMessage`.
    pub without_proof: &'a str,
}

pub(crate) fn parse_client_final(msg: &str) -> Result<ClientFinal<'_>> {
    Ok(ClientFinal {
        channel_binding_b64: extract_attr(msg, 'c')?,
        combined_nonce: extract_attr(msg, 'r')?,
        proof_b64: extract_attr(msg, 'p')?,
        without_proof: msg
            .rsplit_once(",p=")
            .map(|(prefix, _)| prefix)
            .ok_or(Error::MissingAttribute('p'))?,
    })
}

pub(crate) fn build_server_final(server_signature_b64: &str) -> String {
    format!("v={server_signature_b64}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_attr_finds_keys() {
        assert_eq!(extract_attr("n=alice,r=nonce", 'n').unwrap(), "alice");
        assert_eq!(extract_attr("n=alice,r=nonce", 'r').unwrap(), "nonce");
    }

    #[test]
    fn extract_attr_handles_equals_in_value() {
        assert_eq!(
            extract_attr("c=biws,r=cli==srv,p=proof", 'r').unwrap(),
            "cli==srv"
        );
    }

    #[test]
    fn extract_attr_missing() {
        assert_eq!(
            extract_attr("n=alice", 'r'),
            Err(Error::MissingAttribute('r'))
        );
    }

    #[test]
    fn parse_client_final_without_proof_is_prefix() {
        let cf = parse_client_final("c=biws,r=cliserv,p=AAAA").unwrap();
        assert_eq!(cf.channel_binding_b64, "biws");
        assert_eq!(cf.combined_nonce, "cliserv");
        assert_eq!(cf.proof_b64, "AAAA");
        assert_eq!(cf.without_proof, "c=biws,r=cliserv");
    }
}
