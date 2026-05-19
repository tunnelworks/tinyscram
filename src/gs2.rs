//! GS2 header parsing (RFC 5802 §5.1, RFC 5801 §4).
//!
//! `gs2-header = gs2-cbind-flag "," [authzid] ","`, with
//! `gs2-cbind-flag = "n" / "y" / "p=" cb-name`.

use crate::error::{Error, Result};

/// Parsed GS2 channel-binding flag.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Gs2CbindFlag {
    /// `n` — client doesn't support channel binding.
    NotSupported,
    /// `y` — client supports CB but didn't request it (server didn't offer
    /// `-PLUS`).
    Supported,
    /// `p=<name>` — client requires CB of the named type.
    Required(String),
}

/// Parsed GS2 header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Gs2Header {
    pub cbind_flag: Gs2CbindFlag,
    pub authzid: Option<String>,
    /// Raw bytes of the GS2 header as seen on the wire, including the trailing
    /// comma. The client echoes base64(`gs2-header || cbind-data`) in
    /// `client-final`'s `c=`; preserving the raw bytes lets the server verify
    /// the echo byte-for-byte.
    pub raw: String,
}

/// Parse the GS2 header off the front of a `client-first-message`. Returns the
/// header plus the remainder (the `client-first-message-bare`).
pub(crate) fn split_gs2(client_first: &str) -> Result<(Gs2Header, &str)> {
    let mut rest = client_first;
    let cbind_flag = match rest.as_bytes().first() {
        Some(b'n') => {
            rest = &rest[1..];
            Gs2CbindFlag::NotSupported
        }
        Some(b'y') => {
            rest = &rest[1..];
            Gs2CbindFlag::Supported
        }
        Some(b'p') => {
            let after = rest.strip_prefix("p=").ok_or(Error::MalformedGs2)?;
            let comma = after.find(',').ok_or(Error::MalformedGs2)?;
            let name = &after[..comma];
            if name.is_empty() {
                return Err(Error::MalformedGs2);
            }
            rest = &after[comma..]; // include the comma we'll consume next
            Gs2CbindFlag::Required(name.to_owned())
        }
        _ => return Err(Error::MalformedGs2),
    };

    rest = rest.strip_prefix(',').ok_or(Error::MalformedGs2)?;

    let (authzid, rest) = if let Some(r) = rest.strip_prefix("a=") {
        let comma = r.find(',').ok_or(Error::MalformedGs2)?;
        (Some(r[..comma].to_owned()), &r[comma + 1..])
    } else if let Some(r) = rest.strip_prefix(',') {
        (None, r)
    } else {
        return Err(Error::MalformedGs2);
    };

    let raw_end = client_first.len() - rest.len();
    let raw = client_first[..raw_end].to_owned();

    Ok((
        Gs2Header {
            cbind_flag,
            authzid,
            raw,
        },
        rest,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_n_no_authzid() {
        let (h, bare) = split_gs2("n,,n=alice,r=nonce").unwrap();
        assert_eq!(h.cbind_flag, Gs2CbindFlag::NotSupported);
        assert_eq!(h.authzid, None);
        assert_eq!(h.raw, "n,,");
        assert_eq!(bare, "n=alice,r=nonce");
    }

    #[test]
    fn parses_y_with_authzid() {
        let (h, bare) = split_gs2("y,a=admin,n=alice,r=nonce").unwrap();
        assert_eq!(h.cbind_flag, Gs2CbindFlag::Supported);
        assert_eq!(h.authzid.as_deref(), Some("admin"));
        assert_eq!(h.raw, "y,a=admin,");
        assert_eq!(bare, "n=alice,r=nonce");
    }

    #[test]
    fn parses_p_cb_required() {
        let (h, bare) = split_gs2("p=tls-server-end-point,,n=alice,r=nonce").unwrap();
        assert_eq!(
            h.cbind_flag,
            Gs2CbindFlag::Required("tls-server-end-point".to_owned())
        );
        assert_eq!(h.raw, "p=tls-server-end-point,,");
        assert_eq!(bare, "n=alice,r=nonce");
    }

    #[test]
    fn rejects_unknown_flag() {
        assert_eq!(split_gs2("z,,n=alice,r=nonce"), Err(Error::MalformedGs2));
    }

    #[test]
    fn rejects_missing_comma_after_flag() {
        assert_eq!(split_gs2("nn=alice,r=nonce"), Err(Error::MalformedGs2));
    }

    #[test]
    fn rejects_empty_cb_name() {
        assert_eq!(split_gs2("p=,,n=alice"), Err(Error::MalformedGs2));
    }
}
