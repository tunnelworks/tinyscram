//! SCRAM message parsing (RFC 5802 §7).

use crate::error::{Error, Result};

pub(crate) fn decode(data: &[u8]) -> Result<&str> {
    // The value of `PG_MAX_SASL_MESSAGE_LENGTH` in PostgreSQL.
    if data.len() > 1024 {
        return Err(Error::InvalidLength);
    }
    std::str::from_utf8(data).map_err(|_| Error::NotUtf8)
}

/// Reads the values of `names`, which open `msg` in this order. Only extensions may follow.
pub(crate) fn attributes<const N: usize>(msg: &str, names: [char; N]) -> Result<[&str; N]> {
    let mut parts = msg.split(',');
    let mut values = [""; N];
    for (value, name) in values.iter_mut().zip(names) {
        *value = parts
            .next()
            .and_then(|part| part.strip_prefix(name)?.strip_prefix('='))
            .ok_or(Error::MissingAttribute(name))?;
    }
    if msg.contains('\0') || !parts.all(is_extension) {
        return Err(Error::Malformed);
    }
    Ok(values)
}

fn is_extension(part: &str) -> bool {
    // RFC 5802 defines the listed names itself.
    matches!(part.as_bytes(), [name, b'=', _, ..]
        if name.is_ascii_alphabetic() && !b"aceimnprsv".contains(name))
}

pub(crate) fn is_nonce(nonce: &str) -> bool {
    !nonce.is_empty() && nonce.bytes().all(|byte| byte.is_ascii_graphic())
}

pub(crate) fn escape(name: &str) -> String {
    name.replace('=', "=3D").replace(',', "=2C")
}

pub(crate) fn unescape(name: &str) -> Result<String> {
    let unescaped = name.replace("=2C", ",").replace("=3D", "=");
    if escape(&unescaped) != name {
        return Err(Error::Malformed);
    }
    Ok(unescaped)
}

pub(crate) struct ClientFirst<'a> {
    pub gs2_header: &'a str,
    pub bare: &'a str,
    // As sent: asyncpg does not escape the name, so only `peek_authcid` checks it.
    pub authcid: &'a str,
    pub nonce: &'a str,
}

pub(crate) fn parse_client_first(msg: &str) -> Result<ClientFirst<'_>> {
    let (flag, rest) = msg.split_once(',').ok_or(Error::Malformed)?;
    let (authzid, bare) = rest.split_once(',').ok_or(Error::Malformed)?;
    let [authcid, nonce] = attributes(bare, ['n', 'r'])?;
    if flag.starts_with("p=") {
        return Err(Error::ChannelBindingNotSupported);
    }
    if !matches!(flag, "n" | "y") || !is_nonce(nonce) {
        return Err(Error::Malformed);
    }
    // Mail clients on Cyrus SASL, such as Postfix, repeat the name as the authzid.
    if !authzid.is_empty() && authzid.strip_prefix("a=") != Some(authcid) {
        return Err(Error::AuthzidNotSupported);
    }
    Ok(ClientFirst {
        gs2_header: &msg[..msg.len() - bare.len()],
        bare,
        authcid,
        nonce,
    })
}
