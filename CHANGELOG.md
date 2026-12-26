# Changelog

## 0.2.0

- `ClientSession` accepts 4,096 to 1,000,000 iterations, and `accept_iterations` sets another range. It used to accept
  every count from 4,096 on, also with a sign or a leading zero.
- `ServerSession` refuses a credential with zero iterations or a salt of fewer than two bytes as
  `Error::InvalidCredential`.
- Both sides refuse the mandatory extension `m=`, an attribute of RFC 5802 that is repeated or out of order, an empty
  or unprintable nonce, and a message of more than 1,024 bytes.
- `ServerSession` takes an authzid that repeats the user name, because mail clients on Cyrus SASL send one.
- `peek_authcid` refuses any other authzid and a request for channel binding, as `ServerSession` does.
- The client sends a comma and an equals sign in a user name as `=2C` and `=3D`. `peek_authcid` returns the decoded
  name as a `String` and refuses any other `=`, which `ServerSession` still takes.
- The client reports the reason that a server sends in `e=` as `Error::ServerError`.
- `Error::Malformed` replaces `Error::MalformedGs2`, and `Error` is now `#[non_exhaustive]`.
- `Gs2Header` and `Gs2CbindFlag` are gone, because no public function took or returned them.
- Both roles prepare user names and passwords with SASLprep (RFC 4013). An input that it refuses stays unchanged. After
  an upgrade from 0.1, derive each credential again whose password has characters outside ASCII, and store each such
  user name as the new `crypto::saslprep` returns it.
- `ClientSession::new` and `DerivedKeys::from_password` take the password as `impl AsRef<[u8]>` instead of `&str`,
  because PostgreSQL takes one that is not valid UTF-8.
- `Credential::mock` hides which users exist, under the conditions that its documentation lists: an unknown user gets a
  challenge too, and fails at the proof.
- `Credential` and `DerivedKeys` clear their memory on drop, so `salt` no longer moves out of a `Credential`. A
  `ClientSession` clears its password after use.
- `Debug` prints only the iteration count of a `Credential`, and `DerivedKeys` no longer implements it.

## 0.1.1

- Each session draws its nonce from the operating system when you construct it, through `getrandom` instead of `rand`.
  Sessions that two processes construct after a fork no longer share a nonce.
- `ClientSession::client_first` returns the same message on every call. A second call used to return an empty one.

## 0.1.0

Initial release.

- `ServerSession` and `ClientSession` state machines for SCRAM-SHA-256
  (RFC 5802 / RFC 7677), pure sync, no I/O.
- `Credential` and `crypto::DerivedKeys::from_password` for the RFC 5802 §3
  storage model (`(salt, iterations, StoredKey, ServerKey)`).
- `peek_authcid` helper for protocols that resolve credentials between
  `client-first` and `server-first`.
- GS2 parser (`Gs2Header` / `Gs2CbindFlag`) recognises the full RFC 5802 §6
  syntax; `ServerSession` itself rejects channel-binding requests and authzid
  identity-switching by default.
- Client enforces the RFC 7677 §4 4096-iteration floor and refuses to proceed
  when the server contributed no nonce of its own.
- Constant-time proof and signature comparison via `subtle`.
- `#![forbid(unsafe_code)]`.
