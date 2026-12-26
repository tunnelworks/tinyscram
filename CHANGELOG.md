# Changelog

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
