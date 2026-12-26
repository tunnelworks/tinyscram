# tinyscram

Minimal, sync SCRAM-SHA-256 state machine ([RFC 5802] / [RFC 7677]) for server and client
roles. No I/O, no async — consumers supply the framing (SMTP/IMAP SASL, PostgreSQL
`AuthenticationSASLContinue` envelopes, whatever else).

Server-side credentials follow RFC 5802 §3: `(salt, iterations, StoredKey, ServerKey)`. No
plaintext password ever held.

## Server

```rust
use tinyscram::{Credential, ServerSession, peek_authcid};

let authcid = peek_authcid(client_first_bytes)?;
let credential = lookup_credential(&authcid)
    .await?
    .unwrap_or_else(|| Credential::mock(&authcid, &secret, 4096));

let mut session = ServerSession::new(credential);
let server_first = session.handle_client_first(client_first_bytes)?;
// send server_first, receive client_final
let server_final = session.handle_client_final(client_final_bytes)?;
// send server_final, authentication complete
```

`peek_authcid` prepares the user name with SASLprep ([RFC 4013]). Store your user names as `crypto::saslprep` returns
them, so that the lookup finds them.

`Credential::mock` hides which users exist, under the conditions that its documentation lists.

## Client

```rust
use tinyscram::ClientSession;

let mut session = ClientSession::new("alice", "secret");
let client_first = session.client_first();
// send client_first, receive server_first
let client_final = session.handle_server_first(server_first_bytes)?;
// send client_final, receive server_final
session.handle_server_final(server_final_bytes)?;
```

The client refuses an iteration count outside `4096..=1_000_000`. `ClientSession::accept_iterations` sets another
range, for example for a server with a lower count.

## Credential provisioning

```rust
use tinyscram::crypto::DerivedKeys;

let salt: [u8; 16] = rand::random();
let keys = DerivedKeys::from_password("user-password", &salt, 4096);
// Store (salt, 4096, keys.stored_key, keys.server_key); discard keys.client_key.
```

## Channel binding

The crate does not support SCRAM-SHA-256-PLUS: `ServerSession` rejects a request for channel binding (`p=<type>`).

## License

Apache-2.0.

[RFC 4013]: https://www.rfc-editor.org/rfc/rfc4013
[RFC 5802]: https://www.rfc-editor.org/rfc/rfc5802
[RFC 7677]: https://www.rfc-editor.org/rfc/rfc7677
