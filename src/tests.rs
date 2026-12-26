use base64::{Engine, engine::general_purpose::STANDARD as B64};

use crate::Error::*;
use crate::crypto::{DerivedKeys, saslprep};
use crate::{ClientSession, Credential, Error, ServerSession, peek_authcid};

fn credential(password: &str, salt: &[u8], iterations: u32) -> Credential {
    let keys = DerivedKeys::from_password(password, salt, iterations);
    Credential {
        iterations,
        salt: salt.to_vec(),
        stored_key: keys.stored_key,
        server_key: keys.server_key,
    }
}

fn client() -> ClientSession {
    ClientSession::with_nonce("user", b"pw", "abc").accept_iterations(1..=9)
}

fn server() -> ServerSession {
    ServerSession::with_nonce(credential("pw", b"salt", 1), "def")
}

#[test]
fn both_roles_reproduce_rfc_7677() {
    let salt = B64.decode("W22ZaJ0SNY7soEsUEjb6gQ==").unwrap();
    let mut client = ClientSession::with_nonce("user", "pencil", "rOprNGfwEbeRWgbNEkqO");
    let mut server = ServerSession::with_nonce(
        credential("pencil", &salt, 4096),
        "%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0",
    );

    let client_first = client.client_first();
    let server_first = server.handle_client_first(&client_first).unwrap();
    let client_final = client.handle_server_first(&server_first).unwrap();
    let server_final = server.handle_client_final(&client_final).unwrap();
    client.handle_server_final(&server_final).unwrap();

    assert_eq!(client_first, b"n,,n=user,r=rOprNGfwEbeRWgbNEkqO");
    assert_eq!(
        server_first,
        b"r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,\
          s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096"
    );
    assert_eq!(
        client_final,
        b"c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,\
          p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ="
    );
    assert_eq!(
        server_final,
        b"v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4="
    );
}

#[test]
fn client_first_is_repeatable() {
    let mut client = client();
    assert_eq!(client.client_first(), client.client_first());
}

#[test]
fn every_session_draws_its_own_nonce() {
    let client_first = || ClientSession::new("user", "pw").client_first();
    assert_ne!(client_first(), client_first());
    let server_first =
        || ServerSession::new(credential("pw", b"salt", 1)).handle_client_first(b"n,,n=user,r=abc");
    assert_ne!(server_first(), server_first());
}

#[test]
fn saslprep_prepares_or_keeps_the_input() {
    // It drops the soft hyphen and makes the Ogham space a plain one.
    assert_eq!(saslprep("I\u{ad}\u{1680}X"), "I X");
    // A prohibited character, nothing left, and an unassigned character.
    for refused in ["\u{aa}\u{7}", "\u{ad}", "\u{aa}\u{32ff}"] {
        assert_eq!(saslprep(refused), refused);
    }
}

#[test]
fn from_password_prepares_text_and_keeps_other_bytes() {
    let stored_key = |password: &[u8]| DerivedKeys::from_password(password, b"salt", 1).stored_key;
    assert_eq!(stored_key("\u{2168}".as_bytes()), stored_key(b"IX"));
    assert_ne!(stored_key(b"\xfe"), stored_key(b"\xff"));
}

#[test]
fn both_roles_prepare_the_unescaped_user_name() {
    // SASLprep turns the full-width equals sign into `=`, and `=2C` looks like an escape.
    let name = "\u{ff1d}2C";
    let client_first = ClientSession::with_nonce(name, "pw", "abc").client_first();
    assert_eq!(client_first, b"n,,n==3D2C,r=abc");
    let client_first = format!("n,,n={name},r=abc");
    assert_eq!(peek_authcid(client_first.as_bytes()), Ok("=2C".into()));
}

#[test]
fn mock_derives_the_salt_and_zeroes_the_keys() {
    let mock = Credential::mock("user", &[7; 32], 4096);
    assert_eq!(B64.encode(&mock.salt), "HtbIxVX43iA2HnxEOhmXiw==");
    assert_eq!(
        (mock.iterations, mock.stored_key, mock.server_key),
        (4096, [0; 32], [0; 32])
    );
}

#[test]
fn a_flipped_bit_fails_the_exchange() {
    let exchange = |flipped| -> Result<usize, Error> {
        let (mut client, mut server) = (client(), server());
        let mut bits = 0;
        let mut send = |mut message: Vec<u8>| {
            for byte in &mut message {
                for bit in 0..8 {
                    if flipped == Some(bits) {
                        *byte ^= 1 << bit;
                    }
                    bits += 1;
                }
            }
            message
        };
        let client_first = send(client.client_first());
        let server_first = send(server.handle_client_first(&client_first)?);
        let client_final = send(client.handle_server_first(&server_first)?);
        let server_final = send(server.handle_client_final(&client_final)?);
        client.handle_server_final(&server_final)?;
        Ok(bits)
    };

    for bit in 0..exchange(None).unwrap() {
        assert!(exchange(Some(bit)).is_err(), "bit {bit}");
    }
}

#[test]
fn server_takes_only_a_valid_client_first() {
    let longest = format!("{:a<1024}", "n,,n=user,r=abc,x=");
    let too_long = format!("{longest}a");
    for (message, result) in [
        ("", Err(Malformed)),
        ("z,,n=user,r=abc", Err(Malformed)),
        ("nn,,n=user,r=abc", Err(Malformed)),
        (
            "p=tls-unique,,n=user,r=abc",
            Err(ChannelBindingNotSupported),
        ),
        ("n,a=admin,n=user,r=abc", Err(AuthzidNotSupported)),
        ("y,a=user,n=user,r=abc", Ok("user".into())),
        ("n,,m=x,n=user,r=abc", Err(MissingAttribute('n'))),
        ("n,,r=abc,n=user", Err(MissingAttribute('n'))),
        ("n,,n=user,r=abc,m=x", Err(Malformed)),
        ("n,,n=user,r=abc,r=abc", Err(Malformed)),
        ("n,,n=user,r=abc,", Err(Malformed)),
        ("n,,n=user,r=abc,x=", Err(Malformed)),
        ("n,,n=user,r=abc,xyz", Err(Malformed)),
        ("n,,n=user,r=abc,1=x", Err(Malformed)),
        ("n,,n=user,r=", Err(Malformed)),
        ("n,,n=user,r=a c", Err(Malformed)),
        ("n,,n=user,r=a\u{7f}c", Err(Malformed)),
        ("n,,n=us\0er,r=abc", Err(Malformed)),
        (&longest, Ok("user".into())),
        (&too_long, Err(InvalidLength)),
    ] {
        let mut server = server();
        let data = message.as_bytes();
        assert_eq!(peek_authcid(data), result, "{message:?}");
        assert_eq!(server.handle_client_first(data).err(), result.err());
        assert_eq!(server.handle_client_first(data), Err(OutOfOrder));
    }
}

#[test]
fn escaping_keeps_every_name() {
    for (name, sent) in [("", ""), ("a=b,c", "a=3Db=2Cc"), ("=2C", "=3D2C")] {
        let client_first = ClientSession::with_nonce(name, "pw", "abc").client_first();
        assert_eq!(client_first, format!("n,,n={sent},r=abc").as_bytes());
        assert_eq!(peek_authcid(&client_first).unwrap(), name);
    }
}

#[test]
fn only_peek_authcid_refuses_an_invalid_escape() {
    for name in ["a=b", "a=2cb", "a="] {
        let client_first = format!("n,,n={name},r=abc").into_bytes();
        assert_eq!(peek_authcid(&client_first), Err(Malformed), "{name}");
        server().handle_client_first(&client_first).unwrap();
    }
}

#[test]
fn server_takes_the_echo_of_an_authzid() {
    let mut server = server();
    let client_first = b"n,a=user,n=user,r=abc";
    server.handle_client_first(client_first).unwrap();
    let client_final = format!("c=bixhPXVzZXIs,r=abcdef,p={}", B64.encode([0; 32]));
    let result = server.handle_client_final(client_final.as_bytes());
    assert_eq!(result, Err(InvalidProof));
}

#[test]
fn client_rejects_an_invalid_server_first() {
    for (message, error) in [
        ("r=abcd,s=c2FsdA==,i=1,i=1", Malformed),
        ("r=abc,s=c2FsdA==,i=1", NonceMismatch),
        ("r=abdd,s=c2FsdA==,i=1", NonceMismatch),
        ("r=abc d,s=c2FsdA==,i=1", NonceMismatch),
        ("r=abcd,s=c2FsdA,i=1", InvalidBase64),
        ("e=other-error", ServerError("other-error".into())),
        (&"a".repeat(1025), InvalidLength),
    ] {
        let mut client = client();
        let data = message.as_bytes();
        assert_eq!(client.handle_server_first(data), Err(error), "{message}");
        assert_eq!(client.handle_server_first(data), Err(OutOfOrder));
    }
}

#[test]
fn server_rejects_an_invalid_client_final() {
    for (message, error) in [
        ("c=eSws,r=abcdef", MissingAttribute('p')),
        ("c=biws,r=abcdef,p=Z", ChannelBindingMismatch),
        ("c=eSws,r=abcxyz,p=Z", NonceMismatch),
        ("c=eSws,r=abcdef,p=Z,p=Z", Malformed),
        ("c=eSws,r=abcdef,p=AAAA", InvalidLength),
        ("c=eSws,r=abcdef,p=A", InvalidBase64),
        ("c=eSws,r=abcdef,X=y,p=Z", InvalidProof),
        (&"a".repeat(1025), InvalidLength),
    ] {
        let mut server = server();
        server.handle_client_first(b"y,,n=user,r=abc").unwrap();
        let data = message.replace('Z', &B64.encode([0; 32])).into_bytes();
        assert_eq!(server.handle_client_final(&data), Err(error), "{message}");
        assert_eq!(server.handle_client_final(&data), Err(OutOfOrder));
    }
}

#[test]
fn client_rejects_an_invalid_server_final() {
    for (message, error) in [
        ("e=invalid-proof", ServerError("invalid-proof".into())),
        ("e=other-error,v=Z", MissingAttribute('v')),
        ("v=Z,e=other-error", Malformed),
        ("v=Z,v=Z", Malformed),
        ("v=Z", InvalidServerSignature),
        ("v=", InvalidServerSignature),
        (&"a".repeat(1025), InvalidLength),
    ] {
        let mut client = client();
        client
            .handle_server_first(b"r=abcd,s=c2FsdA==,i=1,x=y")
            .unwrap();
        let data = message.replace('Z', &B64.encode([0; 32])).into_bytes();
        assert_eq!(client.handle_server_final(&data), Err(error), "{message}");
        assert_eq!(client.handle_server_final(&data), Err(OutOfOrder));
    }
}

#[test]
fn a_server_error_prints_on_one_line() {
    let error = ServerError("a\nb".into());
    assert_eq!(error.to_string(), r#"server error: "a\nb""#);
}

#[test]
fn a_credential_prints_its_iterations_alone() {
    let credential = credential("pw", b"salt", 1);
    assert_eq!(
        format!("{credential:?}"),
        "Credential { iterations: 1, .. }"
    );
}

#[test]
fn server_rejects_invalid_credential_before_reading_the_message() {
    for (salt, iterations) in [("salt", 0), ("s", 1)] {
        let mut server = ServerSession::new(credential("pw", salt.as_bytes(), iterations));
        assert_eq!(server.handle_client_first(b""), Err(InvalidCredential));
    }
}

#[test]
fn client_rejects_invalid_iterations() {
    // The last count hangs a client that checks the range after PBKDF2.
    for iterations in ["", "+4096", "04096", "4095", "1000001", "4294967295"] {
        let mut client = ClientSession::with_nonce("user", "pw", "abc");
        let server_first = format!("r=abcdef,s=c2FsdA==,i={iterations}");
        assert_eq!(
            client.handle_server_first(server_first.as_bytes()),
            Err(InvalidIterations),
            "i={iterations}"
        );
    }
}

#[test]
fn accept_iterations_replaces_the_default_range() {
    client()
        .handle_server_first(b"r=abcdef,s=c2FsdA==,i=9")
        .unwrap();
    assert_eq!(
        client().handle_server_first(b"r=abcdef,s=c2FsdA==,i=10"),
        Err(InvalidIterations)
    );
}
