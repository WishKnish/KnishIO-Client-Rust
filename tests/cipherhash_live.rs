//! Live ML-KEM `CipherHash` encrypted-transport round-trip against a running validator
//! (PQ-transport, Rust SDK).
//!
//! Both tests are `#[ignore]`d, so a default `cargo test` reports them as ignored rather
//! than passed. Run them live against a validator (without `CIPHERHASH_TEST_URL` they fail):
//!   CIPHERHASH_TEST_URL=http://localhost:8081/graphql cargo test --test cipherhash_live -- --ignored
//! `CIPHERHASH_MLKEM_PARAMETER_SET=768` selects ML-KEM-768 (default: ML-KEM-1024).
//! `CIPHERHASH_OTS_VERSION=2` selects client-level OTS v2 (default: OTS v1).
//!
//! Mirrors the JS reference suite (`tests/cipherhash-live.test.js`): the encrypted
//! client conveys its AUTH wallet's ML-KEM pubkey at auth (a signed `walletPubkey`
//! U-atom meta), the validator decrypts the wrapped request, executes it, and
//! encrypts the response back to that pubkey, which the client decrypts.

use knishio_client::crypto::generate_secret_with_params;
use knishio_client::crypto::verify_address_format;
use knishio_client::wallet::{MlKemParameterSet, OtsVersion};
use knishio_client::KnishIOClient;

fn test_url() -> Option<String> {
    std::env::var("CIPHERHASH_TEST_URL")
        .ok()
        .filter(|u| !u.is_empty())
}

fn param_set() -> MlKemParameterSet {
    match std::env::var("CIPHERHASH_MLKEM_PARAMETER_SET").as_deref() {
        Ok("768") => MlKemParameterSet::MlKem768,
        _ => MlKemParameterSet::MlKem1024,
    }
}

fn ots_version() -> OtsVersion {
    match std::env::var("CIPHERHASH_OTS_VERSION").as_deref() {
        Ok("2") => OtsVersion::V2,
        _ => OtsVersion::V1,
    }
}

fn assert_session_ots_version(token: &knishio_client::auth::AuthToken) {
    let wallet = token
        .get_wallet()
        .expect("the session is bound to a wallet");
    assert_eq!(
        wallet.ots_version,
        ots_version(),
        "the session wallet carries the requested OTS version"
    );
}

fn client_for(uri: &str) -> KnishIOClient {
    let mut client = KnishIOClient::new(
        uri,
        Some("public".to_string()),
        None,
        None,
        None,
        Some(false),
    );
    client.set_mlkem_parameter_set(param_set());
    client.set_ots_version(ots_version());
    client
}

/// The transport must be transparent: the same wallet, queried twice on ONE session with
/// only the transport toggled, must come back identical.
///
/// The session authenticates in PLAINTEXT on purpose. The AUTH wallet's ML-KEM pubkey travels
/// as a signed `walletPubkey` U-atom meta regardless of `encrypt`, and the validator's
/// `handle_cipher_hash` keys off that `enc_pubkey` alone — so an `encrypt: false` session still
/// speaks the encrypted transport. Authenticating with `encrypt: true` here would make the
/// plaintext baseline leg a silent downgrade, which an enforcing validator rejects (that
/// rejection is the second case below).
#[tokio::test]
#[ignore = "live: needs CIPHERHASH_TEST_URL; run with cargo test --test cipherhash_live -- --ignored"]
async fn encrypted_query_round_trips_and_matches_plaintext() {
    let uri = test_url().expect("set CIPHERHASH_TEST_URL to run the live CipherHash test");

    let secret = generate_secret_with_params(None, 2048);
    let mut client = client_for(&uri);
    let token = client
        .request_profile_auth_token(&secret, Some(false))
        .await
        .expect("authenticated session");
    assert_session_ots_version(&token);

    // Encrypted round-trip: the validator ML-KEM-decrypts the request, executes it,
    // and encrypts the response back to the client's ML-KEM pubkey.
    client.switch_encryption(true);
    let encrypted = client
        .query_balance("USER", None)
        .await
        .expect("encrypted queryBalance");

    // Plaintext baseline on the SAME authed session.
    client.switch_encryption(false);
    let plaintext = client
        .query_balance("USER", None)
        .await
        .expect("plaintext queryBalance");

    // Two empty replies are equal too: both must carry the wallet's 64-hex address
    for (leg, wallet) in [("encrypted", &encrypted), ("plaintext", &plaintext)] {
        assert!(
            wallet.address.as_deref().is_some_and(verify_address_format),
            "the {leg} reply has no usable address: {:?}",
            wallet.address
        );
    }
    assert_eq!(
        encrypted.address, plaintext.address,
        "the CipherHash transport must be transparent: the encrypted and plaintext \
         responses for the same wallet must name the same address"
    );
    assert_eq!(
        encrypted.position, plaintext.position,
        "both replies must name the same position"
    );
    assert_eq!(
        encrypted.balance, plaintext.balance,
        "the CipherHash transport must be transparent: the encrypted and plaintext \
         responses for the same wallet must carry the same balance"
    );

    // The control: a token nobody holds has no wallet to compare
    let unknown = client.query_balance("NOSUCHTOKEN", None).await;
    assert!(
        !unknown.is_ok_and(|w| w.address.as_deref().is_some_and(verify_address_format)),
        "an unknown token must not return a usable wallet"
    );
}

/// Live coverage of the issuance-plus-enforcement path: the signed `encrypt` meta →
/// `auth_tokens.encrypted` → `requires_encrypted_transport`. It also proves this SDK's signed
/// literal is the one the validator honours — a JSON-encoded `"true"` (the pre-1.2.0 Rust form)
/// leaves the session plaintext and this case cannot pass.
#[tokio::test]
#[ignore = "live: needs CIPHERHASH_TEST_URL; run with cargo test --test cipherhash_live -- --ignored"]
async fn an_encrypt_true_session_is_refused_when_it_drops_to_plaintext() {
    let uri = test_url().expect("set CIPHERHASH_TEST_URL to run the live CipherHash test");

    let secret = generate_secret_with_params(None, 2048);
    let mut client = client_for(&uri);
    // set_encrypt BEFORE auth: the transport must be encrypting for this session's first query,
    // which is only true when set_encrypt reaches the GraphQL client.
    client.set_encrypt(true);
    let token = client
        .request_profile_auth_token(&secret, Some(true))
        .await
        .expect("authenticated encrypted session");
    assert_session_ots_version(&token);

    // The encrypted transport still works for this session.
    client
        .query_balance("USER", None)
        .await
        .expect("encrypted leg still works");

    // Dropping to plaintext on the same session is the silent downgrade the validator refuses.
    client.set_encrypt(false);
    let err = client
        .query_balance("USER", None)
        .await
        .expect_err("plaintext after encrypt=true must be refused");
    assert!(
        err.to_string()
            .contains("send requests through the CipherHash encrypted transport"),
        "unexpected error: {err}"
    );
}
