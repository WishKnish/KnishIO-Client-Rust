//! ML-DSA-87 cross-SDK vectors (docs/ML_DSA_SPECIFICATION.md in the monorepo).
//!
//! `tests/fixtures/mldsa-vectors.json` is a vendored copy of the monorepo master, produced by
//! `scripts/gen-mldsa-vectors.mjs` (noble, checked against node:crypto / OpenSSL; the ACVP
//! sections are NIST ACVP-Server samples). A missing copy fails the build. Public keys and
//! deterministic signatures are checked byte for byte; fixed-`rnd` signatures go through
//! `libcrux_ml_dsa::ml_dsa_87::sign` directly, since the public API only offers hedged and
//! deterministic signing.

mod mldsa_vectors {
    use base64::Engine as _;
    use knishio_client::error::KnishIOError;
    use knishio_client::{mldsa, OtsVersion, Wallet};
    use libcrux_ml_dsa::ml_dsa_87;
    use serde_json::Value;
    use std::error::Error;

    type TestResult = Result<(), Box<dyn Error>>;

    const VECTORS_JSON: &str = include_str!("fixtures/mldsa-vectors.json");

    const ACVP_KEYGEN: [&str; 25] = [
        "tc51", "tc52", "tc53", "tc54", "tc55", "tc56", "tc57", "tc58", "tc59", "tc60", "tc61",
        "tc62", "tc63", "tc64", "tc65", "tc66", "tc67", "tc68", "tc69", "tc70", "tc71", "tc72",
        "tc73", "tc74", "tc75",
    ];
    const ACVP_SIGVER: [&str; 15] = [
        "tc61", "tc62", "tc63", "tc64", "tc65", "tc66", "tc67", "tc68", "tc69", "tc70", "tc71",
        "tc72", "tc73", "tc74", "tc75",
    ];

    /// Ordered case names of every section of the master.
    const SECTIONS: [(&str, &[&str]); 9] = [
        ("keygen", &["seed_counting", "seed_zero", "seed_ff"]),
        (
            "sign_deterministic",
            &["empty_message", "ascii_probe", "kilobyte"],
        ),
        ("sign_rnd", &["ascii_probe_rnd07", "kilobyte_rnd_counting"]),
        (
            "verify",
            &[
                "valid",
                "message_changed",
                "signature_first_byte",
                "signature_middle_byte",
                "signature_last_byte",
                "signature_truncated",
                "signature_extended",
                "signature_empty",
                "wrong_public_key",
                "public_key_truncated",
            ],
        ),
        (
            "wallet_identity",
            &[
                "hex_secret_user_v1",
                "hex_secret_user_v2",
                "nonhex_secret_test_v1",
                "nonhex_secret_test_v2",
                "hex_secret_empty_token_v1",
                "hex_secret_empty_token_v2",
            ],
        ),
        (
            "sign_context",
            &[
                "context_ascii",
                "context_255",
                "context_one_byte_empty_message",
            ],
        ),
        (
            "verify_context",
            &[
                "valid",
                "context_missing",
                "context_changed",
                "context_too_long",
                "empty_context_signature_with_context",
            ],
        ),
        ("acvp_keygen", &ACVP_KEYGEN),
        ("acvp_sigver", &ACVP_SIGVER),
    ];

    /// Assert the ordered case names of all nine sections, then return the cases of `section`.
    fn tests(section: &str) -> Result<Vec<Value>, Box<dyn Error>> {
        let root: Value = serde_json::from_str(VECTORS_JSON)?;
        let mut selected = None;
        for (name, expected) in SECTIONS {
            let cases = root["vectors"][name]["tests"]
                .as_array()
                .cloned()
                .ok_or_else(|| format!("vectors.{name}.tests missing"))?;
            let found: Vec<&str> = cases.iter().filter_map(|c| c["name"].as_str()).collect();
            assert_eq!(found, expected, "{name}: case names");
            if name == section {
                selected = Some(cases);
            }
        }
        selected.ok_or_else(|| format!("unknown section {section}").into())
    }

    fn text<'a>(value: &'a Value, field: &str) -> Result<&'a str, Box<dyn Error>> {
        value[field]
            .as_str()
            .ok_or_else(|| format!("field {field} missing").into())
    }

    fn bytes(value: &Value, field: &str) -> Result<Vec<u8>, Box<dyn Error>> {
        Ok(hex::decode(text(value, field)?)?)
    }

    fn array32(value: &Value, field: &str) -> Result<[u8; 32], Box<dyn Error>> {
        bytes(value, field)?
            .try_into()
            .map_err(|_| format!("{field} is not 32 bytes").into())
    }

    fn seed(value: &Value) -> Result<[u8; 32], Box<dyn Error>> {
        array32(value, "seed")
    }

    fn expected_valid(value: &Value) -> Result<bool, Box<dyn Error>> {
        Ok(value["expectedValid"]
            .as_bool()
            .ok_or("expectedValid missing")?)
    }

    fn check_public_keys(section: &str) -> TestResult {
        for case in tests(section)? {
            let name = text(&case, "name")?;
            let public_key = mldsa::public_key_from_seed(&seed(&case)?)?;
            assert_eq!(public_key.len(), mldsa::PUBLIC_KEY_BYTES, "{name}");
            assert_eq!(public_key, bytes(&case, "expectedPublicKey")?, "{name}");
        }
        Ok(())
    }

    #[test]
    fn keygen_public_keys() -> TestResult {
        check_public_keys("keygen")
    }

    #[test]
    fn acvp_keygen_public_keys() -> TestResult {
        check_public_keys("acvp_keygen")
    }

    fn check_deterministic(section: &str) -> TestResult {
        for case in tests(section)? {
            let name = text(&case, "name")?;
            let context = if section == "sign_context" {
                bytes(&case, "context")?
            } else {
                Vec::new()
            };
            let signature =
                mldsa::sign_deterministic(&seed(&case)?, &bytes(&case, "message")?, &context)?;
            assert_eq!(signature, bytes(&case, "expectedSignature")?, "{name}");
        }
        Ok(())
    }

    #[test]
    fn sign_deterministic_exact() -> TestResult {
        check_deterministic("sign_deterministic")
    }

    #[test]
    fn sign_context_exact() -> TestResult {
        check_deterministic("sign_context")
    }

    #[test]
    fn sign_rnd_exact() -> TestResult {
        for case in tests("sign_rnd")? {
            let name = text(&case, "name")?;
            let key_pair = ml_dsa_87::generate_key_pair(seed(&case)?);
            let signature = ml_dsa_87::sign(
                &key_pair.signing_key,
                &bytes(&case, "message")?,
                &[],
                array32(&case, "rnd")?,
            )
            .map_err(|e| format!("{name}: {e:?}"))?;
            assert_eq!(
                signature.as_slice(),
                bytes(&case, "expectedSignature")?.as_slice(),
                "{name}"
            );
        }
        Ok(())
    }

    fn check_verdicts(section: &str) -> TestResult {
        for case in tests(section)? {
            let name = text(&case, "name")?;
            let context = if section == "verify" {
                Vec::new()
            } else {
                bytes(&case, "context")?
            };
            assert_eq!(
                mldsa::verify(
                    &bytes(&case, "publicKey")?,
                    &bytes(&case, "message")?,
                    &bytes(&case, "signature")?,
                    &context,
                ),
                expected_valid(&case)?,
                "{name}"
            );
        }
        Ok(())
    }

    #[test]
    fn verify_cases() -> TestResult {
        check_verdicts("verify")
    }

    #[test]
    fn verify_context_cases() -> TestResult {
        check_verdicts("verify_context")
    }

    #[test]
    fn acvp_sigver_cases() -> TestResult {
        check_verdicts("acvp_sigver")
    }

    #[test]
    fn hedged_signatures() -> TestResult {
        let case = tests("sign_context")?
            .into_iter()
            .next()
            .ok_or("sign_context empty")?;
        let seed = seed(&case)?;
        let message = bytes(&case, "message")?;
        let context = bytes(&case, "context")?;
        let public_key = mldsa::public_key_from_seed(&seed)?;
        let hedged = mldsa::sign(&seed, &message, &context)?;
        assert_eq!(hedged.len(), mldsa::SIGNATURE_BYTES);
        assert!(mldsa::verify(&public_key, &message, &hedged, &context));
        assert!(!mldsa::verify(&public_key, &message, &hedged, b"other"));
        assert!(!mldsa::verify(&public_key, &message, &hedged, &[]));
        assert_ne!(
            hedged,
            mldsa::sign_deterministic(&seed, &message, &context)?
        );
        Ok(())
    }

    #[test]
    fn context_limits() -> TestResult {
        let case = tests("sign_context")?
            .into_iter()
            .next()
            .ok_or("sign_context empty")?;
        let seed = seed(&case)?;
        let message = bytes(&case, "message")?;
        let public_key = mldsa::public_key_from_seed(&seed)?;
        let max = [7u8; mldsa::CONTEXT_MAX_BYTES];
        let too_long = [7u8; mldsa::CONTEXT_MAX_BYTES + 1];
        let signature = mldsa::sign(&seed, &message, &max)?;
        assert!(mldsa::verify(&public_key, &message, &signature, &max));
        assert!(matches!(
            mldsa::sign(&seed, &message, &too_long),
            Err(KnishIOError::Custom(_))
        ));
        assert!(matches!(
            mldsa::sign_deterministic(&seed, &message, &too_long),
            Err(KnishIOError::Custom(_))
        ));
        assert!(!mldsa::verify(&public_key, &message, &signature, &too_long));
        Ok(())
    }

    #[test]
    fn wallet_identity() -> TestResult {
        let message = b"KnishIO ML-DSA wallet probe";
        for case in tests("wallet_identity")? {
            let name = text(&case, "name")?;
            let ots_version = match case["otsVersion"].as_u64() {
                Some(1) => OtsVersion::V1,
                Some(2) => OtsVersion::V2,
                other => return Err(format!("{name}: otsVersion {other:?}").into()),
            };
            let wallet = Wallet::new_with_ots_version(
                Some(text(&case, "secret")?),
                None,
                Some(text(&case, "token")?),
                None,
                Some(text(&case, "position")?),
                None,
                None,
                None,
                ots_version,
            )?;
            let expected = text(&case, "expectedPublicKey")?;
            assert_eq!(wallet.mldsa_public_key()?, expected, "{name}");

            let public_key = base64::engine::general_purpose::STANDARD.decode(expected)?;
            let first = wallet.sign_mldsa(message)?;
            let second = wallet.sign_mldsa(message)?;
            assert!(mldsa::verify(&public_key, message, &first, &[]), "{name}");
            assert!(mldsa::verify(&public_key, message, &second, &[]), "{name}");
            assert_ne!(first, second, "{name}: hedged signatures differ");
        }
        Ok(())
    }

    #[test]
    fn wallet_without_key() -> TestResult {
        let wallet = Wallet::new(None, Some("bundle"), None, None, None, None, None, None)?;
        assert!(matches!(
            wallet.mldsa_public_key(),
            Err(KnishIOError::DecryptionKey)
        ));
        assert!(matches!(
            wallet.sign_mldsa(b"m"),
            Err(KnishIOError::DecryptionKey)
        ));
        Ok(())
    }
}
