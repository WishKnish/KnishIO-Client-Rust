//! Served-molecule integrity: molecules returned by a validator verify after `from_server_data`.
//!
//! `tests/fixtures/served-molecules.json` was captured from validator 0.8.3 MetaType
//! through-molecule responses and is byte-identical in the JS, TS and Rust SDKs.

use knishio_client::CheckMolecule;
use serde_json::Value;
use std::error::Error;

type TestResult = Result<(), Box<dyn Error>>;

fn fixture() -> Result<Value, Box<dyn Error>> {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/served-molecules.json"
    );
    Ok(serde_json::from_str(&std::fs::read_to_string(path)?)?)
}

#[test]
fn served_molecules_verify() -> TestResult {
    let fixture = fixture()?;
    for name in ["v1", "v2"] {
        let result = CheckMolecule::verify_from_server_data(&fixture[name]);
        assert!(result.verified, "{name} must verify, got {result:?}");
        assert!(result.error.is_none(), "{name} error: {:?}", result.error);
        let molecule = CheckMolecule::from_server_data(&fixture[name])?;
        let created: Vec<_> = molecule
            .atoms
            .iter()
            .map(|a| a.created_at.clone())
            .collect();
        println!("{name} verified {} createdAt {created:?}", result.verified);
    }
    Ok(())
}

/// The served v2 molecule's signer: `atoms[0].walletAddress`, the address the signature binds.
fn v2_signer(fixture: &Value) -> Result<String, Box<dyn Error>> {
    Ok(fixture["v2"]["atoms"][0]["walletAddress"]
        .as_str()
        .ok_or("v2 atoms[0].walletAddress")?
        .to_string())
}

#[test]
fn expected_signer_matching_verifies() -> TestResult {
    let fixture = fixture()?;
    let signer = v2_signer(&fixture)?;
    let result = CheckMolecule::verify_from_server_data_expecting(&fixture["v2"], &signer);
    assert!(
        result.verified,
        "v2 with its own signer must verify, got {result:?}"
    );
    assert!(result.error.is_none());
    let upper =
        CheckMolecule::verify_from_server_data_expecting(&fixture["v2"], &signer.to_uppercase());
    assert!(
        upper.verified,
        "addresses compare as lowercase hex, got {upper:?}"
    );
    Ok(())
}

#[test]
fn expected_signer_mismatch_is_refused() -> TestResult {
    let fixture = fixture()?;
    let mut other = v2_signer(&fixture)?;
    let last = other.pop().ok_or("empty address")?;
    other.push(if last == '0' { '1' } else { '0' });
    let result = CheckMolecule::verify_from_server_data_expecting(&fixture["v2"], &other);
    assert!(
        !result.verified,
        "another signer must not verify, got {result:?}"
    );
    assert_eq!(
        result.error.as_deref(),
        Some("Signer address does not match the expected address")
    );
    assert_eq!(
        result.molecular_hash.as_deref(),
        fixture["v2"]["molecularHash"].as_str()
    );
    Ok(())
}

#[test]
fn without_expected_signer_result_is_unchanged() -> TestResult {
    let fixture = fixture()?;
    let result = CheckMolecule::verify_from_server_data(&fixture["v2"]);
    assert!(result.verified, "v2 must verify, got {result:?}");
    assert!(result.error.is_none());
    assert_eq!(
        result.molecular_hash.as_deref(),
        fixture["v2"]["molecularHash"].as_str()
    );
    Ok(())
}

#[test]
fn server_created_at_normalizes_to_epoch_millis() -> TestResult {
    let fixture = fixture()?;
    let cases: [(Value, &str); 5] = [
        (Value::from("2026-10-14T20:02:37+00:00"), "1792008157000"),
        (Value::from("2026-10-14T20:02:37.110Z"), "1792008157110"),
        (Value::from(1_792_008_157_110_i64), "1792008157110"),
        (Value::from("1792008157110"), "1792008157110"),
        (Value::from("not-a-date"), "not-a-date"),
    ];
    for (input, expected) in cases {
        let mut value = fixture["v1"].clone();
        value["atoms"][0]["createdAt"] = input.clone();
        let molecule = CheckMolecule::from_server_data(&value)?;
        assert_eq!(
            molecule.atoms[0].created_at.as_str(),
            expected,
            "input {input}"
        );
    }
    Ok(())
}

fn with_atom_version(molecule: &Value, version: &str) -> Value {
    let mut molecule = molecule.clone();
    if let Some(atoms) = molecule["atoms"].as_array_mut() {
        for atom in atoms {
            atom["version"] = Value::from(version);
        }
    }
    molecule
}

#[test]
fn version4_molecule_served_without_version_verifies() -> TestResult {
    let result = CheckMolecule::verify_from_server_data(&fixture()?["v2ts"]);
    println!("v2ts verified {}", result.verified);
    assert!(result.verified, "v2ts must verify, got {result:?}");
    assert!(result.error.is_none());
    Ok(())
}

#[test]
fn version4_molecule_served_with_version_verifies() -> TestResult {
    let result =
        CheckMolecule::verify_from_server_data(&with_atom_version(&fixture()?["v2ts"], "4"));
    assert!(
        result.verified,
        "v2ts with version must verify, got {result:?}"
    );
    Ok(())
}

#[test]
fn tampered_version4_molecule_fails() -> TestResult {
    let mut value = fixture()?["v2ts"].clone();
    let metas = value["atoms"][0]["metasJson"].as_str().ok_or("metasJson")?;
    assert!(
        metas.contains("f1"),
        "fixture atom 0 metasJson must contain f1"
    );
    value["atoms"][0]["metasJson"] = Value::from(metas.replace("f1", "f2"));
    let result = CheckMolecule::verify_from_server_data(&value);
    assert!(!result.verified, "tampered v2ts must fail");
    assert_eq!(result.error.as_deref(), Some("Molecular hash mismatch"));
    Ok(())
}

#[test]
fn served_version_disables_fallback() -> TestResult {
    let result = CheckMolecule::verify_from_server_data(&with_atom_version(&fixture()?["v1"], "4"));
    assert!(!result.verified, "v1 with a served version 4 must fail");
    assert_eq!(result.error.as_deref(), Some("Molecular hash mismatch"));
    Ok(())
}

fn without_atom_version(molecule: &Value) -> Value {
    let mut molecule = molecule.clone();
    if let Some(atoms) = molecule["atoms"].as_array_mut() {
        for atom in atoms {
            atom["version"] = Value::Null;
        }
    }
    molecule
}

#[test]
fn v3rust_served_with_version_verifies() -> TestResult {
    let result = CheckMolecule::verify_from_server_data(&fixture()?["v3rust"]);
    println!("v3rust verified {}", result.verified);
    assert!(result.verified, "v3rust must verify, got {result:?}");
    assert!(result.error.is_none());
    Ok(())
}

#[test]
fn v3rust_served_without_version_verifies() -> TestResult {
    let result =
        CheckMolecule::verify_from_server_data(&without_atom_version(&fixture()?["v3rust"]));
    println!("v3rust without version verified {}", result.verified);
    assert!(
        result.verified,
        "v3rust without version must verify, got {result:?}"
    );
    assert!(result.error.is_none());
    Ok(())
}

#[test]
fn tampered_v3rust_fails() -> TestResult {
    let mut value = fixture()?["v3rust"].clone();
    value["atoms"][0]["metaId"] = Value::from("rust-pre-tampered");
    for molecule in [value.clone(), without_atom_version(&value)] {
        let result = CheckMolecule::verify_from_server_data(&molecule);
        assert!(!result.verified, "tampered v3rust must fail");
        assert_eq!(result.error.as_deref(), Some("Molecular hash mismatch"));
    }
    Ok(())
}
