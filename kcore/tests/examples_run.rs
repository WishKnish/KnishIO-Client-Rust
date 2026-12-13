// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WishKnish Corp.
//! T7: the README's quick-start example is the example file, and it runs and prints `ok`. Also the
//! CLI helper's exit-code contract (0, 2 BADARG, 3 REJECTED) that the cross-binding matrix relies
//! on.
mod common;

use std::path::PathBuf;
use std::process::Command;

use common::{example_binary, hex, vectors};

#[test]
fn quickstart_prints_ok() {
    let output = Command::new(example_binary("quickstart"))
        .output()
        .expect("run quickstart");
    assert!(output.status.success(), "{output:?}");
    assert_eq!(String::from_utf8_lossy(&output.stdout), "ok\n");
}

#[test]
fn readme_quickstart_block_is_the_example_file() {
    let dir = env!("CARGO_MANIFEST_DIR");
    // Compare text, not line endings: Git for Windows checks both files out with CRLF.
    let read = |path: String| std::fs::read_to_string(path).unwrap().replace("\r\n", "\n");
    let readme = read(format!("{dir}/README.md"));
    let example = read(format!("{dir}/examples/quickstart.rs"));
    let marker = "<!-- example: kcore/examples/quickstart.rs -->\n```rust\n";
    let start = readme.find(marker).expect("README quick-start marker") + marker.len();
    let end = start
        + readme[start..]
            .find("```\n")
            .expect("end of the code block");
    assert_eq!(&readme[start..end], example);
}

/// Writes `hex_text` to a file for the CLI and returns its path.
fn hex_file(name: &str, hex_text: &str) -> String {
    let path: PathBuf = [env!("CARGO_TARGET_TMPDIR"), name].iter().collect();
    std::fs::write(&path, format!("{hex_text}\n")).unwrap();
    path.to_string_lossy().into_owned()
}

fn cli(args: &[&str]) -> (i32, String) {
    let output = Command::new(example_binary("kcore_cli"))
        .args(args)
        .output()
        .expect("run kcore_cli");
    (
        output.status.code().expect("exit code"),
        String::from_utf8(output.stdout).unwrap(),
    )
}

#[test]
fn cli_contract() {
    assert_eq!(cli(&["version"]), (0, "0.5.0 0 1\n".to_string()));
    assert_eq!(cli(&[]), (2, "BADARG\n".to_string()));
    assert_eq!(cli(&["nope"]), (2, "BADARG\n".to_string()));
    assert_eq!(cli(&["random", "0"]), (2, "BADARG\n".to_string()));
    assert_eq!(cli(&["random", "1048577"]), (2, "BADARG\n".to_string()));
    assert_eq!(cli(&["version", "x"]), (2, "BADARG\n".to_string()));
    let (code, line) = cli(&["random", "32"]);
    assert_eq!((code, line.len()), (0, 65));

    let upper = hex_file("upper.hex", "AB");
    assert_eq!(cli(&["shake256", &upper, "8"]), (2, "BADARG\n".to_string()));

    let case = &vectors("shake256")[1];
    let input = hex_file("shake-in.hex", case.get("in").str());
    let out_len = case.get("outLen").int().to_string();
    assert_eq!(
        cli(&["shake256", &input, &out_len]),
        (0, format!("{}\n", case.get("out").str()))
    );

    let case = &vectors("mldsaKeypair")[0];
    let seed = hex_file("mldsa-seed.hex", case.get("seed").str());
    assert_eq!(
        cli(&["adv-mldsa-keypair", &seed]),
        (
            0,
            format!(
                "{} {}\n",
                case.get("publicKey").str(),
                case.get("secretKey").str()
            )
        )
    );

    let open_cases = vectors("mlkemOpen");
    for case in &open_cases {
        let sk = hex_file("open-sk.hex", case.get("secretKey").str());
        let sealed = hex_file("open-sealed.hex", case.get("sealed").str());
        let aad = hex_file("open-aad.hex", case.get("aad").str());
        let set = case.get("set").int().to_string();
        let expected = if case.get("valid").bool() {
            (0, format!("{}\n", case.get("plaintext").str()))
        } else {
            (3, "REJECTED\n".to_string())
        };
        assert_eq!(
            cli(&["mlkem-open", &set, &sk, &sealed, &aad]),
            expected,
            "{}",
            case.get("name").str()
        );
    }

    let short = hex_file("short.hex", &hex(&[0u8; 27]));
    let key = hex_file("key.hex", &hex(&[1u8; 32]));
    assert_eq!(
        cli(&["aes-open", &key, &short, "-"]),
        (2, "BADARG\n".to_string())
    );
    let tampered = hex_file("tampered.hex", &hex(&[0u8; 28]));
    assert_eq!(
        cli(&["aes-open", &key, &tampered, "-"]),
        (3, "REJECTED\n".to_string())
    );
}
