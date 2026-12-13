// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WishKnish Corp.
//! Test helpers: hex, bit flips, and a reader for the shared known-answer file
//! (`tests/fixtures/crypto-core-vectors.json`, a byte-identical copy of the monorepo master
//! `sdks/shared-test-results/crypto-core-vectors.json`). The file holds only objects, arrays,
//! strings, integers and booleans, so a small reader avoids a JSON dependency.
#![allow(dead_code)]

use std::collections::BTreeMap;

pub fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(DIGITS[usize::from(b >> 4)] as char);
        out.push(DIGITS[usize::from(b & 15)] as char);
    }
    out
}

pub fn unhex(text: &str) -> Vec<u8> {
    assert!(text.len().is_multiple_of(2), "odd-length hex");
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex digit"))
        .collect()
}

/// `bytes` with bit 0 of byte `index` flipped.
pub fn flipped(bytes: &[u8], index: usize) -> Vec<u8> {
    let mut out = bytes.to_vec();
    out[index] ^= 1;
    out
}

/// A deterministic byte pattern of `len` bytes.
pub fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i * 31 + 7) as u8).collect()
}

type Generate = fn() -> Result<knishio_kcore::KeyPair, knishio_kcore::Error>;
type SealOrOpen = fn(&[u8], &[u8], &[u8]) -> Result<Vec<u8>, knishio_kcore::Error>;

/// One ML-KEM parameter set through the public sealed-message API.
pub struct KemCase {
    pub name: &'static str,
    pub generate: Generate,
    pub seal: SealOrOpen,
    pub open: SealOrOpen,
    pub pk_len: usize,
    pub sk_len: usize,
    pub ct_len: usize,
    pub overhead: usize,
}

pub fn kem_sets() -> [KemCase; 2] {
    use knishio_kcore::{mlkem1024, mlkem768};
    [
        KemCase {
            name: "ML-KEM-1024",
            generate: mlkem1024::generate,
            seal: mlkem1024::seal,
            open: mlkem1024::open,
            pk_len: mlkem1024::PUBLIC_KEY_LEN,
            sk_len: mlkem1024::SECRET_KEY_LEN,
            ct_len: mlkem1024::CIPHER_TEXT_LEN,
            overhead: mlkem1024::SEAL_OVERHEAD,
        },
        KemCase {
            name: "ML-KEM-768",
            generate: mlkem768::generate,
            seal: mlkem768::seal,
            open: mlkem768::open,
            pk_len: mlkem768::PUBLIC_KEY_LEN,
            sk_len: mlkem768::SECRET_KEY_LEN,
            ct_len: mlkem768::CIPHER_TEXT_LEN,
            overhead: mlkem768::SEAL_OVERHEAD,
        },
    ]
}

#[derive(Debug, Clone)]
pub enum Json {
    Null,
    Bool(bool),
    Number(i64),
    String(String),
    Array(Vec<Json>),
    Object(BTreeMap<String, Json>),
}

impl Json {
    pub fn get(&self, key: &str) -> &Json {
        match self {
            Json::Object(map) => map.get(key).unwrap_or_else(|| panic!("missing key {key}")),
            _ => panic!("not an object looking up {key}"),
        }
    }

    pub fn array(&self) -> &[Json] {
        match self {
            Json::Array(items) => items,
            _ => panic!("not an array"),
        }
    }

    pub fn str(&self) -> &str {
        match self {
            Json::String(s) => s,
            _ => panic!("not a string"),
        }
    }

    pub fn int(&self) -> i64 {
        match self {
            Json::Number(n) => *n,
            _ => panic!("not a number"),
        }
    }

    pub fn bool(&self) -> bool {
        match self {
            Json::Bool(b) => *b,
            _ => panic!("not a boolean"),
        }
    }

    /// The hex string under `key`, decoded.
    pub fn bytes(&self, key: &str) -> Vec<u8> {
        unhex(self.get(key).str())
    }
}

struct Reader<'a> {
    text: &'a [u8],
    at: usize,
}

impl Reader<'_> {
    fn skip_ws(&mut self) {
        while self.at < self.text.len() && self.text[self.at].is_ascii_whitespace() {
            self.at += 1;
        }
    }

    fn peek(&mut self) -> u8 {
        self.skip_ws();
        self.text[self.at]
    }

    fn expect(&mut self, c: u8) {
        assert_eq!(self.peek(), c, "expected {:?} at {}", c as char, self.at);
        self.at += 1;
    }

    fn literal(&mut self, word: &str, value: Json) -> Json {
        assert!(self.text[self.at..].starts_with(word.as_bytes()));
        self.at += word.len();
        value
    }

    fn string(&mut self) -> String {
        self.expect(b'"');
        let mut out = Vec::new();
        loop {
            let c = self.text[self.at];
            self.at += 1;
            match c {
                b'"' => break,
                b'\\' => {
                    let e = self.text[self.at];
                    self.at += 1;
                    match e {
                        b'"' | b'\\' | b'/' => out.push(e),
                        b'n' => out.push(b'\n'),
                        b't' => out.push(b'\t'),
                        b'r' => out.push(b'\r'),
                        b'b' => out.push(8),
                        b'f' => out.push(12),
                        b'u' => {
                            let code = std::str::from_utf8(&self.text[self.at..self.at + 4])
                                .ok()
                                .and_then(|s| u32::from_str_radix(s, 16).ok())
                                .expect("\\u escape");
                            self.at += 4;
                            let ch = char::from_u32(code).unwrap_or('\u{fffd}');
                            out.extend_from_slice(ch.to_string().as_bytes());
                        }
                        _ => panic!("bad escape at {}", self.at),
                    }
                }
                _ => out.push(c),
            }
        }
        String::from_utf8(out).expect("utf-8 string")
    }

    fn value(&mut self) -> Json {
        match self.peek() {
            b'{' => {
                self.at += 1;
                let mut map = BTreeMap::new();
                if self.peek() == b'}' {
                    self.at += 1;
                    return Json::Object(map);
                }
                loop {
                    let key = self.string();
                    self.expect(b':');
                    map.insert(key, self.value());
                    match self.peek() {
                        b',' => self.at += 1,
                        b'}' => {
                            self.at += 1;
                            return Json::Object(map);
                        }
                        c => panic!("unexpected {:?} at {}", c as char, self.at),
                    }
                }
            }
            b'[' => {
                self.at += 1;
                let mut items = Vec::new();
                if self.peek() == b']' {
                    self.at += 1;
                    return Json::Array(items);
                }
                loop {
                    items.push(self.value());
                    match self.peek() {
                        b',' => self.at += 1,
                        b']' => {
                            self.at += 1;
                            return Json::Array(items);
                        }
                        c => panic!("unexpected {:?} at {}", c as char, self.at),
                    }
                }
            }
            b'"' => Json::String(self.string()),
            b't' => self.literal("true", Json::Bool(true)),
            b'f' => self.literal("false", Json::Bool(false)),
            b'n' => self.literal("null", Json::Null),
            _ => {
                let start = self.at;
                while self.at < self.text.len() && matches!(self.text[self.at], b'-' | b'0'..=b'9')
                {
                    self.at += 1;
                }
                let digits = std::str::from_utf8(&self.text[start..self.at]).expect("ascii");
                Json::Number(
                    digits
                        .parse()
                        .unwrap_or_else(|_| panic!("unsupported number {digits:?} at {start}")),
                )
            }
        }
    }
}

pub fn parse(text: &str) -> Json {
    let mut reader = Reader {
        text: text.as_bytes(),
        at: 0,
    };
    let value = reader.value();
    reader.skip_ws();
    assert_eq!(reader.at, text.len(), "trailing data");
    value
}

/// `vectors.<section>` of the shared known-answer file.
pub fn vectors(section: &str) -> Vec<Json> {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/crypto-core-vectors.json"
    );
    let text = std::fs::read_to_string(path).expect("read crypto-core-vectors.json");
    let cases = parse(&text).get("vectors").get(section).array().to_vec();
    assert!(!cases.is_empty(), "section {section} is empty");
    cases
}

/// Path of an example binary that `cargo test` builds into `<target>/<profile>/examples/`: the
/// nearest ancestor of this test binary that holds `examples/<name>` (test binaries live in
/// `<profile>/deps/` or, with cargo's newer build-dir layout, deeper under `<profile>/build/`).
pub fn example_binary(name: &str) -> std::path::PathBuf {
    let file = format!("{name}{}", std::env::consts::EXE_SUFFIX);
    let exe = std::env::current_exe().expect("current_exe");
    exe.ancestors()
        .skip(1)
        .map(|dir| dir.join("examples").join(&file))
        .find(|path| path.is_file())
        .unwrap_or_else(|| {
            panic!(
                "examples/{file} not found above {}: run `cargo test` without a target filter so \
                 the examples are built",
                exe.display()
            )
        })
}
