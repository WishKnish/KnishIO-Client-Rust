// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WishKnish Corp.
//! The kcore archive this crate links defines no global symbol outside kcore's namespaces, so it
//! cannot collide with another copy of mlkem-native, mldsa-native or BearSSL in the same program.
//! Needs `nm` (binutils or LLVM); skipped with a message where none is installed.
use std::process::Command;

#[cfg(unix)]
#[test]
fn archive_defines_only_kcore_namespaced_globals() {
    let archive = env!("KNISHIO_KCORE_ARCHIVE");
    let args: &[&str] = if cfg!(knishio_kcore_fips) {
        &["-g", "-D", archive]
    } else {
        &["-g", archive]
    };
    let output = match Command::new("nm").args(args).output() {
        Ok(output) if output.status.success() => output,
        Ok(output) => panic!("nm {archive}: {}", String::from_utf8_lossy(&output.stderr)),
        Err(e) => {
            eprintln!("skipped: nm not available ({e})");
            return;
        }
    };
    let listing = String::from_utf8_lossy(&output.stdout);
    let mut defined = 0;
    let mut foreign = Vec::new();
    for line in listing.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        // "<address> <type> <name>" for a defined symbol; undefined ones have no address.
        let [_, kind, name] = fields[..] else {
            continue;
        };
        if kind == "U" {
            continue;
        }
        defined += 1;
        let name = name
            .strip_prefix('_')
            .filter(|_| cfg!(target_vendor = "apple"))
            .unwrap_or(name);
        if !["kcore_", "kcmlk", "kcmld"]
            .iter()
            .any(|p| name.starts_with(p))
        {
            foreign.push(name.to_string());
        }
    }
    assert!(defined >= 28, "only {defined} defined globals in {archive}");
    assert!(
        foreign.is_empty(),
        "globals outside kcore's namespaces: {foreign:?}"
    );
}
