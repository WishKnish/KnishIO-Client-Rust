#!/usr/bin/env python3
"""Vendors the Knish.IO Crypto Core (kcore) source that knishio-kcore compiles when
KNISHIO_KCORE_DIR is unset, and checks that copy.

usage:
  scripts/vendor-kcore.py write <kcore checkout>   replace kcore/vendor/kcore/ with the checkout's sources
  scripts/vendor-kcore.py check <kcore checkout>   exit 1 unless kcore/vendor/kcore/ equals what write produces
  scripts/vendor-kcore.py verify [--pinned]        exit 1 unless every vendored file matches VENDOR.json
                                                   (--pinned: and the copy came from a clean checkout of the
                                                   kcore release tag equal to the crate version)

The copy holds include/kcore.h, the kcore sources CMakeLists.txt compiles for its native backend
with BearSSL AES-256-GCM, the mlkem/ and mldsa/ trees of the mlkem-native and mldsa-native
submodules with their LICENSE files, and the vendored BearSSL subset. vendor/kcore/BUILD is the
compile recipe kcore/build.rs follows; it is read from kcore's CMakeLists.txt (source lists,
compile definitions, include directories, AES-256-GCM description), so the crate compiles exactly
what kcore's own build compiles. VENDOR.json records the kcore version, commit, tag, the two
submodule commits and the SHA-256 of every vendored file.
"""
import hashlib
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import NoReturn

REPO = Path(__file__).resolve().parent.parent
CRATE = REPO / "kcore"
VENDOR = CRATE / "vendor" / "kcore"
MLKEM = "external/mlkem-native"
MLDSA = "external/mldsa-native"
# BearSSL's global symbols in the four files kcore compiles (aes_ct, aes_ct_enc, aes_ct_ctr,
# ghash_ctmul32). kcore's prebuilt archives keep only kcore_* global; the source build renames
# these and kcore's backend seam (kb_*, read from src/kcore_backend.h) to kcore_<name> so they
# cannot collide with other code in the same program. kcore/tests/symbols.rs fails on any other
# global, so a new symbol in a later kcore shows up there.
BEARSSL_GLOBALS = ["br_aes_ct_bitslice_Sbox", "br_aes_ct_bitslice_encrypt", "br_aes_ct_ctr_init",
                   "br_aes_ct_ctr_run", "br_aes_ct_ctr_vtable", "br_aes_ct_keysched", "br_aes_ct_ortho",
                   "br_aes_ct_skey_expand", "br_ghash_ctmul32"]
DIRS = {"${KCORE_MLKEM_DIR}": f"{MLKEM}/mlkem", "${KCORE_MLDSA_DIR}": f"{MLDSA}/mldsa",
        "${CMAKE_CURRENT_SOURCE_DIR}": ".", "${KCORE_BEARSSL_DIR}": "external/bearssl"}


def fail(msg) -> NoReturn:
    print(f"vendor-kcore: {msg}", file=sys.stderr)
    sys.exit(1)


def git(cwd, *args):
    return subprocess.run(["git", "-C", str(cwd), *args], capture_output=True, text=True, check=True).stdout


def tokens(text):
    """CMake argument tokens: [[bracket]], "quoted" and plain words (comment lines dropped)."""
    text = re.sub(r"(?m)^\s*#.*$", "", text)
    out = [m.group(1) or m.group(2) or m.group(3)
           for m in re.finditer(r'\[\[(.*?)\]\]|"((?:[^"\\]|\\.)*)"|([^\s()]+)', text)]
    if any(t.startswith("#") for t in out):
        fail("CMakeLists.txt: a trailing comment inside an argument list; extend tokens()")
    return out


def block(text, start, what):
    """The text between `start` and its matching close parenthesis."""
    i = text.find(start)
    if i < 0:
        fail(f"CMakeLists.txt: {what} not found ({start!r})")
    i += len(start)
    depth = 1
    for j in range(i, len(text)):
        depth += {"(": 1, ")": -1}.get(text[j], 0)
        if depth == 0:
            return text[i:j]
    fail(f"CMakeLists.txt: {what} not closed")


def recipe(kcore):
    """The BUILD lines for the native backend with BearSSL AES-256-GCM, from kcore's CMakeLists.txt."""
    cm = (kcore / "CMakeLists.txt").read_text()
    sources = [t for t in tokens(block(cm, "set(KCORE_SOURCES", "KCORE_SOURCES")) if not t.startswith("${")]
    bear = cm[cm.find('elseif(KCORE_AES_BACKEND STREQUAL "bearssl")'):]
    bear = bear[:bear.find("\nelse()")]
    aes = tokens(block(bear, "set(KCORE_AES_SOURCES", "bearssl KCORE_AES_SOURCES"))
    info = tokens(block(bear, "set(KCORE_AES_INFO", "bearssl KCORE_AES_INFO"))
    native = cm[cm.find("if(KCORE_NATIVE)"):cm.find("# --- AES-256-GCM")]
    asm = tokens(block(native, "set(KCORE_ASM_SOURCES", "native KCORE_ASM_SOURCES"))
    defs_native = tokens(block(native, "set(KCORE_BACKEND_DEFS", "native KCORE_BACKEND_DEFS"))
    portable = native[native.find("else()"):]
    defs_portable = tokens(block(portable, "set(KCORE_BACKEND_DEFS", "portable KCORE_BACKEND_DEFS"))
    fn = cm[cm.find("function(kcore_configure"):cm.find("endfunction()")]
    defs = []
    for t in tokens(block(fn, "target_compile_definitions(${target} PRIVATE", "kcore_configure definitions")):
        if t.startswith("${KCORE_BACKEND_DEFS}"):
            continue
        if t.startswith("KCORE_AES_INFO="):
            continue  # build.rs defines it from the aes-info line
        defs.append(t)
    if "target_compile_definitions(kcore-static PUBLIC KCORE_STATIC)" not in cm:
        fail("CMakeLists.txt: the static library no longer defines KCORE_STATIC")
    defs.append("KCORE_STATIC")
    incs = []
    for t in tokens(block(fn, "target_include_directories(${target}\n", "kcore_configure include directories")):
        if t in ("PRIVATE", "PUBLIC"):
            continue
        t = re.sub(r"^\$<BUILD_INTERFACE:(.*)>$", r"\1", t)
        if t.startswith("$<"):
            continue
        for k, v in DIRS.items():
            t = t.replace(k, v)
        incs.append(t.removeprefix("./"))
    bear_incs = [t for t in tokens(block(fn, "target_include_directories(${target} SYSTEM PRIVATE", "bearssl includes"))]
    for t in bear_incs:
        for k, v in DIRS.items():
            t = t.replace(k, v)
        incs.append(t)
    if len(info) != 1 or not sources or not asm or not aes or not defs_native or defs_portable != ["KCORE_PORTABLE"]:
        fail("CMakeLists.txt: unexpected shape of the source or definition lists")
    lines = [f"aes-info {info[0]}"]
    lines += [f"source {s}" for s in sources + aes]
    lines += [f"asm {s}" for s in asm]
    lines += [f"define {d}" for d in defs]
    lines += [f"native-define {d}" for d in defs_native]
    lines += [f"portable-define {d}" for d in defs_portable]
    lines += [f"include {i}" for i in incs]
    seam = sorted(set(re.findall(r"(?m)^[\w ]+?\**\s*\b(kb_\w+)\s*\(", (kcore / "src/kcore_backend.h").read_text())))
    if not seam:
        fail("src/kcore_backend.h declares no kb_ functions")
    lines += [f"rename {s}" for s in seam + BEARSSL_GLOBALS]
    for line in lines:
        kind, _, rest = line.partition(" ")
        if kind in ("source", "asm", "include") and not (kcore / rest).exists():
            fail(f"CMakeLists.txt names {rest}, which is not in the checkout")
    return "\n".join(lines) + "\n"


def collect(kcore):
    """{relative path: bytes} of everything vendored, plus the VENDOR.json and BUILD contents."""
    kcore = kcore.resolve()
    for sub in (MLKEM, MLDSA):
        if not (kcore / sub / "LICENSE").is_file():
            fail(f"{sub} is missing: run git submodule update --init in {kcore}")
    build = recipe(kcore)
    paths = {"include/kcore.h"}
    for line in build.splitlines():
        kind, _, rest = line.partition(" ")
        if kind in ("source", "asm"):
            paths.add(rest)
    paths |= {str(p.relative_to(kcore)) for p in (kcore / "src").iterdir() if p.suffix == ".h"}
    paths |= {str(p.relative_to(kcore)) for p in (kcore / "external/bearssl").rglob("*") if p.is_file()}
    for sub, tree in ((MLKEM, "mlkem"), (MLDSA, "mldsa")):
        paths.add(f"{sub}/LICENSE")
        paths |= {f"{sub}/{p}" for p in git(kcore / sub, "ls-files", tree).splitlines()}
    files = {p: (kcore / p).read_bytes() for p in sorted(paths)}
    files["BUILD"] = build.encode()
    header = files["include/kcore.h"].decode()
    m = re.search(r'#define KCORE_VERSION_STRING "([^"]+)"', header)
    if not m:
        fail("include/kcore.h has no KCORE_VERSION_STRING")
    version = m.group(1)
    commit = git(kcore, "rev-parse", "HEAD").strip()
    clean = git(kcore, "status", "--porcelain", "--ignore-submodules=none").strip() == ""
    tags = git(kcore, "tag", "--points-at", "HEAD").split()
    manifest = {
        "kcoreVersion": version,
        "kcoreCommit": commit,
        "kcoreTag": version if version in tags else None,
        "clean": clean,
        "pinned": clean and version in tags,
        "submodules": {sub: git(kcore / sub, "rev-parse", "HEAD").strip() for sub in (MLKEM, MLDSA)},
        "files": {p: hashlib.sha256(b).hexdigest() for p, b in files.items()},
    }
    return files, (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode()


def on_disk():
    return {str(p.relative_to(VENDOR)): p.read_bytes()
            for p in sorted(VENDOR.rglob("*")) if p.is_file() and p.name != "VENDOR.json"}


def write(kcore):
    files, manifest = collect(kcore)
    if VENDOR.exists():
        shutil.rmtree(VENDOR)
    for p, b in files.items():
        (VENDOR / p).parent.mkdir(parents=True, exist_ok=True)
        (VENDOR / p).write_bytes(b)
    (VENDOR / "VENDOR.json").write_bytes(manifest)
    m = json.loads(manifest)
    state = "pinned" if m["pinned"] else "UNPINNED (checkout not clean or not at the release tag)"
    print(f"vendor-kcore: wrote {len(files)} files, kcore {m['kcoreVersion']} {m['kcoreCommit'][:12]}, {state}")


def check(kcore):
    files, manifest = collect(kcore)
    have = on_disk()
    problems = [f"missing {p}" for p in files if p not in have]
    problems += [f"extra {p}" for p in have if p not in files]
    problems += [f"differs {p}" for p in files if p in have and have[p] != files[p]]
    if not (VENDOR / "VENDOR.json").is_file() or (VENDOR / "VENDOR.json").read_bytes() != manifest:
        problems.append("differs VENDOR.json")
    for p in problems:
        print(f"vendor-kcore: {p}", file=sys.stderr)
    if problems:
        sys.exit(1)
    print(f"vendor-kcore: kcore/vendor/kcore equals {kcore} ({len(files)} files)")


def verify(pinned):
    try:
        m = json.loads((VENDOR / "VENDOR.json").read_text())
    except OSError:
        fail("kcore/vendor/kcore/VENDOR.json is missing")
    have = on_disk()
    problems = [f"missing {p}" for p in m["files"] if p not in have]
    problems += [f"not in VENDOR.json: {p}" for p in have if p not in m["files"]]
    problems += [f"hash differs: {p}" for p, h in m["files"].items()
                 if p in have and hashlib.sha256(have[p]).hexdigest() != h]
    crate = re.search(r'^version = "([^"]+)"', (CRATE / "Cargo.toml").read_text(), re.MULTILINE)
    crate = crate.group(1) if crate else "(none)"
    header = have.get("include/kcore.h", b"").decode()
    if f'#define KCORE_VERSION_STRING "{m["kcoreVersion"]}"' not in header:
        problems.append("include/kcore.h version differs from VENDOR.json")
    def _semver(v):
        match = re.match(r"^(\d+)\.(\d+)\.(\d+)", v or "")
        return tuple(int(g) for g in match.groups()) if match else None

    kv = _semver(m["kcoreVersion"])
    cv = _semver(crate)
    if kv is None or cv is None or kv[:2] != cv[:2] or cv[2] < kv[2]:
        problems.append(
            f"vendored kcore {m['kcoreVersion']} is incompatible with crate version {crate} "
            f"(expected matching major.minor and crate patch >= kcore patch)"
        )
    if pinned and not m["pinned"]:
        problems.append("the copy is UNPINNED: rerun write from a clean checkout of the kcore release tag")
    for p in problems:
        print(f"vendor-kcore: {p}", file=sys.stderr)
    if problems:
        sys.exit(1)
    print(f"vendor-kcore: {len(have)} files match VENDOR.json (kcore {m['kcoreVersion']}, "
          f"crate {crate}, {'pinned' if m['pinned'] else 'UNPINNED'})")


def main(argv):
    if len(argv) == 3 and argv[1] in ("write", "check"):
        (write if argv[1] == "write" else check)(Path(argv[2]))
    elif len(argv) in (2, 3) and argv[1] == "verify" and argv[2:] in ([], ["--pinned"]):
        verify(argv[2:] == ["--pinned"])
    else:
        print(__doc__, file=sys.stderr)
        sys.exit(2)


if __name__ == "__main__":
    main(sys.argv)
