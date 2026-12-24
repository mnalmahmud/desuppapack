use super::{Case, DECODER, native::DEFAULT_DECODER};

fn apk(entries: &[(&str, &[u8])]) -> Vec<u8> {
    zip_bytes(entries, zip::CompressionMethod::Deflated)
}

fn zip_bytes(entries: &[(&str, &[u8])], compression: zip::CompressionMethod) -> Vec<u8> {
    use std::io::{Cursor, Write};
    let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
    for (name, bytes) in entries {
        zip.start_file(
            *name,
            zip::write::SimpleFileOptions::default().compression_method(compression),
        )
        .unwrap();
        zip.write_all(bytes).unwrap();
    }
    zip.finish().unwrap().into_inner()
}

const LIBRARY: &str = if cfg!(target_arch = "aarch64") {
    "lib/arm64-v8a/libsuperpack-jni.so"
} else {
    "lib/x86_64/libsuperpack-jni.so"
};

fn splits() -> Case {
    let case = Case::new();
    let base = apk(&[
        ("AndroidManifest.xml", b"manifest"),
        ("assets/one/test.spo", b"1"),
        ("assets/two/test.spo", b"2"),
    ]);
    let split = apk(&[(LIBRARY, &DEFAULT_DECODER), ("assets/three/test.spo", b"3")]);
    case.write("base.apk", &base);
    case.write("split.apk", &split);
    case.write(
        "sample.apks",
        apk(&[
            ("base.apk", &base),
            ("split.apk", &split),
            ("info.json", b"{}"),
        ]),
    );
    case
}

fn check_package(case: &Case, args: &[&str], root: &str) {
    case.success(args);
    assert_eq!(case.entries(root), 3);
    for sub in ["one", "two", "three"] {
        assert_eq!(case.read(&format!("{root}/{sub}/test/nested/second")), [2]);
    }
}

#[test]
fn split_apks_and_bundles_keep_archive_paths() {
    let case = splits();
    check_package(&case, &["base.apk", "split.apk"], "base");
    check_package(&case, &["sample.apks"], "sample");
}

#[cfg(target_arch = "x86_64")]
#[test]
fn native_decoder_takes_priority_over_arm_translation() {
    let case = Case::new();
    super::loader::arm_decoder(&case);
    let archive = ("assets/test.spo", &b"1"[..]);
    let arm = "lib/arm64-v8a/libsuperpack-jni.so";
    case.write("arm.apk", apk(&[archive, (arm, &case.read(DECODER))]));
    case.success(&["arm.apk"]);
    assert_eq!(case.read("arm/test/first"), [1]);
    case.write(
        "both.apk",
        apk(&[archive, (arm, b"invalid"), (LIBRARY, &DEFAULT_DECODER)]),
    );
    case.success(&["both.apk"]);
    assert_eq!(case.read("both/test/first"), [1]);
}

#[test]
fn raw_archive_uses_decoder_from_apk_or_bundle() {
    let case = splits();
    case.write("input.spk", b"data");
    for source in ["split.apk", "sample.apks"] {
        let dest = format!("from-{source}");
        case.success(&["input.spk", "-d", source, "-o", &dest]);
        assert_eq!(case.read(&format!("{dest}/first")), [1]);
    }
}

#[test]
fn ambiguous_decoders_require_explicit_selection() {
    let case = splits();
    case.write("second.apk", apk(&[(LIBRARY, &DEFAULT_DECODER)]));
    let mut args = vec!["base.apk", "split.apk", "second.apk"];
    case.failure(&args, "multiple matching decoders");
    assert!(!case.path("base").exists());
    case.write(DECODER, &*DEFAULT_DECODER);
    args.extend(["-d", DECODER, "-o", "selected"]);
    check_package(&case, &args, "selected");
}

#[test]
fn conflicting_split_paths_fail_before_extraction() {
    let case = Case::new();
    case.write("base.apk", apk(&[("assets/one/test.spo", b"")]));
    case.write("second.apk", apk(&[("one/test.spk.xz", b"x")]));
    case.failure(
        &["base.apk", "second.apk"],
        "conflicting archive destination",
    );
    assert!(!case.path("base").exists());
}

#[test]
fn unreadable_packages_are_named_in_errors() {
    let case = splits();
    case.failure(&["missing.apks"], "\"missing.apks\"");
    case.write("corrupt.apk", b"junk");
    case.failure(&["base.apk", "corrupt.apk"], "\"corrupt.apk\"");
    case.write("outer.apks", b"junk");
    case.failure(&["outer.apks"], "\"outer.apks\"");
    case.write("nested.apks", apk(&[("inner.apk", b"junk")]));
    case.failure(&["nested.apks"], "\"inner.apk\"");
}

fn reject(bytes: Vec<u8>, message: &str) {
    let case = Case::new();
    case.write("input.apk", bytes);
    case.failure(&["input.apk"], message);
    assert!(!case.path("input").exists());
}

#[test]
fn invalid_apk_contents_are_rejected_before_decoder_discovery() {
    for path in ["../escape", "/absolute.spo", "assets//file.spo", "a\\b.spo"] {
        reject(apk(&[(path, b"bad")]), "unsupported ZIP path");
    }

    reject(apk(&[("classes.dex", b"plain")]), "no Superpack archives");
}

#[test]
fn stored_members_have_independent_offsets_and_crc_checks() {
    let case = splits();
    let base = case.read("base.apk");
    let split = case.read("split.apk");
    let mut bundle = zip_bytes(
        &[("base.apk", &base), ("split.apk", &split)],
        zip::CompressionMethod::Stored,
    );
    case.write("stored.apks", &bundle);
    check_package(&case, &["stored.apks"], "stored");
    let offset = bundle.windows(base.len()).position(|w| w == base).unwrap();
    bundle[offset] ^= 1;
    case.write("bad.apks", bundle);
    let result = case.command(&["bad.apks"]).output().unwrap();
    assert_eq!(result.status.code(), Some(1), "{result:?}");
    assert!(!case.path("bad").exists());
}

#[test]
fn nested_roots_are_rejected_in_either_order() {
    for (a, b) in [
        ("x.spo", "assets/x/first.spk"),
        ("assets/x/first.spk", "x.spo"),
    ] {
        reject(
            apk(&[(a, b""), ("xy.spo", b""), (b, b"")]),
            "conflicting archive destination",
        );
    }
}

#[test]
fn duplicate_zip_names_are_rejected_before_discovery() {
    let mut bytes = apk(&[("one.spo", b"1"), ("two.spo", b"2")]);
    // The ZIP writer disallows duplicates. Rename both local and central records.
    for i in 0..=bytes.len() - 7 {
        if &bytes[i..i + 7] == b"two.spo" {
            bytes[i..i + 7].copy_from_slice(b"one.spo");
        }
    }
    reject(bytes, "duplicate ZIP");
}

#[test]
fn selection_uses_the_full_listed_package_path() {
    let case = splits();
    let path = "two/test/nested/second";
    assert_eq!(
        case.command(&["--list", "base.apk", "split.apk", "-i", path])
            .output()
            .unwrap()
            .status
            .code(),
        Some(2)
    );
    assert!(!case.path("base").exists());
    case.failure(&["sample.apks", "-i", "nested/second"], "entry not found");
    assert!(!case.path("sample").exists());
    case.success(&["sample.apks", "-i", path]);
    assert_eq!(case.read(&format!("sample/{path}")), [2]);
    assert_eq!(case.entries("sample"), 1);
    assert_eq!(case.entries("sample/two/test"), 1);
}

#[test]
fn language_pack_uses_the_asset_decoder_from_the_split() {
    let case = Case::new();
    case.decoder(&["-DASSET_DECODER"]);
    let library = LIBRARY.replace("-jni", "");
    case.write("config.apk", apk(&[(&library, &case.read(DECODER))]));

    let mut header = vec![0; 56];
    header[..8].copy_from_slice(b"\x00\x01\xc0\x50\x01\xaf\xab\x05");
    header[8] = 129;
    header[12] = 1;
    header.extend_from_slice(b"en.pack\0pack\0");
    header.extend_from_slice(&5u64.to_le_bytes());
    header.extend_from_slice(&xxhash_rust::xxh64::xxh64(b"hello", 0).to_le_bytes());
    let length = header.len() as u64;
    header[16..24].copy_from_slice(&length.to_le_bytes());
    let base = |bytes: &[u8]| case.write("base.apk", apk(&[("assets/strings/en.spo", bytes)]));
    base(&header);
    let path = "strings/en/en.pack";
    assert_eq!(
        case.stdout(&["-l", "base.apk", "config.apk"]),
        format!("{path}\n").as_bytes()
    );
    case.success(&["base.apk", "config.apk", "-i", path]);
    assert_eq!(case.read(&format!("base/{path}")), b"hello");

    *header.last_mut().unwrap() ^= 1;
    base(&header);
    case.failure(
        &["base.apk", "config.apk", "-o", "bad"],
        "asset checksum mismatch",
    );
    assert!(!case.path("bad/strings/en/en.pack").exists());

    header[12] = 2;
    base(&header);
    case.failure(
        &["-l", "base.apk", "config.apk"],
        "unsupported asset archive",
    );
}

#[test]
fn directories_and_overlapping_globs_select_each_path_once() {
    let case = splits();
    case.success(&[
        "sample.apks",
        "-i",
        "two/",
        "-i",
        "*/nested/sec?nd",
        "-i",
        "one/test/nested",
        "-i",
        "[ot]*/nested/second",
    ]);
    assert_eq!(case.entries("sample/two/test"), 3);
    for dir in ["one", "three"] {
        assert_eq!(case.entries(&format!("sample/{dir}/test")), 1);
        assert_eq!(case.read(&format!("sample/{dir}/test/nested/second")), [2]);
    }
    case.failure(
        &["sample.apks", "-o", "none", "-i", "*.absent"],
        "entry not found",
    );
}
