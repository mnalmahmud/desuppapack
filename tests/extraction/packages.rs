use super::Case;
use std::fs;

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
    case.decoder(&[]);
    let base = apk(&[
        ("AndroidManifest.xml", b"manifest"),
        ("assets/one/test.spo", b"1"),
        ("assets/two/test.spo", b"2"),
    ]);
    let split = apk(&[
        (LIBRARY, &case.read("decoder.so")),
        ("assets/three/test.spo", b"3"),
    ]);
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
    assert_eq!(fs::read_dir(case.path(root)).unwrap().count(), 3);
    for sub in ["one", "two", "three"] {
        assert_eq!(case.read(&format!("{root}/{sub}/test/nested/second")), [2]);
    }
}

#[test]
fn split_apks_and_bundles_keep_archive_paths() {
    let case = splits();
    check_package(&case, &["base.apk", "split.apk"], "base");
    check_package(&case, &["sample.apks"], "sample");
    for ext in ["apkm", "xapk"] {
        let input = format!("{ext}.{ext}");
        case.write(&input, case.read("sample.apks"));
        check_package(&case, &[&input], ext);
    }
}

#[cfg(target_arch = "x86_64")]
#[test]
fn native_decoder_takes_priority_over_arm_translation() {
    let case = Case::new();
    super::loader::arm_decoder(&case);
    let archive = ("assets/test.spo", &b"1"[..]);
    let arm = "lib/arm64-v8a/libsuperpack-jni.so";
    case.write("arm.apk", apk(&[archive, (arm, &case.read("decoder.so"))]));
    case.success(&["arm.apk"]);
    assert_eq!(case.read("arm/test/first"), [1]);
    case.decoder(&[]);
    case.write(
        "both.apk",
        apk(&[
            archive,
            (arm, b"invalid"),
            (LIBRARY, &case.read("decoder.so")),
        ]),
    );
    case.success(&["both.apk"]);
    assert_eq!(case.read("both/test/first"), [1]);
}

#[test]
fn raw_archive_uses_decoder_from_apk_or_bundle() {
    let case = splits();
    case.write("input.spo", b"data");
    for source in ["split.apk", "sample.apks"] {
        let dest = format!("from-{source}");
        case.success(&["input.spo", "-d", source, "-o", &dest]);
        assert_eq!(case.read(&format!("{dest}/first")), [1]);
    }
}

#[test]
fn ambiguous_decoders_require_explicit_selection() {
    let case = splits();
    case.write("second.apk", apk(&[(LIBRARY, &case.read("decoder.so"))]));
    let mut args = vec!["base.apk", "split.apk", "second.apk"];
    case.failure(&args, "multiple matching decoders");
    assert!(!case.path("base").exists());
    args.extend(["-d", "decoder.so", "-o", "selected"]);
    check_package(&case, &args, "selected");
}

#[test]
fn conflicting_split_paths_fail_before_extraction() {
    let case = splits();
    case.write("second.apk", apk(&[("one/test.spk.xz", b"x")]));
    case.failure(
        &["base.apk", "split.apk", "second.apk"],
        "conflicting archive destination",
    );
    assert!(!case.path("base").exists());
}

fn reject(bytes: Vec<u8>, message: &str) {
    let case = Case::new();
    case.write("input.apk", bytes);
    case.failure(&["input.apk"], message);
    assert!(!case.path("input").exists());
}

#[test]
fn paths_cannot_escape_the_archive() {
    for path in ["../escape", "/absolute.spo", "assets//file.spo", "a\\b.spo"] {
        reject(apk(&[(path, b"bad")]), "unsupported ZIP path");
    }
}

#[test]
fn plain_apk_has_nothing_to_extract() {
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
    let result = case
        .command(&["--list", "base.apk", "split.apk", "-i", path])
        .output()
        .unwrap();
    assert!(result.status.success(), "{result:?}");
    assert_eq!(result.stdout, format!("{path}\n").as_bytes());
    assert!(!case.path("base").exists());
    case.failure(&["sample.apks", "-i", "nested/second"], "entry not found");
    assert!(!case.path("sample").exists());
    case.success(&["sample.apks", "-i", path]);
    assert_eq!(case.read(&format!("sample/{path}")), [2]);
    assert!(!case.path("sample/one").exists());
    assert!(!case.path("sample/two/test/first").exists());
}
