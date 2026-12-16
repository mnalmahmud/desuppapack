use super::{Case, assert_failure};
use seccompiler::{BpfProgram, SeccompAction, SeccompFilter, SeccompRule};
use std::process::{Command, Output};

// The CLI inherits the restriction. Keep the test runner's own thread unrestricted.
fn restricted(cmd: &mut Command, syscall: i64, rules: Vec<SeccompRule>) -> Output {
    let filter: BpfProgram = SeccompFilter::new(
        [(syscall, rules)].into(),
        SeccompAction::Allow,
        SeccompAction::Errno(libc::EPERM as u32),
        std::env::consts::ARCH.try_into().unwrap(),
    )
    .unwrap()
    .try_into()
    .unwrap();
    std::thread::scope(|scope| {
        scope
            .spawn(|| {
                seccompiler::apply_filter(&filter).unwrap();
                cmd.output().unwrap()
            })
            .join()
            .unwrap()
    })
}

#[test]
fn packed_relocations() {
    for flags in [
        &["--pack-dyn-relocs=android"][..],
        &["--pack-dyn-relocs=relr"],
        &["--pack-dyn-relocs=relr", "--use-android-relr-tags"],
    ] {
        let case = Case::new();
        case.link(&[], flags);
        case.write("input.spo", []);
        case.success(&["input.spo", "-d", "decoder.so"]);
        assert_eq!(case.read("input/nested/second"), [2], "{flags:?}");
        assert_eq!(case.read("input/empty"), b"");
    }
}

#[cfg(target_arch = "x86_64")]
pub fn arm_decoder(case: &Case) {
    case.decoder(&[
        "--target=aarch64-linux-android",
        "-ffreestanding",
        "-mno-outline-atomics",
        "-DARM_CALLBACKS",
    ]);
}

#[cfg(target_arch = "x86_64")]
#[test]
fn arm_callbacks_work_with_and_without_jit() {
    use seccompiler::{SeccompCmpArgLen::Dword, SeccompCmpOp::MaskedEq, SeccompCondition};
    let case = Case::new();
    arm_decoder(&case);
    case.write("input.spo", []);
    case.success(&["input.spo", "-d", "decoder.so"]);
    assert_eq!(case.read("input/nested/second"), [2]);
    assert_eq!(case.read("input/empty"), b"");

    // Deny executable JIT pages while permitting ELF text mappings.
    let exec = libc::PROT_EXEC as u64;
    let executable = SeccompCondition::new(2, Dword, MaskedEq(exec), exec).unwrap();
    let result = restricted(
        &mut case.command(&["input.spo", "-d", "decoder.so", "-o", "fallback"]),
        libc::SYS_mprotect,
        vec![SeccompRule::new(vec![executable]).unwrap()],
    );
    assert!(result.status.success(), "{result:?}");
    for name in ["first", "nested/second", "empty"] {
        assert_eq!(
            case.read(&format!("fallback/{name}")),
            case.read(&format!("input/{name}")),
            "{name}"
        );
    }
}

#[test]
fn jni_errors_publish_only_closed_entries() {
    for (flag, expected) in [
        ("-DBAD_SIGNATURE", 0),
        ("-DBAD_FILE_CLOSE", 1),
        ("-DBAD_ARCHIVE_CLOSE", 3),
    ] {
        let case = Case::new();
        case.decoder(&[flag]);
        case.write("input.spo", []);
        let result = case
            .command(&["input.spo", "-d", "decoder.so"])
            .output()
            .unwrap();
        assert_eq!(result.status.code(), Some(1), "{flag}: {result:?}");
        for (i, name) in ["input/first", "input/nested/second", "input/empty"]
            .iter()
            .enumerate()
        {
            assert_eq!(case.path(name).exists(), i < expected, "{flag}: {name}");
        }
    }
}

#[test]
fn incompatible_elf_headers_fail_before_extraction() {
    let case = Case::new();
    case.decoder(&[]);
    let valid = case.read("decoder.so");
    case.write("input.spo", []);
    let args = ["input.spo", "-d", "decoder.so"];
    for (offset, byte, diagnostic) in [
        (0, 0, "ELF magic"),
        (4, 1, "32-bit"),
        (5, 2, "little-endian"),
        (16, 2, "e_type"),
        (18, 243, "instead of"), // EM_RISCV
    ] {
        let mut invalid = valid.clone();
        invalid[offset] = byte;
        case.write("decoder.so", invalid);
        case.failure(&args, diagnostic);
        assert!(!case.path("input").exists());
    }
    case.write("decoder.so", &valid[..3]);
    case.failure(&args, "too small");
    assert!(!case.path("input").exists());
}

#[test]
fn unsupported_tls_and_dependencies_fail_before_jni() {
    let case = Case::new();
    case.write("input.spo", []);
    let args = ["input.spo", "-d", "decoder.so"];
    case.decoder(&["-DWITH_TLS"]);
    // The ELF resolver may reject TLS before our program header check.
    case.failure(&args, "TLS");
    assert!(!case.path("input").exists());
    let missing = case.stub("libmissing.so");
    case.link(&[], &["--no-as-needed", missing.to_str().unwrap()]);
    case.failure(&args, "unsupported decoder dependency: libmissing.so");
}

#[test]
fn sandbox_precedes_constructors_and_preserves_stdio() {
    let case = Case::new();
    let libc = case.stub("libc.so");
    case.link(
        &["-DCHECK_STDIO"],
        &["--no-as-needed", libc.to_str().unwrap()],
    );
    case.write("input.spo", b"a\nbc");
    case.write("private.txt", b"private");
    case.success(&["input.spo", "-d", "decoder.so"]);
    assert!(!case.path("created.txt").exists());
    assert_eq!(case.read("input.spo"), b"a\nbc");
}

#[test]
fn unavailable_sandbox_stops_extraction() {
    let case = Case::new();
    case.decoder(&[]);
    case.write("input.spo", []);
    for (syscall, message) in [
        (libc::SYS_close_range, "start sandbox"),
        (libc::SYS_seccomp, "sandbox setup failed"),
    ] {
        let result = restricted(
            &mut case.command(&["input.spo", "-d", "decoder.so"]),
            syscall,
            vec![],
        );
        assert_failure(&result, message);
        assert!(!case.path("input").exists());
    }
}
