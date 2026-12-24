use super::{Case, DECODER, INPUT, assert_failure};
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
        case.write(INPUT, []);
        case.success(&[INPUT]);
        assert_eq!(case.read("input/nested/second"), [2], "{flags:?}");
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
    case.write(INPUT, []);
    case.success(&[INPUT]);
    assert_eq!(case.read("input/nested/second"), [2]);

    // Deny executable JIT pages while permitting ELF text mappings.
    let exec = libc::PROT_EXEC as u64;
    let executable = SeccompCondition::new(2, Dword, MaskedEq(exec), exec).unwrap();
    let result = restricted(
        &mut case.command(&[INPUT, "-o", "fallback"]),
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
fn decoder_failures_publish_only_closed_entries() {
    for (flag, message, saved) in [
        ("-DBAD_SIGNATURE", "decoder failed", 0),
        ("-DCRASH", "signal", 1),
        ("-DBAD_FILE_CLOSE", "close entry", 1),
        ("-DBAD_ARCHIVE_CLOSE", "close archive", 3),
    ] {
        let case = Case::raw(&[flag]);
        case.failure(&[INPUT], message);
        if saved == 0 {
            assert!(!case.path("input").exists());
            continue;
        }
        assert_eq!(case.entries("input"), saved, "{flag}");
        assert_eq!(case.read("input/first"), [1]);
        if saved == 3 {
            assert_eq!(case.read("input/nested/second"), [2]);
            assert_eq!(case.read("input/empty"), b"");
        }
    }
}

#[test]
fn incompatible_elf_headers_fail_before_extraction() {
    let case = Case::raw(&[]);
    let valid = case.read(DECODER);
    for (offset, byte, diagnostic) in [
        (0, 0, "ELF magic"),
        (4, 1, "32-bit"),
        (5, 2, "little-endian"),
        (16, 2, "e_type"),
        (18, 243, "instead of"), // EM_RISCV
    ] {
        let mut invalid = valid.clone();
        invalid[offset] = byte;
        case.write(DECODER, invalid);
        case.failure(&[INPUT], diagnostic);
        assert!(!case.path("input").exists());
    }
    case.write(DECODER, &valid[..3]);
    case.failure(&[INPUT], "too small");
    assert!(!case.path("input").exists());
}

#[test]
fn unsupported_tls_and_dependencies_fail_before_jni() {
    let case = Case::raw(&["-DWITH_TLS"]);
    // The ELF resolver may reject TLS before our program header check.
    case.failure(&[INPUT], "TLS");
    assert!(!case.path("input").exists());
    let missing = case.stub("libmissing.so");
    case.link(&[], &["--no-as-needed", missing.to_str().unwrap()]);
    case.failure(&[INPUT], "unsupported decoder dependency: libmissing.so");
}

#[test]
fn sandbox_precedes_constructors_and_preserves_stdio() {
    let case = Case::new();
    let libc = case.stub("libc.so");
    case.link(
        &["-DCHECK_STDIO"],
        &["--no-as-needed", libc.to_str().unwrap()],
    );
    case.write(INPUT, b"a\nbc");
    case.write("private.txt", b"private");
    case.success(&[INPUT]);
    assert!(!case.path("created.txt").exists());
    assert_eq!(case.read(INPUT), b"a\nbc");
}

#[test]
fn native_callbacks_and_thread_keys_work() {
    let case = Case::raw(&["-DARM_CALLBACKS"]);
    case.success(&[INPUT]);
    assert_eq!(case.read("input/first"), [1]);
}

#[test]
fn static_locks_initialize_once_across_threads() {
    let case = Case::raw(&["-DSTATIC_LOCKS"]);
    case.success(&[INPUT]);
    assert_eq!(case.read("input/first"), [1]);
}

#[test]
fn unavailable_sandbox_stops_extraction() {
    let case = Case::raw(&[]);
    for (syscall, message) in [
        (libc::SYS_close_range, "start sandbox"),
        (libc::SYS_seccomp, "sandbox setup failed"),
    ] {
        let result = restricted(&mut case.command(&[INPUT]), syscall, vec![]);
        assert_failure(&result, message);
        assert!(!case.path("input").exists());
    }
}

#[test]
fn android_emulated_tls_uses_the_initial_value() {
    let case = Case::new();
    let cpp = case.stub("libc++_shared.so");
    case.link(
        &["-femulated-tls", "-DEMULATED_TLS"],
        &["--no-as-needed", cpp.to_str().unwrap()],
    );
    case.write(INPUT, []);
    case.success(&[INPUT]);
    assert_eq!(case.read("input/first"), [1]);
}
