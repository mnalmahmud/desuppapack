mod apps;
mod loader;
mod native;
mod packages;

use std::{
    fs,
    path::PathBuf,
    process::{Command, Output},
};

struct Case(tempfile::TempDir);

impl Case {
    fn new() -> Self {
        Self(tempfile::tempdir().unwrap())
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.path().join(name)
    }

    fn write(&self, name: &str, data: impl AsRef<[u8]>) {
        fs::write(self.path(name), data).unwrap();
    }

    fn read(&self, name: &str) -> Vec<u8> {
        fs::read(self.path(name)).unwrap_or_else(|e| panic!("{name}: {e}"))
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_desuppapack"));
        cmd.current_dir(self.0.path()).args(args);
        cmd
    }

    #[track_caller]
    fn success(&self, args: &[&str]) {
        let result = self.command(args).output().unwrap();
        assert!(result.status.success(), "{args:?}: {result:?}");
        assert!(result.stdout.is_empty(), "{result:?}");
    }

    #[track_caller]
    fn failure(&self, args: &[&str], message: &str) {
        assert_failure(&self.command(args).output().unwrap(), message);
    }

    fn decoder(&self, flags: &[&str]) {
        self.link(flags, &[]);
    }
}

#[track_caller]
fn assert_failure(result: &Output, message: &str) {
    assert_eq!(result.status.code(), Some(1), "{result:?}");
    assert!(
        String::from_utf8_lossy(&result.stderr).contains(message),
        "expected {message:?}, got {result:?}"
    );
}

#[test]
fn raw_archive_discovers_adjacent_library_and_preserves_dotted_stem() {
    let case = Case::new();
    case.decoder(&[]);
    fs::rename(case.path("decoder.so"), case.path("libsuperpack-jni.so")).unwrap();
    case.write("example.raw.spk", []);
    case.success(&["example.raw.spk"]);
    assert_eq!(case.read("example.raw/first"), [1]);
    assert_eq!(case.read("example.raw/nested/second"), [2]);
    assert_eq!(case.read("example.raw/empty"), b"");
}

#[test]
fn write_failure_keeps_completed_entries_and_continues() {
    let case = Case::new();
    case.decoder(&["-DWRITE_CONFLICT"]);
    case.write("input.spo", []);
    case.failure(&["input.spo", "-d", "decoder.so"], "first/blocked");
    assert_eq!(case.read("input/first"), [1]);
    assert_eq!(case.read("input/last"), [3]);
    assert_eq!(fs::read_dir(case.path("input")).unwrap().count(), 2);
}

#[test]
fn decoder_crash_discards_only_the_unfinished_entry() {
    let case = Case::new();
    case.decoder(&["-DCRASH"]);
    case.write("input.spk", []);
    case.failure(&["input.spk", "-d", "decoder.so"], "signal");
    assert_eq!(case.read("input/first"), [1]);
    assert_eq!(fs::read_dir(case.path("input")).unwrap().count(), 1);
}

#[test]
fn broken_stderr_does_not_interrupt_extraction() {
    let case = Case::new();
    case.decoder(&[]);
    case.write("input.spo", []);
    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);
    let status = case
        .command(&["input.spo", "-d", "decoder.so"])
        .stderr(writer)
        .status()
        .unwrap();
    assert!(status.success());
    assert_eq!(case.read("input/first"), [1]);
}

#[test]
fn failed_extraction_can_retry_but_never_overwrites_success() {
    let case = Case::new();
    case.write("input.spo", []);
    case.write("decoder.so", b"invalid");
    let args = ["input.spo", "-d", "decoder.so"];
    case.failure(&args, "too small");
    assert!(!case.path("input").exists());
    case.decoder(&[]);
    case.success(&args);
    assert_eq!(case.read("input/first"), [1]);
    case.write("input/first", b"keep");
    case.failure(&args, "create output directory");
    assert_eq!(case.read("input/first"), b"keep");
}

#[test]
fn worker_configuration_does_not_override_cli_arguments() {
    let case = Case::new();
    let help = case
        .command(&["--help"])
        .env("DESUPPAPACK_WORKER_KIND", "spo")
        .output()
        .unwrap();
    assert!(help.status.success());
    assert!(String::from_utf8_lossy(&help.stdout).contains("Usage:"));
}

#[test]
fn listing_and_selection_skip_unwanted_reads() {
    let case = Case::new();
    case.decoder(&["-DTRAP_FIRST_READ"]);
    case.write("a.spk", []);
    let result = case
        .command(&["-l", "a.spk", "-d", "decoder.so"])
        .output()
        .unwrap();
    assert!(result.status.success(), "{result:?}");
    assert_eq!(result.stdout, b"first\nnested/second\nempty\n");
    assert!(!case.path("a").exists());
    case.success(&[
        "a.spk",
        "-d",
        "decoder.so",
        "-i",
        "nested/second",
        "--include",
        "empty",
    ]);
    assert!(!case.path("a/first").exists());
    assert_eq!(case.read("a/nested/second"), [2]);
    assert_eq!(case.read("a/empty"), b"");
}
