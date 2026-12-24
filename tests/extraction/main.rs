mod apps;
mod loader;
mod native;
mod packages;

use std::{
    fs,
    path::PathBuf,
    process::{Command, Output},
};

const DECODER: &str = "libsuperpack-jni.so";
const INPUT: &str = "input.spo";

struct Case(tempfile::TempDir);

impl Case {
    fn new() -> Self {
        Self(tempfile::tempdir().unwrap())
    }

    fn raw(flags: &[&str]) -> Self {
        let case = Self::new();
        case.write(INPUT, []);
        case.decoder(flags);
        case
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
    fn stdout(&self, args: &[&str]) -> Vec<u8> {
        let result = self.command(args).output().unwrap();
        assert!(result.status.success(), "{args:?}: {result:?}");
        result.stdout
    }

    #[track_caller]
    fn success(&self, args: &[&str]) {
        assert_eq!(self.stdout(args), b"");
    }

    fn entries(&self, root: &str) -> usize {
        fs::read_dir(self.path(root)).unwrap().count()
    }

    #[track_caller]
    fn failure(&self, args: &[&str], message: &str) {
        assert_failure(&self.command(args).output().unwrap(), message);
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
fn adjacent_decoder_and_existing_destination() {
    let case = Case::raw(&[]);
    case.success(&[INPUT]);
    assert_eq!(case.read("input/first"), [1]);
    assert_eq!(case.read("input/nested/second"), [2]);
    assert_eq!(case.read("input/empty"), b"");

    case.write("input/first", b"keep");
    case.failure(&[INPUT], "create output directory");
    case.failure(&[INPUT], "choose another with --output");
    assert_eq!(case.read("input/first"), b"keep");
}

#[test]
fn write_failure_preserves_other_entries() {
    let case = Case::raw(&["-DWRITE_CONFLICT"]);
    case.failure(&[INPUT], "first/blocked");
    assert_eq!(case.read("input/first"), [1]);
    assert_eq!(case.read("input/last"), [3]);
    assert_eq!(case.entries("input"), 2);
}

#[test]
fn listing_reports_its_own_write_errors() {
    // Keep the decoder alive so the parent has to kill it.
    let case = Case::raw(&["-DHANG_ARCHIVE_CLOSE"]);
    let full = fs::File::options().write(true).open("/dev/full").unwrap();
    let result = case.command(&["-l", INPUT]).stdout(full).output().unwrap();
    assert_failure(&result, "No space left on device");
}

#[test]
fn openbox_entries_are_listed_and_extracted_by_index() {
    let case = Case::new();
    case.decoder(&["-DOPENBOX"]);
    case.write("input.oba", b"data");
    assert_eq!(case.stdout(&["-l", "input.oba"]), b"0\n1\n");
    case.success(&["input.oba"]);
    assert_eq!(case.read("input/0"), b"hello");
    assert_eq!(case.read("input/1"), b"");
    case.success(&["input.oba", "-i", "1", "-o", "selected"]);
    assert_eq!(case.entries("selected"), 1);

    case.decoder(&["-DOPENBOX", "-DBAD_SIZE"]);
    case.failure(&["input.oba", "-o", "bad"], "invalid Openbox length");
    assert!(!case.path("bad").exists());
}

#[test]
fn broken_stderr_does_not_interrupt_extraction() {
    let case = Case::raw(&[]);
    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);
    let status = case.command(&[INPUT]).stderr(writer).status().unwrap();
    assert!(status.success());
    assert_eq!(case.read("input/first"), [1]);
}

#[test]
fn listing_and_selection_skip_unwanted_reads() {
    let case = Case::raw(&["-DTRAP_FIRST_READ"]);
    assert_eq!(
        case.stdout(&["-l", INPUT]),
        b"first\nnested/second\nempty\n"
    );
    assert!(!case.path("input").exists());

    case.success(&[INPUT, "-i", "nested/second", "--include", "empty"]);
    assert_eq!(case.entries("input"), 2);
    assert_eq!(case.read("input/nested/second"), [2]);
    assert_eq!(case.read("input/empty"), b"");
}
