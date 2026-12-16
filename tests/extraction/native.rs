//! Compile test inputs into per-test temporary directories.
use super::Case;
use std::{path::PathBuf, process::Command};

fn run(cmd: &mut Command) {
    let output = cmd.output().unwrap();
    assert!(output.status.success(), "{cmd:?}: {output:?}");
}

fn host_compiler(driver: &str) -> Command {
    let mut cmd = Command::new("zig");
    cmd.args([
        driver,
        "-target",
        &format!("{}-linux-musl", std::env::consts::ARCH),
    ]);
    cmd
}

#[test]
fn fortify_bounds_checks() {
    let dir = Case::new();
    let binary = dir.path("fortify");
    run(host_compiler("c++")
        .args([
            "-std=c++17",
            "-O2",
            "-I",
            "vendor/bionic/libc",
            "tests/native/fortify.cpp",
            "src/android/fortify.cpp",
            "-o",
        ])
        .arg(&binary));
    run(&mut Command::new(binary));
}

impl Case {
    pub(super) fn stub(&self, name: &str) -> PathBuf {
        let path = self.path(name);
        run(host_compiler("cc")
            .args([
                "-shared",
                "-nostdlib",
                &format!("-Wl,-soname,{name}"),
                "-x",
                "c",
                "/dev/null",
                "-o",
            ])
            .arg(&path));
        path
    }

    pub(super) fn link(&self, compile: &[&str], link: &[&str]) {
        let decoder = self.path("decoder.so");
        let object = self.path("decoder.o");
        run(Command::new("zig")
            .args([
                "cc",
                "-c",
                "-fPIC",
                "-fno-stack-protector",
                "-fno-sanitize=all",
                "-Ivendor/libjnivm/include",
                "tests/native/decoder.c",
                "-o",
            ])
            .arg(&object)
            .args(compile));
        // Zig's compiler driver rejects the Android relocation packing flags.
        run(Command::new("zig")
            .args(["ld.lld", "-shared", "-o"])
            .arg(&decoder)
            .arg(object)
            .args(link));
    }
}
