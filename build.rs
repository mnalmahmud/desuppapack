use std::fmt::Write as _;
use std::{
    env, fs,
    path::{Path, PathBuf},
    process::Command,
};

fn main() {
    let x86_64 = match env::var("TARGET").unwrap().as_str() {
        "x86_64-unknown-linux-musl" => true,
        "aarch64-unknown-linux-musl" => false,
        target => panic!("Unsupported target {target}. Run mise run build or mise run test."),
    };
    let _lock = prepare(x86_64);
    watch("src/android");
    watch("src/jni.cpp");
    let mut c = cc::Build::new();
    c.pic(true).warnings(false).flag("-fno-strict-aliasing");
    if env::var("PROFILE").unwrap() == "release" {
        c.define("NDEBUG", None).opt_level_str("z");
    }
    let mut cpp = c.clone();
    cpp.cpp(true)
        .cpp_link_stdlib(None)
        .include(watch("vendor/libjnivm/include"));

    if x86_64 {
        digitalis(cpp.clone(), &PathBuf::from(env::var_os("OUT_DIR").unwrap()));
        cpp.define("DIGITALIS", None);
    }
    android(c);
    jni(cpp);

    println!("cargo:rustc-link-arg=-lc++");
    let args: &[&str] = if x86_64 {
        &["-static", "-pie", "-fPIE"]
    } else {
        &["-Wl,-z,max-page-size=16384"]
    };
    for arg in args {
        println!("cargo:rustc-link-arg={arg}");
    }
}

fn watch(path: &str) -> &Path {
    println!("cargo:rerun-if-changed={path}");
    Path::new(path)
}

fn run(cmd: &mut Command) {
    let status = cmd.status().unwrap_or_else(|e| panic!("{cmd:?}: {e}"));
    assert!(status.success(), "{cmd:?} failed with {status}");
}

// patches/<dependency>.patch applies in place. Allow concurrent readers
// and recheck after taking the write lock in case another build won the race.
fn prepare(x86_64: bool) -> fs::File {
    let lock = fs::File::open("vendor").unwrap();
    lock.lock_shared().unwrap();
    let mut patches = sources(watch("patches"), "patch");
    patches.retain(|p| x86_64 || !p.ends_with("digitalis.patch"));
    // The reverse check alone misses hunks that a newer patch no longer has.
    let record = |patch: &Path| {
        let name = patch.file_stem().unwrap();
        Path::new("vendor")
            .join(name)
            .join(".git/desuppapack.patch")
    };
    let applied = |path: &PathBuf| {
        fs::read(record(path)).is_ok_and(|old| old == fs::read(path).unwrap())
            && git_apply(path)
                .args(["--reverse", "--check"])
                .output()
                .unwrap()
                .status
                .success()
    };
    if !patches.iter().all(applied) {
        lock.unlock().unwrap();
        lock.lock().unwrap();
        for patch in patches.into_iter().filter(|p| !applied(p)) {
            // A checkout with an older patch must be reset first. Stash it to keep local edits.
            let clean = git_apply(&patch).arg("--check").output().unwrap();
            if !clean.status.success() {
                let name = patch.file_stem().unwrap().display();
                println!("cargo:warning=stashed changes in vendor/{name} to apply a new patch");
                run(git(&patch).args(["stash", "push", "--quiet"]));
            }
            run(&mut git_apply(&patch));
            fs::copy(&patch, record(&patch)).unwrap();
        }
    }
    lock
}

fn git(patch: &Path) -> Command {
    let mut git = Command::new("git");
    git.current_dir(Path::new("vendor").join(patch.file_stem().unwrap()));
    git
}

fn git_apply(patch: &Path) -> Command {
    let mut git = git(patch);
    git.arg("apply").arg(patch.canonicalize().unwrap());
    git
}

fn android(mut c: cc::Build) {
    // C and C++ include the same table with their own macro definitions.
    let mut resolver = String::from("match name.to_bytes() {\n");
    let mut names = std::collections::BTreeMap::<_, Vec<_>>::new();
    for line in include_str!("src/android/imports.def").lines() {
        let Some((source, args)) = line.split_once('(') else {
            continue;
        };
        let mut fields = args.split(", ");
        let name = fields.next().unwrap();
        let address = match source {
            "LIBC" => format!("libc::{name}"),
            "RUST" => fields.next().unwrap().to_owned(),
            _ => continue,
        };
        names
            .entry(address)
            .or_default()
            .push(format!("b\"{name}\""));
    }
    for (address, aliases) in names {
        writeln!(
            resolver,
            "{} => Some({address} as *mut c_void),",
            aliases.join(" | ")
        )
        .unwrap();
    }
    resolver.push_str("_ => None }");
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    fs::write(out.join("imports.rs"), resolver).unwrap();

    let common = watch("vendor/libhybris/hybris/common");
    c.include(common)
        .include(watch("vendor/bionic/libc/include/bits"))
        .file("src/android/symbols.c")
        .compile("android");
}

fn jni(mut cpp: cc::Build) {
    // libjnivm and callers must agree on the VM layout.
    cpp.define("EnableJNIVMGC", None);
    cpp.clone()
        .include(watch("vendor/bionic/libc"))
        .std("gnu++17")
        .files(["src/jni.cpp", "src/android/fortify.cpp"])
        .compile("jni");
    // Exclude the optional code generator and fake-JNI wrappers.
    cpp.define("JNIVM_FAKE_JNI_SYNTAX", "0")
        .std("gnu++14")
        .flag("-include")
        .flag("string");
    let src = watch("vendor/libjnivm/src/jnivm");
    cpp.files(sources(src, "cpp"))
        .files(sources(&src.join("internal"), "cpp"))
        .compile("jnivm");
}

// Only scan one directory: sibling subtrees can target other architectures.
fn sources(dir: &Path, extension: &str) -> Vec<PathBuf> {
    let mut files: Vec<_> = fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|p| p.extension().is_some_and(|ext| ext == extension))
        .filter(|p| {
            let stem = p.file_stem().unwrap().to_string_lossy();
            !["_test", "_tests", "_bench", "_fuzz"]
                .iter()
                .any(|suffix| stem.ends_with(suffix))
        })
        .collect();
    files.sort();
    files
}

fn digitalis(mut cpp: cc::Build, out: &Path) {
    watch("src/arm64");
    let root = watch("vendor/digitalis");
    let bridge = watch("vendor/native-bridge-support/guest_state/include");
    let cpu = root.join("cpu_emulation");
    generate_headers(&cpu.join("assembler"), out);

    cpp.include(out).include(bridge);
    for dir in [
        "guest_state/arm64",
        "base",
        "guest_state",
        "kernel_api",
        "runtime_primitives",
        "runtime/runtime_library",
        "cpu_emulation/decoder",
        "cpu_emulation/interpreter",
        "cpu_emulation/assembler",
        "cpu_emulation/code_gen_lib",
        "cpu_emulation/code_gen_lib/arm64_to_all",
        "cpu_emulation/lite_translator",
    ] {
        cpp.include(root.join(dir).join("include"));
    }

    // These three modules mix portable code with Android-only implementations.
    cpp.files(["src/arm64/runtime.cpp", "src/arm64/jit.cpp"])
        .file(root.join("base/mmap_posix.cc"))
        .file(root.join("runtime_primitives/platform.cc"))
        .file(root.join("runtime/runtime_library/runtime_library_x86_64.cc"));
    for dir in [
        "interpreter/arm64",
        "assembler",
        "lite_translator/arm64_to_x86_64",
    ] {
        cpp.files(sources(&cpu.join(dir), "cc"));
    }

    cpp.std("gnu++23")
        .opt_level_str("s")
        .flag("-include")
        .flag("src/arm64/compat.h")
        .define("BERBERIS_GUEST_LP64", "1")
        .define("NATIVE_BRIDGE_GUEST_ARCH_ARM64", None)
        .define("off64_t", "off_t")
        .define("ftruncate64", "ftruncate")
        .include(cpu.join("lite_translator"))
        .compile("digitalis");
}

fn generate_headers(assembler: &Path, out: &Path) {
    let dest = out.join("berberis/assembler");
    fs::create_dir_all(&dest).unwrap();
    let header = |suffix: &str| dest.join(format!("gen_assembler_x86_{suffix}-inl.h"));
    let x86 = "instructions/insn_def_x86.json";
    let x64 = "instructions/insn_def_x86_64.json";
    // Stable ordering for declarations emitted from Python sets.
    let generate = |mode: &str, outputs: &[&str], inputs: &[&str]| {
        run(Command::new("python3")
            .current_dir(assembler)
            .env("PYTHONHASHSEED", "0")
            .args(["-B", "gen_asm.py", mode])
            .args(outputs.iter().map(|suffix| header(suffix)))
            .args(inputs));
    };
    generate("--binary-assembler", &["32_or_x86_64", "64"], &[x86, x64]);
    generate("--using", &["64-using"], &[x86, x64]);
    generate("--using", &["common-using"], &[x86]);
}
