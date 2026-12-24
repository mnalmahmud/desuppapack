use super::Case;
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};

fn request(url: &str, target: &Path, head: bool) -> (String, u64) {
    let mut curl = Command::new("curl");
    curl.args([
        "-qfsSL",
        "--proto",
        "=https",
        "--retry-all-errors",
        "--retry",
        "2",
        "--connect-timeout",
        "20",
        "--max-time",
        "600",
        "--write-out",
        "%header{etag} %header{content-length}",
    ]);
    if head {
        curl.arg("--head");
    }
    let response = curl.arg("--output").arg(target).arg(url).output().unwrap();
    assert!(
        response.status.success(),
        "{url}: {}",
        String::from_utf8_lossy(&response.stderr)
    );
    let headers = String::from_utf8(response.stdout).unwrap();
    let (tag, size) = headers.split_once(' ').expect("missing response headers");
    let tag = tag.trim_matches('"');
    assert!(
        !tag.is_empty() && tag.bytes().all(|b| b.is_ascii_hexdigit()),
        "unexpected APKPure ETag: {tag:?}"
    );
    (tag.to_owned(), size.parse().expect("missing download size"))
}

fn latest(package: &str) -> (PathBuf, &'static str) {
    let cache = std::env::var_os("XDG_CACHE_HOME")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .unwrap_or_else(|| std::env::home_dir().unwrap().join(".cache"))
        .join("desuppapack");
    fs::create_dir_all(&cache).unwrap();
    let lock = fs::File::create(cache.join(format!("{package}.lock"))).unwrap();
    lock.lock().unwrap();

    // Redirect URLs expire. Compare the final object's ETag and byte length instead.
    // Request the complete bundle when the decoder lives in an ABI split.
    let format = match package {
        "com.whatsapp"
        | "com.whatsapp.w4b"
        | "com.instagram.barcelona"
        | "com.facebook.pages.app" => "XAPK",
        _ => "APK",
    };
    let url = format!("https://d.apkpure.net/b/{format}/{package}?version=latest");
    let latest = request(&url, Path::new("/dev/null"), true);
    let cached = cache.join(format!("{package}-{}.zip", latest.0));
    let valid = |path: &Path| {
        fs::File::open(path)
            .ok()
            .filter(|file| file.metadata().is_ok_and(|meta| meta.len() == latest.1))
            .and_then(|file| zip::ZipArchive::new(file).ok())
    };
    let zip = valid(&cached).unwrap_or_else(|| {
        let temp = tempfile::NamedTempFile::new_in(&cache).unwrap();
        assert_eq!(
            request(&url, temp.path(), false),
            latest,
            "{package} changed during download"
        );
        let zip = valid(temp.path()).expect("incomplete or invalid APK download");
        temp.persist(&cached).unwrap();
        zip
    });

    // The same endpoint delivers either a standalone APK or a split bundle.
    let ext = if zip.index_for_name("AndroidManifest.xml").is_some() {
        "apk"
    } else {
        "xapk"
    };
    (cached, ext)
}

fn extract_app(package: &str) {
    let case = Case::new();
    let (cached, ext) = latest(package);
    let input = format!("app.{ext}");
    std::os::unix::fs::symlink(cached, case.path(&input)).unwrap();
    case.success(&[&input]);
    if package == "com.instagram.barcelona" {
        for root in ["app/layouts.bin", "app/strings/default.frsc"] {
            assert!(has_payload(&case.path(root)), "Threads: empty {root}");
        }
    }
    if matches!(package, "com.whatsapp" | "com.whatsapp.w4b") {
        let libs = "app/lib/arm64-v8a/libs";
        assert!(case.entries(libs) > 1);
        let mut magic = [0; 4];
        std::io::Read::read_exact(
            &mut fs::File::open(case.path(&format!("{libs}/libwhatsapp.so"))).unwrap(),
            &mut magic,
        )
        .unwrap();
        assert_eq!(&magic, b"\x7fELF");
        assert!(
            case.path("app/compressed/emojis/emojis/0")
                .metadata()
                .unwrap()
                .len()
                > 0
        );
        assert!(has_payload(&case.path("app/compressed/strings")));
    }
    assert!(
        has_payload(&case.path("app")),
        "{package}: no decoded files"
    );
}

fn has_payload(dir: &Path) -> bool {
    fs::read_dir(dir).unwrap().any(|entry| {
        let entry = entry.unwrap();
        let kind = entry.file_type().unwrap();
        (kind.is_file() && entry.metadata().unwrap().len() > 0)
            || (kind.is_dir() && has_payload(&entry.path()))
    })
}

#[test]
fn facebook_lite() {
    extract_app("com.facebook.lite");
}

#[test]
fn facebook() {
    extract_app("com.facebook.katana");
}

#[test]
fn instagram() {
    extract_app("com.instagram.android");
}

#[test]
fn threads() {
    extract_app("com.instagram.barcelona");
}

#[test]
fn messenger() {
    extract_app("com.facebook.orca");
}

#[test]
fn business_suite() {
    extract_app("com.facebook.pages.app");
}

#[test]
fn instagram_lite() {
    extract_app("com.instagram.lite");
}

#[test]
fn whatsapp() {
    extract_app("com.whatsapp");
}

#[test]
fn whatsapp_business() {
    extract_app("com.whatsapp.w4b");
}

#[test]
fn ads_manager() {
    extract_app("com.facebook.adsmanager");
}

#[test]
fn messenger_kids() {
    extract_app("com.facebook.talk");
}
