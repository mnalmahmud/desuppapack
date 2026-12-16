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
    let url = format!("https://d.apkpure.net/b/APK/{package}?version=latest");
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
    let input = format!("{package}.{ext}");
    std::os::unix::fs::symlink(cached, case.path(&input)).unwrap();
    case.success(&[&input, "-o", "out"]);
    assert!(has_file(&case.path("out")), "{package}: no decoded files");
}

fn has_file(dir: &Path) -> bool {
    fs::read_dir(dir).unwrap().any(|entry| {
        let entry = entry.unwrap();
        let kind = entry.file_type().unwrap();
        kind.is_file() || (kind.is_dir() && has_file(&entry.path()))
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
