//! Treat all APKs as one set with a shared decoder and output tree.
use crate::{
    Args, Error, Result,
    input::{self, Region},
    worker,
    worker::Request,
};
use std::{
    collections::VecDeque,
    fs::File,
    io::{self, Read, Seek},
    path::Path,
    sync::Mutex,
};
use zip::ZipArchive;

// Look across all splits for the native ABI before considering translation.
const LIBRARIES: &[&str] = &[
    #[cfg(target_arch = "x86_64")]
    "lib/x86_64/libsuperpack-jni.so",
    #[cfg(target_arch = "x86_64")]
    "lib/x86_64/libsuperpack.so",
    "lib/arm64-v8a/libsuperpack-jni.so",
    "lib/arm64-v8a/libsuperpack.so",
];

pub fn supported(path: &Path) -> bool {
    matches!(
        path.extension().and_then(|s| s.to_str()),
        Some("apk" | "apkm" | "apks" | "xapk")
    )
}

fn member_file(reader: zip::read::ZipFile<'_, impl Read>) -> Result<File> {
    let expected = reader.size();
    let file = input::spool(reader)?;
    if file.metadata()?.len() != expected {
        return Err(Error::Message("truncated ZIP member".into()));
    }
    Ok(file)
}

fn checked_zip<R: Read + Seek>(file: R) -> Result<ZipArchive<R>> {
    let zip = ZipArchive::new(file)?;
    if zip.has_duplicate_names() {
        return Err(Error::Message("duplicate ZIP member name".into()));
    }
    for i in 0..zip.len() {
        let item = zip.by_index_data(i)?;
        let raw = item.name_raw();
        let path = raw.strip_suffix(b"/").unwrap_or(raw);
        if item.is_symlink()
            || raw.contains(&b'\\')
            || raw.contains(&0)
            || raw != item.name()?.as_bytes()
            || path
                .split(|&b| b == b'/')
                .any(|c| matches!(c, b"" | b"." | b".."))
        {
            return Err(Error::Message(format!(
                "unsupported ZIP path {:?}",
                item.name()?
            )));
        }
    }
    Ok(zip)
}

type Apk = ZipArchive<Region>;

struct Archive {
    name: String,
    prefix: String,
    embedded: Option<input::Input>,
}

struct Part {
    name: String,
    zip: Apk,
    archives: VecDeque<Archive>,
}

pub struct Package {
    parts: VecDeque<Part>,
    decoder: File,
}

fn named(name: &str, error: &Error) -> Error {
    Error::Message(format!("{name}: {error}"))
}

fn visit_parts(
    inputs: &[impl AsRef<Path>],
    mut visit: impl FnMut(String, Apk) -> Result<()>,
) -> Result<()> {
    let first = inputs[0].as_ref();
    if first.extension().is_some_and(|ext| ext == "apk") {
        for input in inputs {
            let path = input.as_ref();
            let file = File::open(path).map_err(|e| Error::operation("open APK", path, &e))?;
            let name = crate::quoted(path.as_os_str());
            let zip = Region::whole(file)
                .map_err(Error::from)
                .and_then(checked_zip)
                .map_err(|e| named(&name, &e))?;
            visit(name, zip)?;
        }
        return Ok(());
    }
    let bundle = File::open(first).map_err(|e| Error::operation("open bundle", first, &e))?;
    let mut outer =
        checked_zip(&bundle).map_err(|e| named(&crate::quoted(first.as_os_str()), &e))?;
    let mut found = false;
    for index in 0..outer.len() {
        if !outer.by_index_data(index)?.name()?.ends_with(".apk") {
            continue;
        }
        let apk = outer.by_index(index)?;
        let name = format!("{:?}", apk.name()?);
        let zip = nested(&bundle, apk)
            .and_then(checked_zip)
            .map_err(|e| named(&name, &e))?;
        visit(name, zip)?;
        found = true;
    }
    if !found {
        return Err(Error::Message("bundle contains no APK files".into()));
    }
    Ok(())
}

fn nested(bundle: &File, mut apk: zip::read::ZipFile<'_, &File>) -> Result<Region> {
    let Some(start) = apk
        .data_start()
        .filter(|_| apk.compression() == zip::CompressionMethod::Stored && !apk.encrypted())
    else {
        return Ok(Region::whole(member_file(apk)?)?);
    };
    // Read through zip once for CRC validation without creating a second copy.
    let len = apk.size();
    if len != apk.compressed_size() || io::copy(&mut apk, &mut io::sink())? != len {
        return Err(Error::Message("invalid stored APK length".into()));
    }
    Ok(Region::new(bundle.try_clone()?, start, len)?)
}

// Keep one candidate per ABI. A duplicate or corrupt fallback only matters
// when no higher-priority decoder was found anywhere in the set.
#[derive(Default)]
struct Decoders([Option<Result<File>>; LIBRARIES.len()]);

impl Decoders {
    fn inspect(&mut self, zip: &mut Apk) {
        for (slot, &library) in self.0.iter_mut().zip(LIBRARIES) {
            if zip.index_for_name(library).is_some() {
                *slot = Some(if slot.is_some() {
                    Err(Error::Message(
                        "multiple matching decoders. Select one with --decoder".into(),
                    ))
                } else {
                    zip.by_name(library)
                        .map_err(Error::from)
                        .and_then(member_file)
                });
            }
            if slot.is_some() {
                break;
            }
        }
    }

    fn select(self) -> Result<File> {
        self.0.into_iter().flatten().next().unwrap_or_else(|| {
            Err(Error::Message(format!(
                "no {} in APK set. Supply --decoder or include the matching ABI split",
                LIBRARIES.join(" or ")
            )))
        })
    }
}

pub fn decoder_from(path: &Path) -> Result<File> {
    let mut decoders = Decoders::default();
    visit_parts(&[path], |_, mut zip| {
        decoders.inspect(&mut zip);
        Ok(())
    })?;
    decoders.select()
}

impl Package {
    pub fn open(args: &Args) -> Result<Self> {
        let mut parts = VecDeque::new();
        let mut discovery = Decoders::default();
        visit_parts(&args.inputs, |part_name, mut zip| {
            if args.decoder.is_none() {
                discovery.inspect(&mut zip);
            }
            let mut archives = VecDeque::new();
            for index in 0..zip.len() {
                let name = zip.by_index_data(index)?.name()?.into_owned();
                let path = Path::new(name.strip_prefix("assets/").unwrap_or(&name));
                if name.ends_with('/') || input::suffix(path).is_none() {
                    continue;
                }
                let root = input::destination(path)
                    .ok_or_else(|| Error::Message(format!("invalid archive path {name:?}")))?;
                let embedded = if input::suffix(path) == Some(".so") {
                    let Some(input) = input::embedded(zip.by_index(index)?)? else {
                        continue;
                    };
                    Some(input)
                } else {
                    None
                };
                archives.push_back(Archive {
                    name,
                    prefix: format!("{}/", root.display()),
                    embedded,
                });
            }
            if !archives.is_empty() {
                parts.push_back(Part {
                    name: part_name,
                    zip,
                    archives,
                });
            }
            Ok(())
        })?;
        // Trailing slashes distinguish a nested destination from a sibling like x2.
        let mut roots: Vec<_> = parts
            .iter()
            .flat_map(|p| &p.archives)
            .map(|archive| archive.prefix.as_str())
            .collect();
        roots.sort_unstable();
        for pair in roots.windows(2) {
            if pair[1].starts_with(pair[0]) {
                return Err(Error::Message(format!(
                    "conflicting archive destination {:?}",
                    pair[0]
                )));
            }
        }
        if parts.is_empty() {
            return Err(Error::Message(
                "no Superpack archives found in APK set".into(),
            ));
        }
        let decoder = if let Some(path) = &args.decoder {
            worker::open(path)?
        } else {
            discovery.select()?
        };
        Ok(Self { parts, decoder })
    }

    pub fn unpack(self, output: &Request<'_>) -> Result<()> {
        let parallel = self.parts.len() > 1 || self.parts[0].archives.len() > 1;
        let decoder = self.decoder;
        let jobs = Mutex::new(self.parts);
        let run = || -> Result<()> {
            loop {
                let mut queue = jobs.lock().unwrap();
                let Some(part) = queue.front_mut() else {
                    return Ok(());
                };
                let Archive {
                    name,
                    prefix,
                    embedded,
                } = part.archives.pop_front().unwrap();
                if !output.includes_archive(&prefix) {
                    if part.archives.is_empty() {
                        queue.pop_front();
                    }
                    continue;
                }
                let label = format!("{} / {name:?}", part.name);
                let archive = embedded.map_or_else(|| part.read(&name), Ok);
                if archive.is_err() {
                    queue.clear();
                } else if part.archives.is_empty() {
                    queue.pop_front();
                }
                // Serialize ZIP access only. Disjoint archives decode concurrently.
                drop(queue);
                let result =
                    archive.and_then(|input| worker::extract(&decoder, &input, output, &prefix));
                if let Err(error) = result {
                    jobs.lock().unwrap().clear();
                    return Err(Error::Message(format!("{label}: {error}")));
                }
            }
        };
        if !parallel || output.files.is_none() {
            return run();
        }
        std::thread::scope(|scope| {
            let other = std::thread::Builder::new().spawn_scoped(scope, run)?;
            let result = run();
            let peer = other.join().unwrap();
            result.and(peer)
        })
    }
}

impl Part {
    fn read(&mut self, name: &str) -> Result<input::Input> {
        let entry = self.zip.by_name(name)?;
        let path = Path::new(name);
        if name.ends_with(".spk.xz") {
            input::xz(path, entry)
        } else {
            input::from_file(path, member_file(entry)?)
        }
    }
}
