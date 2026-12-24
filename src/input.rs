use crate::{Error, Result};
use lzma_rust2::XzReader;
use std::{
    ffi::{CStr, OsStr},
    fs::File,
    io::{self, BufRead, BufReader, Read, Seek, SeekFrom},
    os::unix::{ffi::OsStrExt, fs::FileExt},
    path::{Path, PathBuf},
};

pub struct Input {
    pub file: File,
    pub kind: &'static CStr,
}

pub fn suffix(path: &Path) -> Option<&'static str> {
    let name = path.file_name()?.as_bytes();
    [".spk.xz", ".spk", ".spo", ".oba", ".so"]
        .into_iter()
        .find(|s| name.ends_with(s.as_bytes()))
}

pub fn destination(path: &Path) -> Option<PathBuf> {
    if crate::package::supported(path) {
        return Some(path.with_extension(""));
    }
    let stem = path
        .file_name()?
        .as_bytes()
        .strip_suffix(suffix(path)?.as_bytes())?;
    if matches!(stem, b"" | b"." | b"..") {
        return None;
    }
    Some(path.with_file_name(OsStr::from_bytes(stem)))
}

// Open the read end before unlinking. The worker never inherits a writable file.
pub fn spool(mut reader: impl Read) -> io::Result<File> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let temp = tempfile::NamedTempFile::new()?;
    let file = File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(temp.path())?;
    let a = file.metadata()?;
    let b = temp.as_file().metadata()?;
    if (a.dev(), a.ino()) != (b.dev(), b.ino()) {
        return Err(io::Error::other("temporary file replaced"));
    }
    let mut temp = temp.into_file();
    io::copy(&mut reader, &mut temp)?;
    Ok(file)
}

fn expand(input: impl BufRead) -> io::Result<File> {
    expand_with_limit(input, 128 * 1024)
}

fn expand_with_limit(input: impl BufRead, limit_kib: u32) -> io::Result<File> {
    let mut stream = XzReader::new_mem_limit(input, false, limit_kib);
    let temp = spool(&mut stream)?;
    if !stream.into_inner().fill_buf()?.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "trailing data after XZ stream",
        ));
    }
    Ok(temp)
}

pub fn xz(path: &Path, reader: impl io::Read) -> Result<Input> {
    Ok(Input {
        file: expand(BufReader::new(reader))
            .map_err(|e| Error::operation("decode XZ", path, &e))?,
        kind: c"spk",
    })
}

pub fn archive(path: &Path) -> Result<Input> {
    let file = File::open(path).map_err(|e| Error::operation("open archive", path, &e))?;
    from_file(path, file)
}

pub fn from_file(path: &Path, file: File) -> Result<Input> {
    match suffix(path) {
        Some(".spk.xz") => xz(path, file),
        Some(".spk") => Ok(Input { file, kind: c"spk" }),
        Some(".spo") => Ok(Input { file, kind: c"spo" }),
        Some(".so") => {
            embedded(file)?.ok_or_else(|| Error::Message("no embedded Superpack archive".into()))
        }
        Some(".oba") => Ok(Input { file, kind: c"oba" }),
        _ => Err(Error::Message(
            "expected a .spo, .spk, .spk.xz, .oba or .so input".into(),
        )),
    }
}

// Map the exported virtual addresses through a file-backed load segment.
// Ordinary shared libraries have no archive and are ignored during APK discovery.
pub fn embedded(mut reader: impl Read) -> Result<Option<Input>> {
    use elf::{ElfBytes, endian::LittleEndian};
    let mut bytes = Vec::new();
    reader.read_to_end(&mut bytes)?;
    let Ok(elf) = ElfBytes::<LittleEndian>::minimal_parse(&bytes) else {
        return Ok(None);
    };
    let Ok(Some((symbols, strings))) = elf.dynamic_symbol_table() else {
        return Ok(None);
    };
    let (mut start, mut end, mut size) = (None, None, None);
    for sym in symbols {
        if sym.st_shndx == elf::abi::SHN_UNDEF {
            continue;
        }
        match strings.get_raw(sym.st_name as usize) {
            Ok(b"_superpack_archive_start") => start = Some(sym.st_value),
            Ok(b"_superpack_archive_end") => end = Some(sym.st_value),
            Ok(b"_superpack_archive_size") => size = Some(sym.st_value),
            _ => {}
        }
    }
    let Some(start) = start else { return Ok(None) };
    let invalid = || Error::Message("invalid embedded Superpack archive".into());
    let len = end
        .and_then(|end| end.checked_sub(start))
        .or(size)
        .ok_or_else(invalid)?;
    if size.is_some_and(|n| n != len) || end.is_some_and(|n| start.checked_add(len) != Some(n)) {
        return Err(invalid());
    }
    for ph in elf.segments().ok_or_else(invalid)? {
        if ph.p_type != elf::abi::PT_LOAD {
            continue;
        }
        let Some(offset) = start.checked_sub(ph.p_vaddr) else {
            continue;
        };
        let Some(limit) = offset.checked_add(len).filter(|&n| n <= ph.p_filesz) else {
            continue;
        };
        let data = elf
            .segment_data(&ph)
            .map_err(|_| invalid())?
            .get(
                usize::try_from(offset).map_err(|_| invalid())?
                    ..usize::try_from(limit).map_err(|_| invalid())?,
            )
            .ok_or_else(invalid)?;
        if !data.starts_with(b"\x00\x01\xc0\x50\x01\xaf\xab\x05") {
            return Err(invalid());
        }
        return Ok(Some(Input {
            file: spool(data)?,
            kind: c"spo",
        }));
    }
    Err(invalid())
}

// Positional reads give stored splits independent cursors in the bundle.
// ZIP offsets are relative to this APK and must never read into a sibling.
pub struct Region {
    file: File,
    start: u64,
    len: u64,
    pos: u64,
}

impl Region {
    pub fn whole(file: File) -> io::Result<Self> {
        let len = file.metadata()?.len();
        Self::new(file, 0, len)
    }

    pub fn new(file: File, start: u64, len: u64) -> io::Result<Self> {
        start.checked_add(len).ok_or(io::ErrorKind::InvalidInput)?;
        Ok(Self {
            file,
            start,
            len,
            pos: 0,
        })
    }
}

impl Read for Region {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let remaining = self.len.saturating_sub(self.pos);
        let len = buf
            .len()
            .min(usize::try_from(remaining).unwrap_or(usize::MAX));
        if len == 0 {
            return Ok(0);
        }
        let n = self.file.read_at(&mut buf[..len], self.start + self.pos)?;
        self.pos += n as u64;
        Ok(n)
    }
}

impl Seek for Region {
    fn seek(&mut self, from: SeekFrom) -> io::Result<u64> {
        self.pos = match from {
            SeekFrom::Start(n) => Some(n),
            SeekFrom::Current(n) => self.pos.checked_add_signed(n),
            SeekFrom::End(n) => self.len.checked_add_signed(n),
        }
        .ok_or(io::ErrorKind::InvalidInput)?;
        Ok(self.pos)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn region_stays_inside_its_file_range() {
        let file = tempfile::tempfile().unwrap();
        file.write_all_at(b"beforeAPKafter", 0).unwrap();
        let mut apk = Region::new(file.try_clone().unwrap(), 6, 3).unwrap();
        let mut bytes = Vec::new();
        apk.read_to_end(&mut bytes).unwrap();
        assert_eq!(bytes, b"APK");
        assert!(apk.seek(SeekFrom::End(-4)).is_err());
        assert_eq!(apk.seek(SeekFrom::End(-1)).unwrap(), 2);
        let mut tail = [0; 2];
        assert_eq!(apk.read(&mut tail).unwrap(), 1);
        assert_eq!(tail[0], b'K');
        assert!(Region::new(file, u64::MAX, 2).is_err());
    }

    #[test]
    fn destination_strips_only_the_archive_suffix() {
        assert_eq!(destination(Path::new("a/x.y.spk.xz")), Some("a/x.y".into()));
        for name in ["app.apk", "app.apks", "app.apkm", "app.xapk"] {
            let path = Path::new(name);
            assert!(crate::package::supported(path));
            assert_eq!(destination(path), Some("app".into()));
        }
        assert_eq!(destination(Path::new("input.spo")), Some("input".into()));
        for p in ["unsupported.zip", ".spo", "..spk", "...spk.xz"] {
            assert!(destination(Path::new(p)).is_none());
        }
    }

    #[test]
    fn spooled_files_are_read_only_and_start_at_byte_zero() {
        use std::io::Write;
        let mut file = spool(&b"archive"[..]).unwrap();
        assert!(file.write_all(b"x").is_err());
        assert_eq!(io::read_to_string(file).unwrap(), "archive");
    }

    // Python lzma.compress(b"hello", check=lzma.CHECK_CRC32)
    const XZ: &[u8] = &[
        253, 55, 122, 88, 90, 0, 0, 1, 105, 34, 222, 54, 2, 0, 33, 1, 22, 0, 0, 0, 116, 47, 229,
        163, 1, 0, 4, 104, 101, 108, 108, 111, 0, 0, 0, 0, 134, 166, 16, 54, 0, 1, 25, 5, 188, 232,
        236, 203, 144, 66, 153, 13, 1, 0, 0, 0, 0, 1, 89, 90,
    ];

    #[test]
    fn xz_respects_decoder_memory_limit() {
        assert_eq!(io::read_to_string(expand(XZ).unwrap()).unwrap(), "hello");
        assert!(expand_with_limit(XZ, 1).is_err());
    }

    #[test]
    fn xz_requires_exactly_one_complete_stream() {
        assert!(expand(&XZ[..XZ.len() - 1]).is_err());
        assert!(expand([XZ, b"x"].concat().as_slice()).is_err());
        assert!(expand(XZ.repeat(2).as_slice()).is_err());
    }

    const ARCHIVE: &[u8] = b"\x00\x01\xc0\x50\x01\xaf\xab\x05data";

    // One load segment maps ARCHIVE at 0x1000. A missing symbol stays undefined.
    fn library(start: Option<u64>, end: Option<u64>, size: Option<u64>) -> Vec<u8> {
        const NAMES: &[u8] =
            b"\0_superpack_archive_start\0_superpack_archive_end\0_superpack_archive_size\0";
        let half = |n: u16| n.to_le_bytes().to_vec();
        let word = |n: u32| n.to_le_bytes().to_vec();
        let long = |n: usize| (n as u64).to_le_bytes().to_vec();
        let section = |kind, offset, size, link, entry| {
            [
                word(0),
                word(kind),
                long(0),
                long(0),
                long(offset),
                long(size),
                word(link),
                word(0),
                long(8),
                long(entry),
            ]
            .concat()
        };
        let symbol = |name, value: Option<u64>| {
            let index = u16::from(value.is_some());
            let value = value.unwrap_or(0).to_le_bytes().to_vec();
            [word(name), vec![0x10, 0], half(index), value, long(0)].concat()
        };
        // ELF header, program header, three section headers, symbols, names, archive.
        let (programs, sections, symbols) = (64, 120, 312);
        let names = symbols + 4 * 24;
        let data = names + NAMES.len();
        [
            b"\x7fELF\x02\x01\x01\0\0\0\0\0\0\0\0\0".to_vec(),
            half(3),
            half(62),
            word(1),
            long(0),
            long(programs),
            long(sections),
            word(0),
            half(64),
            half(56),
            half(1),
            half(64),
            half(3),
            half(0),
            word(elf::abi::PT_LOAD),
            word(4),
            long(data),
            long(0x1000),
            long(0x1000),
            long(ARCHIVE.len()),
            long(ARCHIVE.len()),
            long(1),
            section(0, 0, 0, 0, 0),
            section(elf::abi::SHT_DYNSYM, symbols, 4 * 24, 2, 24),
            section(elf::abi::SHT_STRTAB, names, NAMES.len(), 0, 0),
            symbol(0, None),
            symbol(1, start),
            symbol(26, end),
            symbol(49, size),
            NAMES.to_vec(),
            ARCHIVE.to_vec(),
        ]
        .concat()
    }

    #[test]
    fn embedded_archives_match_their_exported_range() {
        for (end, size) in [
            (Some(0x100c), Some(12)),
            (Some(0x100c), None),
            (None, Some(12)),
        ] {
            let input = embedded(library(Some(0x1000), end, size).as_slice());
            let mut bytes = Vec::new();
            input
                .unwrap()
                .unwrap()
                .file
                .read_to_end(&mut bytes)
                .unwrap();
            assert_eq!(bytes, ARCHIVE);
        }
        for ordinary in [
            library(None, Some(0x100c), Some(12)),
            b"not an ELF".to_vec(),
        ] {
            assert!(embedded(ordinary.as_slice()).unwrap().is_none());
        }
    }

    #[test]
    fn embedded_archives_with_invalid_ranges_are_rejected() {
        for (start, end, size) in [
            (0x1000, None, None),
            (0x100c, Some(0x1000), None),
            (0x100c, Some(0x1000), Some(12)),
            (0x1000, Some(0x100c), Some(11)),
            (0x1000, Some(0x100d), None),
            (0xfff, Some(0x100c), None),
            (0x1001, Some(0x100c), None),
            (u64::MAX, None, Some(12)),
            (0x1000, None, Some(u64::MAX)),
        ] {
            assert!(
                embedded(library(Some(start), end, size).as_slice()).is_err(),
                "{start:#x} {end:x?} {size:?}"
            );
        }
    }
}
