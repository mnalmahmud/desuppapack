use std::{
    ffi::OsStr,
    fs,
    io::{self, Write},
    os::fd::OwnedFd,
    os::unix::ffi::OsStrExt,
    os::unix::fs::MetadataExt,
    path::Path,
    sync::Mutex,
};

use crate::{Error, Result};

use rustix::fs::{Mode, OFlags, mkdirat, openat};
const DIR_FLAGS: OFlags = OFlags::DIRECTORY
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC)
    .union(OFlags::RDONLY);

pub struct Output<'a> {
    root: OwnedFd,
    progress: Mutex<Progress<'a>>,
}
struct Progress<'a> {
    counts: Counts,
    report: &'a mut (dyn FnMut(Event<'_>) + Send),
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counts {
    pub saved: usize,
    pub failed: usize,
}

#[derive(Clone, Copy)]
pub enum Event<'a> {
    Saved(usize),
    Failed {
        name: &'a [u8],
        error: &'a io::Error,
    },
}

impl<'a> Output<'a> {
    pub(crate) fn create(
        root: &'a Path,
        report: &'a mut (dyn FnMut(Event<'_>) + Send),
    ) -> Result<Self> {
        fs::create_dir(root).map_err(|error| {
            let hint = if error.kind() == io::ErrorKind::AlreadyExists {
                ". Remove it or choose another with --output"
            } else {
                ""
            };
            let error = Error::operation("create output directory", root, &error);
            Error::Message(format!("{error}{hint}"))
        })?;
        let root = rustix::fs::open(root, DIR_FLAGS, Mode::empty()).map_err(io::Error::from)?;
        Ok(Self {
            root,
            progress: Mutex::new(Progress {
                counts: Counts::default(),
                report,
            }),
        })
    }

    pub fn remove_empty(&self, path: &Path) {
        if let Ok(pin) = rustix::fs::fstat(&self.root)
            && let Ok(meta) = path.symlink_metadata()
            && (meta.dev(), meta.ino()) == (pin.st_dev, pin.st_ino)
        {
            let _ = fs::remove_dir(path);
        }
    }

    pub fn begin(&self, name: Vec<u8>) -> Entry<'_, 'a> {
        let file = name
            .split(|&b| b == b'/')
            .try_for_each(Self::check_name)
            .and_then(|()| Pending::new(&self.root));
        Entry {
            output: self,
            name,
            file,
        }
    }

    fn open_dir(&self, path: &[u8]) -> io::Result<OwnedFd> {
        let mut dir = self.root.try_clone()?;
        for part in path.split(|&b| b == b'/') {
            let component = OsStr::from_bytes(part);
            match mkdirat(&dir, component, Mode::from_raw_mode(0o755)) {
                Ok(()) | Err(rustix::io::Errno::EXIST) => {}
                Err(e) => return Err(e.into()),
            }
            dir = openat(&dir, component, DIR_FLAGS, Mode::empty())?;
        }
        Ok(dir)
    }

    fn check_name(name: &[u8]) -> io::Result<()> {
        if matches!(name, b"" | b"." | b"..") || name.contains(&0) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid output path",
            ));
        }
        Ok(())
    }

    fn publish(&self, name: &[u8], mut file: Pending<'_>) -> io::Result<()> {
        let mut components = name.rsplitn(2, |&b| b == b'/');
        let leaf = components.next().unwrap();
        let leaf = OsStr::from_bytes(leaf);
        let dir = match components.next() {
            Some(path) => self.open_dir(path)?,
            None => self.root.try_clone()?,
        };
        // Do not use RENAME_NOREPLACE: NFS and some FUSE filesystems reject it.
        // This process created the root and archives never share a directory.
        match rustix::fs::statat(&dir, leaf, rustix::fs::AtFlags::SYMLINK_NOFOLLOW) {
            Ok(_) => return Err(rustix::io::Errno::EXIST.into()),
            Err(rustix::io::Errno::NOENT) => {}
            Err(error) => return Err(error.into()),
        }
        rustix::fs::renameat(file.root, &file.name, &dir, leaf)?;
        file.name.clear();
        Ok(())
    }

    pub fn counts(&self) -> Counts {
        self.progress.lock().unwrap().counts
    }
}

struct Pending<'a> {
    root: &'a OwnedFd,
    name: String,
    data: fs::File,
}

impl<'a> Pending<'a> {
    fn new(root: &'a OwnedFd) -> io::Result<Self> {
        let name = format!(
            ".desuppapack-{:016x}",
            getrandom::u64().map_err(io::Error::other)?
        );
        let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC;
        let data = openat(root, &name, flags, Mode::from_raw_mode(0o600))?.into();
        Ok(Self { root, name, data })
    }
}

impl Drop for Pending<'_> {
    fn drop(&mut self) {
        if !self.name.is_empty() {
            let _ = rustix::fs::unlinkat(self.root, &self.name, rustix::fs::AtFlags::empty());
        }
    }
}

// Only the frame reader tracks length. Dropping an unfinished entry removes its temp file.
pub struct Entry<'o, 'a> {
    output: &'o Output<'a>,
    name: Vec<u8>,
    file: io::Result<Pending<'o>>,
}

impl Entry<'_, '_> {
    pub fn write(&mut self, data: &[u8]) {
        if let Ok(file) = &mut self.file
            && let Err(error) = file.data.write_all(data)
        {
            self.file = Err(error);
        }
    }

    pub fn finish(self) {
        let result = self
            .file
            .and_then(|file| self.output.publish(&self.name, file));
        let mut progress = self.output.progress.lock().unwrap();
        match result {
            Ok(()) => {
                progress.counts.saved += 1;
                let count = progress.counts.saved;
                (progress.report)(Event::Saved(count));
            }
            Err(error) => {
                progress.counts.failed += 1;
                (progress.report)(Event::Failed {
                    name: &self.name,
                    error: &error,
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invalid_paths_never_create_directories() {
        let base = tempfile::tempdir().unwrap();
        let root = base.path().join("out");
        let mut report = |_: Event<'_>| {};
        let output = Output::create(&root, &mut report).unwrap();
        let invalid = [
            "",
            "../escape",
            "/abs",
            "a//b",
            "a/./b",
            "a/../b",
            "a/",
            "a\0b",
        ];
        for name in invalid {
            output.begin(name.as_bytes().to_vec()).finish();
            assert_eq!(fs::read_dir(&root).unwrap().count(), 0, "{name:?}");
        }
        assert_eq!(output.counts().failed, invalid.len());
    }

    #[test]
    fn directory_symlinks_cannot_redirect_output() {
        let base = tempfile::tempdir().unwrap();
        let root = base.path().join("out");
        let mut report = |_: Event<'_>| {};
        let output = Output::create(&root, &mut report).unwrap();
        std::os::unix::fs::symlink(base.path(), root.join("link")).unwrap();
        output.begin(b"link/leak".to_vec()).finish();
        assert!(!base.path().join("leak").exists());
        assert_eq!(output.counts().failed, 1);
    }

    #[test]
    fn first_completed_entry_wins() {
        let base = tempfile::tempdir().unwrap();
        let root = base.path().join("out");
        let mut report = |_: Event<'_>| {};
        let output = Output::create(&root, &mut report).unwrap();
        for data in [b"one", b"two"] {
            let mut entry = output.begin(b"nested/file".to_vec());
            entry.write(data);
            entry.finish();
        }
        assert_eq!(fs::read(root.join("nested/file")).unwrap(), b"one");
        assert_eq!(
            output.counts(),
            Counts {
                saved: 1,
                failed: 1
            }
        );
    }
}
