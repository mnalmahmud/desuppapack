use crate::{Error, Result, input::Input, output::Output};
use std::{
    collections::HashSet,
    ffi::{OsStr, OsString},
    fs::File,
    io::{self, BufReader, BufWriter, Read, Write},
    os::unix::ffi::OsStrExt,
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::process::CommandExt,
    },
    process::{Command, ExitCode, Stdio},
    sync::Mutex,
};

pub fn open(path: &std::path::Path) -> Result<File> {
    if crate::package::supported(path) {
        return crate::package::decoder_from(path);
    }
    File::open(path).map_err(|e| Error::operation("open decoder", path, &e))
}

// Each entry is a nonempty name length, declared size (both native-endian
// u32), name, exact payload and a close marker. A zero name length ends the
// archive. Never allocate based on a length supplied by the worker.
pub const FINISH: u8 = 3;
const END: [u8; 4] = [0; 4];
pub const CHUNK: usize = 64 * 1024;
pub const MAX_NAME: usize = 16384;

pub const ARCHIVE_KIND: &str = "DESUPPAPACK_WORKER_KIND";

const LIST: &str = "DESUPPAPACK_LIST";
const INCLUDE: &str = "DESUPPAPACK_INCLUDE_";

pub struct Request<'a> {
    pub files: Option<Output<'a>>,
    paths: &'a [OsString],
    missing: Mutex<HashSet<&'a [u8]>>,
}

impl<'a> Request<'a> {
    pub fn new(files: Option<Output<'a>>, paths: &'a [OsString]) -> Self {
        Self {
            files,
            paths,
            missing: Mutex::new(paths.iter().map(|p| p.as_bytes()).collect()),
        }
    }

    fn names<'b>(&'b self, prefix: &'b str) -> impl Iterator<Item = &'b [u8]> {
        self.paths
            .iter()
            .filter_map(move |p| p.as_bytes().strip_prefix(prefix.as_bytes()))
    }

    pub fn includes_archive(&self, prefix: &str) -> bool {
        self.paths.is_empty() || self.names(prefix).next().is_some()
    }

    pub fn check_matches(&self) -> Result<()> {
        if let Some(name) = self.missing.lock().unwrap().iter().min() {
            return Err(Error::Message(format!(
                "entry not found: {}",
                crate::quoted(OsStr::from_bytes(name))
            )));
        }
        Ok(())
    }
}

pub fn run(kind: &std::ffi::OsStr) -> ExitCode {
    let kind = match kind.to_str() {
        Some("spo") => c"spo",
        Some("spk") => c"spk",
        _ => return ExitCode::FAILURE,
    };
    let list = std::env::var_os(LIST).is_some();
    let names: HashSet<_> = std::env::vars_os()
        .filter(|(key, _)| key.as_bytes().starts_with(INCLUDE.as_bytes()))
        .map(|(_, value)| value.into_encoded_bytes())
        .collect();
    if let Err(error) = crate::sandbox::restrict() {
        eprintln!("sandbox setup failed (requires seccomp): {error}");
        return ExitCode::FAILURE;
    }
    // The parent supplies two read-only regular files. No guest code runs before this point.
    let entry = match crate::loader::load() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("decoder: {e}");
            return ExitCode::FAILURE;
        }
    };
    // SAFETY: prepare installed the dedicated pipe and restrict checked its type.
    let mut wire = BufWriter::with_capacity(CHUNK, unsafe { File::from_raw_fd(4) });
    if let Err(error) = crate::jni::unpack(entry, kind, &mut wire, list, &names) {
        eprintln!("decoder: {error}");
        return ExitCode::FAILURE;
    }
    if wire.write_all(&END).and_then(|()| wire.flush()).is_err() {
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

fn number(reader: &mut impl Read) -> io::Result<usize> {
    let mut bytes = [0; 4];
    reader.read_exact(&mut bytes)?;
    Ok(u32::from_ne_bytes(bytes) as usize)
}

fn finish(reader: &mut impl Read) -> io::Result<()> {
    let mut marker = [0];
    reader.read_exact(&mut marker)?;
    if marker != [FINISH] {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid close marker",
        ));
    }
    Ok(())
}

fn receive(mut reader: impl Read, output: &Request<'_>, prefix: &str) -> io::Result<()> {
    let mut buf = vec![0; CHUNK];
    loop {
        let len = number(&mut reader)?;
        if len == 0 {
            if reader.read(&mut buf[..1])? == 0 {
                return Ok(());
            }
            break;
        }
        if len > MAX_NAME {
            break;
        }
        let mut remaining = number(&mut reader)?;
        if remaining > i32::MAX as usize {
            break;
        }
        reader.read_exact(&mut buf[..len])?;
        let name = [prefix.as_bytes(), &buf[..len]].concat();
        // Enforce the selection independently of the sandboxed decoder.
        if (!output.paths.is_empty() && !output.paths.iter().any(|p| p.as_bytes() == name))
            || (output.files.is_none() && remaining != 0)
        {
            break;
        }
        if !output.paths.is_empty() {
            output.missing.lock().unwrap().remove(name.as_slice());
        }
        if let Some(files) = &output.files {
            let mut entry = files.begin(name);
            while remaining > 0 {
                let n = remaining.min(buf.len());
                reader.read_exact(&mut buf[..n])?;
                entry.write(&buf[..n]);
                remaining -= n;
            }
            finish(&mut reader)?;
            entry.finish();
        } else {
            finish(&mut reader)?;
            let path = OsStr::from_bytes(&name);
            let mut stdout = io::stdout().lock();
            if path
                .to_str()
                .is_none_or(|s| s.chars().any(char::is_control))
            {
                writeln!(stdout, "{}", crate::quoted(path))?;
            } else {
                stdout.write_all(&name)?;
                stdout.write_all(b"\n")?;
            }
        }
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid decoder stream",
    ))
}

fn readonly(file: &File) -> io::Result<File> {
    if !file.metadata()?.is_file() {
        return Err(io::Error::other("expected a regular file"));
    }
    file.try_clone()
}

// Drain diagnostics alongside frames so a noisy decoder cannot block on a full pipe.
struct Pipes {
    data: std::process::ChildStdout,
    log: Option<std::process::ChildStderr>,
    message: Vec<u8>,
}

impl Read for Pipes {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        use rustix::event::{PollFd, PollFlags, poll};
        while let Some(log) = &mut self.log {
            let mut fds = [
                PollFd::new(log, PollFlags::IN),
                PollFd::new(&self.data, PollFlags::IN),
            ];
            poll(&mut fds, None)?;
            let ready = !fds[1].revents().is_empty();
            if !fds[0].revents().is_empty() {
                let mut bytes = [0; 4096];
                let n = log.read(&mut bytes)?;
                self.message
                    .extend_from_slice(&bytes[..n.min(4096 - self.message.len())]);
                if n == 0 {
                    self.log = None;
                }
            }
            if ready {
                break;
            }
        }
        self.data.read(buf)
    }
}

pub fn extract(decoder: &File, input: &Input, output: &Request<'_>, prefix: &str) -> Result<()> {
    let decoder = readonly(decoder)?;
    let fd = decoder.as_raw_fd();
    let mut cmd = Command::new("/proc/self/exe");
    cmd.env_clear()
        .env(ARCHIVE_KIND, input.kind.to_str().unwrap())
        .stdin(readonly(&input.file)?)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if output.files.is_none() {
        cmd.env(LIST, "1");
    }
    for (i, name) in output.names(prefix).enumerate() {
        cmd.env(format!("{INCLUDE}{i}"), OsStr::from_bytes(name));
    }
    // SAFETY: No allocation or locks in the child before exec. Keep decoder alive through spawn.
    unsafe {
        cmd.pre_exec(move || crate::sandbox::prepare(fd));
    }
    let mut child = cmd
        .spawn()
        .map_err(|e| Error::Message(format!("start sandbox: {e}")))?;
    let mut pipes = Pipes {
        data: child.stdout.take().unwrap(),
        log: child.stderr.take(),
        message: Vec::new(),
    };
    let result = receive(BufReader::with_capacity(CHUNK, &mut pipes), output, prefix);
    if result
        .as_ref()
        .is_err_and(|e| e.kind() != io::ErrorKind::UnexpectedEof)
    {
        let _ = child.kill();
    }
    let mut msg = pipes.message;
    if let Some(mut log) = pipes.log {
        let _ = log
            .by_ref()
            .take((4096 - msg.len()) as u64)
            .read_to_end(&mut msg);
        let _ = io::copy(&mut log, &mut io::sink());
    }
    let status = child.wait()?;
    if !status.success() {
        return Err(Error::Message(format!(
            "decoder failed ({status}): {:?}",
            String::from_utf8_lossy(&msg).trim()
        )));
    }
    result?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[track_caller]
    fn rejected(wire: &[u8]) {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("out");
        let mut report = |_: crate::output::Event<'_>| {};
        let output = Output::create(&root, &mut report).unwrap();
        assert!(
            receive(wire, &Request::new(Some(output), &[]), "").is_err(),
            "{wire:?}"
        );
        assert_eq!(std::fs::read_dir(root).unwrap().count(), 0);
    }

    #[test]
    fn end_marker_must_be_complete_and_final() {
        rejected(&[]);
        rejected(&[FINISH]);
        rejected(&[END, END].concat());
    }

    #[test]
    fn oversized_lengths_are_invalid() {
        rejected(&u32::MAX.to_ne_bytes());
        rejected(&[1u32.to_ne_bytes(), u32::MAX.to_ne_bytes()].concat());
    }

    #[test]
    fn partial_entries_are_never_published() {
        let mut frame = [1u32.to_ne_bytes(), 2u32.to_ne_bytes()].concat();
        frame.extend([b'x', 1, 2, FINISH]);
        for end in 0..frame.len() {
            rejected(&frame[..end]);
        }
        // A wrong close marker or a marker in place of payload data is invalid.
        let payload = &frame[..frame.len() - 1];
        rejected(&[payload, &[0]].concat());
        rejected(&[&payload[..payload.len() - 1], &[FINISH]].concat());
    }
}
