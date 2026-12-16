use crate::{Error, Result, input::Input, output::Output};
use std::{
    fs::File,
    io::{self, BufReader, BufWriter, Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::process::CommandExt,
    },
    process::{Command, ExitCode, Stdio},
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

pub fn run(kind: &std::ffi::OsStr) -> ExitCode {
    let kind = match kind.to_str() {
        Some("spo") => c"spo",
        Some("spk") => c"spk",
        _ => return ExitCode::FAILURE,
    };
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
    if let Err(error) = crate::jni::unpack(entry, kind, &mut wire) {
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

fn receive(mut reader: impl Read, output: &Output<'_>, prefix: &str) -> io::Result<()> {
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
        let mut entry = output.begin(prefix, &buf[..len]);
        while remaining > 0 {
            let n = remaining.min(buf.len());
            reader.read_exact(&mut buf[..n])?;
            entry.write(&buf[..n]);
            remaining -= n;
        }
        reader.read_exact(&mut buf[..1])?;
        if buf[0] != FINISH {
            break;
        }
        entry.finish();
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

pub fn extract(decoder: &File, input: &Input, output: &Output<'_>, prefix: &str) -> Result<()> {
    let decoder = readonly(decoder)?;
    let fd = decoder.as_raw_fd();
    let mut cmd = Command::new("/proc/self/exe");
    cmd.env_clear()
        .env(ARCHIVE_KIND, input.kind.to_str().unwrap())
        .stdin(readonly(&input.file)?)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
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
        assert!(receive(wire, &output, "").is_err(), "{wire:?}");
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
