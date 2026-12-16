mod android;
mod input;
mod jni;
mod loader;
mod output;
mod package;
mod sandbox;
mod worker;
use std::{
    env,
    ffi::OsStr,
    fmt,
    io::{self, IsTerminal, Write},
    os::unix::ffi::OsStrExt,
    path::{Path, PathBuf},
    process::ExitCode,
    time::Instant,
};

use clap::Parser;

use crate::output::{Counts, Event, Output};

pub(crate) type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, thiserror::Error)]
pub(crate) enum Error {
    #[error("{0}")]
    Message(String),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error("ZIP: {0}")]
    Zip(#[from] zip::result::ZipError),
}

impl Error {
    fn operation(stage: &str, path: &Path, detail: &io::Error) -> Self {
        Self::Message(format!("{stage} ({}): {detail}", quoted(path.as_os_str())))
    }
}

#[derive(Parser)]
#[command(version, about)]
struct Args {
    /// Override discovery with a decoder library, APK or bundle.
    #[arg(short, long, value_name = "SOURCE")]
    decoder: Option<PathBuf>,
    /// Superpack archive, APK, APK bundle, or a set of split APKs.
    #[arg(required = true, value_name = "INPUT")]
    inputs: Vec<PathBuf>,
    /// Print entry paths without writing files.
    #[arg(short, long, conflicts_with_all = ["output", "include"])]
    list: bool,
    /// Extract a path, directory or glob. Repeat for multiple selections.
    #[arg(short, long, value_name = "PATH")]
    include: Vec<std::ffi::OsString>,
    /// Destination (defaults to the first input without its suffix).
    #[arg(short, long, value_name = "DIRECTORY")]
    output: Option<PathBuf>,
}

fn main() -> ExitCode {
    if env::args_os().len() == 1
        && let Some(kind) = env::var_os(worker::ARCHIVE_KIND)
    {
        return worker::run(&kind);
    }
    let args = Args::parse();
    if args.inputs.len() > 1
        && args
            .inputs
            .iter()
            .any(|p| p.extension().is_none_or(|e| e != "apk"))
    {
        eprintln!("multiple inputs must be individual .apk files");
        return ExitCode::from(2);
    }
    let Some(destination) = args
        .output
        .clone()
        .or_else(|| input::destination(&args.inputs[0]))
    else {
        eprintln!("expected a named Superpack archive or APK package");
        return ExitCode::from(2);
    };
    let stderr = io::stderr();
    let interactive = stderr.is_terminal()
        && env::var_os("TERM").is_some_and(|term| !term.is_empty() && term != "dumb");
    let mut console = Console {
        stderr,
        interactive,
        progress_visible: false,
    };
    match extract(&args, &destination, &mut console) {
        Ok(code) => code,
        Err(error) => {
            console.line(format_args!("desuppapack: {error}"));
            ExitCode::FAILURE
        }
    }
}

fn extract(
    args: &Args,
    destination: &Path,
    console: &mut Console<impl Write + Send>,
) -> Result<ExitCode> {
    let start = Instant::now();
    if args.list {
        console.interactive = false;
    } else if console.interactive {
        console.event(Event::Saved(0));
    } else {
        console.line(format_args!(
            "Extracting {}",
            quoted(args.inputs[0].as_os_str())
        ));
    }
    let mut report = |event: Event<'_>| console.event(event);
    let create = |report| -> Result<_> {
        let output = (!args.list)
            .then(|| Output::create(destination, report))
            .transpose()?;
        Ok(worker::Request::new(output, &args.include))
    };
    let output;
    let result = if package::supported(&args.inputs[0]) {
        let package = package::Package::open(args)?;
        output = create(&mut report)?;
        package.unpack(&output)
    } else {
        let path = args.decoder.clone().unwrap_or_else(|| {
            let jni = args.inputs[0].with_file_name("libsuperpack-jni.so");
            let asset = args.inputs[0].with_file_name("libsuperpack.so");
            if !jni.exists() && asset.is_file() {
                asset
            } else {
                jni
            }
        });
        let archive = input::archive(&args.inputs[0])?;
        let decoder = worker::open(&path)?;
        output = create(&mut report)?;
        worker::extract(&decoder, &archive, &output, "")
    };
    let result = result.and_then(|()| output.check_matches());
    let Some(output) = output.files else {
        result?;
        io::stdout().flush()?;
        return Ok(ExitCode::SUCCESS);
    };
    let counts = output.counts();
    if counts.saved == 0 && (result.is_err() || counts.failed > 0) {
        output.remove_empty(destination);
    }
    drop(output);
    if let Err(error) = &result {
        console.line(format_args!("desuppapack: {error}"));
    }
    console.summary(
        counts,
        destination,
        result.is_err(),
        start.elapsed().as_secs_f32(),
    );
    Ok(if result.is_err() || counts.failed > 0 {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    })
}

struct Console<W> {
    stderr: W,
    interactive: bool,
    progress_visible: bool,
}

impl<W: Write> Console<W> {
    fn event(&mut self, event: Event<'_>) {
        match event {
            Event::Saved(count) if self.interactive => {
                let frame = ['⠋', '⠙', '⠹', '⠸', '⠼', '⠴', '⠦', '⠧', '⠇', '⠏'][count % 10];
                let _ = write!(
                    self.stderr,
                    "\r{frame} Extracting  {count} {} saved",
                    files(count)
                );
                let _ = self.stderr.flush();
                self.progress_visible = true;
            }
            Event::Saved(_) => {}
            Event::Failed { name, error } => self.line(format_args!(
                "desuppapack: could not save {}: {error}",
                quoted(OsStr::from_bytes(name))
            )),
        }
    }

    fn line(&mut self, message: fmt::Arguments<'_>) {
        if self.progress_visible {
            let _ = self.stderr.write_all(b"\r\x1b[2K");
            self.progress_visible = false;
        }
        // Console failures must never interrupt extraction or change its result.
        let _ = writeln!(self.stderr, "{message}");
    }

    fn summary(&mut self, counts: Counts, destination: &Path, stopped: bool, elapsed: f32) {
        let icon = if !self.interactive {
            ""
        } else if stopped {
            "✗ "
        } else if counts.failed > 0 {
            "⚠ "
        } else {
            "✓ "
        };
        let status = if stopped { "Extraction stopped. " } else { "" };
        let failures = if counts.failed == 0 {
            String::new()
        } else {
            format!(", {} failed", counts.failed)
        };
        self.line(format_args!(
            "{icon}{status}Saved {} {} to {} in {elapsed:.2}s{failures}",
            counts.saved,
            files(counts.saved),
            quoted(destination.as_os_str())
        ));
    }
}

// Escape control characters in filenames before printing to a terminal.
fn quoted(path: &OsStr) -> String {
    format!("\"{}\"", path.to_string_lossy().escape_debug())
}

const fn files(count: usize) -> &'static str {
    if count == 1 { "file" } else { "files" }
}
