//! Linux worker isolation. Only prepare runs between fork and exec.
use seccompiler::{
    BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter,
    SeccompRule,
};
use std::{collections::BTreeMap, io, os::fd::RawFd};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

/// Called from `Command::pre_exec`. Use only raw operations and errno here.
/// The decoder may already occupy fd 3, in which case dup2 preserves CLOEXEC.
pub fn prepare(decoder: RawFd) -> io::Result<()> {
    // SAFETY: The child owns its descriptor table. No pointers or callbacks are passed.
    unsafe {
        if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0
            || libc::syscall(
                libc::SYS_close_range,
                4u32,
                u32::MAX,
                libc::CLOSE_RANGE_CLOEXEC,
            ) != 0
            || libc::dup2(decoder, 3) < 0
            // Reserve a private stream for frames. Decoder stdout goes to diagnostics.
            || libc::dup2(1, 4) < 0
            || libc::dup2(2, 1) < 0
            || libc::fcntl(3, libc::F_SETFD, 0) < 0
        {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

fn check_descriptors() -> io::Result<()> {
    // The internal worker can be invoked directly. Validate raw descriptors
    // before constructing Rust owners or borrowing them for Landlock.
    for (fd, kind, mode) in [
        (0, libc::S_IFREG, libc::O_RDONLY),
        (3, libc::S_IFREG, libc::O_RDONLY),
        (1, libc::S_IFIFO, libc::O_WRONLY),
        (2, libc::S_IFIFO, libc::O_WRONLY),
        (4, libc::S_IFIFO, libc::O_WRONLY),
    ] {
        let mut stat = std::mem::MaybeUninit::uninit();
        // SAFETY: fstat initializes the buffer on success. F_GETFL needs no argument.
        unsafe {
            if libc::fstat(fd, stat.as_mut_ptr()) != 0 {
                return Err(io::Error::last_os_error());
            }
            let flags = libc::fcntl(fd, libc::F_GETFL);
            if flags < 0
                || stat.assume_init().st_mode & libc::S_IFMT != kind
                || flags & (libc::O_ACCMODE | libc::O_PATH) != mode
            {
                return Err(io::Error::from_raw_os_error(libc::EPERM));
            }
        }
    }
    Ok(())
}

fn limits() -> io::Result<()> {
    let mut files = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    let zero = files;
    // SAFETY: Both limits are live for the entire call. prctl takes scalar arguments.
    unsafe {
        if libc::prctl(libc::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 1 {
            return Err(io::Error::from_raw_os_error(libc::EPERM));
        }
        if libc::getrlimit(libc::RLIMIT_NOFILE, &raw mut files) != 0 {
            return Err(io::Error::last_os_error());
        }
        files.rlim_cur = files.rlim_cur.min(32);
        files.rlim_max = files.rlim_cur;
        if libc::setrlimit(libc::RLIMIT_NOFILE, &raw const files) != 0
            || libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) != 0
            || libc::setrlimit(libc::RLIMIT_CORE, &raw const zero) != 0
        {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

pub fn restrict() -> Result<()> {
    check_descriptors()?;
    limits()?;
    seccompiler::apply_filter(&filter()?)?;
    Ok(())
}

fn filter() -> Result<BpfProgram> {
    use SeccompCmpArgLen::Dword;
    use SeccompCmpOp::Eq;

    let mut rules: BTreeMap<_, _> = [
        libc::SYS_read,
        libc::SYS_readv,
        libc::SYS_pread64,
        libc::SYS_lseek,
        libc::SYS_close,
        libc::SYS_write,
        libc::SYS_writev,
        libc::SYS_fstat,
        libc::SYS_mmap,
        libc::SYS_mprotect,
        libc::SYS_munmap,
        libc::SYS_mremap,
        libc::SYS_madvise,
        libc::SYS_brk,
        libc::SYS_futex,
        libc::SYS_clock_gettime,
        libc::SYS_getrandom,
        libc::SYS_getpid,
        libc::SYS_gettid,
        libc::SYS_sched_yield,
        libc::SYS_rt_sigaction,
        libc::SYS_rt_sigprocmask,
        libc::SYS_rt_sigreturn,
        libc::SYS_sigaltstack,
        libc::SYS_exit,
        libc::SYS_exit_group,
    ]
    .into_iter()
    .map(|nr| (nr, Vec::new()))
    .collect();

    // Permit exactly the flags used by musl pthread_create.
    let thread = libc::CLONE_VM
        | libc::CLONE_FS
        | libc::CLONE_FILES
        | libc::CLONE_SIGHAND
        | libc::CLONE_THREAD
        | libc::CLONE_SYSVSEM
        | libc::CLONE_SETTLS
        | libc::CLONE_PARENT_SETTID
        | libc::CLONE_CHILD_CLEARTID
        | libc::CLONE_DETACHED;
    rules.insert(
        libc::SYS_clone,
        vec![SeccompRule::new(vec![SeccompCondition::new(
            0,
            Dword,
            Eq,
            u64::from(thread.cast_unsigned()),
        )?])?],
    );

    // The decoder can duplicate its archive, but cannot open any path.
    rules.insert(
        libc::SYS_dup,
        vec![SeccompRule::new(vec![SeccompCondition::new(
            0, Dword, Eq, 0,
        )?])?],
    );
    Ok(SeccompFilter::new(
        rules,
        SeccompAction::Errno(libc::EPERM as u32),
        SeccompAction::Allow,
        std::env::consts::ARCH.try_into()?,
    )?
    .try_into()?)
}

#[test]
fn filter_allows_inherited_files_but_denies_new_opens() {
    // Keep the irreversible filter off the test runner's own thread.
    std::thread::spawn(|| {
        use std::io::Read;
        let path = "/dev/zero";
        let mut inherited = std::fs::File::open(path).unwrap();
        seccompiler::apply_filter(&filter().unwrap()).unwrap();
        let mut byte = [1];
        inherited.read_exact(&mut byte).unwrap();
        assert_eq!(byte, [0]);
        let error = std::fs::File::open(path).unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::EPERM));
    })
    .join()
    .unwrap();
}
