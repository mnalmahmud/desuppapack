use elf_loader::{
    AddressSpaceId, Domain, Loader, Relocator,
    elf::ElfProgramType,
    input::ElfFile,
    memory::{RegionAccess, VmAddr},
    observer::{RelocationObserver, SymbolBindingEvent},
    relocation::RelocationArch,
    tls::TlsResolver,
};
use std::{
    ffi::{CString, c_void},
    fs::File,
    os::{
        fd::{FromRawFd, IntoRawFd},
        unix::fs::FileExt,
    },
};
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
type Entry = *mut c_void;

struct Imports;
impl<A: RelocationArch> RelocationObserver<A> for Imports {
    fn on_symbol_binding<D: Send + Sync + 'static, R: RegionAccess, T: TlsResolver<A>>(
        &mut self,
        event: &mut SymbolBindingEvent<'_, D, A, R, T>,
    ) -> elf_loader::Result<()> {
        if event.symbol().is_undef() && event.resolved_addr().is_none() {
            let name = CString::new(event.symbol_name()).expect("ELF string");
            let ptr = crate::android::resolve(&name);
            #[cfg(target_arch = "x86_64")]
            let ptr = if A::KIND == elf_loader::arch::ArchKind::AArch64 {
                unsafe extern "C" {
                    fn arm64_import(name: *const std::ffi::c_char, host: Entry) -> Entry;
                }
                // SAFETY: The C string lives through registration and ptr is the resolved host import.
                unsafe { arm64_import(name.as_ptr(), ptr) }
            } else {
                ptr
            };
            if !ptr.is_null() {
                event.set_resolved_addr(VmAddr::new(ptr as usize));
            }
        }
        Ok(())
    }
}

pub fn load() -> Result<Entry> {
    unsafe extern "C" {
        fn getpagesize() -> i32;
    }
    // SAFETY: getpagesize takes no arguments and reads process configuration.
    if !matches!(unsafe { getpagesize() }, 4096 | 16384) {
        return Err("decoder requires 4 or 16 KiB pages".into());
    }
    // SAFETY: The worker owns the read-only decoder on fd 3 after sandbox setup.
    let file = unsafe { File::from_raw_fd(3) };
    let mut h = [0; 64];
    if file.read_exact_at(&mut h, 0).is_err() {
        return Err("decoder too small".into());
    }
    if &h[..4] != b"\x7fELF" {
        return Err("invalid ELF magic".into());
    }
    if h[4] != 2 {
        return Err("expected ELF64, 32-bit unsupported".into());
    }
    if h[5] != 1 {
        return Err("expected little-endian ELF".into());
    }
    if h[16..18] != [3, 0] {
        return Err("expected e_type ET_DYN".into());
    }
    let machine = u16::from_le_bytes([h[18], h[19]]);
    // SAFETY: into_raw_fd transfers the only owner of this open file to ElfFile.
    let input = unsafe { ElfFile::from_owned_fd("decoder", file.into_raw_fd())? };
    #[cfg(target_arch = "x86_64")]
    if machine == 183 {
        return link(input, Domain::new(AddressSpaceId::PROCESS, arm::Digitalis));
    }
    let native = if cfg!(target_arch = "x86_64") {
        62
    } else {
        183
    };
    if machine != native {
        return Err(format!("ELF machine {machine} instead of native architecture").into());
    }
    link(input, Domain::native(AddressSpaceId::PROCESS))
}

fn link<A: RelocationArch>(input: ElfFile, domain: Domain<A>) -> Result<Entry> {
    let raw = Loader::new()
        .with_arch::<A>()
        .run(domain)
        .load_dylib(input)?;
    // Ads Manager and Messenger Kids import only __emutls_get_address
    // from libc++_shared. Resolve it locally and reject unresolved imports.
    for &dep in raw.needed_libs() {
        if !matches!(
            dep,
            b"libc.so"
                | b"libdl.so"
                | b"liblog.so"
                | b"libm.so"
                | b"libandroid.so"
                | b"libc++_shared.so"
        ) {
            return Err(format!(
                "unsupported decoder dependency: {}",
                String::from_utf8_lossy(dep)
            )
            .into());
        }
    }
    if raw
        .phdrs()
        .iter()
        .any(|p| p.program_type() == ElfProgramType::TLS)
    {
        return Err("decoder ELF TLS is unsupported".into());
    }
    #[cfg(target_arch = "x86_64")]
    if A::KIND == elf_loader::arch::ArchKind::AArch64 {
        use elf_loader::elf::ElfProgramFlags as Flags;
        unsafe extern "C" {
            static mut guest_arm64: bool;
            fn guest_image(start: usize, size: usize);
            fn guest_text(start: usize, size: usize);
        }
        let base = raw.segments().base().get();
        let mut extent = 0;
        for p in raw
            .phdrs()
            .iter()
            .filter(|p| p.program_type() == ElfProgramType::LOAD)
        {
            let offset = p.p_vaddr().get();
            extent = extent.max(
                offset
                    .checked_add(p.p_memsz())
                    .ok_or("invalid ELF segment")?,
            );
            if p.flags() == Flags::READ | Flags::EXEC {
                // SAFETY: The loader retains this mapped executable segment for the worker lifetime.
                unsafe {
                    guest_text(
                        base.checked_add(offset).ok_or("invalid text")?,
                        p.p_filesz(),
                    );
                }
            }
        }
        // SAFETY: Initialization precedes guest constructors and any guest threads.
        unsafe {
            guest_arm64 = true;
            guest_image(base, extent);
        }
    }
    let lib = Relocator::new()
        .run(raw)
        .with_observer(Imports)
        .relocate()?;
    // SAFETY: Entry is an opaque pointer. The decoder stays mapped through JNI dispatch.
    let entry = *unsafe { lib.get::<Entry>("JNI_OnLoad")? }.ok_or("missing JNI_OnLoad")?;
    // One decoder per worker. Its registered functions remain live until exit.
    std::mem::forget(lib);
    Ok(entry)
}

#[cfg(target_arch = "x86_64")]
mod arm {
    use elf_loader::{
        Result,
        arch::aarch64::AArch64Arch as Arm,
        error::CodeError,
        memory::VmAddr,
        runtime::{CodeContext, CodeExecutor},
        tls::TlsIndex,
    };
    pub struct Digitalis;
    impl CodeExecutor<Arm> for Digitalis {
        fn call_lifecycle(&self, _: CodeContext<'_, Arm>, pc: VmAddr) -> Result<()> {
            unsafe extern "C" {
                fn guest_init(pc: usize);
            }
            // SAFETY: The loader supplies a lifecycle address in the registered guest image.
            unsafe { guest_init(pc.get()) };
            Ok(())
        }
        fn resolve_ifunc(&self, _: CodeContext<'_, Arm>, _: VmAddr) -> Result<VmAddr> {
            Err(CodeError::NativeUnsupported.into())
        }
        fn resolve_tls(&self, _: CodeContext<'_, Arm>, _: VmAddr, _: TlsIndex) -> Result<VmAddr> {
            Err(CodeError::NativeUnsupported.into())
        }
    }
}
