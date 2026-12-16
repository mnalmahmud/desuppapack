//! libjnivm owns the VM and its registered function pointers.
use crate::worker::{CHUNK, FINISH, MAX_NAME};
use jni_sys::{JNIEnv, jbyteArray, jclass, jint, jlong, jstring};
use std::{
    collections::HashSet,
    ffi::{CStr, c_char, c_void},
    io::Write,
    ptr::null_mut,
};

type VmPtr = *mut c_void;
unsafe extern "C" {
    fn pack_result(name: *const u8, len: usize, size: usize) -> *const u8;
    fn open_vm(decoder: VmPtr, env: *mut *mut JNIEnv, translated: *mut bool) -> VmPtr;
    fn close_vm(vm: VmPtr);
    fn registered(
        vm: VmPtr,
        owner: *const c_char,
        name: *const c_char,
        sig: *const c_char,
    ) -> *mut c_void;
    #[cfg(target_arch = "x86_64")]
    fn execute(pc: usize, args: *const usize, n: usize) -> usize;
}
struct Vm(VmPtr);
impl Drop for Vm {
    fn drop(&mut self) {
        // SAFETY: Vm exclusively owns the non-null handle returned by open_vm.
        unsafe { close_vm(self.0) }
    }
}

type Result<T> = std::result::Result<T, &'static str>;
impl Vm {
    fn open(decoder: VmPtr) -> Result<(Self, *mut JNIEnv, bool)> {
        let mut env = null_mut();
        let mut translated = false;
        // SAFETY: The worker owns one VM. JNI handles and method pointers stay within its lifetime.
        unsafe {
            let raw = open_vm(decoder, &raw mut env, &raw mut translated);
            if raw.is_null() {
                return Err("JNI initialization");
            }
            let vm = Self(raw);
            if env.is_null() {
                return Err("missing JNI environment");
            }
            Ok((vm, env, translated))
        }
    }
}

unsafe fn write_header(
    env: *mut JNIEnv,
    title: jstring,
    size: jint,
    wire: &mut impl Write,
    names: &HashSet<Vec<u8>>,
) -> Result<bool> {
    if title.is_null() || size < 0 {
        return Err("invalid metadata");
    }
    // SAFETY: The caller holds a live local frame for title. Release the
    // borrowed bytes before returning, including on a pipe write error.
    unsafe {
        let jni = &(**env).v1_2;
        let len = (jni.GetStringUTFLength)(env, title);
        if !(1..=jint::try_from(MAX_NAME).unwrap()).contains(&len) {
            return Err("invalid name");
        }
        let ptr = (jni.GetStringUTFChars)(env, title, null_mut());
        if ptr.is_null() {
            return Err("entry name");
        }
        let text = CStr::from_ptr(ptr).to_bytes();
        let result = if usize::try_from(len).ok() != Some(text.len()) {
            Err("invalid name length")
        } else if !names.is_empty() && !names.contains(text) {
            Ok(false)
        } else {
            wire.write_all(&len.to_ne_bytes())
                .and_then(|()| wire.write_all(&size.to_ne_bytes()))
                .and_then(|()| wire.write_all(text))
                .map(|()| true)
                .map_err(|_| "write header")
        };
        (jni.ReleaseStringUTFChars)(env, title, ptr);
        result
    }
}

// Each signature must match both the Java descriptor and the native ABI.
macro_rules! method {
    ($vm:ident, $env:ident, $translated:ident, $class:ident, $name:literal, $sig:literal,
        ($($arg:ident:$ty:ty),*) -> $ret:ty, $decode:expr) => {{
        let owner = $class.0;
        let addr = registered($vm.0, $class.1.as_ptr(), $name.as_ptr(), $sig.as_ptr());
        if addr.is_null() {
            return Err("missing or duplicate registration");
        }
        move |$($arg:$ty),*| -> $ret {
            #[cfg(target_arch = "x86_64")]
            if $translated {
                // AAPCS64 passes low register bits, including signed JNI values.
                let args = [$env as usize, owner as usize, $($arg as usize),*];
                return ($decode)(execute(addr as usize, args.as_ptr(), args.len()))
            }
            let function: unsafe extern "system" fn(*mut JNIEnv, jclass, $($ty),*) -> $ret =
                std::mem::transmute(addr);
            function($env, owner, $($arg),*)
        }
    }};
}

unsafe fn check_exception(env: *mut JNIEnv, what: &'static str) -> Result<()> {
    // SAFETY: The caller keeps the JNI environment alive for this thread.
    unsafe {
        let jni = &(**env).v1_2;
        if (jni.ExceptionCheck)(env) {
            (jni.ExceptionClear)(env);
            return Err(what);
        }
        Ok(())
    }
}

unsafe fn find_class(env: *mut JNIEnv, name: &'static CStr) -> Result<(jclass, &'static CStr)> {
    // SAFETY: The caller owns the JNI environment and its local frame.
    unsafe {
        let owner = ((**env).v1_2.FindClass)(env, name.as_ptr());
        check_exception(env, "FindClass")?;
        if owner.is_null() {
            return Err("missing class");
        }
        Ok((owner, name))
    }
}

pub fn unpack(
    decoder: VmPtr,
    kind: &CStr,
    wire: &mut impl Write,
    list: bool,
    names: &HashSet<Vec<u8>>,
) -> Result<()> {
    let (vm, env, translated) = Vm::open(decoder)?;
    // SAFETY: The VM owns its registration table until the end of unpack.
    let standard = unsafe {
        registered(
            vm.0,
            c"com/facebook/superpack/SuperpackArchive".as_ptr(),
            c"readNative".as_ptr(),
            c"(Ljava/lang/String;Ljava/lang/String;J)J".as_ptr(),
        )
    };
    if standard.is_null() && kind == c"spo" {
        return unpack_asset(&vm, env, translated, wire, list, names);
    }
    unpack_archive(&vm, env, translated, kind, wire, list, names)
}

#[cfg_attr(
    target_arch = "x86_64",
    expect(
        clippy::cast_sign_loss,
        clippy::cast_possible_truncation,
        reason = "pass the low bits of signed JNI arguments in guest registers"
    )
)]
fn unpack_archive(
    vm: &Vm,
    env: *mut JNIEnv,
    translated: bool,
    kind: &CStr,
    wire: &mut impl Write,
    list: bool,
    names: &HashSet<Vec<u8>>,
) -> Result<()> {
    #[cfg(not(target_arch = "x86_64"))]
    let _ = translated;
    // SAFETY: Vm outlives the JNI environment, local frames and registered calls.
    unsafe {
        let jni = &(**env).v1_2;
        let check = |what| check_exception(env, what);
        let archive = find_class(env, c"com/facebook/superpack/SuperpackArchive")?;
        let file = find_class(env, c"com/facebook/superpack/SuperpackFile")?;
        #[cfg(target_arch = "x86_64")]
        let long = |x: usize| jlong::from_ne_bytes(x.to_ne_bytes());
        let open = method!(vm, env, translated, archive, c"readNative", c"(Ljava/lang/String;Ljava/lang/String;J)J",
            (path: jstring, kind: jstring, offset: jlong) -> jlong, long);
        let empty = method!(vm, env, translated, archive, c"isEmptyNative", c"(J)Z",
            (handle: jlong) -> u8, |x: usize| x.to_le_bytes()[0]);
        let next = method!(vm, env, translated, archive, c"nextNative", c"(J)J", (handle: jlong) -> jlong, long);
        let close_archive = method!(vm, env, translated, archive, c"closeNative", c"(J)V", (handle: jlong) -> (), |_| ());
        let name = method!(vm, env, translated, file, c"getNameNative", c"(J)Ljava/lang/String;",
            (entry_id: jlong) -> jstring, |x| x as jstring);
        let length = method!(vm, env, translated, file, c"getLengthNative", c"(J)I",
            (entry_id: jlong) -> jint, |x: usize| jint::from_le_bytes(x.to_le_bytes()[..4].try_into().unwrap()));
        let read = method!(vm, env, translated, file, c"readBytesNative", c"(JII[BI)V",
            (entry_id: jlong, pos: jint, len: jint, buf: jbyteArray, offset: jint) -> (), |_| ());
        let close_file = method!(vm, env, translated, file, c"closeNative", c"(J)V", (entry_id: jlong) -> (), |_| ());
        let chunk = jint::try_from(CHUNK).unwrap();
        let mut bytes = vec![0u8; CHUNK];
        let buf = (jni.NewByteArray)(env, chunk);
        let path = (jni.NewStringUTF)(env, c"/archive".as_ptr());
        let typ = (jni.NewStringUTF)(env, kind.as_ptr());
        check("prepare input")?;
        if path.is_null() || typ.is_null() || buf.is_null() {
            return Err("allocation");
        }
        let handle = open(path, typ, 0);
        check("open archive")?;
        if handle == 0 {
            return Err("no archive");
        }
        let result = (|| -> Result<()> {
            loop {
                let done = empty(handle);
                check("is empty")?;
                if done != 0 {
                    return Ok(());
                }
                if (jni.PushLocalFrame)(env, 16) != 0 {
                    return Err("local frame");
                }
                let entry_id = next(handle);
                let status = check("next");
                if status.is_err() || entry_id == 0 {
                    (jni.PopLocalFrame)(env, null_mut());
                    return status.and(Err("no file"));
                }
                let entry = (|| -> Result<bool> {
                    let title = name(entry_id);
                    check("name")?;
                    let size = if list { 0 } else { length(entry_id) };
                    check("length")?;
                    if !write_header(env, title, size, wire, names)? {
                        return Ok(false);
                    }
                    let mut pos = 0;
                    while pos < size {
                        let count = (size - pos).min(chunk);
                        read(entry_id, pos, count, buf, 0);
                        check("read")?;
                        (jni.GetByteArrayRegion)(env, buf, 0, count, bytes.as_mut_ptr().cast());
                        check("copy")?;
                        wire.write_all(&bytes[..usize::try_from(count).unwrap()])
                            .map_err(|_| "write payload")?;
                        pos += count;
                    }
                    Ok(true)
                })();
                close_file(entry_id);
                let closed = check("close entry");
                (jni.PopLocalFrame)(env, null_mut());
                let emitted = entry?;
                closed?;
                if !emitted {
                    continue;
                }
                wire.write_all(&[FINISH])
                    .and_then(|()| wire.flush())
                    .map_err(|_| "flush")?;
            }
        })();
        close_archive(handle);
        let closed = check("close archive");
        result.and(closed)
    }
}

// WhatsApp's AssetDecompressor writes to a directory and has no iterator.
// Its v129 language packs have a single entry with the name at byte 56.
fn language_pack(header: &[u8], length: u64) -> Option<(&[u8], jint)> {
    if header.get(..8)? != b"\x00\x01\xc0\x50\x01\xaf\xab\x05"
        || header.get(8..12)? != 129u32.to_le_bytes()
        || header.get(12..16)? != 1u32.to_le_bytes()
        || header.get(16..24)? != length.to_le_bytes()
    {
        return None;
    }
    let fields = header.get(56..)?;
    let (name, rest) = fields.split_at(fields.iter().position(|&b| b == 0)?);
    let metadata = &rest[1..];
    if !name.ends_with(b".pack") || name.contains(&b'/') || name.len() > MAX_NAME {
        return None;
    }
    let bytes = metadata.strip_prefix(b"pack\0")?.get(..8)?;
    let size = u64::from_le_bytes(bytes.try_into().ok()?);
    Some((name, jint::try_from(size).ok()?))
}

fn unpack_asset(
    vm: &Vm,
    env: *mut JNIEnv,
    translated: bool,
    wire: &mut impl Write,
    list: bool,
    names: &HashSet<Vec<u8>>,
) -> Result<()> {
    #[cfg(not(target_arch = "x86_64"))]
    let _ = translated;
    let input = std::io::stdin();
    let length = rustix::fs::fstat(&input)
        .map_err(|_| "archive length")?
        .st_size;
    let mut header = vec![0; MAX_NAME + 70];
    let n = rustix::io::pread(&input, header.as_mut_slice(), 0).map_err(|_| "read asset header")?;
    let (name, size) = language_pack(&header[..n], length.cast_unsigned())
        .ok_or("unsupported asset archive (expected single-file v129 .pack)")?;
    if !names.is_empty() && !names.contains(name) {
        return Ok(());
    }
    // SAFETY: The VM owns the class and JNI references. The asset adapter
    // exposes only stdin and one memory stream retained until worker exit.
    unsafe {
        let owner = find_class(env, c"com/facebook/superpack/AssetDecompressor")?;
        let jni = &(**env).v1_2;
        let decompress = method!(vm, env, translated, owner, c"decompress",
            c"(Landroid/content/res/AssetManager;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;)[Ljava/lang/String;",
            (manager: jclass, path: jstring, kind: jstring, dst: jstring) -> jni_sys::jobjectArray,
            |x| x as jni_sys::jobjectArray);
        let payload = if list {
            &[][..]
        } else {
            let string = |s: &CStr| (jni.NewStringUTF)(env, s.as_ptr());
            let path = string(c"/archive");
            let kind = string(c"spo");
            let dst = string(c"/out");
            check_exception(env, "prepare asset")?;
            if path.is_null() || kind.is_null() || dst.is_null() {
                return Err("allocation");
            }
            let result = decompress(owner.0, path, kind, dst);
            check_exception(env, "decompress asset")?;
            if result.is_null() || (jni.GetArrayLength)(env, result) != 1 {
                return Err("expected one decoded asset");
            }
            let len = size.cast_unsigned() as usize;
            let data = pack_result(name.as_ptr(), name.len(), len);
            if data.is_null() {
                return Err("asset name or length mismatch");
            }
            std::slice::from_raw_parts(data, len)
        };
        wire.write_all(&u32::try_from(name.len()).unwrap().to_ne_bytes())
            .and_then(|()| wire.write_all(&(if list { 0 } else { size }).to_ne_bytes()))
            .and_then(|()| wire.write_all(name))
            .and_then(|()| wire.write_all(payload))
            .and_then(|()| wire.write_all(&[FINISH]))
            .map_err(|_| "write asset")
    }
}
