//! libjnivm owns the VM and its registered function pointers.
use crate::worker::{CHUNK, FINISH, MAX_NAME, Selection};
use jni_sys::{JNIEnv, jbyteArray, jclass, jint, jlong, jstring};
use std::{
    ffi::{CStr, c_char, c_void},
    io::Write,
    io::{BufRead, BufReader, Read, Seek},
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

// Each signature must match both the Java descriptor and the native ABI.
macro_rules! method {
    ($session:ident, $class:ident, $name:literal, $sig:literal,
        ($($arg:ident:$ty:ty),*) -> $ret:ty, $decode:expr) => {{
        let owner = $class.0;
        let addr = registered($session.vm.0, $class.1.as_ptr(), $name.as_ptr(), $sig.as_ptr());
        if addr.is_null() {
            return Err("missing or duplicate registration");
        }
        let (env, translated) = ($session.env, $session.translated);
        move |$($arg:$ty),*| -> $ret {
            #[cfg(not(target_arch = "x86_64"))]
            let _ = translated;
            #[cfg(target_arch = "x86_64")]
            if translated {
                // AAPCS64 passes low register bits, including signed JNI values.
                let args = [env as usize, owner as usize, $($arg as usize),*];
                return ($decode)(execute(addr as usize, args.as_ptr(), args.len()))
            }
            let function: unsafe extern "system" fn(*mut JNIEnv, jclass, $($ty),*) -> $ret =
                std::mem::transmute(addr);
            function(env, owner, $($arg),*)
        }
    }};
}

// One archive being unpacked through one decoder VM.
struct Session<'a, W> {
    vm: Vm,
    env: *mut JNIEnv,
    translated: bool,
    wire: &'a mut W,
    list: bool,
    names: &'a Selection,
}

impl<W: Write> Session<'_, W> {
    fn header(&mut self, name: &[u8], size: jint) -> Result<()> {
        self.wire
            .write_all(&u32::try_from(name.len()).unwrap().to_ne_bytes())
            .and_then(|()| self.wire.write_all(&size.to_ne_bytes()))
            .and_then(|()| self.wire.write_all(name))
            .map_err(|_| "write header")
    }

    fn emit(&mut self, name: &[u8], payload: &[u8]) -> Result<()> {
        let size = jint::try_from(payload.len()).map_err(|_| "oversized entry")?;
        self.header(name, size)?;
        self.wire
            .write_all(payload)
            .and_then(|()| self.wire.write_all(&[FINISH]))
            .map_err(|_| "write entry")
    }

    unsafe fn write_title(&mut self, title: jstring, size: jint) -> Result<bool> {
        let env = self.env;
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
            } else if !self.names.accepts(text) {
                Ok(false)
            } else {
                self.header(text, size).map(|()| true)
            };
            (jni.ReleaseStringUTFChars)(env, title, ptr);
            result
        }
    }

    #[cfg_attr(
        target_arch = "x86_64",
        expect(
            clippy::cast_sign_loss,
            clippy::cast_possible_truncation,
            reason = "pass the low bits of signed JNI arguments in guest registers"
        )
    )]
    fn archive(&mut self, kind: &CStr) -> Result<()> {
        let env = self.env;
        // SAFETY: Vm outlives the JNI environment, local frames and registered calls.
        unsafe {
            let jni = &(**env).v1_2;
            let check = |what| check_exception(env, what);
            let owner = find_class(env, c"com/facebook/superpack/SuperpackArchive")?;
            let file = find_class(env, c"com/facebook/superpack/SuperpackFile")?;
            #[cfg(target_arch = "x86_64")]
            let long = |x: usize| jlong::from_ne_bytes(x.to_ne_bytes());
            let open = method!(self, owner, c"readNative", c"(Ljava/lang/String;Ljava/lang/String;J)J",
            (path: jstring, kind: jstring, offset: jlong) -> jlong, long);
            let empty = method!(self, owner, c"isEmptyNative", c"(J)Z",
            (handle: jlong) -> u8, |x: usize| x.to_le_bytes()[0]);
            let next = method!(self, owner, c"nextNative", c"(J)J", (handle: jlong) -> jlong, long);
            let close_archive =
                method!(self, owner, c"closeNative", c"(J)V", (handle: jlong) -> (), |_| ());
            let name = method!(self, file, c"getNameNative", c"(J)Ljava/lang/String;",
            (entry_id: jlong) -> jstring, |x| x as jstring);
            let length = method!(self, file, c"getLengthNative", c"(J)I",
            (entry_id: jlong) -> jint, |x: usize| jint::from_le_bytes(x.to_le_bytes()[..4].try_into().unwrap()));
            let read = method!(self, file, c"readBytesNative", c"(JII[BI)V",
            (entry_id: jlong, pos: jint, len: jint, buf: jbyteArray, offset: jint) -> (), |_| ());
            let close_file =
                method!(self, file, c"closeNative", c"(J)V", (entry_id: jlong) -> (), |_| ());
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
                        let size = if self.list { 0 } else { length(entry_id) };
                        check("length")?;
                        if !self.write_title(title, size)? {
                            return Ok(false);
                        }
                        let mut pos = 0;
                        while pos < size {
                            let count = (size - pos).min(chunk);
                            read(entry_id, pos, count, buf, 0);
                            check("read")?;
                            (jni.GetByteArrayRegion)(env, buf, 0, count, bytes.as_mut_ptr().cast());
                            check("copy")?;
                            self.wire
                                .write_all(&bytes[..usize::try_from(count).unwrap()])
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
                    self.wire
                        .write_all(&[FINISH])
                        .and_then(|()| self.wire.flush())
                        .map_err(|_| "flush")?;
                }
            })();
            close_archive(handle);
            let closed = check("close archive");
            result.and(closed)
        }
    }

    fn asset(&mut self) -> Result<()> {
        let env = self.env;
        let entries = asset_index().ok_or("unsupported asset archive (expected v129)")?;
        if self.list {
            for entry in entries {
                self.emit(&entry.name, &[])?;
            }
            return Ok(());
        }
        if !entries.iter().any(|e| self.names.accepts(&e.name)) {
            return Ok(());
        }
        // SAFETY: The VM owns the JNI references, and closed memory streams
        // retain their buffers until worker exit. pack_result verifies lengths.
        unsafe {
            let owner = find_class(env, c"com/facebook/superpack/AssetDecompressor")?;
            let jni = &(**env).v1_2;
            let decompress = method!(self, owner, c"decompress",
            c"(Landroid/content/res/AssetManager;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;)[Ljava/lang/String;",
            (manager: jclass, path: jstring, kind: jstring, dst: jstring) -> jni_sys::jobjectArray,
            |x| x as jni_sys::jobjectArray);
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
            if result.is_null()
                || usize::try_from((jni.GetArrayLength)(env, result)).ok() != Some(entries.len())
            {
                return Err("decoded asset count mismatch");
            }
            for entry in entries {
                let name = &entry.name;
                let data = pack_result(name.as_ptr(), name.len(), entry.size);
                if data.is_null() {
                    return Err("asset name or length mismatch");
                }
                let payload = std::slice::from_raw_parts(data, entry.size);
                if xxhash_rust::xxh64::xxh64(payload, 0) != entry.checksum {
                    return Err("asset checksum mismatch");
                }
                if self.names.accepts(name) {
                    self.emit(name, payload)?;
                }
            }
            Ok(())
        }
    }

    #[cfg_attr(
        target_arch = "x86_64",
        expect(
            clippy::cast_sign_loss,
            clippy::cast_possible_truncation,
            reason = "pass signed JNI arguments in guest registers"
        )
    )]
    fn openbox(&mut self) -> Result<()> {
        let env = self.env;
        let length = rustix::fs::fstat(std::io::stdin())
            .map_err(|_| "Openbox length")?
            .st_size;
        // SAFETY: Native entry pointers are borrowed from the open archive and
        // consumed before the next call. The handle stays live until close.
        unsafe {
            let owner = find_class(env, c"com/whatsapp/superpack/WhatsAppOpenboxArchive")?;
            #[cfg(target_arch = "x86_64")]
            let long = |x: usize| jlong::from_ne_bytes(x.to_ne_bytes());
            let open = method!(self, owner,c"openNative",c"(IJJ)J",(fd:jint,offset:jlong,length:jlong)->jlong,long);
            let count = method!(self, owner,c"getFileCountNative",c"(J)I",(handle:jlong)->jint,|x:usize|jint::from_le_bytes(x.to_le_bytes()[..4].try_into().unwrap()));
            let size = method!(self, owner,c"getFileSizeNative",c"(JI)J",(handle:jlong,index:jint)->jlong,long);
            let ptr = method!(self, owner,c"getFilePtrNative",c"(JI)J",(handle:jlong,index:jint)->jlong,long);
            let close = method!(self, owner,c"closeNative",c"(J)V",(handle:jlong)->(),|_|());
            let handle = open(0, 0, length);
            check_exception(env, "open Openbox")?;
            if handle == 0 {
                return Err("invalid Openbox archive");
            }
            let result = (|| {
                let n = count(handle);
                check_exception(env, "Openbox count")?;
                if n < 0 {
                    return Err("invalid Openbox count");
                }
                for i in 0..n {
                    let name = i.to_string();
                    if !self.names.accepts(name.as_bytes()) {
                        continue;
                    }
                    let data = if self.list {
                        &[][..]
                    } else {
                        let len = size(handle, i);
                        check_exception(env, "Openbox size")?;
                        let len = jint::try_from(len)
                            .ok()
                            .and_then(|n| usize::try_from(n).ok())
                            .ok_or("invalid Openbox length")?;
                        if len == 0 {
                            &[][..]
                        } else {
                            let address = ptr(handle, i);
                            check_exception(env, "Openbox data")?;
                            if address == 0 {
                                return Err("missing Openbox data");
                            }
                            std::slice::from_raw_parts(address as *const u8, len)
                        }
                    };
                    self.emit(name.as_bytes(), data)?;
                }
                Ok(())
            })();
            close(handle);
            let closed = check_exception(env, "close Openbox");
            result.and(closed)
        }
    }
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
    names: &Selection,
) -> Result<()> {
    let (vm, env, translated) = Vm::open(decoder)?;
    let mut session = Session {
        vm,
        env,
        translated,
        wire,
        list,
        names,
    };
    if kind == c"oba" {
        return session.openbox();
    }
    // SAFETY: The VM owns its registration table until the end of unpack.
    let standard = unsafe {
        registered(
            session.vm.0,
            c"com/facebook/superpack/SuperpackArchive".as_ptr(),
            c"readNative".as_ptr(),
            c"(Ljava/lang/String;Ljava/lang/String;J)J".as_ptr(),
        )
    };
    if standard.is_null() && kind == c"spo" {
        return session.asset();
    }
    session.archive(kind)
}

struct Asset {
    name: Vec<u8>,
    size: usize,
    checksum: u64,
}

// AssetDecompressor writes a whole directory. Read the v129 index before
// invoking it so listing needs no decompression and every output is checked.
fn asset_index() -> Option<Vec<Asset>> {
    fn field(input: &mut impl BufRead) -> Option<Vec<u8>> {
        let mut bytes = Vec::new();
        input
            .by_ref()
            .take((MAX_NAME + 1) as u64)
            .read_until(0, &mut bytes)
            .ok()?;
        (bytes.pop() == Some(0)).then_some(bytes)
    }
    let file = std::fs::File::from(rustix::io::dup(std::io::stdin()).ok()?);
    let length = file.metadata().ok()?.len();
    let mut input = BufReader::new(file);
    let mut header = [0; 56];
    input.read_exact(&mut header).ok()?;
    if &header[..12] != b"\x00\x01\xc0\x50\x01\xaf\xab\x05\x81\0\0\0"
        || header[16..24] != length.to_le_bytes()
    {
        return None;
    }
    let count = u32::from_le_bytes(header[12..16].try_into().ok()?);
    if count == 0 || u64::from(count) > (length - 56) / 19 {
        return None;
    }
    let mut entries = Vec::new();
    for _ in 0..count {
        let name = field(&mut input)?;
        let _kind = field(&mut input)?;
        if name.is_empty() || name.contains(&b'/') || matches!(name.as_slice(), b"." | b"..") {
            return None;
        }
        let mut data = [0; 16];
        input.read_exact(&mut data).ok()?;
        let size = u64::from_le_bytes(data[..8].try_into().ok()?);
        let checksum = u64::from_le_bytes(data[8..].try_into().ok()?);
        entries.push(Asset {
            name,
            size: jint::try_from(size).ok()?.cast_unsigned() as usize,
            checksum,
        });
    }
    input.rewind().ok()?;
    Some(entries)
}
