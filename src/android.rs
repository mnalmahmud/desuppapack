use std::ffi::{CStr, c_char, c_void};

/// Only expose the libc functions and Android adapters used by supported decoders.
pub fn resolve(name: &CStr) -> *mut c_void {
    unsafe extern "C" {
        fn android_import(name: *const c_char) -> *mut c_void;
    }
    let direct = include!(concat!(env!("OUT_DIR"), "/imports.rs"));
    // SAFETY: android_import only reads name during this call.
    direct.unwrap_or_else(|| unsafe { android_import(name.as_ptr()) })
}

type Ptr = *mut c_void;
type Read = unsafe extern "C" fn(Ptr, *mut c_char, i32) -> i32;
type Write = unsafe extern "C" fn(Ptr, *const c_char, i32) -> i32;
type Seek = unsafe extern "C" fn(Ptr, i64, i32) -> i64;
type Close = unsafe extern "C" fn(Ptr) -> i32;

struct Cookie {
    data: Ptr,
    read: Option<Read>,
    write: Option<Write>,
    seek: Option<Seek>,
    close: Option<Close>,
}

// musl's cookie_io_functions_t uses ssize_t counts and updates off_t in place.
#[repr(C)]
struct Functions {
    read: Option<unsafe extern "C" fn(Ptr, *mut c_char, usize) -> isize>,
    write: Option<unsafe extern "C" fn(Ptr, *const c_char, usize) -> isize>,
    seek: Option<unsafe extern "C" fn(Ptr, *mut i64, i32) -> i32>,
    close: Close,
}

unsafe extern "C" {
    fn fopencookie(cookie: Ptr, mode: *const c_char, callbacks: Functions) -> *mut libc::FILE;
}

// Each adapter is installed only when its corresponding guest callback exists.
// The stream owns the Cookie until close. The guest owns the data it points to.
unsafe extern "C" fn read(ptr: Ptr, buf: *mut c_char, len: usize) -> isize {
    // SAFETY: musl passes the live Cookie registered by funopen until close.
    let c = unsafe { &*ptr.cast::<Cookie>() };
    let len = i32::try_from(len).unwrap_or(i32::MAX);
    // SAFETY: The read adapter is only installed for a live callback and writable buffer.
    unsafe { c.read.unwrap()(c.data, buf, len) as isize }
}

unsafe extern "C" fn write(ptr: Ptr, buf: *const c_char, len: usize) -> isize {
    // SAFETY: musl passes the live Cookie registered by funopen until close.
    let c = unsafe { &*ptr.cast::<Cookie>() };
    let len = i32::try_from(len).unwrap_or(i32::MAX);
    // SAFETY: The write adapter forwards at most the readable buffer length.
    unsafe { c.write.unwrap()(c.data, buf, len) as isize }
}

unsafe extern "C" fn seek(ptr: Ptr, pos: *mut i64, whence: i32) -> i32 {
    // SAFETY: musl passes the live Cookie registered by funopen until close.
    let c = unsafe { &*ptr.cast::<Cookie>() };
    // SAFETY: musl provides a live offset and this adapter requires a seek callback.
    let offset = unsafe { c.seek.unwrap()(c.data, *pos, whence) };
    if offset == -1 {
        return -1;
    }
    // SAFETY: musl supplies writable storage for the resulting offset.
    unsafe { *pos = offset };
    0
}

unsafe extern "C" fn close(ptr: Ptr) -> i32 {
    // SAFETY: musl closes each successfully opened stream once.
    let c = unsafe { Box::from_raw(ptr.cast::<Cookie>()) };
    // SAFETY: The guest owns data through the end of its close callback.
    c.close.map_or(0, |f| unsafe { f(c.data) })
}

unsafe extern "C" fn funopen(
    data: Ptr,
    read_fn: Option<Read>,
    write_fn: Option<Write>,
    seek_fn: Option<Seek>,
    close_fn: Option<Close>,
) -> *mut libc::FILE {
    let mode = match (read_fn, write_fn) {
        (Some(_), Some(_)) => c"w+",
        (_, Some(_)) => c"w",
        _ => c"r",
    };
    let callbacks = Functions {
        read: read_fn.map(|_| read as _),
        write: write_fn.map(|_| write as _),
        seek: seek_fn.map(|_| seek as _),
        close,
    };
    #[expect(
        clippy::cast_ptr_alignment,
        reason = "alloc honors the requested Cookie alignment"
    )]
    // SAFETY: Cookie has nonzero size and allocation uses its exact layout.
    let ptr = unsafe { std::alloc::alloc(std::alloc::Layout::new::<Cookie>()) }.cast::<Cookie>();
    if ptr.is_null() {
        return std::ptr::null_mut();
    }
    // SAFETY: ptr is allocated and aligned for Cookie. Ownership passes to close on success.
    unsafe {
        ptr.write(Cookie {
            data,
            read: read_fn,
            write: write_fn,
            seek: seek_fn,
            close: close_fn,
        });
        let file = fopencookie(ptr.cast(), mode.as_ptr(), callbacks);
        if file.is_null() {
            // On failure musl has not taken ownership or invoked close.
            drop(Box::from_raw(ptr));
        }
        file
    }
}

// Android compiler-rt's emulated TLS control block on LP64.
#[repr(C)]
struct TlsControl {
    size: usize,
    alignment: usize,
    index: usize,
    initial: *const u8,
}

unsafe extern "C" fn emutls(control: *const TlsControl) -> Ptr {
    use std::{cell::RefCell, collections::HashMap};
    thread_local! {
        static SLOTS: RefCell<HashMap<*const TlsControl, Box<[u8]>>> = RefCell::default();
    }
    // SAFETY: The decoder owns the descriptor and, when present, its
    // size-byte template. Both remain mapped for the worker lifetime.
    let c = unsafe { &*control };
    assert!(c.alignment.is_power_of_two());
    SLOTS.with_borrow_mut(|slots| {
        let slot = slots.entry(control).or_insert_with(|| {
            let mut data = vec![0; c.size.checked_add(c.alignment).unwrap()].into_boxed_slice();
            if !c.initial.is_null() {
                let start = data.as_ptr().align_offset(c.alignment);
                // SAFETY: The extra alignment bytes leave room for the whole template.
                unsafe {
                    data[start..]
                        .as_mut_ptr()
                        .copy_from_nonoverlapping(c.initial, c.size);
                }
            }
            data
        });
        let ptr = slot.as_mut_ptr();
        ptr.wrapping_add(ptr.align_offset(c.alignment)).cast()
    })
}
