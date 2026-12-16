// Additional musl and Android symbols for the supported decoders.
#define _GNU_SOURCE
#define _LARGEFILE64_SOURCE
#include <dlfcn.h>
struct symbol {
  const char *name;
  void *address;
};

#include "hooks_shm.h"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/futex.h>
#include <pthread.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <unistd.h>
// Bionic LP64 and musl share the Linux dirent64 layout.
_Static_assert(sizeof(struct dirent) == 280 &&
                   offsetof(struct dirent, d_off) == 8 &&
                   offsetof(struct dirent, d_reclen) == 16 &&
                   offsetof(struct dirent, d_type) == 18 &&
                   offsetof(struct dirent, d_name) == 19,
               "unexpected dirent ABI");
#define TRACE_HOOK(...)
#define TRACE(...)
#define LOGD(...)
#define FP_ATTRIB
#include "struct_file.h"
#include "hooks.c"
#include "sysconf.c"
static long guest_sysconf(int key) {
  if ((unsigned)key >= sizeof(sysconf_map) / sizeof(*sysconf_map)) {
    errno = EINVAL;
    return -1;
  }
  return _hybris_map_sysconf(key);
}
extern size_t guest_fread_chk(void *, size_t, size_t, FILE *, size_t);
extern char *guest_fgets_chk(char *, int, FILE *, size_t);
extern int __cxa_atexit(void (*)(void *), void *, void *);
extern void __cxa_finalize(void *);
extern void __stack_chk_fail(void);
extern char *__strchr_chk(const char *, int, size_t);
extern size_t __strlen_chk(const char *, size_t);
extern char *__strncpy_chk2(char *, const char *, size_t, size_t, size_t);

// Asset-backed payloads cannot be opened by the archive-only worker.
static _Noreturn void unsupported_asset_api(const char *name) {
  fprintf(stderr, "decoder requires unsupported Android asset API: %s\n", name);
  fflush(stderr);
  _Exit(70);
}

static void *AAssetManager_fromJava(void *env, void *manager) {
  unsupported_asset_api(__func__);
}
static void *AAssetManager_open(void *manager, const char *name, int mode) {
  unsupported_asset_api(__func__);
}
static void AAsset_close(void *asset) {
  unsupported_asset_api(__func__);
}
static int AAsset_openFileDescriptor(void *asset, long *start, long *length) {
  unsupported_asset_api(__func__);
}

static int __system_property_get(const char *name, char *value) {
  // The ARM64 decoder checks ro.arch for an Exynos workaround. Report it absent.
  if (!name || strcmp(name, "ro.arch")) {
    fprintf(stderr, "decoder requires unsupported Android property: %s\n",
            name ? name : "<null>");
    fflush(stderr);
    _Exit(70);
  }
  if (value) value[0] = '\0';
  return 0;
}

static int __android_log_print(int priority, const char *tag, const char *fmt,
                               ...) {
  va_list args;
  va_start(args, fmt);
  int n = vfprintf(stderr, fmt, args);
  va_end(args);
  return n;
}

extern void *__memcpy_chk(void *, const void *, size_t, size_t);
extern char *__strncpy_chk(char *, const char *, size_t, size_t);
static int open_without_mode(const char *path, int flags) {
  if (strcmp(path, "/archive") || (flags & ~(O_CLOEXEC | O_LARGEFILE))) {
    errno = EACCES;
    return -1;
  }
  return dup(STDIN_FILENO);
}

static FILE *archive_fopen(const char *path, const char *mode) {
  if (strcmp(mode, "r") && strcmp(mode, "rb")) {
    errno = EACCES;
    return NULL;
  }
  int fd = open_without_mode(path, O_RDONLY);
  if (fd < 0) return NULL;
  FILE *stream = fdopen(fd, mode);
  if (!stream) close(fd);
  return stream;
}

// The CLI loads one decoder and retains it until process exit.
static int register_fork(void (*prepare)(void), void (*parent)(void),
                         void (*child)(void), void *owner) {
  (void)owner;
  return pthread_atfork(prepare, parent, child);
}

static void *guest_dlopen_ext(const char *name, int flags, const void *ext) {
  return ext ? NULL : dlopen(name, flags);
}

void *android_import(const char *name) {
  static const struct symbol entries[] = {
#define LIBC(...)
#define RUST(...)
#define HOOK(name, ...) {#name, _hybris_hook_##name},
#define ADAPTER(name, addr, ...) {#name, (void *)(addr)},
#include "imports.def"
#undef ADAPTER
#undef HOOK
#undef RUST
#undef LIBC
  };
  for (size_t i = 0; i < sizeof(entries) / sizeof(*entries); ++i)
    if (!strcmp(name, entries[i].name))
      return entries[i].address;
  return NULL;
}

// Convert Bionic standard streams before passing them to musl.
char *guest_fgets(char *s, int size, FILE *stream) {
  return _hybris_hook_fgets(s, size, stream);
}
size_t guest_fread(void *buf, size_t size, size_t count, FILE *stream) {
  return _hybris_hook_fread(buf, size, count, stream);
}
