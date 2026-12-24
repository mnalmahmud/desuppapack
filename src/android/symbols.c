// Additional musl and Android symbols for the supported decoders.
#define _GNU_SOURCE
#define _LARGEFILE64_SOURCE
#include <dlfcn.h>
struct symbol {
  const char *name;
  void *address;
};

#include "hooks_shm.h"
// No import can request a process-shared lock, so no lock lives in shared memory.
hybris_shm_pointer_t hybris_shm_alloc(size_t size) { return 0; }
int hybris_is_pointer_in_shm(void *ptr) { return 0; }
void *hybris_get_shmpointer(hybris_shm_pointer_t handle) { return NULL; }
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <math.h>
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

// One virtual asset per sandbox. No decoder-supplied path reaches the host.
static void *AAssetManager_fromJava(void *env, void *manager) {
  return manager;
}
static void *AAssetManager_open(void *manager, const char *name, int mode) {
  return !strcmp(name, "/archive") ? manager : NULL;
}
static void AAsset_close(void *asset) {}
static int AAsset_openFileDescriptor(void *asset, long *start, long *length) {
  struct stat st;
  if (fstat(STDIN_FILENO, &st)) return -1;
  *start = 0;
  *length = st.st_size;
  return dup(STDIN_FILENO);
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

// open_memstream retains the addresses of data and size until fclose.
// Keep each record stable for the lifetime of this single-archive worker.
struct asset {
  struct asset *next;
  char *data;
  size_t size;
  char name[];
};
static struct asset *assets;
static pthread_mutex_t asset_lock = PTHREAD_MUTEX_INITIALIZER;

static struct asset *asset_for(const char *name, size_t len, int create) {
  pthread_mutex_lock(&asset_lock);
  struct asset *a = assets;
  while (a && (strlen(a->name) != len || memcmp(a->name, name, len)))
    a = a->next;
  if (create) {
    if (a) {
      errno = EEXIST;
      a = NULL;
    } else if ((a = calloc(1, sizeof(*a) + len + 1))) {
      memcpy(a->name, name, len);
      a->next = assets;
      assets = a;
    }
  }
  pthread_mutex_unlock(&asset_lock);
  return a;
}

const void *pack_result(const char *name, size_t len, size_t size) {
  struct asset *a = asset_for(name, len, 0);
  return a && a->size == size ? a->data : NULL;
}

static int pack_chmod(const char *path, mode_t mode) {
  if (!strncmp(path, "/out/", 5)) return 0;
  errno = EACCES;
  return -1;
}

static FILE *archive_fopen(const char *path, const char *mode) {
  if (!strncmp(path, "/out/", 5) && !strcmp(mode, "wb")) {
    struct asset *a = asset_for(path + 5, strlen(path + 5), 1);
    return a ? open_memstream(&a->data, &a->size) : NULL;
  }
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

static ssize_t checked_read(int fd, void *buf, size_t n, size_t capacity) {
  if (n > capacity) abort();
  return read(fd, buf, n);
}

static int checked_vsnprintf(char *s, size_t n, int flags, size_t capacity,
                            const char *fmt, va_list args) {
  if (n > capacity) abort();
  return vsnprintf(s, n, fmt, args);
}

static int archive_stat(const char *path, void *out) {
  struct asset *a = strncmp(path, "/out/", 5) ? NULL : asset_for(path + 5, strlen(path + 5), 0);
  if (!a || !a->data) {
    errno = ENOENT;
    return -1;
  }
#ifdef __x86_64__
  extern _Bool guest_arm64;
  if (guest_arm64) {
    // AArch64 Linux stat is 128 bytes with mode at 16 and size at 48.
    uint32_t mode = S_IFREG | 0600;
    memset(out, 0, 128);
    memcpy((char *)out + 16, &mode, sizeof(mode));
    memcpy((char *)out + 48, &a->size, sizeof(a->size));
    return 0;
  }
#endif
  *(struct stat *)out = (struct stat){.st_mode = S_IFREG | 0600, .st_size = a->size};
  return 0;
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
