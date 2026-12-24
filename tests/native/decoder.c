#include <jni.h>
#include <stddef.h>

#if defined(WITH_TLS) || defined(EMULATED_TLS)
__thread int decoder_tls = 1;
#endif
static jlong current;

static jlong read_archive(JNIEnv *env, jclass type, jstring path, jstring kind,
                          jlong offset) {
#ifdef EMULATED_TLS
  if (decoder_tls++ != 1 || decoder_tls != 2)
    return 0;
#endif
  current = 0;
  const char *text = (*env)->GetStringUTFChars(env, kind, NULL);
  if (!text)
    return 0;
  int valid = text[2] == 'k' || text[2] == 'o';
  (*env)->ReleaseStringUTFChars(env, kind, text);
  return valid;
}

static jboolean is_empty(JNIEnv *env, jclass type, jlong archive) {
  return current == 3;
}

static jlong next_file(JNIEnv *env, jclass type, jlong archive) {
  return ++current;
}
static void fail_close(JNIEnv *env, jclass type) {
  (*env)->ThrowNew(env, type, "synthetic close failure");
}

static void close_archive(JNIEnv *env, jclass type, jlong archive) {
#ifdef BAD_ARCHIVE_CLOSE
  fail_close(env, type);
#endif
#ifdef HANG_ARCHIVE_CLOSE
  for (volatile int spin = 1; spin;) {
  }
#endif
}

static jstring file_name(JNIEnv *env, jclass type, jlong file) {
#if defined(WRITE_CONFLICT)
  const char *names[] = {"first", "first/blocked", "last"};
#else
  const char *names[] = {"first", "nested/second", "empty"};
#endif
  return (*env)->NewStringUTF(env, names[file - 1]);
}

static jint file_length(JNIEnv *env, jclass type, jlong file) {
#ifndef WRITE_CONFLICT
  if (file == 3)
    return 0;
#endif
  return 1;
}

static void read_bytes(JNIEnv *env, jclass type, jlong file, jint offset,
                       jint length, jbyteArray output, jint start) {
#ifdef TRAP_FIRST_READ
  if (file == 1)
    __builtin_trap();
#endif
  jbyte byte = (jbyte)file;
  (*env)->SetByteArrayRegion(env, output, start, 1, &byte);
}

static void close_file(JNIEnv *env, jclass type, jlong file) {
#ifdef CRASH
  if (file == 2)
    __builtin_trap();
#endif
#ifdef BAD_FILE_CLOSE
  if (file == 2)
    fail_close(env, type);
#endif
}

#ifdef CHECK_STDIO
static int read_cookie(void *data, char *buf, int n) {
  if (!n)
    return 0;
  buf[0] = *(char *)data;
  return 1;
}
static int write_cookie(void *data, const char *buf, int n) {
  if (n)
    *(char *)data = buf[0];
  return n;
}
static long seek_cookie(void *data, long offset, int whence) {
  if (whence || offset < 0)
    return -1;
  *(char *)data = (char)offset;
  return offset;
}
static int close_cookie(void *data) {
  ++*(char *)data;
  return 0;
}
static int check_cookie(void) {
  extern void *funopen(const void *, int (*)(void *, char *, int),
                       int (*)(void *, const char *, int),
                       long (*)(void *, long, int), int (*)(void *));
  extern size_t fread(void *, size_t, size_t, void *);
  extern size_t fwrite(const void *, size_t, size_t, void *);
  extern int fseek(void *, long, int);
  extern int fclose(void *);
  extern int fflush(void *);
  char data = 0, byte = 0;
  void *stream = funopen(&data, read_cookie, NULL, seek_cookie, close_cookie);
  if (!stream || fseek(stream, 42, 0) || fread(&byte, 1, 1, stream) != 1 ||
      byte != 42 || fclose(stream) || data != 43)
    return 0;
  stream = funopen(&data, NULL, write_cookie, NULL, NULL);
  return stream && fwrite("x", 1, 1, stream) == 1 && !fflush(stream) &&
         data == 'x' && !fclose(stream);
}

static int isolated;
__attribute__((constructor)) static void check_isolation(void) {
  extern void *fopen(const char *, const char *);
  extern int fclose(void *);
  extern int __open_2(const char *, int);
  extern int close(int);
  void *stream = fopen("/archive", "rb");
  int fd = __open_2("/archive", 0);
  isolated = stream && !fclose(stream) && fd >= 0 && !close(fd) &&
             __open_2("private.txt", 0) < 0 && __open_2("/archive", 1) < 0 &&
             !fopen("private.txt", "r") && !fopen("created.txt", "w") &&
             !fopen("/archive", "r+");
}
#endif

#ifdef STATIC_LOCKS
// Race two threads to the first use of zero-initialized Bionic locks.
enum { ROUNDS = 20000 };
extern int pthread_create(unsigned long *, const void *, void *(*)(void *),
                          void *);
extern int pthread_mutex_lock(void *);
extern int pthread_mutex_unlock(void *);
extern int pthread_rwlock_wrlock(void *);
extern int pthread_rwlock_unlock(void *);
// Bionic aligns both types to four bytes. Offset them from eight.
static struct {
  _Alignas(8) int offset;
  int mutex[10];
  int rwlock[14];
} locks[ROUNDS];
static int arrived[ROUNDS], inside[2], overlaps, finished, progress;

static void check_exclusive(int *count) {
  if (__atomic_add_fetch(count, 1, __ATOMIC_SEQ_CST) != 1)
    __atomic_add_fetch(&overlaps, 1, __ATOMIC_SEQ_CST);
  for (volatile int i = 0; i < 50; i++) {
  }
  __atomic_sub_fetch(count, 1, __ATOMIC_SEQ_CST);
}
static void *contend(void *arg) {
  for (int i = 0; i < ROUNDS; i++) {
    __atomic_add_fetch(&arrived[i], 1, __ATOMIC_SEQ_CST);
    while (__atomic_load_n(&arrived[i], __ATOMIC_SEQ_CST) != 2) {
    }
    pthread_mutex_lock(locks[i].mutex);
    check_exclusive(&inside[0]);
    pthread_mutex_unlock(locks[i].mutex);
    pthread_rwlock_wrlock(locks[i].rwlock);
    check_exclusive(&inside[1]);
    pthread_rwlock_unlock(locks[i].rwlock);
    __atomic_add_fetch(&progress, 1, __ATOMIC_SEQ_CST);
  }
  __atomic_add_fetch(&finished, 1, __ATOMIC_SEQ_CST);
  return NULL;
}
static int check_locks(void) {
  unsigned long thread;
  for (int i = 0; i < 2; i++)
    if (pthread_create(&thread, NULL, contend, NULL))
      return 0;
  // A lost lock can block both threads forever. Give up without progress.
  int seen = 0;
  for (long idle = 0; __atomic_load_n(&finished, __ATOMIC_SEQ_CST) != 2;) {
    int now = __atomic_load_n(&progress, __ATOMIC_SEQ_CST);
    idle = now == seen ? idle + 1 : 0;
    seen = now;
    if (idle > 2000000000)
      return 0;
  }
  return !overlaps;
}
#endif

#ifdef ARM_CALLBACKS
extern void *memcpy(void *, const void *, size_t);
extern void *memset(void *, int, size_t);
extern int pthread_create(unsigned long *, const void *, void *(*)(void *),
                          void *);
extern void qsort(void *, size_t, size_t, int (*)(const void *, const void *));
extern int pthread_once(int *, void (*)(void));
extern int pthread_key_create(unsigned *, void (*)(void *));
extern int pthread_key_delete(unsigned);
extern int pthread_setspecific(unsigned, const void *);
extern void *pthread_getspecific(unsigned);
static int once, initialized;
static void initialize(void) { ++initialized; }
static int done, values[] = {2, 1};
static int compare(const void *a, const void *b) {
  return *(const int *)a - *(const int *)b;
}
static unsigned key;
// The thread only counts as done once its key destructor has run.
static void finish_thread(void *value) {
  __atomic_store_n((int *)value, 1, __ATOMIC_RELEASE);
}
static unsigned identity(unsigned x) { return x; }
static unsigned plus_one(unsigned x) { return x + 1; }
static unsigned (*volatile steps[])(unsigned) = {identity, plus_one};
static void *sort_thread(void *arg) {
  // Alternate two guest branch targets and cross the host boundary via qsort.
  volatile unsigned sum = 0;
  unsigned char src[32], dst[34];
  for (unsigned i = 0; i < 256; ++i) {
    // Include zero-length and unaligned operations, plus the ABI return value.
    size_t n = i % sizeof(src);
    if (memset(src, 0x1ab, sizeof(src)) != src ||
        memset(dst, -1, sizeof(dst)) != dst ||
        memcpy(dst + 1, src + 1, n) != dst + 1 || dst[0] != 0xff ||
        dst[n + 1] != 0xff || (n && (dst[1] != 0xab || dst[n] != 0xab)))
      break;
    pthread_once(&once, initialize);
    qsort(arg, 2, sizeof(int), compare);
    sum += steps[i & 1](i);
  }
  if (sum != 32768)
    values[0] = -1;
  if (pthread_getspecific(key) || pthread_setspecific(key, &done) ||
      pthread_getspecific(key) != &done)
    values[0] = -1;
  return NULL;
}
__attribute__((constructor)) static void init_guest(void) {
  unsigned long thread;
  if (pthread_key_create(&key, finish_thread) ||
      pthread_create(&thread, NULL, sort_thread, values))
    return;
  while (!__atomic_load_n(&done, __ATOMIC_ACQUIRE)) {
  }
  if (pthread_getspecific(key) || pthread_key_delete(key))
    values[0] = -1;
}
#endif

#ifdef CHECK_STDIO
static int check_stdio(void) {
  extern long write(int, const void *, size_t);
  static const char log_line[4096] = "decoder log\n";
  for (int i = 0; i < 64; ++i)
    if (write(1, log_line, sizeof(log_line)) != sizeof(log_line))
      return 0;
  extern char __sF[];
  extern int fileno(void *);
  // Bionic LP64 FILE occupies 152 bytes, including for pre-API-23 __sF.
  for (int fd = 0; fd < 3; ++fd)
    if (fileno(__sF + fd * 152) != fd)
      return 0;
  extern char *__fgets_chk(char *, int, void *, __SIZE_TYPE__);
  extern __SIZE_TYPE__ __fread_chk(void *, __SIZE_TYPE__, __SIZE_TYPE__, void *,
                                   __SIZE_TYPE__);
  char buf[4];
  if (__fgets_chk(buf, sizeof(buf), __sF, sizeof(buf)) != buf ||
      buf[0] != 'a' || buf[1] != '\n' || buf[2] != 0)
    return 0;
  if (__fread_chk(buf, 1, 2, __sF, sizeof(buf)) != 2 || buf[0] != 'b' ||
      buf[1] != 'c')
    return 0;
  return 1;
}
#endif

#ifdef ASSET_DECODER
static jobjectArray unpack_asset(JNIEnv *env, jclass cls, jobject manager,
                                 jstring input, jstring kind, jstring output) {
  extern void *fopen(const char *, const char *);
  extern size_t fwrite(const void *, size_t, size_t, void *);
  extern int fclose(void *);
  void *file = fopen("/out/en.pack", "wb");
  if (!file || fwrite("hello", 1, 5, file) != 5 || fclose(file))
    return NULL;
  jclass string = (*env)->FindClass(env, "java/lang/String");
  return (*env)->NewObjectArray(env, 1, string, NULL);
}
#endif

#ifdef OPENBOX
static jlong open_box(JNIEnv *env, jclass cls, jint fd, jlong offset,
                      jlong length) {
  return fd == 0 && offset == 0 && length == 4;
}
static jint box_count(JNIEnv *env, jclass cls, jlong box) { return 2; }
static jlong box_size(JNIEnv *env, jclass cls, jlong box, jint index) {
#ifdef BAD_SIZE
  return -1;
#endif
  return index ? 0 : 5;
}
static jlong box_data(JNIEnv *env, jclass cls, jlong box, jint index) {
  return index ? 0 : (jlong) "hello";
}
static void close_box(JNIEnv *env, jclass cls, jlong box) {}
#endif

jint JNI_OnLoad(JavaVM *vm, void *reserved) {
#ifdef ARM_CALLBACKS
  if (!done || initialized != 1 || values[0] != 1 || values[1] != 2)
    return JNI_ERR;
#endif
#ifdef CHECK_STDIO
  if (!isolated || !check_cookie() || !check_stdio())
    return JNI_ERR;
#endif
#ifdef STATIC_LOCKS
  if (!check_locks())
    return JNI_ERR;
#endif
  void *environment;
  if ((*vm)->GetEnv(vm, &environment, JNI_VERSION_1_6) != JNI_OK)
    return JNI_ERR;
  JNIEnv *env = environment;
#ifdef ASSET_DECODER
  const JNINativeMethod asset = {
      "decompress",
      "(Landroid/content/res/AssetManager;Ljava/lang/String;Ljava/lang/String;"
      "Ljava/lang/String;)[Ljava/lang/String;",
      unpack_asset,
  };
  jclass cls = (*env)->FindClass(env, "com/facebook/superpack/AssetDecompressor");
  return (*env)->RegisterNatives(env, cls, &asset, 1) ? JNI_ERR : JNI_VERSION_1_6;
#endif
#ifdef OPENBOX
  const JNINativeMethod box[] = {
      {"openNative", "(IJJ)J", open_box},
      {"getFileCountNative", "(J)I", box_count},
      {"getFileSizeNative", "(JI)J", box_size},
      {"getFilePtrNative", "(JI)J", box_data},
      {"closeNative", "(J)V", close_box},
  };
  jclass owner =
      (*env)->FindClass(env, "com/whatsapp/superpack/WhatsAppOpenboxArchive");
  return (*env)->RegisterNatives(env, owner, box, 5) ? JNI_ERR : JNI_VERSION_1_6;
#endif
  const JNINativeMethod archive_methods[] = {
      {"readNative", "(Ljava/lang/String;Ljava/lang/String;J)J", read_archive},
      {"isEmptyNative", "(J)Z", is_empty},
      {"nextNative", "(J)J", next_file},
      {"closeNative", "(J)V", close_archive},
  };
  const JNINativeMethod file_methods[] = {
      {"getNameNative", "(J)Ljava/lang/String;", file_name},
#ifdef BAD_SIGNATURE
      {"getLengthNative", "(J)J", file_length},
#else
      {"getLengthNative", "(J)I", file_length},
#endif
      {"readBytesNative", "(JII[BI)V", read_bytes},
      {"closeNative", "(J)V", close_file},
  };
  if ((*env)->RegisterNatives(
          env,
          (*env)->FindClass(env, "com/facebook/superpack/SuperpackArchive"),
          archive_methods, 4) != JNI_OK ||
      (*env)->RegisterNatives(
          env, (*env)->FindClass(env, "com/facebook/superpack/SuperpackFile"),
          file_methods, 4) != JNI_OK)
    return JNI_ERR;
  return JNI_VERSION_1_6;
}
