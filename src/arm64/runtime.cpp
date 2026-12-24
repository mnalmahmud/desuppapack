#include "runtime.h"
#include "berberis/guest_state/guest_state.h"
#include "berberis/interpreter/arm64/interpreter.h"
#include <atomic>
#include <climits>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <forward_list>
#include <iterator>
#include <memory>
#include <mutex>
#include <pthread.h>
#include <string>
#include <sys/auxv.h>
#include <sys/mman.h>
#include <sys/random.h>
#include <type_traits>
#include <unistd.h>
#include <utility>
#include <vector>

bool guest_arm64 = false;
namespace {
uintptr_t base, extent;
// Per-host-thread TPIDR_EL0 storage. Guest ELF TLS is rejected by the loader.
thread_local uintptr_t tls[16];
using Words = uintptr_t *;
using Handler = uintptr_t (*)(uintptr_t, Words);
// One decoder per process. Registrations can overlap guest threads, but
// bindings never move or expire. Only writers touch the backing list.
struct Binding {
  uintptr_t address;
  Handler handler;
  const Binding *next;
};
std::atomic<const Binding *> calls[128]{};

auto &bucket(uintptr_t address) {
  return calls[(address ^ (address >> 7)) % std::size(calls)];
}

void publish(uintptr_t address, Handler handler) {
  static std::mutex lock;
  static std::forward_list<Binding> bindings;
  std::lock_guard guard(lock);
  auto &head = bucket(address);
  auto &entry = bindings.emplace_front(address, handler,
                                       head.load(std::memory_order_relaxed));
  head.store(&entry, std::memory_order_release);
}
// Only imported functions get a nonzero address. No other state is published.
std::atomic<uintptr_t> copy_pc{0}, fill_pc{0}, log_pc{0};

// A callback may enter the guest again while its caller's stack is live.
struct GuestStack {
  static constexpr size_t size = 1024 * 1024;
  static inline thread_local std::vector<std::unique_ptr<unsigned char[]>> pool;
  static inline thread_local size_t depth = 0;
  GuestStack() {
    if (depth == pool.size())
      pool.push_back(std::make_unique_for_overwrite<unsigned char[]>(size));
    ++depth;
  }
  ~GuestStack() { --depth; }
  uintptr_t top() const {
    return reinterpret_cast<uintptr_t>(pool[depth - 1].get() + size) & ~15UL;
  }
};
extern "C" void *android_import(const char *);

// The supported JNI methods and imports use only the integer register class.
// Floating point, variadic calls and stack arguments require separate adapters.
template <class R, class... A, size_t... I>
uintptr_t invoke(R (*fn)(A...), Words x, std::index_sequence<I...>) {
  static_assert(sizeof...(A) <= 8);
  static_assert(((std::is_integral_v<A> || std::is_pointer_v<A>) && ...));
  if constexpr (std::is_void_v<R>) {
    fn((A)x[I]...);
    return 0;
  } else {
    return (uintptr_t)fn((A)x[I]...);
  }
}

template <class R, class... A> void *bind_host(R (*fn)(A...)) {
  publish((uintptr_t)fn, [](uintptr_t addr, Words x) {
    return invoke((R (*)(A...))addr, x, std::index_sequence_for<A...>{});
  });
  return (void *)fn;
}

unsigned long aux(unsigned long key) {
  return key == AT_PAGESZ ? getauxval(key) : 0;
}
// The asset decoder tries fallocate on its memory stream. Do not forward
// guest syscall numbers to the host kernel.
long guest_syscall() {
  errno = ENOSYS;
  return -1;
}

// AAPCS64 va_list. Only the output path needs substitution. Diagnostic
// formats are copied verbatim, like guest_log below.
struct GuestArgs {
  uintptr_t *stack;
  char *gr_top, *vr_top;
  int gr_offs, vr_offs;

  const char *string() {
    if (gr_offs >= 0)
      return reinterpret_cast<const char *>(*stack++);
    auto addr = gr_top + gr_offs;
    gr_offs += 8;
    return *reinterpret_cast<const char **>(addr);
  }
};

int format_guest(char *dst, size_t n, const char *fmt, GuestArgs *args) {
  if (!strcmp(fmt, "%s/%s")) {
    auto list = *args;
    auto path = list.string();
    auto file = list.string();
    return snprintf(dst, n, "%s/%s", path, file);
  }
  return snprintf(dst, n, "%s", fmt);
}

int checked_format_guest(char *dst, size_t n, int, size_t cap, const char *fmt,
                         GuestArgs *args) {
  if (n > cap)
    abort();
  return format_guest(dst, n, fmt, args);
}

int guest_log(int, const char *, const char *fmt) {
  fprintf(stderr, "android: %s\n", fmt);
  return 0;
}
// Host keys have no destructor. Guest destructors run when a guest thread
// returns, while its guest stack still exists.
std::atomic<uintptr_t> key_destructors[PTHREAD_KEYS_MAX]{};
int create_key(pthread_key_t *key, uintptr_t destructor) {
  int rc = pthread_key_create(key, nullptr);
  if (!rc)
    key_destructors[*key] = destructor;
  return rc;
}
int delete_key(pthread_key_t key) {
  if (key >= PTHREAD_KEYS_MAX)
    return EINVAL;
  key_destructors[key] = 0;
  return pthread_key_delete(key);
}
void destroy_keys() {
  // A destructor can set another value. POSIX bounds the number of passes.
  bool again = true;
  for (int pass = 0; again && pass < PTHREAD_DESTRUCTOR_ITERATIONS; ++pass) {
    again = false;
    for (pthread_key_t key = 0; key < PTHREAD_KEYS_MAX; ++key) {
      uintptr_t destructor = key_destructors[key];
      void *value = destructor ? pthread_getspecific(key) : nullptr;
      if (!value)
        continue;
      pthread_setspecific(key, nullptr);
      guest_call<void>(destructor, value);
      again = true;
    }
  }
}
struct Start {
  uintptr_t fn, arg;
};
void *thread_start(void *data) {
  std::unique_ptr<Start> start(static_cast<Start *>(data));
  auto result = guest_call<void *>(start->fn, start->arg);
  destroy_keys();
  return result;
}
int create_thread(pthread_t *id, const pthread_attr_t *attr, uintptr_t fn,
                  uintptr_t arg) {
  auto create = (decltype(&pthread_create))android_import("pthread_create");
  auto start = new Start{fn, arg};
  int rc = create(id, attr, thread_start, start);
  if (rc)
    delete start;
  return rc;
}
int once_guest(pthread_once_t *control, uintptr_t fn) {
  // pthread_once has no context parameter. Keep nested initializers
  // independent.
  static thread_local uintptr_t initializer;
  auto previous = std::exchange(initializer, fn);
  int result = pthread_once(control, [] { execute(initializer, nullptr, 0); });
  initializer = previous;
  return result;
}
void sort_guest(void *p, size_t n, size_t len, uintptr_t fn) {
  qsort_r(
      p, n, len,
      [](const void *a, const void *b, void *f) {
        return guest_call<int>(f, a, b);
      },
      (void *)fn);
}
} // namespace

extern "C" void guest_image(uintptr_t start, size_t size) {
  base = start;
  extent = size;
}

namespace berberis {
bool run_block(ThreadState *);
void RunGuestSyscall(ThreadState *) { abort(); }
void UndefinedInsn(GuestAddr pc) {
  fprintf(stderr, "unsupported instruction at +%lx\n", pc - base);
  abort();
}
void BreakpointInsn(GuestAddr pc) { UndefinedInsn(pc); }
void InvalidateGuestRange(GuestAddr, GuestAddr) {}
} // namespace berberis

void init_guest_jni(JavaVM *vm, JNIEnv *env) {
  bind_host(vm->functions->GetEnv);
#define JNI(name) bind_host(env->functions->name)
  JNI(FindClass);
  JNI(RegisterNatives);
  JNI(DeleteLocalRef);
  JNI(NewGlobalRef);
  JNI(DeleteGlobalRef);
  JNI(ExceptionCheck);
  JNI(ExceptionClear);
  JNI(ExceptionOccurred);
  JNI(ThrowNew);
  JNI(GetStringUTFChars);
  JNI(ReleaseStringUTFChars);
  JNI(GetStringUTFLength);
  JNI(NewStringUTF);
  JNI(NewObjectArray);
  JNI(SetObjectArrayElement);
  JNI(GetByteArrayElements);
  JNI(ReleaseByteArrayElements);
  JNI(GetArrayLength);
  JNI(SetByteArrayRegion);
  JNI(GetByteArrayRegion);
  JNI(GetMethodID);
  JNI(GetStaticMethodID);
  JNI(GetFieldID);
  JNI(GetPrimitiveArrayCritical);
  JNI(ReleasePrimitiveArrayCritical);
#undef JNI
}
extern "C" void *arm64_import(const char *name, void *ptr) {
  if (!ptr)
    return nullptr;
#define HOT(sym, slot)                                                         \
  if (!strcmp(name, #sym)) {                                                   \
    slot.store(reinterpret_cast<uintptr_t>(ptr), std::memory_order_relaxed);   \
    return ptr;                                                                \
  }
#define DIRECT(sym) TYPED(sym, decltype(&sym))
#define TYPED(sym, type)                                                       \
  if (!strcmp(name, #sym))                                                     \
    return bind_host((type)ptr);
#define WRAP(sym, fn)                                                          \
  if (!strcmp(name, #sym))                                                     \
    return bind_host(fn);
#define DATA(sym)                                                              \
  if (!strcmp(name, #sym))                                                     \
    return ptr;
#define NATIVE(sym)
#define LIBC(sym, mode, ...) mode(sym __VA_OPT__(, ) __VA_ARGS__)
#define HOOK LIBC
#define ADAPTER(sym, addr, ...) LIBC(sym, __VA_ARGS__)
#define RUST ADAPTER
#include "../android/imports.def"
#undef RUST
#undef ADAPTER
#undef HOOK
#undef LIBC
#undef NATIVE
#undef DATA
#undef WRAP
#undef TYPED
#undef DIRECT
#undef HOT
  // Some imports belong to unused payload drivers. Fail only if called.
  // The loader drops its temporary symbol name after this call.
  static std::mutex lock;
  std::lock_guard guard(lock);
  static std::forward_list<std::string> unsupported;
  auto slot = &unsupported.emplace_front(name);
  publish((uintptr_t)slot, [](uintptr_t addr, Words) -> uintptr_t {
    fprintf(stderr, "unsupported ARM64 import %s\n",
            reinterpret_cast<const std::string *>(addr)->c_str());
    abort();
  });
  return slot;
}

extern "C" uintptr_t execute(uintptr_t pc, const uintptr_t *args, size_t n) {
  GuestStack stack;
  berberis::ThreadState state{};
  state.tls = (uintptr_t)tls;
  auto &cpu = state.cpu;
  cpu.sp = stack.top();
  cpu.insn_addr = pc;
  if (n)
    memcpy(cpu.x, args, n * sizeof(*args));
  while (cpu.insn_addr) {
    if (cpu.insn_addr - base <= extent - 4 && !(cpu.insn_addr & 3)) {
      if (!berberis::run_block(&state))
        berberis::InterpretInsn(&state);
      continue;
    }
    // Both functions return the destination already in x0. Avoid the shared
    // registry lock and indirect call for these frequent JIT exits.
    if (cpu.insn_addr == copy_pc.load(std::memory_order_relaxed)) {
      memcpy(reinterpret_cast<void *>(cpu.x[0]),
             reinterpret_cast<const void *>(cpu.x[1]), cpu.x[2]);
    } else if (cpu.insn_addr == fill_pc.load(std::memory_order_relaxed)) {
      memset(reinterpret_cast<void *>(cpu.x[0]), static_cast<int>(cpu.x[1]),
             cpu.x[2]);
    } else if (cpu.insn_addr == log_pc.load(std::memory_order_relaxed)) {
      double value;
      memcpy(&value, &cpu.v[0], sizeof(value));
      value = std::log2(value);
      cpu.v[0] = 0;
      memcpy(&cpu.v[0], &value, sizeof(value));
    } else {
      auto *entry = bucket(cpu.insn_addr).load(std::memory_order_acquire);
      while (entry && entry->address != cpu.insn_addr)
        entry = entry->next;
      if (!entry) {
        fprintf(stderr, "unknown ARM64 call from +%lx\n", cpu.x[30] - base);
        abort();
      }
      cpu.x[0] = entry->handler(cpu.insn_addr, cpu.x);
    }
    cpu.insn_addr = cpu.x[30];
  }
  return cpu.x[0];
}

extern "C" void guest_init(uintptr_t pc) {
  guest_call<void>(pc, 0, nullptr, nullptr);
}

extern "C" uint32_t arc4random_uniform(uint32_t n) {
  if (n < 2)
    return 0;
  uint32_t r;
  do {
    if (getentropy(&r, sizeof(r)))
      abort();
  } while (r < -n % n);
  return r % n;
}
