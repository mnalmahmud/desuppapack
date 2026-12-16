#include <cstdio>
#include <jnivm.h>
#include <jnivm/method.h>
#ifdef DIGITALIS
#include "arm64/runtime.h"
#endif

extern "C" jnivm::VM *open_vm(void *decoder, JNIEnv **env,
                              bool *translated) noexcept {
  try {
    if (!decoder)
      return nullptr;
    auto vm = std::make_unique<jnivm::VM>();
    auto load = reinterpret_cast<jint (*)(JavaVM *, void *)>(decoder);
    *env = vm->GetJNIEnv();
    auto java = vm->GetJavaVM();
    if (!*env || !java)
      return nullptr;
    jint version;
#ifdef DIGITALIS
    if ((*translated = guest_arm64)) {
      init_guest_jni(java, *env);
      version = guest_call<jint>(load, java, nullptr);
    } else
#endif
      version = load(java, nullptr);
    if (version < 0 || (*env)->ExceptionCheck())
      return nullptr;
    return vm.release();
  } catch (const std::exception &e) {
    std::fprintf(stderr, "decoder: %s\n", e.what());
  } catch (...) {
  }
  return nullptr;
}
extern "C" void close_vm(jnivm::VM *vm) noexcept { delete vm; }
extern "C" void *registered(jnivm::VM *vm, const char *owner, const char *name,
                            const char *sig) noexcept {
  try {
    auto cls = vm->GetEnv()->GetClass(owner);
    if (!cls)
      return nullptr;
    void *fn = nullptr;
    for (auto &m : cls->methods) {
      if (m->name != name || m->signature != sig || !m->native)
        continue;
      if (fn)
        return nullptr;
      fn = m->native;
    }
    return fn;
  } catch (...) {
    return nullptr;
  }
}
