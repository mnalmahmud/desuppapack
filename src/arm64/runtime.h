#pragma once
#include <cstdint>
#include <jni.h>
#include <stddef.h>
extern bool guest_arm64;
void init_guest_jni(JavaVM *, JNIEnv *);
extern "C" uintptr_t execute(uintptr_t, const uintptr_t *, size_t);
template <class R, class F, class... A> R guest_call(F fn, A... args) {
  static_assert(sizeof...(args) <= 8);
  uintptr_t words[] = {(uintptr_t)args...};
  return (R)execute((uintptr_t)fn, words, sizeof...(args));
}
