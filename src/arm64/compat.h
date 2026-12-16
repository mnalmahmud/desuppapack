// Digitalis uses these C++ helpers from android-base/macros.h.
#define BERBERIS_BASE_MACROS_H_
#define DISALLOW_COPY_AND_ASSIGN(T) T(const T&) = delete; T& operator=(const T&) = delete
#define DISALLOW_IMPLICIT_CONSTRUCTORS(T) T() = delete; DISALLOW_COPY_AND_ASSIGN(T)
template <class... Args> inline void UNUSED(const Args &...) {}

// Standalone musl build: replace the Android logging header.
#include <cstdlib>
#define BERBERIS_BASE_LOGGING_H_
#define LOG_ALWAYS_FATAL_IF(x, ...)                                            \
  do {                                                                         \
    if (x)                                                                     \
      abort();                                                                 \
  } while (0)
#define LOG_ALWAYS_FATAL(...) abort()
#define ALOGE(...) ((void)0)
#define ALOGW(...) ((void)0)
#define ALOGD(...) ((void)0)

// Digitalis requests randomized host mappings.
extern "C" unsigned arc4random_uniform(unsigned);
