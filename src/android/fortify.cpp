#include <climits>
#include <cstdio>
#include <cstdlib>
#include <cstring>

// Bionic uses assembly for memcpy. Apply its count and destination checks.
extern "C" void *__memcpy_chk(void *dst, const void *src, size_t n, size_t capacity) {
  if (n > SSIZE_MAX || n > capacity) abort();
  return memcpy(dst, src, n);
}

extern "C" {
size_t __strlen_chk(const char *text, size_t capacity) {
  size_t length = strnlen(text, capacity);
  if (length == capacity) abort();
  return length;
}

char *guest_fgets(char *, int, FILE *);
size_t guest_fread(void *, size_t, size_t, FILE *);

// Route checked reads through the same stream translation as unchecked reads.
#define fgets guest_fgets
#define fread guest_fread
#define __fgets_chk guest_fgets_chk
#define __fread_chk guest_fread_chk
#define __predict_false(x) (x)
#define __fortify_fatal(...) abort()
#define __check_buffer_access(fn, op, n, limit) \
  do { if (static_cast<size_t>(n) > (limit)) abort(); } while (0)
#include "bionic/fortify.cpp"
}
