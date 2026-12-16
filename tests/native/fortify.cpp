#include <cassert>
#include <csignal>
#include <cstdio>
#include <cstring>
#include <sys/wait.h>
#include <unistd.h>

// Host-only bounds tests. The JNI test decoder tests the Bionic stream
// translation.
extern "C" char *guest_fgets(char *s, int n, FILE *fp) {
  return fgets(s, n, fp);
}
extern "C" size_t guest_fread(void *s, size_t n, size_t count, FILE *fp) {
  return fread(s, n, count, fp);
}
extern "C" char *guest_fgets_chk(char *, int, FILE *, size_t);
extern "C" size_t guest_fread_chk(void *, size_t, size_t, FILE *, size_t);
extern "C" char *__strchr_chk(const char *, int, size_t);
extern "C" char *__strncpy_chk2(char *, const char *, size_t, size_t, size_t);
extern "C" void *__memcpy_chk(void *, const void *, size_t, size_t);
extern "C" char *__strncpy_chk(char *, const char *, size_t, size_t);

template <class Check> void expect_abort(Check check) {
  pid_t child = fork();
  assert(child >= 0);
  if (!child) {
    check();
    _exit(1);
  }
  int status;
  assert(waitpid(child, &status, 0) == child);
  assert(WIFSIGNALED(status) && WTERMSIG(status) == SIGABRT);
}

int main() {
  // Call through volatile pointers so the compiler cannot fold the checks.
  auto *volatile copy = &__memcpy_chk;
  auto *volatile copy_string = &__strncpy_chk;
  char buf[5] = {1, 1, 1, 1, 1};
  const char word[] = {'x', 'y'};
  assert(__strchr_chk(word, 'y', 2) == word + 1);
  assert(!__strchr_chk("ab", 'x', 3));
  assert(__strncpy_chk2(buf, "x", 5, 5, 2) == buf);
  assert(!memcmp(buf, "x\0\0\0", 5));
  assert(copy(buf, word, 2, 2) == buf && !memcmp(buf, word, 2));
  assert(copy_string(buf, "ok", 3, 3) == buf && !strcmp(buf, "ok"));

  expect_abort([&] { __strchr_chk(word, 'z', 2); });
  expect_abort([&] { __strncpy_chk2(buf, word, 3, 5, 2); });
  expect_abort([&] { __strncpy_chk2(buf, "x", 5, 4, 2); });
  expect_abort([&] { copy(buf, word, 2, 1); });
  expect_abort([&] { copy_string(buf, "ok", 3, 2); });
  expect_abort([&] { guest_fgets_chk(buf, 6, stdin, sizeof(buf)); });
  expect_abort([&] { guest_fread_chk(buf, 2, 3, stdin, sizeof(buf)); });
  expect_abort([&] { guest_fgets_chk(buf, -1, stdin, sizeof(buf)); });
}
