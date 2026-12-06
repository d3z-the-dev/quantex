/* <string.h> declares memset_s (C11 Annex K) only if this macro is defined first. */
#define __STDC_WANT_LIB_EXT1__ 1

#include "quantex_memory.h"

#include <string.h>

#if !defined(_WIN32)
#include <stdlib.h>
#include <sys/mman.h>
#include <unistd.h>
#endif

/* Secrets get whole pages of their own: munlock is page-granular,
   so a shared page would let one secret's finalizer unpin another. */

#if defined(_WIN32)

#include <windows.h>

void *quantex_alloc(size_t size) {
  SYSTEM_INFO layout;
  GetSystemInfo(&layout);
  size_t page = (size_t)layout.dwPageSize;
  if (size > SIZE_MAX - page) {
    return NULL;
  }
  /* At least one full page, even for size 0, so the buffer is non-NULL and page-owning. */
  size_t padded = size == 0 ? page : (size + page - 1) / page * page;
  return _aligned_malloc(padded, page);
}

void quantex_free(void *buffer) {
  _aligned_free(buffer);
}

void quantex_zeroize(uint8_t *buffer, size_t size) {
  SecureZeroMemory(buffer, size);
}

#elif defined(__APPLE__)

/* macOS has no explicit_bzero. A compiler must not elide memset_s (C11 K.3.7.4.1). */
void quantex_zeroize(uint8_t *buffer, size_t size) {
  (void)memset_s(buffer, size, 0, size);
}

#elif defined(__FreeBSD__) || defined(__OpenBSD__) || \
    (defined(__GLIBC__) && (__GLIBC__ > 2 || __GLIBC_MINOR__ >= 25))

/* FreeBSD declares explicit_bzero in <strings.h>. */
#include <strings.h>

void quantex_zeroize(uint8_t *buffer, size_t size) {
  explicit_bzero(buffer, size);
}

#else

void quantex_zeroize(uint8_t *buffer, size_t size) {
  /* volatile function pointer stops the compiler eliding the memset. */
  static void *(*const volatile erase)(void *, int, size_t) = memset;
  erase(buffer, 0, size);
}

#endif

int quantex_compare(const uint8_t *left, const uint8_t *right, size_t size) {
  uint8_t difference = 0;
  for (size_t index = 0; index < size; index++) {
    difference |= left[index] ^ right[index];
  }
  return difference == 0 ? 0 : 1;
}

#if defined(_WIN32)

void quantex_lock(uint8_t *buffer, size_t size) {
  (void)VirtualLock(buffer, size);
}

void quantex_unlock(uint8_t *buffer, size_t size) {
  (void)VirtualUnlock(buffer, size);
}

#else

void *quantex_alloc(size_t size) {
  size_t page = (size_t)sysconf(_SC_PAGESIZE);
  if (size > SIZE_MAX - page) {
    return NULL;
  }
  /* At least one full page, even for size 0, so the buffer is non-NULL and page-owning. */
  size_t padded = size == 0 ? page : (size + page - 1) / page * page;
  void *buffer = NULL;
  if (posix_memalign(&buffer, page, padded) != 0) {
    return NULL;
  }
  return buffer;
}

void quantex_free(void *buffer) {
  free(buffer);
}

void quantex_lock(uint8_t *buffer, size_t size) {
  /* Best-effort by design: mlock/madvise failures are deliberately ignored. */
  (void)mlock(buffer, size);
#if defined(__linux__) && defined(MADV_DONTDUMP)
  (void)madvise(buffer, size, MADV_DONTDUMP);
#endif
}

void quantex_unlock(uint8_t *buffer, size_t size) {
#if defined(__linux__) && defined(MADV_DODUMP)
  (void)madvise(buffer, size, MADV_DODUMP);
#endif
  (void)munlock(buffer, size);
}

#endif
