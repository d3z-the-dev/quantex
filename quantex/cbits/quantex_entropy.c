#include "quantex_entropy.h"

#if defined(_WIN32)

#include <windows.h>
#include <bcrypt.h>
#include <errno.h>

int quantex_entropy(uint8_t *buffer, size_t size) {
  NTSTATUS status = BCryptGenRandom(NULL, buffer, (ULONG)size,
                                    BCRYPT_USE_SYSTEM_PREFERRED_RNG);
  if (!BCRYPT_SUCCESS(status)) {
    /* BCrypt reports NTSTATUS and leaves errno untouched, but the caller reads it. */
    errno = EIO;
    return -1;
  }
  return 0;
}

#elif defined(__APPLE__) || defined(__OpenBSD__) || defined(__FreeBSD__)

#include <stdlib.h>

int quantex_entropy(uint8_t *buffer, size_t size) {
  arc4random_buf(buffer, size);
  return 0;
}

#elif defined(__linux__)

#include <errno.h>
#include <sys/random.h>

int quantex_entropy(uint8_t *buffer, size_t size) {
  while (size > 0) {
    ssize_t granted = getrandom(buffer, size, 0);
    if (granted < 0) {
      if (errno == EINTR) {
        continue;
      }
      return -1;
    }
    buffer += granted;
    size -= (size_t)granted;
  }
  return 0;
}

#else

#include <unistd.h>

int quantex_entropy(uint8_t *buffer, size_t size) {
  while (size > 0) {
    size_t request = size > 256 ? 256 : size;
    if (getentropy(buffer, request) != 0) {
      return -1;
    }
    buffer += request;
    size -= request;
  }
  return 0;
}

#endif
