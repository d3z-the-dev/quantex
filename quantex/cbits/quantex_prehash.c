#include "slhdsa-c/sha2_api.h"
#include "slhdsa-c/sha3_api.h"

#include "quantex_prehash.h"

size_t quantex_prehash(uint8_t *md, int algorithm, const uint8_t *m, size_t m_sz) {
  switch ((quantex_prehash_algorithm)algorithm) {
    case QUANTEX_PREHASH_SHA2_224:
      sha2_224(md, m, m_sz);
      return 28;
    case QUANTEX_PREHASH_SHA2_256:
      sha2_256(md, m, m_sz);
      return 32;
    case QUANTEX_PREHASH_SHA2_384:
      sha2_384(md, m, m_sz);
      return 48;
    case QUANTEX_PREHASH_SHA2_512:
      sha2_512(md, m, m_sz);
      return 64;
    case QUANTEX_PREHASH_SHA2_512_224:
      sha2_512_224(md, m, m_sz);
      return 28;
    case QUANTEX_PREHASH_SHA2_512_256:
      sha2_512_256(md, m, m_sz);
      return 32;
    case QUANTEX_PREHASH_SHA3_224:
      sha3(md, 28, m, m_sz);
      return 28;
    case QUANTEX_PREHASH_SHA3_256:
      sha3(md, 32, m, m_sz);
      return 32;
    case QUANTEX_PREHASH_SHA3_384:
      sha3(md, 48, m, m_sz);
      return 48;
    case QUANTEX_PREHASH_SHA3_512:
      sha3(md, 64, m, m_sz);
      return 64;
    case QUANTEX_PREHASH_SHAKE_128:
      shake(md, 32, m, m_sz, 16);
      return 32;
    case QUANTEX_PREHASH_SHAKE_256:
      shake(md, 64, m, m_sz, 32);
      return 64;
  }
  return 0;
}
