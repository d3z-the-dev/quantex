#ifndef QUANTEX_PREHASH_H
#define QUANTEX_PREHASH_H

#include <stddef.h>
#include <stdint.h>

/* Values are the wire contract with the Haskell PrehashAlgorithm enum
   (Quantex.Sign.Prehash); keep in derived Enum order. */
typedef enum {
  QUANTEX_PREHASH_SHA2_224 = 0,
  QUANTEX_PREHASH_SHA2_256 = 1,
  QUANTEX_PREHASH_SHA2_384 = 2,
  QUANTEX_PREHASH_SHA2_512 = 3,
  QUANTEX_PREHASH_SHA2_512_224 = 4,
  QUANTEX_PREHASH_SHA2_512_256 = 5,
  QUANTEX_PREHASH_SHA3_224 = 6,
  QUANTEX_PREHASH_SHA3_256 = 7,
  QUANTEX_PREHASH_SHA3_384 = 8,
  QUANTEX_PREHASH_SHA3_512 = 9,
  QUANTEX_PREHASH_SHAKE_128 = 10,
  QUANTEX_PREHASH_SHAKE_256 = 11
} quantex_prehash_algorithm;

size_t quantex_prehash(uint8_t *md, int algorithm, const uint8_t *m, size_t m_sz);

#endif
