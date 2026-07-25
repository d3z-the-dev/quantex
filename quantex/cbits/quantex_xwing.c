#include <assert.h>
#include <stdint.h>
#include <string.h>

#include "monocypher/monocypher.h"
#include "slhdsa-c/sha3_api.h"
#include "mlkem_native_all.h"

#include "quantex_memory.h"
#include "quantex_xwing.h"

#define MLKEM_PUBLIC MLKEM768_PUBLICKEYBYTES
#define MLKEM_SECRET MLKEM768_SECRETKEYBYTES
#define MLKEM_CIPHERTEXT MLKEM768_CIPHERTEXTBYTES

static_assert(MLKEM_PUBLIC == 1184, "xwing mlkem pk");
static_assert(MLKEM_SECRET == 2400, "xwing mlkem sk");
static_assert(MLKEM_CIPHERTEXT == 1088, "xwing mlkem ct");

static const uint8_t XWING_LABEL[6] = {0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c};

static void combiner(uint8_t shared[32], const uint8_t mlkem_shared[32],
                     const uint8_t x25519_shared[32], const uint8_t x25519_ciphertext[32],
                     const uint8_t x25519_public[32]) {
  uint8_t transcript[32 + 32 + 32 + 32 + sizeof XWING_LABEL];
  memcpy(transcript, mlkem_shared, 32);
  memcpy(transcript + 32, x25519_shared, 32);
  memcpy(transcript + 64, x25519_ciphertext, 32);
  memcpy(transcript + 96, x25519_public, 32);
  memcpy(transcript + 128, XWING_LABEL, sizeof XWING_LABEL);
  sha3(shared, 32, transcript, sizeof transcript);
  quantex_zeroize(transcript, sizeof transcript);
}

static int expand(uint8_t mlkem_secret[MLKEM_SECRET], uint8_t x25519_secret[32],
                  uint8_t mlkem_public[MLKEM_PUBLIC], uint8_t x25519_public[32],
                  const uint8_t seed[32]) {
  uint8_t expanded[96];
  shake256(expanded, sizeof expanded, seed, 32);
  int status = mlkem768_keypair_derand(mlkem_public, mlkem_secret, expanded);
  memcpy(x25519_secret, expanded + 64, 32);
  crypto_x25519_public_key(x25519_public, x25519_secret);
  quantex_zeroize(expanded, sizeof expanded);
  return status;
}

int quantex_xwing_keypair_derand(uint8_t *pk, uint8_t *sk, const uint8_t *coins) {
  uint8_t mlkem_secret[MLKEM_SECRET], x25519_secret[32];
  int status = expand(mlkem_secret, x25519_secret, pk, pk + MLKEM_PUBLIC, coins);
  memcpy(sk, coins, 32);
  quantex_zeroize(mlkem_secret, sizeof mlkem_secret);
  quantex_zeroize(x25519_secret, sizeof x25519_secret);
  return status;
}

int quantex_xwing_enc_derand(uint8_t *ct, uint8_t *ss, const uint8_t *pk, const uint8_t *coins) {
  uint8_t mlkem_shared[32], x25519_shared[32];
  int status = mlkem768_enc_derand(ct, mlkem_shared, pk, coins);
  crypto_x25519_public_key(ct + MLKEM_CIPHERTEXT, coins + 32);
  /* Low-order return ignored deliberately: the SHA3 combiner binds the X25519
     output rather than rejecting it (spec 5.3). */
  crypto_x25519(x25519_shared, coins + 32, pk + MLKEM_PUBLIC);
  combiner(ss, mlkem_shared, x25519_shared, ct + MLKEM_CIPHERTEXT, pk + MLKEM_PUBLIC);
  quantex_zeroize(mlkem_shared, sizeof mlkem_shared);
  quantex_zeroize(x25519_shared, sizeof x25519_shared);
  return status;
}

int quantex_xwing_dec(uint8_t *ss, const uint8_t *ct, const uint8_t *sk) {
  uint8_t mlkem_secret[MLKEM_SECRET], x25519_secret[32];
  uint8_t mlkem_public[MLKEM_PUBLIC], x25519_public[32];
  uint8_t mlkem_shared[32], x25519_shared[32];
  int expanded = expand(mlkem_secret, x25519_secret, mlkem_public, x25519_public, sk);
  int decapsulated = mlkem768_dec(mlkem_shared, ct, mlkem_secret);
  /* Low-order return ignored deliberately, as in enc (spec 5.3). */
  crypto_x25519(x25519_shared, x25519_secret, ct + MLKEM_CIPHERTEXT);
  combiner(ss, mlkem_shared, x25519_shared, ct + MLKEM_CIPHERTEXT, x25519_public);
  quantex_zeroize(mlkem_secret, sizeof mlkem_secret);
  quantex_zeroize(x25519_secret, sizeof x25519_secret);
  quantex_zeroize(mlkem_shared, sizeof mlkem_shared);
  quantex_zeroize(x25519_shared, sizeof x25519_shared);
  return expanded | decapsulated;
}
