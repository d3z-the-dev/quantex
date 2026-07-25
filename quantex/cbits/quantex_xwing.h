#ifndef QUANTEX_XWING_H
#define QUANTEX_XWING_H

#include <stdint.h>

int quantex_xwing_keypair_derand(uint8_t *pk, uint8_t *sk, const uint8_t *coins);
int quantex_xwing_enc_derand(uint8_t *ct, uint8_t *ss, const uint8_t *pk, const uint8_t *coins);
int quantex_xwing_dec(uint8_t *ss, const uint8_t *ct, const uint8_t *sk);

#endif
