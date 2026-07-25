#ifndef QUANTEX_MEMORY_H
#define QUANTEX_MEMORY_H

#include <stddef.h>
#include <stdint.h>

void *quantex_alloc(size_t size);
void quantex_free(void *buffer);
void quantex_zeroize(uint8_t *buffer, size_t size);
int quantex_compare(const uint8_t *left, const uint8_t *right, size_t size);
void quantex_lock(uint8_t *buffer, size_t size);
void quantex_unlock(uint8_t *buffer, size_t size);

#endif
