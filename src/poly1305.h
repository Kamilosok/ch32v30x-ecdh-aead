/*
 * Copyright (c) 2026 Kamil Zdancewicz
 * SPDX-License-Identifier: MIT
 */

// This implementation assumes a little-endian architecture order

/*
 * Design of the Poly1305 and the tests come from: https://datatracker.ietf.org/doc/html/rfc8439
 */

#pragma once

#include <stdint.h>
#include <memory.h>

// P for poly1305 is 2^130 - 5, so we need operations on this field
#define POLY1305_PRIME_LENGTH (130)
// 32 = 2^5, these functions divide the 130-bit numbers into five 26-bit numbers stored int uint32_t arrays
// the last bits are used for easy carry, no additional space is used than by using 4*32 + 2 bit numbers
#define POLY1305_NUM_LIMBS (5)
#define POLY1305_LIMB_MASK ((1u << 26) - 1)

void poly1305_auth(const uint8_t key[32], const uint8_t *msg, size_t len, uint8_t out_tag[16]);

#ifdef DO_DEBUG
uint8_t test_poly1305(void);
#endif /* DO_DEBUG*/