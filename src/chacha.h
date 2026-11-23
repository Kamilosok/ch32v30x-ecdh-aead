/*
 * Copyright (c) 2026 Kamil Zdancewicz
 * SPDX-License-Identifier: MIT
 */

// This implementation assumes a little-endian architecture order

/*
 * Design of the ChaCha20 and the tests come from: https://datatracker.ietf.org/doc/html/rfc8439
 */

#pragma once

#include <stdint.h>
#include <memory.h>
#include <common.h>

#define CHACHA_STATE_SIZE (16)

typedef struct
{
    uint32_t data[CHACHA_STATE_SIZE];
} chacha_state_t;

void chacha_init_state(const uint8_t key[32], uint32_t counter, const uint8_t nonce[12], chacha_state_t *out_state);

// Max 256 GB for a key!
void chacha20_block(const uint8_t key[32], uint32_t counter, const uint8_t nonce[12], chacha_state_t *out_state);

void serialize_state(const chacha_state_t *state, uint8_t out[64]);

void chacha20_block_serialized(const uint8_t key[32], uint32_t counter, const uint8_t nonce[12], uint8_t out[64]);

#if DO_DEBUG
uint8_t test_chacha20(void);
#endif /* DO_DEBUG */