/*
 * Copyright (c) 2026 Kamil Zdancewicz
 * SPDX-License-Identifier: MIT
 */

#include "chacha.h"

// Constant 'expand 32-byte k'
static const uint32_t chacha_const[4] = {0x61707865, 0x3320646e, 0x79622d32, 0x6b206574};

// n-bit left rotation
static inline uint32_t rotl32(uint32_t v, uint8_t n)
{
    return (v << n) | (v >> (32 - n));
}

static inline void quarter_round(chacha_state_t *state, uint8_t first, uint8_t second, uint8_t third, uint8_t fourth)
{
    uint32_t a = state->data[first];
    uint32_t b = state->data[second];
    uint32_t c = state->data[third];
    uint32_t d = state->data[fourth];

    a += b;
    d ^= a;
    d = rotl32(d, 16);
    c += d;
    b ^= c;
    b = rotl32(b, 12);
    a += b;
    d ^= a;
    d = rotl32(d, 8);
    c += d;
    b ^= c;
    b = rotl32(b, 7);

    state->data[first] = a;
    state->data[second] = b;
    state->data[third] = c;
    state->data[fourth] = d;
}

static inline void inner_round(chacha_state_t *state)
{
    // Column rounds
    quarter_round(state, 0, 4, 8, 12);
    quarter_round(state, 1, 5, 9, 13);
    quarter_round(state, 2, 6, 10, 14);
    quarter_round(state, 3, 7, 11, 15);

    // Diagonal rounds
    quarter_round(state, 0, 5, 10, 15);
    quarter_round(state, 1, 6, 11, 12);
    quarter_round(state, 2, 7, 8, 13);
    quarter_round(state, 3, 4, 9, 14);
}

void chacha_init_state(const uint8_t key[32], uint32_t counter, const uint8_t nonce[12], chacha_state_t *out_state)
{
    // memcpy with out-pointer is ugly
    out_state->data[0] = chacha_const[0];
    out_state->data[1] = chacha_const[1];
    out_state->data[2] = chacha_const[2];
    out_state->data[3] = chacha_const[3];

    // Bezpieczny odczyt 256-bitowego klucza (Little-Endian)
    for (uint8_t i = 0; i < 8; ++i)
    {
        out_state->data[4 + i] = load32_le(&key[i * 4]);
    }

    out_state->data[12] = counter;

    out_state->data[13] = load32_le(&nonce[0]);
    out_state->data[14] = load32_le(&nonce[4]);
    out_state->data[15] = load32_le(&nonce[8]);
}

void chacha20_block(const uint8_t key[32], uint32_t counter, const uint8_t nonce[12], chacha_state_t *out_state)
{
    chacha_state_t state;

    chacha_init_state(key, counter, nonce, &state);

    // Shallow copy is ok here
    chacha_state_t working_state = state;

    // ChaCha20 with 8 times 1/4 rounds means 10 iterations
    for (uint8_t i = 0; i < 10; ++i)
    {
        inner_round(&working_state);
    }

    for (uint8_t i = 0; i < CHACHA_STATE_SIZE; ++i)
    {
        // Addition modulo 2^32
        out_state->data[i] = state.data[i] + working_state.data[i];
    }
}

void serialize_state(const chacha_state_t *state, uint8_t out[64])
{
    for (uint8_t i = 0; i < 16; ++i)
    {
        store32_le(&out[4 * i], state->data[i]);
    }
}

void chacha20_block_serialized(const uint8_t key[32], uint32_t counter, const uint8_t nonce[12], uint8_t out[64])
{
    chacha_state_t state;
    chacha20_block(key, counter, nonce, &state);
    serialize_state(&state, out);
}
