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

// Produces a stream from a key, a keystream if you will
void chacha20_block_serialized(const uint8_t key[32], uint32_t counter, const uint8_t nonce[12], uint8_t out[64])
{
    chacha_state_t state;
    chacha20_block(key, counter, nonce, &state);
    serialize_state(&state, out);
}

#ifdef DO_DEBUG

#include <stdio.h>

static void print_stream_hex(const uint8_t stream[64])
{
    printf("Stream:\r\n");
    for (uint8_t i = 0; i < 16; ++i)
    {
        uint32_t val = load32_le(&stream[4 * i]);
        printf("%08lx ", val);
        if ((i + 1) % 4 == 0)
        {
            printf("\r\n");
        }
    }
    printf("\r\n");
}

uint8_t test_chacha20(void)
{
    uint8_t errors = 0;

    const uint8_t key[32] = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f};

    const uint32_t counter = 1;

    const uint8_t nonce_1[12] = {0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x4a, 0x00, 0x00, 0x00, 0x00};

    uint8_t out_stream[64];

    const uint8_t expected_stream_1[64] = {0x10, 0xf1, 0xe7, 0xe4, 0xd1, 0x3b, 0x59, 0x15, 0x50, 0x0f, 0xdd, 0x1f, 0xa3, 0x20, 0x71, 0xc4, 0xc7, 0xd1, 0xf4, 0xc7, 0x33, 0xc0, 0x68, 0x03, 0x04, 0x22, 0xaa, 0x9a, 0xc3, 0xd4, 0x6c, 0x4e, 0xd2, 0x82, 0x64, 0x46, 0x07, 0x9f, 0xaa, 0x09, 0x14, 0xc2, 0xd7, 0x05, 0xd9, 0x8b, 0x02, 0xa2, 0xb5, 0x12, 0x9c, 0xd1, 0xde, 0x16, 0x4e, 0xb9, 0xcb, 0xd0, 0x83, 0xe8, 0xa2, 0x50, 0x3c, 0x4e};

    chacha20_block_serialized(key, counter, nonce_1, out_stream);

    if (memcmp(out_stream, expected_stream_1, sizeof(expected_stream_1)))
    {
        printf("CHACHA20 TEST 1 FAILED ");
        printf("GOT ");
        print_stream_hex(out_stream);
        printf("EXPECTED ");
        print_stream_hex(expected_stream_1);

        errors += 1;
    }

    const uint8_t nonce_2[12] = {0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x4a, 0x00, 0x00, 0x00, 0x00};

    const uint8_t expected_stream_2[64] = {0x22, 0x4f, 0x51, 0xf3, 0x40, 0x1b, 0xd9, 0xe1, 0x2f, 0xde, 0x27, 0x6f, 0xb8, 0x63, 0x1d, 0xed, 0x8c, 0x13, 0x1f, 0x82, 0x3d, 0x2c, 0x06, 0xe2, 0x7e, 0x4f, 0xca, 0xec, 0x9e, 0xf3, 0xcf, 0x78, 0x8a, 0x3b, 0x0a, 0xa3, 0x72, 0x60, 0x0a, 0x92, 0xb5, 0x79, 0x74, 0xcd, 0xed, 0x2b, 0x93, 0x34, 0x79, 0x4c, 0xba, 0x40, 0xc6, 0x3e, 0x34, 0xcd, 0xea, 0x21, 0x2c, 0x4c, 0xf0, 0x7d, 0x41, 0xb7};

    chacha20_block_serialized(key, counter, nonce_2, out_stream);

    if (memcmp(out_stream, expected_stream_2, sizeof(expected_stream_2)))
    {
        printf("CHACHA20 TEST 2 FAILED ");
        printf("GOT ");
        print_stream_hex(out_stream);
        printf("EXPECTED ");
        print_stream_hex(expected_stream_2);

        errors += 1;
    }

    if (errors)
    {
        printf("CHACHA20 TEST FAILED WITH %hu ERRORS\r\n", errors);
    }
    else
    {
        printf("ALL CHACHA20 TESTS PASSED\r\n");
    }

    return errors;
}

#endif /* DO_DEBUG */
