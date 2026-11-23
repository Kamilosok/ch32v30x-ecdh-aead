/*
 * Copyright (c) 2026 Kamil Zdancewicz
 * SPDX-License-Identifier: MIT
 */

#include "chacha.h"
#include "poly1305.h"

static void poly1305_key_gen(const uint8_t key[32], const uint8_t nonce[12], uint8_t out_key[32])
{
    uint8_t block[64];

    chacha20_block_serialized(key, 0u, nonce, block);

    memcpy(out_key, block, 32u);
    // Additional safety feature
    memset(block, 0, sizeof(block));
}

#ifdef DO_DEBUG

#include <stdio.h>

// TODO: Maybe some general debug functions in debug.h ?
static void print_key_hex(const uint8_t stream[32])
{
    printf("Stream:\r\n");
    for (uint8_t i = 0; i < 8; ++i)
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

uint8_t test_poly1305_key_gen(void)
{
    uint8_t errors = 0;

    const uint8_t key[32] = {
        0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87,
        0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d, 0x8e, 0x8f,
        0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97,
        0x98, 0x99, 0x9a, 0x9b, 0x9c, 0x9d, 0x9e, 0x9f};

    const uint8_t nonce[12] = {
        0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x02, 0x03,
        0x04, 0x05, 0x06, 0x07};

    const uint8_t expected_poly_key[32] = {
        0x8a, 0xd5, 0xa0, 0x8b, 0x90, 0x5f, 0x81, 0xcc,
        0x81, 0x50, 0x40, 0x27, 0x4a, 0xb2, 0x94, 0x71,
        0xa8, 0x33, 0xb6, 0x37, 0xe3, 0xfd, 0x0d, 0xa5,
        0x08, 0xdb, 0xb8, 0xe2, 0xfd, 0xd1, 0xa6, 0x46};

    uint8_t out_poly_key[32];

    poly1305_key_gen(key, nonce, out_poly_key);

    if (memcmp(out_poly_key, expected_poly_key, sizeof(expected_poly_key)))
    {
        printf("POLY1305_KEY_GEN TEST 1 FAILED ");
        printf("GOT ");
        print_key_hex(out_poly_key);
        printf("EXPECTED ");
        print_key_hex(expected_poly_key);

        errors += 1;
    }

    if (errors)
    {
        printf("POLY1305_KEY_GEN TEST FAILED WITH %hu ERRORS\r\n", errors);
    }
    else
    {
        printf("ALL POLY1305_KEY_GEN TESTS PASSED\r\n");
    }

    return errors;
}

#endif /* DO_DEBUG */
