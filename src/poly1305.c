/*
 * Copyright (c) 2026 Kamil Zdancewicz
 * SPDX-License-Identifier: MIT
 */

#include "poly1305.h"

// Add num to acc and store it there
static inline void poly1305_add(uint32_t acc[POLY1305_NUM_LIMBS], const uint32_t num[POLY1305_NUM_LIMBS])
{
    // Fast
    acc[0] += num[0];
    acc[1] += num[1];
    acc[2] += num[2];
    acc[3] += num[3];
    acc[4] += num[4];
}

// Multiply acc by num and take modulo of P
static void poly1305_mult(uint32_t acc[POLY1305_NUM_LIMBS], const uint32_t num[POLY1305_NUM_LIMBS])
{
    uint32_t a0 = acc[0];
    uint32_t a1 = acc[1];
    uint32_t a2 = acc[2];
    uint32_t a3 = acc[3];
    uint32_t a4 = acc[4];

    uint32_t n0 = num[0];
    uint32_t n1 = num[1];
    uint32_t n2 = num[2];
    uint32_t n3 = num[3];
    uint32_t n4 = num[4];

    uint32_t n1_5 = n1 * 5;
    uint32_t n2_5 = n2 * 5;
    uint32_t n3_5 = n3 * 5;
    uint32_t n4_5 = n4 * 5;

    // Cross multiplication with added carryover values from identity 2^130 ≡ 5 (mod 2^130)
    uint64_t d0 = (uint64_t)a0 * n0 + (uint64_t)a1 * n4_5 + (uint64_t)a2 * n3_5 + (uint64_t)a3 * n2_5 + (uint64_t)a4 * n1_5;
    uint64_t d1 = (uint64_t)a0 * n1 + (uint64_t)a1 * n0 + (uint64_t)a2 * n4_5 + (uint64_t)a3 * n3_5 + (uint64_t)a4 * n2_5;
    uint64_t d2 = (uint64_t)a0 * n2 + (uint64_t)a1 * n1 + (uint64_t)a2 * n0 + (uint64_t)a3 * n4_5 + (uint64_t)a4 * n3_5;
    uint64_t d3 = (uint64_t)a0 * n3 + (uint64_t)a1 * n2 + (uint64_t)a2 * n1 + (uint64_t)a3 * n0 + (uint64_t)a4 * n4_5;
    uint64_t d4 = (uint64_t)a0 * n4 + (uint64_t)a1 * n3 + (uint64_t)a2 * n2 + (uint64_t)a3 * n1 + (uint64_t)a4 * n0;

    // Carries for the 26-bit limit and truncating
    uint32_t c;

    c = d0 >> 26;
    acc[0] = (uint32_t)d0 & POLY1305_LIMB_MASK;
    d1 += c;
    c = d1 >> 26;
    acc[1] = (uint32_t)d1 & POLY1305_LIMB_MASK;
    d2 += c;
    c = d2 >> 26;
    acc[2] = (uint32_t)d2 & POLY1305_LIMB_MASK;
    d3 += c;
    c = d3 >> 26;
    acc[3] = (uint32_t)d3 & POLY1305_LIMB_MASK;
    d4 += c;
    c = d4 >> 26;
    acc[4] = (uint32_t)d4 & POLY1305_LIMB_MASK;

    // Carry over the modulo boundary
    acc[0] += (uint32_t)c * 5;

    // Reduction of carry overhead
    c = acc[0] >> 26;
    acc[0] &= POLY1305_LIMB_MASK;
    acc[1] += (uint32_t)c;

    // Note that acc[1] may still have bits over 26 set, this will be resolved at the end of the auth function
}

// Canonize our representation to five numbers of 26 bits, by checking whether num - (2^130 - 5) > 0
// Which is the same as num + 5 > 2^130
static void poly1305_canonize(uint32_t num[POLY1305_NUM_LIMBS])
{
    uint32_t new[5];
    uint32_t c;

    c = num[1] >> 26;
    num[1] &= POLY1305_LIMB_MASK;
    num[2] += c;
    c = num[2] >> 26;
    num[2] &= POLY1305_LIMB_MASK;
    num[3] += c;
    c = num[3] >> 26;
    num[3] &= POLY1305_LIMB_MASK;
    num[4] += c;
    c = num[4] >> 26;
    num[4] &= POLY1305_LIMB_MASK;
    num[0] += c * 5;
    c = num[0] >> 26;
    num[0] &= POLY1305_LIMB_MASK;
    num[1] += c;

    new[0] = num[0] + 5;
    c = new[0] >> 26;
    new[0] &= POLY1305_LIMB_MASK;

    new[1] = num[1] + c;
    c = new[1] >> 26;
    new[1] &= POLY1305_LIMB_MASK;

    new[2] = num[2] + c;
    c = new[2] >> 26;
    new[2] &= POLY1305_LIMB_MASK;

    new[3] = num[3] + c;
    c = new[3] >> 26;
    new[3] &= POLY1305_LIMB_MASK;

    new[4] = num[4] + c;
    c = new[4] >> 26;
    new[4] &= POLY1305_LIMB_MASK;

    // If c is set, then num + 5 > 2^130, take new, constant time select
    uint32_t mask = -c;

    // Readable, once per poly1305
    for (uint8_t i = 0; i < POLY1305_NUM_LIMBS; ++i)
    {
        num[i] = (new[i] & mask) | (num[i] & ~mask);
    }
}

static void poly1305_load16(uint32_t num[5], const uint8_t bytes[16])
{
    uint32_t w0 = (uint32_t)bytes[0] | ((uint32_t)bytes[1] << 8) | ((uint32_t)bytes[2] << 16) | ((uint32_t)bytes[3] << 24);
    uint32_t w1 = (uint32_t)bytes[4] | ((uint32_t)bytes[5] << 8) | ((uint32_t)bytes[6] << 16) | ((uint32_t)bytes[7] << 24);
    uint32_t w2 = (uint32_t)bytes[8] | ((uint32_t)bytes[9] << 8) | ((uint32_t)bytes[10] << 16) | ((uint32_t)bytes[11] << 24);
    uint32_t w3 = (uint32_t)bytes[12] | ((uint32_t)bytes[13] << 8) | ((uint32_t)bytes[14] << 16) | ((uint32_t)bytes[15] << 24);

    num[0] = w0 & POLY1305_LIMB_MASK;
    num[1] = ((w0 >> 26) | (w1 << 6)) & POLY1305_LIMB_MASK;
    num[2] = ((w1 >> 20) | (w2 << 12)) & POLY1305_LIMB_MASK;
    num[3] = ((w2 >> 14) | (w3 << 18)) & POLY1305_LIMB_MASK;
    num[4] = (w3 >> 8);
}

static void poly1305_store16(uint8_t bytes[16], const uint32_t num[5])
{
    uint32_t w0 = num[0] | (num[1] << 26);
    uint32_t w1 = (num[1] >> 6) | (num[2] << 20);
    uint32_t w2 = (num[2] >> 12) | (num[3] << 14);
    uint32_t w3 = (num[3] >> 18) | (num[4] << 8);

    // Bit unfortunate
    bytes[0] = (uint8_t)(w0);
    bytes[1] = (uint8_t)(w0 >> 8);
    bytes[2] = (uint8_t)(w0 >> 16);
    bytes[3] = (uint8_t)(w0 >> 24);

    bytes[4] = (uint8_t)(w1);
    bytes[5] = (uint8_t)(w1 >> 8);
    bytes[6] = (uint8_t)(w1 >> 16);
    bytes[7] = (uint8_t)(w1 >> 24);

    bytes[8] = (uint8_t)(w2);
    bytes[9] = (uint8_t)(w2 >> 8);
    bytes[10] = (uint8_t)(w2 >> 16);
    bytes[11] = (uint8_t)(w2 >> 24);

    bytes[12] = (uint8_t)(w3);
    bytes[13] = (uint8_t)(w3 >> 8);
    bytes[14] = (uint8_t)(w3 >> 16);
    bytes[15] = (uint8_t)(w3 >> 24);
}

void poly1305_auth(const uint8_t key[32], const uint8_t *msg, size_t len, uint8_t out_tag[16])
{
    uint8_t r[16], s[16];
    memcpy(r, key, sizeof(r));
    memcpy(s, key + sizeof(r), sizeof(s));

    // Clamping, smaller than 16, then divisible by 4
    r[3] &= 15;
    r[7] &= 15;
    r[11] &= 15;
    r[15] &= 15;

    r[4] &= ~3;
    r[8] &= ~3;
    r[12] &= ~3;

    // And converting to numbers
    uint32_t r_num[5], s_num[5];

    poly1305_load16(r_num, r);
    poly1305_load16(s_num, s);

    // Maybe clear r and s?

    size_t full_rounds = len / 16;

    uint32_t acc[POLY1305_NUM_LIMBS];
    memset(acc, 0, sizeof(acc));

    for (size_t i = 0; i < full_rounds; ++i)
    {
        uint32_t msg_num[POLY1305_NUM_LIMBS];
        poly1305_load16(msg_num, msg + (i * 16));
        msg_num[4] |= (1u << 24);

        poly1305_add(acc, msg_num);
        poly1305_mult(acc, r_num);
    }

    // Last block
    uint8_t msg_cpy[16];
    memset(msg_cpy, 0, 16);
    uint8_t last_block_len = len - full_rounds * 16;
    memcpy(msg_cpy, msg + full_rounds * 16, last_block_len);
    msg_cpy[last_block_len] |= 1u;

    uint32_t msg_num[POLY1305_NUM_LIMBS];
    poly1305_load16(msg_num, msg_cpy);

    poly1305_add(acc, msg_num);
    poly1305_mult(acc, r_num);

    poly1305_add(acc, s_num);

    poly1305_canonize(acc);

    poly1305_store16(out_tag, acc);
}

#ifdef DO_DEBUG

#include <stdio.h>

static void print_tag(const uint8_t tag[16])
{
    for (int i = 0; i < 16; i++)
    {
        printf("%02x ", tag[i]);
    }
    printf("\r\n");
}

uint8_t test_poly1305(void)
{
    uint8_t errors = 0;

    const uint8_t key[32] = {0x85, 0xd6, 0xbe, 0x78, 0x57, 0x55, 0x6d, 0x33, 0x7f, 0x44, 0x52, 0xfe, 0x42, 0xd5, 0x06, 0xa8, 0x01, 0x03, 0x80, 0x8a, 0xfb, 0x0d, 0xb2, 0xfd, 0x4a, 0xbf, 0xf6, 0xaf, 0x41, 0x49, 0xf5, 0x1b};

    const uint8_t msg[] = "Cryptographic Forum Research Group";
    size_t msg_len = sizeof(msg) - 1; // Skip \0

    const uint8_t expected_tag[16] = {0xa8, 0x06, 0x1d, 0xc1, 0x30, 0x51, 0x36, 0xc6, 0xc2, 0x2b, 0x8b, 0xaf, 0x0c, 0x01, 0x27, 0xa9};

    uint8_t out_tag[16];

    poly1305_auth(key, msg, msg_len, out_tag);

    if (memcmp(out_tag, expected_tag, sizeof(expected_tag)))
    {
        printf("POLY1305 TEST 1 FAILED ");
        printf("GOT ");
        print_tag(out_tag);
        printf("EXPECTED ");
        print_tag(expected_tag);

        errors += 1;
    }

    if (errors)
    {
        printf("POLY1305 TEST FAILED WITH %hu ERRORS\r\n", errors);
    }
    else
    {
        printf("ALL POLY1305 TESTS PASSED\r\n");
    }

    return errors;
}

#endif /* DO_DEBUG */