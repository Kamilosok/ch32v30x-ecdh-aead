/*
 * Copyright (c) 2026 Kamil Zdancewicz
 * SPDX-License-Identifier: MIT
 */

#include <stdio.h>
#include <string.h>
#include <debug.h>
#include <common.h>

#include <entropy.h>
// Temp for testing
#include <../src/chacha.h>
#include <inttypes.h>

static void print_state_hex(const chacha_state_t *state)
{
    printf("State:\r\n");
    for (uint8_t i = 0; i < 4; ++i)
    {
        for (uint8_t j = 0; j < 4; ++j)
        {
            printf("%8lx ", state->data[4 * i + j]);
        }
        printf("\r\n");
    }
    printf("\r\n");
}

static void print_stream_hex(const uint8_t stream[64])
{
    printf("Stream:\r\n");
    for (uint8_t i = 0; i < 16; ++i)
    {
        uint32_t val = load32_le(&stream[4 * i]);
        printf("%8lx ", val);
        if ((i + 1) % 4 == 0)
        {
            printf("\r\n");
        }
    }
    printf("\r\n");
}

void test_chacha20(void)
{
    const uint8_t key[32] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f};

    const uint32_t counter = 1;

    const uint8_t nonce[12] = {
        0x00, 0x00, 0x00, 0x09,
        0x00, 0x00, 0x00, 0x4a,
        0x00, 0x00, 0x00, 0x00};

    chacha_state_t init_state;
    uint8_t stream[64];

    chacha_init_state(key, counter, nonce, &init_state);
    print_state_hex(&init_state);

    chacha20_block_serialized(key, counter, nonce, stream);
    // Produces a stream from a key, a keystream if you will
    print_stream_hex(stream);
}

int main(void)
{
    NVIC_PriorityGroupConfig(NVIC_PriorityGroup_2);
    SystemCoreClockUpdate();
    Delay_Init();
    USART_Printf_Init(115200);
    setvbuf(stdout, NULL, _IONBF, 0);

    printf("SystemClk:%lu\r\n", SystemCoreClock);
    printf("ChipID:%08lu\r\n", DBGMCU_GetCHIPID());

    entropy_init();

    while (1)
    {
        test_chacha20();

        Delay_Ms(5000);
    }
}