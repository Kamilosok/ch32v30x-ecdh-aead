/*
 * Copyright (c) 2026 Kamil Zdancewicz
 * SPDX-License-Identifier: MIT
 */

#include <stdio.h>
#include <string.h>
#include <debug.h>
#include <common.h>

#include <entropy.h>
#include <inttypes.h>

#ifdef DO_DEBUG
#include <../src/chacha.h>
#include <../src/poly1305.h>
#include <aead.h>
#endif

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

#ifdef DO_DEBUG
    Delay_Ms(10);
    test_chacha20();
    test_poly1305();
    test_poly1305_key_gen();
#endif /* DO_DEBUG */

    while (1)
    {

        printf(".");
        Delay_Ms(1000);
    }
}