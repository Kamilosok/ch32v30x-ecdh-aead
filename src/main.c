/*
 * Copyright (c) 2026 Kamil Zdancewicz
 * SPDX-License-Identifier: MIT
 */

#include <stdio.h>
#include <string.h>
#include <debug.h>

#include <entropy.h>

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
        Delay_Ms(100);

        if (entropy_ready())
        {
            printf("%lu\r\n", get_entropy());
        }
    }
}