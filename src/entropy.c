/*
 * Copyright (c) 2026 Kamil Zdancewicz
 * SPDX-License-Identifier: MIT
 */

#include <entropy.h>
#include <stdio.h>

// TEMP, check pool size
static volatile uint8_t entropy_readiness = 0;

// TODO: ring buffer instead of size 1
static volatile uint32_t entropy_pool;

[[gnu::interrupt]]
void RNG_IRQHandler(void)
{
    printf("INT\r\n");
    /* The rng wrappers are kinda iffy, IT and Flag status functions are the same,
     * but there is no DRDY interrupt, despite them checking the same Status Register,
     * thus I'll be treating everything as flags here.
     */

    // TODO: Add error management
    if (RNG_GetFlagStatus(RNG_FLAG_CECS) == SET)
    {
        printf("Clock error!\r\n");
        RNG_ClearFlag(RNG_FLAG_CECS);
    }

    if (RNG_GetFlagStatus(RNG_FLAG_SECS) == SET)
    {
        printf("Seed error!\r\n");
        RNG_ClearFlag(RNG_FLAG_SECS);
    }

    // Probably don't go further with errors

    if (RNG_GetFlagStatus(RNG_FLAG_DRDY) == SET)
    {
        // Read also clears DRDY flag
        if (!entropy_readiness)
        {
            entropy_pool = (uint32_t)RNG->DR;
            entropy_readiness = 1;
        }
        else
        {
            RNG_ClearFlag(RNG_FLAG_DRDY);
            RNG_ITConfig(DISABLE);
        }
    }
}

void entropy_init()
{
    NVIC_InitTypeDef NVIC_InitStructure = {0};
    NVIC_InitStructure.NVIC_IRQChannel = RNG_IRQn;
    NVIC_InitStructure.NVIC_IRQChannelPreemptionPriority = 1;
    NVIC_InitStructure.NVIC_IRQChannelSubPriority = 1;
    NVIC_InitStructure.NVIC_IRQChannelCmd = ENABLE;
    NVIC_Init(&NVIC_InitStructure);
    RCC_AHBPeriphClockCmd(RCC_AHBPeriph_RNG, ENABLE);
    RCC_RNGCLKConfig(RCC_RNGCLKSource_SYSCLK);

    RNG_ITConfig(ENABLE);
    RNG_Cmd(ENABLE);
}

uint8_t entropy_ready(void)
{
    return entropy_readiness;
}

uint32_t get_entropy(void)
{
    __disable_irq();
    entropy_readiness = 0;
    uint32_t val = entropy_pool;
    RNG_ITConfig(ENABLE);
    __enable_irq();

    return val;
}
