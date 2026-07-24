/*
 * Copyright (c) 2026 Kamil Zdancewicz
 * SPDX-License-Identifier: MIT
 */

#include <entropy.h>
#include <stdio.h>

// V4F may support atomic instructions, but adding a 4-byte number as a size guardian
// would result in no space savings and additional complexity
static volatile uint32_t entropy_pool[ENTROPY_POOL_SIZE];
static volatile uint8_t entropy_head = 0;
static volatile uint8_t entropy_tail = 0;

static inline void insert_entropy(uint32_t num)
{
    uint8_t next_head = (entropy_head + 1) & (ENTROPY_POOL_SIZE - 1);

    if (next_head != entropy_tail)
    {
        entropy_pool[entropy_head] = num;
        entropy_head = next_head;
    }
    else // Full pool
    {
        // If the generator is smart, number generated now won't be wasted
        RNG_ITConfig(DISABLE);
    }
}

static inline uint32_t extract_entropy(void)
{
    // Busy wait
    while (entropy_head == entropy_tail)
    {
        __NOP();
    }

    uint32_t num = entropy_pool[entropy_tail];

    entropy_tail = (entropy_tail + 1) & (ENTROPY_POOL_SIZE - 1);

    // Always enable generation of more numbers
    RNG_ITConfig(ENABLE);

    return num;
}

[[gnu::interrupt]]
void RNG_IRQHandler(void)
{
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
        uint32_t random_num = (uint32_t)RNG->DR;
        insert_entropy(random_num);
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
    return (entropy_tail != entropy_head);
}

uint32_t get_entropy(void)
{
    return extract_entropy();
}
