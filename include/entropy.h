/*
 * Copyright (c) 2026 Kamil Zdancewicz
 * SPDX-License-Identifier: MIT
 */

#pragma once

#include <ch32v30x_rng.h>
#include <assert.h>

#define ENTROPY_WORD_SIZE sizeof(uint32_t)

// If size is more than uint8_t can store
// then pointers will simply overflow and cap automatically
#ifndef ENTROPY_POOL_SIZE
#define ENTROPY_POOL_SIZE ((1u << 4)) // 16
#endif

// One-free ring buffer
#define ENTROPY_POOL_BYTES (ENTROPY_WORD_SIZE * (ENTROPY_POOL_SIZE - 1))

static_assert(ENTROPY_POOL_BYTES >= 32, "ENTROPY POOL TOO SMALL");

void entropy_init(void);

uint8_t entropy_ready(void);

uint32_t get_entropy(void);