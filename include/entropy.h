/*
 * Copyright (c) 2026 Kamil Zdancewicz
 * SPDX-License-Identifier: MIT
 */

#pragma once

#include <ch32v30x_rng.h>

void entropy_init(void);

uint8_t entropy_ready(void);

uint32_t get_entropy(void);