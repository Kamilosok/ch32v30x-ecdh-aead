/*
 * Copyright (c) 2026 Kamil Zdancewicz
 * SPDX-License-Identifier: MIT
 */

#pragma once

#include <stdint.h>

uint32_t load32_le(const uint8_t *src);

void store32_le(uint8_t *dst, uint32_t val);