/*
 * Copyright (c) 2026 Kamil Zdancewicz
 * SPDX-License-Identifier: MIT
 */

// This implementation assumes a little-endian architecture order

/*
 * Design of the ChaCha20-Poly1305 and the test come from: https://datatracker.ietf.org/doc/html/rfc8439
 */

#pragma once

#include <string.h>
#include <stdint.h>

#ifdef DO_DEBUG
uint8_t test_poly1305_key_gen(void);
#endif /* DO_DEBUG */