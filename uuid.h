/*
 * MIT License
 *
 * Copyright (c) 2025 Yanujz
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in all
 * copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE OF LIABILITY,
 * WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 */

/**
 * @file uuid.h
 * @brief RFC 4122 / RFC 9562 UUID library — versions 1, 3, 4, 5, 7.
 *
 * All five UUID versions are supported:
 *   - v1: Gregorian time + random node (privacy-safe, no MAC address leak)
 *   - v3: MD5  name-based (deterministic for a given namespace + name)
 *   - v4: Cryptographically random (OS CSPRNG on all platforms)
 *   - v5: SHA-1 name-based (deterministic, preferred over v3)
 *   - v7: Unix-ms timestamp + random (RFC 9562; monotonic, lexicographically sortable)
 *
 * No external dependencies — MD5 and SHA-1 are embedded.
 * Thread-safe: all shared state is protected with C11 atomics.
 *
 * Platform support:
 *   - Linux   : getrandom(2), fallback to /dev/urandom
 *   - macOS   : arc4random_buf(3)
 *   - Windows : BCryptGenRandom
 *   - Other   : /dev/urandom
 */

#ifndef UUID_H
#define UUID_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* =========================================================================
 * Types
 * ========================================================================= */

/**
 * @brief Binary UUID: 16 bytes in network (big-endian) byte order.
 *
 * This is the canonical in-memory form. Use uuid_format() / uuid_parse()
 * to convert to/from the human-readable string form.
 */
typedef struct {
    uint8_t b[16];
} uuid_raw_t;

/**
 * @brief Hyphenated UUID string: "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx\0"
 * 36 printable characters + NUL = 37 bytes.
 */
typedef char uuid_str_t[37];

/**
 * @brief Compact UUID string (no hyphens): "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\0"
 * 32 printable characters + NUL = 33 bytes.
 */
typedef char uuid_compact_t[33];

/* =========================================================================
 * Well-known namespace UUIDs (RFC 4122 Appendix C)
 * ========================================================================= */

/** DNS namespace:  6ba7b810-9dad-11d1-80b4-00c04fd430c8 */
extern const uuid_raw_t UUID_NS_DNS;

/** URL namespace:  6ba7b811-9dad-11d1-80b4-00c04fd430c8 */
extern const uuid_raw_t UUID_NS_URL;

/** OID namespace:  6ba7b812-9dad-11d1-80b4-00c04fd430c8 */
extern const uuid_raw_t UUID_NS_OID;

/** X.500 namespace: 6ba7b814-9dad-11d1-80b4-00c04fd430c8 */
extern const uuid_raw_t UUID_NS_X500;

/** Nil UUID: 00000000-0000-0000-0000-000000000000 */
extern const uuid_raw_t UUID_NIL;

/** Max UUID: ffffffff-ffff-ffff-ffff-ffffffffffff (RFC 9562) */
extern const uuid_raw_t UUID_MAX;

/* =========================================================================
 * Generation
 * ========================================================================= */

/**
 * @brief Generate a UUID version 1 (Gregorian time-based, RFC 4122 §4.2).
 *
 * The 60-bit timestamp is derived from the system clock at 100 ns resolution.
 * A random 48-bit node ID with the multicast bit set is generated once per
 * process lifetime (no MAC address is ever read — privacy-safe).
 * A random 14-bit clock sequence guards against clock set-backs.
 *
 * @return New v1 UUID.
 */
uuid_raw_t uuid_v1(void);

/**
 * @brief Generate a UUID version 3 (MD5 name-based, RFC 4122 §4.3).
 *
 * Deterministic: the same namespace + name always produces the same UUID.
 * Prefer v5 (SHA-1) for new designs; v3 is provided for compatibility.
 *
 * @param ns   Namespace UUID (e.g. &UUID_NS_DNS, &UUID_NS_URL).
 * @param name Pointer to name bytes.
 * @param len  Number of bytes in name.
 * @return Deterministic v3 UUID.
 */
uuid_raw_t uuid_v3(const uuid_raw_t *ns, const void *name, size_t len);

/**
 * @brief Generate a UUID version 4 (random, RFC 4122 §4.4).
 *
 * Uses the OS cryptographic random source on every call:
 *   - Linux  : getrandom(2) / /dev/urandom
 *   - macOS  : arc4random_buf(3)
 *   - Windows: BCryptGenRandom
 *
 * @return New v4 UUID.
 */
uuid_raw_t uuid_v4(void);

/**
 * @brief Generate a UUID version 5 (SHA-1 name-based, RFC 4122 §4.3).
 *
 * Deterministic: the same namespace + name always produces the same UUID.
 * Preferred over v3 (MD5) for new designs.
 *
 * @param ns   Namespace UUID (e.g. &UUID_NS_URL).
 * @param name Pointer to name bytes.
 * @param len  Number of bytes in name.
 * @return Deterministic v5 UUID.
 */
uuid_raw_t uuid_v5(const uuid_raw_t *ns, const void *name, size_t len);

/**
 * @brief Generate a UUID version 7 (Unix timestamp + random, RFC 9562 §5.7).
 *
 * Layout (128 bits):
 *   [47:0]  Unix timestamp in milliseconds
 *   [51:48] Version field = 0x7
 *   [63:52] Monotonic sub-ms sequence (12 bits, incremented within same ms)
 *   [65:64] Variant field = 0b10
 *   [127:66] Cryptographically random (62 bits)
 *
 * Properties:
 *   - Lexicographically sortable by creation time.
 *   - Strictly monotonic even at high generation rates within the same process.
 *   - Random tail provides strong uniqueness guarantees.
 *
 * @return New v7 UUID.
 */
uuid_raw_t uuid_v7(void);

/* =========================================================================
 * Formatting
 * ========================================================================= */

/**
 * @brief Format a binary UUID as a lowercase hyphenated string.
 *
 * Example output: "550e8400-e29b-41d4-a716-446655440000"
 *
 * @param uuid Source binary UUID. Must not be NULL.
 * @param out  Output buffer of at least 37 bytes (uuid_str_t).
 * @return Pointer to out (for convenient chaining).
 */
char *uuid_format(const uuid_raw_t *uuid, uuid_str_t out);

/**
 * @brief Format a binary UUID as an UPPERCASE hyphenated string.
 *
 * Example output: "550E8400-E29B-41D4-A716-446655440000"
 *
 * @param uuid Source binary UUID. Must not be NULL.
 * @param out  Output buffer of at least 37 bytes (uuid_str_t).
 * @return Pointer to out.
 */
char *uuid_format_upper(const uuid_raw_t *uuid, uuid_str_t out);

/**
 * @brief Format a binary UUID as a lowercase compact string (no hyphens).
 *
 * Example output: "550e8400e29b41d4a716446655440000"
 *
 * @param uuid Source binary UUID. Must not be NULL.
 * @param out  Output buffer of at least 33 bytes (uuid_compact_t).
 * @return Pointer to out.
 */
char *uuid_format_compact(const uuid_raw_t *uuid, uuid_compact_t out);

/* =========================================================================
 * Parsing
 * ========================================================================= */

/**
 * @brief Parse a UUID string into binary form.
 *
 * Accepts:
 *   - Hyphenated form (36 chars): "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
 *   - Compact form   (32 chars): "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
 * Both uppercase and lowercase hex digits are accepted.
 * Leading/trailing whitespace is NOT tolerated.
 *
 * @param str  NUL-terminated input string.
 * @param out  Output binary UUID; written only on success.
 * @return true on success, false on any parse error.
 */
bool uuid_parse(const char *str, uuid_raw_t *out);

/* =========================================================================
 * Inspection & comparison
 * ========================================================================= */

/** @return true if uuid equals the nil UUID (all zero bytes). */
bool uuid_is_nil(const uuid_raw_t *uuid);

/** @return true if uuid equals the max UUID (all 0xFF bytes, RFC 9562). */
bool uuid_is_max(const uuid_raw_t *uuid);

/**
 * @brief Compare two UUIDs byte-by-byte (big-endian order).
 * @return Negative if a < b, 0 if a == b, positive if a > b.
 *         (Same semantics as memcmp.)
 */
int uuid_cmp(const uuid_raw_t *a, const uuid_raw_t *b);

/** @return true if a and b are byte-for-byte identical. */
bool uuid_equal(const uuid_raw_t *a, const uuid_raw_t *b);

/**
 * @brief Extract the version number from a UUID.
 * @return 1–8 for standard versions, 0 if the variant is not RFC 4122/9562.
 */
int uuid_version(const uuid_raw_t *uuid);

/**
 * @brief Extract the variant from a UUID.
 * @return 0 = NCS backward compat
 *         1 = RFC 4122 / RFC 9562  (standard)
 *         2 = Microsoft backward compat
 *         3 = Reserved
 */
int uuid_variant(const uuid_raw_t *uuid);

/* =========================================================================
 * Legacy compatibility
 * ========================================================================= */

/**
 * @brief Original API: generate a v4 UUID as a hyphenated string.
 *
 * Kept for backward compatibility. Equivalent to:
 *   uuid_raw_t r = uuid_v4();
 *   uuid_format(&r, *uuid);
 *
 * @param uuid Pointer to a uuid_t buffer.
 * @return Pointer to uuid.
 */
typedef char uuid_t[37];
uuid_t *uuid_gen(uuid_t *uuid);

#ifdef __cplusplus
}
#endif
#endif /* UUID_H */