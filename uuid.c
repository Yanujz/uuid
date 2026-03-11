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
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 */

/*
 * Pull in POSIX.1-2008 + GNU extensions for getrandom, O_CLOEXEC,
 * clock_gettime, etc.  Must appear before any system header.
 */
#if !defined(_GNU_SOURCE) && !defined(_WIN32)
#  define _GNU_SOURCE
#endif

#include "uuid.h"

#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <time.h>

/* =========================================================================
 * Platform detection & CSPRNG
 * ========================================================================= */

#if defined(_WIN32)
#  define WIN32_LEAN_AND_MEAN
#  include <windows.h>
#  include <bcrypt.h>
#  pragma comment(lib, "bcrypt.lib")

static void csprng_fill(void *buf, size_t len)
{
    BCryptGenRandom(NULL, (PUCHAR)buf, (ULONG)len,
                    BCRYPT_USE_SYSTEM_PREFERRED_RNG);
}

static uint64_t clock_100ns(void)
{
    FILETIME ft;
    GetSystemTimeAsFileTime(&ft);
    /* FILETIME: 100 ns intervals since 1601-01-01.
       UUID epoch: 1582-10-15.  Delta = 5,748,192,000,000,000 × 100 ns. */
    uint64_t t = ((uint64_t)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
    return t + UINT64_C(5748192000000000);
}

static uint64_t clock_unix_ms(void)
{
    FILETIME ft;
    GetSystemTimeAsFileTime(&ft);
    uint64_t t = ((uint64_t)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
    /* Convert from 100 ns since 1601-01-01 to ms since 1970-01-01 */
    t -= UINT64_C(116444736000000000);
    return t / 10000ULL;
}

#elif defined(__APPLE__) || defined(__OpenBSD__) || defined(__FreeBSD__) || \
      defined(__NetBSD__)
#  include <stdlib.h>   /* arc4random_buf */

static void csprng_fill(void *buf, size_t len)
{
    arc4random_buf(buf, len);
}

static uint64_t clock_100ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    /* 100 ns intervals since UUID epoch (1582-10-15) */
    return (uint64_t)ts.tv_sec  * UINT64_C(10000000)
         + (uint64_t)ts.tv_nsec / 100ULL
         + UINT64_C(122192928000000000);
}

static uint64_t clock_unix_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL;
}

#else  /* Linux and other POSIX */
#  include <errno.h>
#  include <fcntl.h>
#  include <sys/random.h>   /* getrandom – glibc 2.25+, Linux 3.17+ */
#  include <unistd.h>

static void csprng_fill(void *buf, size_t len)
{
    uint8_t  *p   = (uint8_t *)buf;
    size_t    rem = len;

    while (rem > 0) {
        ssize_t n = getrandom(p, rem, 0);
        if (n > 0) {
            p   += (size_t)n;
            rem -= (size_t)n;
        } else if (n < 0 && errno == EINTR) {
            continue;
        } else {
            /* getrandom unavailable — fall back to /dev/urandom */
            int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
            if (fd < 0) return;
            while (rem > 0) {
                ssize_t r = read(fd, p, rem);
                if (r > 0) { p += (size_t)r; rem -= (size_t)r; }
                else if (r < 0 && errno == EINTR) continue;
                else break;
            }
            close(fd);
            break;
        }
    }
}

static uint64_t clock_100ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return (uint64_t)ts.tv_sec  * UINT64_C(10000000)
         + (uint64_t)ts.tv_nsec / 100ULL
         + UINT64_C(122192928000000000);
}

static uint64_t clock_unix_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL;
}
#endif

/* =========================================================================
 * Well-known constants
 * ========================================================================= */

const uuid_raw_t UUID_NIL  = {{ 0 }};
const uuid_raw_t UUID_MAX  = {{
    0xff,0xff,0xff,0xff, 0xff,0xff, 0xff,0xff,
    0xff,0xff, 0xff,0xff,0xff,0xff,0xff,0xff
}};

/* RFC 4122 Appendix C namespace UUIDs */
const uuid_raw_t UUID_NS_DNS = {{
    0x6b,0xa7,0xb8,0x10, 0x9d,0xad, 0x11,0xd1,
    0x80,0xb4, 0x00,0xc0,0x4f,0xd4,0x30,0xc8
}};
const uuid_raw_t UUID_NS_URL = {{
    0x6b,0xa7,0xb8,0x11, 0x9d,0xad, 0x11,0xd1,
    0x80,0xb4, 0x00,0xc0,0x4f,0xd4,0x30,0xc8
}};
const uuid_raw_t UUID_NS_OID = {{
    0x6b,0xa7,0xb8,0x12, 0x9d,0xad, 0x11,0xd1,
    0x80,0xb4, 0x00,0xc0,0x4f,0xd4,0x30,0xc8
}};
const uuid_raw_t UUID_NS_X500 = {{
    0x6b,0xa7,0xb8,0x14, 0x9d,0xad, 0x11,0xd1,
    0x80,0xb4, 0x00,0xc0,0x4f,0xd4,0x30,0xc8
}};

/* =========================================================================
 * Embedded MD5 (RFC 1321) — used by uuid_v3
 * ========================================================================= */

typedef struct { uint32_t s[4]; uint32_t c[2]; uint8_t buf[64]; } md5_ctx;

/* clang-format off */
static const uint32_t K[64] = {
    0xd76aa478,0xe8c7b756,0x242070db,0xc1bdceee,0xf57c0faf,0x4787c62a,0xa8304613,0xfd469501,
    0x698098d8,0x8b44f7af,0xffff5bb1,0x895cd7be,0x6b901122,0xfd987193,0xa679438e,0x49b40821,
    0xf61e2562,0xc040b340,0x265e5a51,0xe9b6c7aa,0xd62f105d,0x02441453,0xd8a1e681,0xe7d3fbc8,
    0x21e1cde6,0xc33707d6,0xf4d50d87,0x455a14ed,0xa9e3e905,0xfcefa3f8,0x676f02d9,0x8d2a4c8a,
    0xfffa3942,0x8771f681,0x6d9d6122,0xfde5380c,0xa4beea44,0x4bdecfa9,0xf6bb4b60,0xbebfbc70,
    0x289b7ec6,0xeaa127fa,0xd4ef3085,0x04881d05,0xd9d4d039,0xe6db99e5,0x1fa27cf8,0xc4ac5665,
    0xf4292244,0x432aff97,0xab9423a7,0xfc93a039,0x655b59c3,0x8f0ccc92,0xffeff47d,0x85845dd1,
    0x6fa87e4f,0xfe2ce6e0,0xa3014314,0x4e0811a1,0xf7537e82,0xbd3af235,0x2ad7d2bb,0xeb86d391,
};
/* clang-format on */

#define ROTL32(x, n) (((x) << (n)) | ((x) >> (32 - (n))))
#define MD5_F(b, c, d) (((b) & (c)) | ((~(b)) & (d)))
#define MD5_G(b, c, d) (((b) & (d)) | ((c) & (~(d))))
#define MD5_H(b, c, d) ((b) ^ (c) ^ (d))
#define MD5_I(b, c, d) ((c) ^ ((b) | (~(d))))

static void md5_compress(uint32_t s[4], const uint8_t blk[64])
{
    uint32_t a = s[0], b = s[1], c = s[2], d = s[3], x[16];
    for (int i = 0; i < 16; i++)
        x[i] = (uint32_t)blk[i*4]       | ((uint32_t)blk[i*4+1] <<  8)
              | ((uint32_t)blk[i*4+2] << 16) | ((uint32_t)blk[i*4+3] << 24);

#define R1(a,b,c,d,k,sh,i) (a) = (b)+ROTL32((a)+MD5_F(b,c,d)+x[k]+K[i],(sh))
#define R2(a,b,c,d,k,sh,i) (a) = (b)+ROTL32((a)+MD5_G(b,c,d)+x[k]+K[i],(sh))
#define R3(a,b,c,d,k,sh,i) (a) = (b)+ROTL32((a)+MD5_H(b,c,d)+x[k]+K[i],(sh))
#define R4(a,b,c,d,k,sh,i) (a) = (b)+ROTL32((a)+MD5_I(b,c,d)+x[k]+K[i],(sh))

    R1(a,b,c,d, 0, 7, 0); R1(d,a,b,c, 1,12, 1); R1(c,d,a,b, 2,17, 2); R1(b,c,d,a, 3,22, 3);
    R1(a,b,c,d, 4, 7, 4); R1(d,a,b,c, 5,12, 5); R1(c,d,a,b, 6,17, 6); R1(b,c,d,a, 7,22, 7);
    R1(a,b,c,d, 8, 7, 8); R1(d,a,b,c, 9,12, 9); R1(c,d,a,b,10,17,10); R1(b,c,d,a,11,22,11);
    R1(a,b,c,d,12, 7,12); R1(d,a,b,c,13,12,13); R1(c,d,a,b,14,17,14); R1(b,c,d,a,15,22,15);

    R2(a,b,c,d, 1, 5,16); R2(d,a,b,c, 6, 9,17); R2(c,d,a,b,11,14,18); R2(b,c,d,a, 0,20,19);
    R2(a,b,c,d, 5, 5,20); R2(d,a,b,c,10, 9,21); R2(c,d,a,b,15,14,22); R2(b,c,d,a, 4,20,23);
    R2(a,b,c,d, 9, 5,24); R2(d,a,b,c,14, 9,25); R2(c,d,a,b, 3,14,26); R2(b,c,d,a, 8,20,27);
    R2(a,b,c,d,13, 5,28); R2(d,a,b,c, 2, 9,29); R2(c,d,a,b, 7,14,30); R2(b,c,d,a,12,20,31);

    R3(a,b,c,d, 5, 4,32); R3(d,a,b,c, 8,11,33); R3(c,d,a,b,11,16,34); R3(b,c,d,a,14,23,35);
    R3(a,b,c,d, 1, 4,36); R3(d,a,b,c, 4,11,37); R3(c,d,a,b, 7,16,38); R3(b,c,d,a,10,23,39);
    R3(a,b,c,d,13, 4,40); R3(d,a,b,c, 0,11,41); R3(c,d,a,b, 3,16,42); R3(b,c,d,a, 6,23,43);
    R3(a,b,c,d, 9, 4,44); R3(d,a,b,c,12,11,45); R3(c,d,a,b,15,16,46); R3(b,c,d,a, 2,23,47);

    R4(a,b,c,d, 0, 6,48); R4(d,a,b,c, 7,10,49); R4(c,d,a,b,14,15,50); R4(b,c,d,a, 5,21,51);
    R4(a,b,c,d,12, 6,52); R4(d,a,b,c, 3,10,53); R4(c,d,a,b,10,15,54); R4(b,c,d,a, 1,21,55);
    R4(a,b,c,d, 8, 6,56); R4(d,a,b,c,15,10,57); R4(c,d,a,b, 6,15,58); R4(b,c,d,a,13,21,59);
    R4(a,b,c,d, 4, 6,60); R4(d,a,b,c,11,10,61); R4(c,d,a,b, 2,15,62); R4(b,c,d,a, 9,21,63);
#undef R1
#undef R2
#undef R3
#undef R4

    s[0] += a; s[1] += b; s[2] += c; s[3] += d;
}

static void md5_init(md5_ctx *ctx)
{
    ctx->s[0] = 0x67452301u; ctx->s[1] = 0xefcdab89u;
    ctx->s[2] = 0x98badcfeu; ctx->s[3] = 0x10325476u;
    ctx->c[0] = ctx->c[1]  = 0;
}

static void md5_update(md5_ctx *ctx, const uint8_t *data, size_t len)
{
    uint32_t idx  = (ctx->c[0] >> 3) & 0x3F;
    ctx->c[0]    += (uint32_t)(len << 3);
    if (ctx->c[0] < (uint32_t)(len << 3)) ctx->c[1]++;
    ctx->c[1]    += (uint32_t)(len >> 29);
    uint32_t part = 64 - idx;
    size_t   i    = 0;
    if (len >= part) {
        memcpy(&ctx->buf[idx], data, part);
        md5_compress(ctx->s, ctx->buf);
        for (i = part; i + 63 < len; i += 64)
            md5_compress(ctx->s, data + i);
        idx = 0;
    }
    memcpy(&ctx->buf[idx], data + i, len - i);
}

static void md5_final(md5_ctx *ctx, uint8_t dig[16])
{
    static const uint8_t pad[64] = {0x80};
    uint8_t bits[8];
    for (int i = 0; i < 4; i++) {
        bits[i]   = (uint8_t)(ctx->c[0] >> (8 * i));
        bits[i+4] = (uint8_t)(ctx->c[1] >> (8 * i));
    }
    uint32_t idx     = (ctx->c[0] >> 3) & 0x3F;
    uint32_t pad_len = (idx < 56) ? (56 - idx) : (120 - idx);
    md5_update(ctx, pad, pad_len);
    md5_update(ctx, bits, 8);
    for (int i = 0; i < 4; i++) {
        dig[i*4]   = (uint8_t)(ctx->s[i]);
        dig[i*4+1] = (uint8_t)(ctx->s[i] >>  8);
        dig[i*4+2] = (uint8_t)(ctx->s[i] >> 16);
        dig[i*4+3] = (uint8_t)(ctx->s[i] >> 24);
    }
}

/* =========================================================================
 * Embedded SHA-1 (FIPS 180-4) — used by uuid_v5
 * ========================================================================= */

typedef struct { uint32_t s[5]; uint32_t c[2]; uint8_t buf[64]; } sha1_ctx;

#define SHA1_ROTL(x, n) (((x) << (n)) | ((x) >> (32 - (n))))

static void sha1_compress(uint32_t s[5], const uint8_t blk[64])
{
    uint32_t w[80];
    for (int i = 0; i < 16; i++)
        w[i] = ((uint32_t)blk[i*4]   << 24) | ((uint32_t)blk[i*4+1] << 16)
             | ((uint32_t)blk[i*4+2] <<  8) |  (uint32_t)blk[i*4+3];
    for (int i = 16; i < 80; i++)
        w[i] = SHA1_ROTL(w[i-3] ^ w[i-8] ^ w[i-14] ^ w[i-16], 1);

    uint32_t a=s[0], b=s[1], c=s[2], d=s[3], e=s[4], t;
    for (int i = 0; i < 80; i++) {
        if      (i < 20) t = SHA1_ROTL(a,5)+((b&c)|((~b)&d))    +e+w[i]+0x5a827999u;
        else if (i < 40) t = SHA1_ROTL(a,5)+(b^c^d)              +e+w[i]+0x6ed9eba1u;
        else if (i < 60) t = SHA1_ROTL(a,5)+((b&c)|(b&d)|(c&d)) +e+w[i]+0x8f1bbcdcu;
        else             t = SHA1_ROTL(a,5)+(b^c^d)              +e+w[i]+0xca62c1d6u;
        e=d; d=c; c=SHA1_ROTL(b,30); b=a; a=t;
    }
    s[0]+=a; s[1]+=b; s[2]+=c; s[3]+=d; s[4]+=e;
}

static void sha1_init(sha1_ctx *ctx)
{
    ctx->s[0]=0x67452301u; ctx->s[1]=0xefcdab89u; ctx->s[2]=0x98badcfeu;
    ctx->s[3]=0x10325476u; ctx->s[4]=0xc3d2e1f0u;
    ctx->c[0] = ctx->c[1] = 0;
}

static void sha1_update(sha1_ctx *ctx, const uint8_t *data, size_t len)
{
    uint32_t idx  = (ctx->c[0] >> 3) & 0x3F;
    ctx->c[0]    += (uint32_t)(len << 3);
    if (ctx->c[0] < (uint32_t)(len << 3)) ctx->c[1]++;
    ctx->c[1]    += (uint32_t)(len >> 29);
    uint32_t part = 64 - idx;
    size_t   i    = 0;
    if (len >= part) {
        memcpy(&ctx->buf[idx], data, part);
        sha1_compress(ctx->s, ctx->buf);
        for (i = part; i + 63 < len; i += 64)
            sha1_compress(ctx->s, data + i);
        idx = 0;
    }
    memcpy(&ctx->buf[idx], data + i, len - i);
}

static void sha1_final(sha1_ctx *ctx, uint8_t dig[20])
{
    static const uint8_t pad[64] = {0x80};
    uint8_t bits[8];
    for (int i = 0; i < 4; i++) {
        bits[i]   = (uint8_t)(ctx->c[1] >> (24 - 8*i));
        bits[i+4] = (uint8_t)(ctx->c[0] >> (24 - 8*i));
    }
    uint32_t idx     = (ctx->c[0] >> 3) & 0x3F;
    uint32_t pad_len = (idx < 56) ? (56 - idx) : (120 - idx);
    sha1_update(ctx, pad, pad_len);
    sha1_update(ctx, bits, 8);
    for (int i = 0; i < 5; i++) {
        dig[i*4]   = (uint8_t)(ctx->s[i] >> 24);
        dig[i*4+1] = (uint8_t)(ctx->s[i] >> 16);
        dig[i*4+2] = (uint8_t)(ctx->s[i] >>  8);
        dig[i*4+3] = (uint8_t)(ctx->s[i]);
    }
}

/* =========================================================================
 * UUID version 1 — Gregorian time + random node (RFC 4122 §4.2)
 * ========================================================================= */

/*
 * v1 state is initialised once and then guarded by atomic flags.
 * The node ID is random (multicast bit set) — no MAC address is ever read.
 * The clock sequence is random and incremented on each call to ensure
 * monotonicity when the clock resolution is coarser than the generation rate.
 */
static _Atomic bool    v1_init_done = false;
static uint8_t         v1_node[6];       /* 48-bit random node, set once */
static _Atomic uint32_t v1_clk_seq;      /* 14-bit clock sequence          */
static _Atomic uint64_t v1_last_ts;      /* last timestamp, detect roll-back */

uuid_raw_t uuid_v1(void)
{
    /* One-time initialisation — benign race: both writers produce valid data */
    if (!atomic_load_explicit(&v1_init_done, memory_order_acquire)) {
        uint8_t rnd[8];
        csprng_fill(rnd, sizeof(rnd));
        memcpy(v1_node, rnd, 6);
        v1_node[0] |= 0x01u;   /* set multicast bit — marks as non-MAC node */
        atomic_store_explicit(&v1_clk_seq,
            (uint32_t)(rnd[6] | ((uint32_t)rnd[7] << 8)) & 0x3FFFu,
            memory_order_relaxed);
        atomic_store_explicit(&v1_last_ts, 0, memory_order_relaxed);
        atomic_store_explicit(&v1_init_done, true, memory_order_release);
    }

    uint64_t ts = clock_100ns();

    /* If the clock went backwards or hasn't advanced, increment clock seq */
    uint64_t last = atomic_load_explicit(&v1_last_ts, memory_order_relaxed);
    if (ts <= last) {
        atomic_fetch_add_explicit(&v1_clk_seq, 1, memory_order_relaxed);
        ts = last + 1;
    }
    atomic_store_explicit(&v1_last_ts, ts, memory_order_relaxed);

    uint32_t clk = atomic_load_explicit(&v1_clk_seq, memory_order_relaxed)
                   & 0x3FFFu;

    /*
     * UUID v1 timestamp layout (60-bit, network order):
     *   time_low          [31:0]   → bytes [0..3]
     *   time_mid          [47:32]  → bytes [4..5]
     *   time_hi_and_version[59:48] → bytes [6..7]  (top 4 bits = version)
     */
    uint32_t time_low  = (uint32_t)(ts & 0xFFFFFFFFu);
    uint16_t time_mid  = (uint16_t)((ts >> 32) & 0xFFFFu);
    uint16_t time_hi   = (uint16_t)((ts >> 48) & 0x0FFFu) | 0x1000u; /* ver=1 */

    uuid_raw_t u;
    u.b[0]  = (uint8_t)(time_low  >> 24);
    u.b[1]  = (uint8_t)(time_low  >> 16);
    u.b[2]  = (uint8_t)(time_low  >>  8);
    u.b[3]  = (uint8_t)(time_low);
    u.b[4]  = (uint8_t)(time_mid  >>  8);
    u.b[5]  = (uint8_t)(time_mid);
    u.b[6]  = (uint8_t)(time_hi   >>  8);
    u.b[7]  = (uint8_t)(time_hi);
    u.b[8]  = (uint8_t)(0x80u | (clk >> 8));  /* variant=10, clk_seq high */
    u.b[9]  = (uint8_t)(clk & 0xFFu);          /* clk_seq low              */
    memcpy(&u.b[10], v1_node, 6);
    return u;
}

/* =========================================================================
 * UUID version 3 — MD5 name-based (RFC 4122 §4.3)
 * ========================================================================= */

uuid_raw_t uuid_v3(const uuid_raw_t *ns, const void *name, size_t len)
{
    md5_ctx ctx;
    uint8_t dig[16];
    md5_init(&ctx);
    md5_update(&ctx, ns->b, 16);
    md5_update(&ctx, (const uint8_t *)name, len);
    md5_final(&ctx, dig);

    uuid_raw_t u;
    memcpy(u.b, dig, 16);
    u.b[6] = (u.b[6] & 0x0Fu) | 0x30u;  /* version = 3 */
    u.b[8] = (u.b[8] & 0x3Fu) | 0x80u;  /* variant = 10 */
    return u;
}

/* =========================================================================
 * UUID version 4 — random (RFC 4122 §4.4)
 * ========================================================================= */

uuid_raw_t uuid_v4(void)
{
    uuid_raw_t u;
    csprng_fill(u.b, 16);
    u.b[6] = (u.b[6] & 0x0Fu) | 0x40u;  /* version = 4 */
    u.b[8] = (u.b[8] & 0x3Fu) | 0x80u;  /* variant = 10 */
    return u;
}

/* =========================================================================
 * UUID version 5 — SHA-1 name-based (RFC 4122 §4.3)
 * ========================================================================= */

uuid_raw_t uuid_v5(const uuid_raw_t *ns, const void *name, size_t len)
{
    sha1_ctx ctx;
    uint8_t  dig[20];
    sha1_init(&ctx);
    sha1_update(&ctx, ns->b, 16);
    sha1_update(&ctx, (const uint8_t *)name, len);
    sha1_final(&ctx, dig);

    uuid_raw_t u;
    memcpy(u.b, dig, 16);            /* take first 128 bits of SHA-1 */
    u.b[6] = (u.b[6] & 0x0Fu) | 0x50u;  /* version = 5 */
    u.b[8] = (u.b[8] & 0x3Fu) | 0x80u;  /* variant = 10 */
    return u;
}

/* =========================================================================
 * UUID version 7 — Unix timestamp + random (RFC 9562 §5.7)
 *
 * Bit layout (MSB-first):
 *   [127:80]  48-bit Unix timestamp in milliseconds
 *   [79:76]   version = 0x7
 *   [75:64]   12-bit monotonic sub-ms sequence counter
 *   [63:62]   variant = 0b10
 *   [61:0]    62 bits of cryptographic randomness
 * ========================================================================= */

static _Atomic uint64_t v7_last_ms  = 0;
static _Atomic uint32_t v7_seq      = 0;

uuid_raw_t uuid_v7(void)
{
    uint64_t ms  = clock_unix_ms();
    uint32_t seq;

    uint64_t last = atomic_load_explicit(&v7_last_ms, memory_order_relaxed);
    if (ms > last) {
        /* New millisecond — reset sequence */
        atomic_store_explicit(&v7_last_ms, ms,  memory_order_relaxed);
        atomic_store_explicit(&v7_seq,     0,   memory_order_relaxed);
        seq = 0;
    } else {
        /* Same (or rolled-back) millisecond — increment sequence for strict
           monotonicity; use the stored timestamp to avoid going backwards */
        ms  = last;
        seq = atomic_fetch_add_explicit(&v7_seq, 1, memory_order_relaxed) + 1;
        if (seq > 0x0FFFu) seq = 0x0FFFu;  /* clamp at 12-bit max */
    }

    /* 62 bits of random tail */
    uint8_t rnd[8];
    csprng_fill(rnd, sizeof(rnd));

    uuid_raw_t u;

    /* bytes 0-5: 48-bit ms timestamp */
    u.b[0] = (uint8_t)(ms >> 40);
    u.b[1] = (uint8_t)(ms >> 32);
    u.b[2] = (uint8_t)(ms >> 24);
    u.b[3] = (uint8_t)(ms >> 16);
    u.b[4] = (uint8_t)(ms >>  8);
    u.b[5] = (uint8_t)(ms);

    /* bytes 6-7: version=7 (top 4 bits) + seq[11:8] */
    u.b[6] = (uint8_t)(0x70u | ((seq >> 8) & 0x0Fu));
    u.b[7] = (uint8_t)(seq & 0xFFu);

    /* bytes 8-15: variant=10 (top 2 bits) + 62 random bits */
    u.b[8]  = (rnd[0] & 0x3Fu) | 0x80u;
    u.b[9]  = rnd[1];
    u.b[10] = rnd[2];
    u.b[11] = rnd[3];
    u.b[12] = rnd[4];
    u.b[13] = rnd[5];
    u.b[14] = rnd[6];
    u.b[15] = rnd[7];

    return u;
}

/* =========================================================================
 * Formatting
 * ========================================================================= */

/* Format one byte as two hex characters into dst; return dst+2 */
static inline char *fmt_byte(char *dst, uint8_t b, const char *alpha)
{
    dst[0] = alpha[(b >> 4) & 0xFu];
    dst[1] = alpha[b        & 0xFu];
    return dst + 2;
}

static char *uuid_format_impl(const uuid_raw_t *uuid, char *out, const char *alpha)
{
    /* Format: xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx */
    static const int seg_len[] = {4, 2, 2, 2, 6};
    char *p  = out;
    int   bi = 0;
    for (int seg = 0; seg < 5; seg++) {
        if (seg > 0) *p++ = '-';
        for (int j = 0; j < seg_len[seg]; j++)
            p = fmt_byte(p, uuid->b[bi++], alpha);
    }
    *p = '\0';
    return out;
}

char *uuid_format(const uuid_raw_t *uuid, uuid_str_t out)
{
    return uuid_format_impl(uuid, out, "0123456789abcdef");
}

char *uuid_format_upper(const uuid_raw_t *uuid, uuid_str_t out)
{
    return uuid_format_impl(uuid, out, "0123456789ABCDEF");
}

char *uuid_format_compact(const uuid_raw_t *uuid, uuid_compact_t out)
{
    static const char alpha[] = "0123456789abcdef";
    char *p = out;
    for (int i = 0; i < 16; i++)
        p = fmt_byte(p, uuid->b[i], alpha);
    *p = '\0';
    return out;
}

/* =========================================================================
 * Parsing
 * ========================================================================= */

static int hex_val(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

bool uuid_parse(const char *str, uuid_raw_t *out)
{
    if (!str || !out) return false;

    size_t len = 0;
    while (str[len]) len++;

    /* Accept both hyphenated (36) and compact (32) forms */
    if (len == 36) {
        /* Validate hyphen positions */
        if (str[8] != '-' || str[13] != '-' || str[18] != '-' || str[23] != '-')
            return false;

        /* Reassemble without hyphens into a 32-char hex string */
        char flat[32];
        const int seg_end[] = {8, 13, 18, 23, 36};
        int fi = 0, si = 0;
        for (int seg = 0; seg < 5; seg++) {
            int start = (seg == 0) ? 0 : seg_end[seg-1] + 1;
            for (int i = start; i < seg_end[seg]; i++)
                flat[fi++] = str[i];
            si = seg_end[seg];
        }
        (void)si;

        for (int i = 0; i < 16; i++) {
            int hi = hex_val(flat[i*2]);
            int lo = hex_val(flat[i*2+1]);
            if (hi < 0 || lo < 0) return false;
            out->b[i] = (uint8_t)((hi << 4) | lo);
        }
        return true;

    } else if (len == 32) {
        for (int i = 0; i < 16; i++) {
            int hi = hex_val(str[i*2]);
            int lo = hex_val(str[i*2+1]);
            if (hi < 0 || lo < 0) return false;
            out->b[i] = (uint8_t)((hi << 4) | lo);
        }
        return true;
    }

    return false;
}

/* =========================================================================
 * Inspection & comparison
 * ========================================================================= */

bool uuid_is_nil(const uuid_raw_t *uuid)
{
    return memcmp(uuid->b, UUID_NIL.b, 16) == 0;
}

bool uuid_is_max(const uuid_raw_t *uuid)
{
    return memcmp(uuid->b, UUID_MAX.b, 16) == 0;
}

int uuid_cmp(const uuid_raw_t *a, const uuid_raw_t *b)
{
    return memcmp(a->b, b->b, 16);
}

bool uuid_equal(const uuid_raw_t *a, const uuid_raw_t *b)
{
    return memcmp(a->b, b->b, 16) == 0;
}

int uuid_version(const uuid_raw_t *uuid)
{
    /* Only meaningful for RFC 4122 / RFC 9562 variant (10xxxxxx in byte 8) */
    if ((uuid->b[8] & 0xC0u) != 0x80u) return 0;
    return (uuid->b[6] >> 4) & 0x0Fu;
}

int uuid_variant(const uuid_raw_t *uuid)
{
    uint8_t v = uuid->b[8];
    if      ((v & 0x80u) == 0x00u) return 0;   /* 0xxxxxxx — NCS          */
    else if ((v & 0xC0u) == 0x80u) return 1;   /* 10xxxxxx — RFC 4122     */
    else if ((v & 0xE0u) == 0xC0u) return 2;   /* 110xxxxx — Microsoft    */
    else                            return 3;   /* 111xxxxx — Reserved     */
}

/* =========================================================================
 * Legacy compatibility
 * ========================================================================= */

uuid_t *uuid_gen(uuid_t *uuid)
{
    uuid_raw_t r = uuid_v4();
    uuid_format(&r, *uuid);
    return uuid;
}