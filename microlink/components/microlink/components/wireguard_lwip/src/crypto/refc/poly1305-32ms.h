/*
 * Poly1305 in radix 2^32 for 32-bit cores with a 32x32->64 multiplier and no carry flag
 * (written for Xtensa LX7 / ESP32-S3, plain C, no assembly).
 *
 * Drop-in replacement for poly1305-32x4.h (same struct, same three entry points through
 * poly1305-donna.c). Same arithmetic, different bookkeeping:
 *
 *  1. Every 64-bit quantity is kept as two uint32_t (lo, hi). The only 64-bit expression
 *     is the product itself (one MULL + one MULUH). A carry is "(lo += x) < x", which is a
 *     single SALTU on LX7 with GCC 14, so nothing depends on how the compiler expands a
 *     64-bit addition (with poly1305-32x4.h, -Os turned those into data-dependent branches).
 *  2. The high halves are summed without carry checks. Clamping gives r_i < 2^28 and
 *     s_i = r_i + (r_i >> 2) < 1.25 * 2^28, so each high half is < 1.25 * 2^28 and a
 *     column's four high halves plus its five carries stay below 2^31 (bounds below).
 *  3. Product scanning: the high word of column k is the start value of column k+1, so
 *     there is no separate carry pass over d0..d3.
 *  4. Modulo-scheduled reduction: the part of h above 2^130 is not folded back at the end
 *     of a block but at the top of the next one, merged into the message addition. The
 *     4-limb carry ripple at the loop end disappears; h4 carries up to 32 bits between
 *     blocks and poly1305_finish does the one remaining fold.
 *
 * (Points 2-4 after A. Polyakov's RV32 code.)
 *
 * Bounds (all values unsigned, B = 2^32):
 *   loop invariant on entry to a block: h0..h3 < B, h4 < 2.75 * 2^30
 *   fold:     c = 5 * (h4 >> 2) < 3.44 * 2^30 < B;   h4 & 3 <= 3
 *   add:      limb0 = h0 + m0 + c < 3B  -> carry <= 2; limbs 1..3: h + m + carry < 2B + 2
 *             -> carry <= 2 (two SALTU, each 0/1);  h4 = (h4 & 3) + carry + hibit <= 6
 *   products: h_i * r_j < B * 2^28 -> high half < 2^28; with s: high half < 1.25 * 2^28
 *             h4 * s_j <= 6 * 1.25 * 2^28 = 7.5 * 2^28 < B (32-bit product, low half only)
 *   column:   hi = (<= 4 high halves, < 5 * 2^28 in total) + (<= 5 carries) < 2^31
 *   exit:     column 3 has only r (no s) factors, so hi3 < 4 * 2^28 + 5;
 *             h4' = hi3 + h4 * r0 < 2^30 + 5 + 6 * 2^28 < 2.75 * 2^30  (invariant)
 *   finish:   after one fold h < 4 * 2^128 + B < 2p, so one conditional subtraction of p.
 *
 * Message words, POLY1305_LOAD_MODE:
 *   1 (default): two copies of the loop, chosen once per call by the pointer's alignment:
 *      aligned pointers use a real 32-bit load, others four byte loads. No compiler flag
 *      needed. (In poly1305-32x4.h the choice sat inside one loop and GCC -O2 turned it
 *      into byte loads for both cases.)
 *   0: one loop with byte-assembled loads. Only useful when this file is compiled with
 *      -mno-strict-align on ESP32/ESP32-S3: GCC then emits a single L32I that the
 *      hardware accepts at any address. Without the flag it is four byte loads always.
 */

#include <stdint.h>
#include <stddef.h>

#ifndef POLY1305_LOAD_MODE
#define POLY1305_LOAD_MODE 1
#endif

#define poly1305_block_size 16

typedef struct poly1305_state_internal_t {
	uint32_t r[4];
	uint32_t h[5];
	uint32_t pad[4];
	size_t leftover;
	unsigned char buffer[poly1305_block_size];
	unsigned char final;
} poly1305_state_internal_t;

_Static_assert(sizeof(poly1305_state_internal_t) <= sizeof(poly1305_context), "poly1305_context too small");

typedef uint32_t __attribute__((may_alias)) poly1305_word;

static inline __attribute__((always_inline)) uint32_t
U8TO32(const unsigned char *p) {
	return ((uint32_t)p[0]) | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static inline void
U32TO8(unsigned char *p, uint32_t v) {
	p[0] = (unsigned char)v;
	p[1] = (unsigned char)(v >> 8);
	p[2] = (unsigned char)(v >> 16);
	p[3] = (unsigned char)(v >> 24);
}

/*
 * 1 if a < b, else 0. On LX7 with GCC 14 the comparison is one SALTU. Cores without it (ESP32
 * LX6, or GCC 12 and older) get a conditional branch on secret data from the plain comparison;
 * define POLY1305_BRANCHLESS_LT there to get the borrow of a - b from logic operations instead
 * (same form as OpenSSL's CONSTANT_TIME_CARRY).
 */
#ifdef POLY1305_BRANCHLESS_LT
#define POLY1305_LT(a, b) ((((a) ^ (((a) ^ (b)) | (((a) - (b)) ^ (b))))) >> 31)
#else
#define POLY1305_LT(a, b) ((uint32_t)((a) < (b)))
#endif

/* (lo, hi) = a * b */
#define POLY1305_MUL(lo, hi, a, b) do { \
	uint64_t p_ = (uint64_t)(a) * (b); \
	(lo) = (uint32_t)p_; (hi) = (uint32_t)(p_ >> 32); } while (0)

/* (lo, hi) += a * b; hi cannot overflow, see the bounds above */
#define POLY1305_MAC(lo, hi, a, b) do { \
	uint64_t p_ = (uint64_t)(a) * (b); \
	uint32_t l_ = (uint32_t)p_; \
	(lo) += l_; \
	(hi) += (uint32_t)(p_ >> 32) + POLY1305_LT(lo, l_); } while (0)

/* (lo, hi) += x, x a 32-bit value */
#define POLY1305_ADD(lo, hi, x) do { \
	uint32_t x_ = (x); \
	(lo) += x_; \
	(hi) += POLY1305_LT(lo, x_); } while (0)

void
poly1305_init(poly1305_context *ctx, const unsigned char key[32]) {
	poly1305_state_internal_t *st = (poly1305_state_internal_t *)ctx;
	int i;

	/* r &= 0xffffffc0ffffffc0ffffffc0fffffff */
	st->r[0] = U8TO32(key + 0) & 0x0fffffff;
	st->r[1] = U8TO32(key + 4) & 0x0ffffffc;
	st->r[2] = U8TO32(key + 8) & 0x0ffffffc;
	st->r[3] = U8TO32(key + 12) & 0x0ffffffc;
	for (i = 0; i < 5; i++)
		st->h[i] = 0;
	for (i = 0; i < 4; i++)
		st->pad[i] = U8TO32(key + 16 + 4 * i);
	st->leftover = 0;
	st->final = 0;
}

/*
 * GCC option tuning for the block loop (measured with Espressif GCC 14.2, -O2, esp32s3):
 *   plain -O2 ................................. 205 instructions per block, 66 stack accesses
 *   + no-schedule-insns, no-tree-reassoc ...... 154, 17
 *   + no-tree-ter ............................. 148, 11
 * The first scheduling pass and the reassociation pass both reorder the additions and
 * stretch live ranges past what 14 registers hold. These options change code generation
 * only, never results; define POLY1305_NO_GCC_TUNING to drop them (e.g. for another compiler
 * version where they do not help).
 */
#if defined(__GNUC__) && !defined(__clang__) && !defined(POLY1305_NO_GCC_TUNING)
#pragma GCC push_options
#pragma GCC optimize ("no-schedule-insns", "no-tree-reassoc", "no-tree-ter")
#define POLY1305_GCC_TUNED 1
#endif

static inline __attribute__((always_inline)) void
poly1305_blocks_impl(poly1305_state_internal_t *st, const unsigned char *m, size_t bytes, const int aligned) {
	const uint32_t hibit = st->final ? 0 : 1; /* 1 << 128 */
	const uint32_t r0 = st->r[0], r1 = st->r[1], r2 = st->r[2], r3 = st->r[3];
	const uint32_t s1 = r1 + (r1 >> 2), s2 = r2 + (r2 >> 2), s3 = r3 + (r3 >> 2);
	uint32_t h0 = st->h[0], h1 = st->h[1], h2 = st->h[2], h3 = st->h[3], h4 = st->h[4];
	uint32_t t0, t1, t2, t3, c, cy, l0, l1, l2, l3, hi;

	while (bytes >= poly1305_block_size) {
		if (aligned) {
			const poly1305_word *w = (const poly1305_word *)m;
			t0 = w[0]; t1 = w[1]; t2 = w[2]; t3 = w[3];
		} else {
			t0 = U8TO32(m); t1 = U8TO32(m + 4); t2 = U8TO32(m + 8); t3 = U8TO32(m + 12);
		}

		/* h = (h mod 2^130) + 5 * (h >> 130) + m + hibit * 2^128 */
		c = (h4 >> 2) + (h4 & ~(uint32_t)3);
		h4 &= 3;
		h0 += t0; cy = POLY1305_LT(h0, t0); h0 += c;  cy += POLY1305_LT(h0, c);
		h1 += t1; c  = POLY1305_LT(h1, t1); h1 += cy; c  += POLY1305_LT(h1, cy);
		h2 += t2; cy = POLY1305_LT(h2, t2); h2 += c;  cy += POLY1305_LT(h2, c);
		h3 += t3; c  = POLY1305_LT(h3, t3); h3 += cy; c  += POLY1305_LT(h3, cy);
		h4 += c + hibit;

		/* h *= r, column by column; each column starts from the previous one's high word */
		POLY1305_MUL(l0, hi, h0, r0);
		POLY1305_MAC(l0, hi, h1, s3);
		POLY1305_MAC(l0, hi, h2, s2);
		POLY1305_MAC(l0, hi, h3, s1);

		l1 = hi; hi = 0;
		POLY1305_MAC(l1, hi, h0, r1);
		POLY1305_MAC(l1, hi, h1, r0);
		POLY1305_MAC(l1, hi, h2, s3);
		POLY1305_MAC(l1, hi, h3, s2);
		POLY1305_ADD(l1, hi, h4 * s1);

		l2 = hi; hi = 0;
		POLY1305_MAC(l2, hi, h0, r2);
		POLY1305_MAC(l2, hi, h1, r1);
		POLY1305_MAC(l2, hi, h2, r0);
		POLY1305_MAC(l2, hi, h3, s3);
		POLY1305_ADD(l2, hi, h4 * s2);

		l3 = hi; hi = 0;
		POLY1305_MAC(l3, hi, h0, r3);
		POLY1305_MAC(l3, hi, h1, r2);
		POLY1305_MAC(l3, hi, h2, r1);
		POLY1305_MAC(l3, hi, h3, r0);
		POLY1305_ADD(l3, hi, h4 * s3);

		h4 = hi + h4 * r0;	/* everything from 2^128 up; folded at the top of the next block */
		h0 = l0; h1 = l1; h2 = l2; h3 = l3;

		m += poly1305_block_size;
		bytes -= poly1305_block_size;
	}

	st->h[0] = h0;
	st->h[1] = h1;
	st->h[2] = h2;
	st->h[3] = h3;
	st->h[4] = h4;
}

#if POLY1305_LOAD_MODE == 1
static __attribute__((noinline)) void
poly1305_blocks_aligned(poly1305_state_internal_t *st, const unsigned char *m, size_t bytes) {
	poly1305_blocks_impl(st, m, bytes, 1);
}

static __attribute__((noinline)) void
poly1305_blocks_bytes(poly1305_state_internal_t *st, const unsigned char *m, size_t bytes) {
	poly1305_blocks_impl(st, m, bytes, 0);
}

static inline void
poly1305_blocks(poly1305_state_internal_t *st, const unsigned char *m, size_t bytes) {
	if (((uintptr_t)m & 3) == 0 && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__)
		poly1305_blocks_aligned(st, m, bytes);
	else
		poly1305_blocks_bytes(st, m, bytes);
}
#else
static __attribute__((noinline)) void
poly1305_blocks(poly1305_state_internal_t *st, const unsigned char *m, size_t bytes) {
	poly1305_blocks_impl(st, m, bytes, 0);
}
#endif

#ifdef POLY1305_GCC_TUNED
#pragma GCC pop_options
#endif

void
poly1305_finish(poly1305_context *ctx, unsigned char mac[16]) {
	poly1305_state_internal_t *st = (poly1305_state_internal_t *)ctx;
	volatile unsigned char *wipe = (volatile unsigned char *)st;
	uint32_t h0, h1, h2, h3, h4, g0, g1, g2, g3, c, mask, f;
	size_t i;

	/* process the remaining block */
	if (st->leftover) {
		i = st->leftover;
		st->buffer[i++] = 1;
		for (; i < poly1305_block_size; i++)
			st->buffer[i] = 0;
		st->final = 1;
		poly1305_blocks(st, st->buffer, poly1305_block_size);
	}

	/* the fold that the block loop left for "the next block" */
	h0 = st->h[0]; h1 = st->h[1]; h2 = st->h[2]; h3 = st->h[3]; h4 = st->h[4];
	c = (h4 >> 2) + (h4 & ~(uint32_t)3);
	h4 &= 3;
	h0 += c; c = POLY1305_LT(h0, c);
	h1 += c; c = POLY1305_LT(h1, c);
	h2 += c; c = POLY1305_LT(h2, c);
	h3 += c; c = POLY1305_LT(h3, c);
	h4 += c;	/* <= 4, h < 2p */

	/* g = h + 5 - 2^130; take it when h >= p */
	g0 = h0 + 5; c = POLY1305_LT(g0, 5);
	g1 = h1 + c; c = POLY1305_LT(g1, c);
	g2 = h2 + c; c = POLY1305_LT(g2, c);
	g3 = h3 + c; c = POLY1305_LT(g3, c);
	mask = 0 - ((h4 + c) >> 2);
	h0 = (h0 & ~mask) | (g0 & mask);
	h1 = (h1 & ~mask) | (g1 & mask);
	h2 = (h2 & ~mask) | (g2 & mask);
	h3 = (h3 & ~mask) | (g3 & mask);

	/* mac = (h + pad) % (2^128) */
	f = st->pad[0]; h0 += f; c = POLY1305_LT(h0, f);
	f = st->pad[1]; h1 += f; f = POLY1305_LT(h1, f); h1 += c; c = f + POLY1305_LT(h1, c);
	f = st->pad[2]; h2 += f; f = POLY1305_LT(h2, f); h2 += c; c = f + POLY1305_LT(h2, c);
	h3 += st->pad[3] + c;
	U32TO8(mac + 0, h0);
	U32TO8(mac + 4, h1);
	U32TO8(mac + 8, h2);
	U32TO8(mac + 12, h3);

	/* zero out the state */
	for (i = 0; i < sizeof(*st); i++)
		wipe[i] = 0;
}
