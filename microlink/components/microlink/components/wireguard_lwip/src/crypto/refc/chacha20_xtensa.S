/*
 * ChaCha20 block for the ESP32-S3 (Xtensa LX7, windowed ABI, zero-overhead loops).
 *
 * void chacha20_xor_block_xtensa(const uint32_t state[16], uint32_t *out, const uint32_t *in);
 *
 * XORs one 64-byte key stream block into in -> out (4-byte aligned, may be the
 * same buffer). Does not advance the block counter.
 *
 * a0 keeps the return address throughout, so a backtrace taken anywhere in here
 * reaches the callers. That leaves fourteen registers for the sixteen state
 * words: x9/x11 share one and x14/x15 another, and the pair not in use waits on
 * the stack (8 stack accesses per double round; GCC makes about 68). Three
 * quarter rounds run side by side so that they share each rotation's SSAI.
 */

/* Built for every target; empty on all but the ESP32-S3, the only chip this has
 * run on. chacha20.c has the same condition. */
#include "sdkconfig.h"

#if CONFIG_IDF_TARGET_ESP32S3 && __XTENSA_WINDOWED_ABI__

#define x0  a2
#define x1  a3
#define x2  a4
#define x3  a5
#define x4  a6
#define x5  a7
#define x6  a8
#define x7  a9
#define x8  a10
#define xa  a11	/* x9 or x11 */
#define x10 a12
#define x12 a13
#define x13 a14
#define xb  a15	/* x14 or x15 */

/* Stack frame. The top 32 bytes belong to the register window handlers. */
#define F_STATE 0
#define F_OUT   4
#define F_IN    8
#define F_X0    12
#define F_X1    16
#define F_X2    20
#define F_X3    24
#define F_X9    28
#define F_X11   32
#define F_X14   36
#define F_X15   40
#define F_SIZE  80

	/* a += b; d = (d ^ a) >>> r, in one and in three lanes */
	.macro	STEP1 a, b, d, r
	add	\a, \a, \b
	xor	\d, \d, \a
	ssai	\r
	src	\d, \d, \d
	.endm

	.macro	STEP3 a, b, d, e, f, h, i, j, l, r
	add	\a, \a, \b
	add	\e, \e, \f
	add	\i, \i, \j
	xor	\d, \d, \a
	xor	\h, \h, \e
	xor	\l, \l, \i
	ssai	\r
	src	\d, \d, \d
	src	\h, \h, \h
	src	\l, \l, \l
	.endm

	/* quarter round; rotations left by 16, 12, 8, 7 as rotations right */
	.macro	QR1 a, b, c, d
	STEP1	\a, \b, \d, 16
	STEP1	\c, \d, \b, 20
	STEP1	\a, \b, \d, 24
	STEP1	\c, \d, \b, 25
	.endm

	.macro	QR3 a, b, c, d, e, f, g, h, i, j, k, l
	STEP3	\a, \b, \d, \e, \f, \h, \i, \j, \l, 16
	STEP3	\c, \d, \b, \g, \h, \f, \k, \l, \j, 20
	STEP3	\a, \b, \d, \e, \f, \h, \i, \j, \l, 24
	STEP3	\c, \d, \b, \g, \h, \f, \k, \l, \j, 25
	.endm

	/* out[n] = in[n] ^ (x + state[n]); a2 = state, a3 = in, a4 = out */
	.macro	OUTPUT x, n
	l32i	a5, a2, 4 * \n
	l32i	a6, a3, 4 * \n
	add	\x, \x, a5
	xor	\x, \x, a6
	s32i	\x, a4, 4 * \n
	.endm

	.section .iram1.chacha20_xtensa, "ax"
	.literal_position
	.align	4
	.global	chacha20_xor_block_xtensa
	.type	chacha20_xor_block_xtensa, @function
chacha20_xor_block_xtensa:
	entry	a1, F_SIZE
	s32i	a2, a1, F_STATE
	s32i	a3, a1, F_OUT
	s32i	a4, a1, F_IN
	l32i	a5, a2, 4 * 11
	l32i	a6, a2, 4 * 15
	s32i	a5, a1, F_X11
	s32i	a6, a1, F_X15

	/* Ten passes. Set up by hand: the body is longer than the 256 bytes LOOP
	 * can reach. */
	movi	a5, .Lrounds
	wsr	a5, lbeg
	movi	a5, .Lrounds_end
	wsr	a5, lend
	movi	a5, 9
	wsr	a5, lcount
	isync

	l32i	x1, a2, 4 * 1
	l32i	x2, a2, 4 * 2
	l32i	x3, a2, 4 * 3
	l32i	x4, a2, 4 * 4
	l32i	x5, a2, 4 * 5
	l32i	x6, a2, 4 * 6
	l32i	x7, a2, 4 * 7
	l32i	x8, a2, 4 * 8
	l32i	xa, a2, 4 * 9
	l32i	x10, a2, 4 * 10
	l32i	x12, a2, 4 * 12
	l32i	x13, a2, 4 * 13
	l32i	xb, a2, 4 * 14
	l32i	x0, a2, 4 * 0

	/* No .align here: in this section it would pad with illegal instructions. */
.Lrounds:
	/* columns; xa, xb = x9, x14, then x11, x15 */
	QR3	x0, x4, x8, x12,  x1, x5, xa, x13,  x2, x6, x10, xb
	s32i	xa, a1, F_X9
	s32i	xb, a1, F_X14
	l32i	xa, a1, F_X11
	l32i	xb, a1, F_X15
	QR1	x3, x7, xa, xb
	/* diagonals; xa, xb = x11, x15, then x9, x14 */
	QR3	x0, x5, x10, xb,  x1, x6, xa, x12,  x2, x7, x8, x13
	s32i	xa, a1, F_X11
	s32i	xb, a1, F_X15
	l32i	xa, a1, F_X9
	l32i	xb, a1, F_X14
	QR1	x3, x4, xa, xb
.Lrounds_end:

	/* Make room for the three pointers and two scratch registers, a5 and a6. */
	s32i	x0, a1, F_X0
	s32i	x1, a1, F_X1
	s32i	x2, a1, F_X2
	s32i	x3, a1, F_X3
	l32i	a2, a1, F_STATE
	l32i	a3, a1, F_IN
	l32i	a4, a1, F_OUT

	l32i	a5, a2, 4 * 4
	add	x4, x4, a5
	l32i	a5, a3, 4 * 4
	xor	x4, x4, a5
	s32i	x4, a4, 4 * 4
	OUTPUT	x5, 5
	OUTPUT	x6, 6
	OUTPUT	x7, 7
	OUTPUT	x8, 8
	OUTPUT	xa, 9
	OUTPUT	x10, 10
	OUTPUT	x12, 12
	OUTPUT	x13, 13
	OUTPUT	xb, 14
	l32i	a7, a1, F_X0
	l32i	a8, a1, F_X1
	l32i	a9, a1, F_X2
	l32i	a10, a1, F_X3
	l32i	a11, a1, F_X11
	l32i	a12, a1, F_X15
	OUTPUT	a7, 0
	OUTPUT	a8, 1
	OUTPUT	a9, 2
	OUTPUT	a10, 3
	OUTPUT	a11, 11
	OUTPUT	a12, 15

	/* Leave no key stream on the stack. */
	movi	a5, 0
	s32i	a5, a1, F_X0
	s32i	a5, a1, F_X1
	s32i	a5, a1, F_X2
	s32i	a5, a1, F_X3
	s32i	a5, a1, F_X9
	s32i	a5, a1, F_X11
	s32i	a5, a1, F_X14
	s32i	a5, a1, F_X15
	retw
	.size	chacha20_xor_block_xtensa, . - chacha20_xor_block_xtensa

#endif
