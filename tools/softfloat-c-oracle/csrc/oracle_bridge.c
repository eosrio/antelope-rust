/*
 * Standalone test-only C bridge exposing all 92 Antelope SoftFloat operations
 * backed strictly by BSD-3 Berkeley SoftFloat 3e (8086-SSE) plus MIT/Apache-2.0-with-LLVM-exception
 * Spring softfloat.cpp / compiler-rt wrapper semantics.
 *
 * ZERO eos-vm linkage. Strictly test-only outside the Cargo workspace.
 */

#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#include "softfloat.h"

static inline float32_t u32_to_sf32(uint32_t bits) {
    float32_t f;
    f.v = bits;
    return f;
}

static inline float64_t u64_to_sf64(uint64_t bits) {
    float64_t f;
    f.v = bits;
    return f;
}

static inline float128_t u64x2_to_sf128(uint64_t lo, uint64_t hi) {
    float128_t f;
    f.v[0] = lo;
    f.v[1] = hi;
    return f;
}

static inline bool sf32_is_nan(uint32_t v) {
    return ((~v & 0x7F800000u) == 0u) && ((v & 0x007FFFFFu) != 0u);
}

static inline bool sf64_is_nan(uint64_t v) {
    return ((~v & 0x7FF0000000000000ULL) == 0ULL) && ((v & 0x000FFFFFFFFFFFFFULL) != 0ULL);
}

static inline bool sf128_is_nan(uint64_t lo, uint64_t hi) {
    return ((~hi & 0x7FFF000000000000ULL) == 0ULL) &&
           (((hi & 0x0000FFFFFFFFFFFFULL) | lo) != 0ULL);
}

void sf_oracle_init(void) {
    softfloat_roundingMode = softfloat_round_near_even;
    softfloat_detectTininess = softfloat_tininess_afterRounding;
    softfloat_exceptionFlags = 0;
}

/* ========================================================================= */
/* 20 f32 operations (Spring softfloat.cpp + Berkeley SoftFloat 8086-SSE)     */
/* ========================================================================= */

static const uint32_t INV_FLOAT_EPS = 0x4B000000u;
static const uint64_t INV_DOUBLE_EPS = 0x4330000000000000ULL;

uint32_t sf_f32_add(uint32_t a, uint32_t b) { return f32_add(u32_to_sf32(a), u32_to_sf32(b)).v; }
uint32_t sf_f32_sub(uint32_t a, uint32_t b) { return f32_sub(u32_to_sf32(a), u32_to_sf32(b)).v; }
uint32_t sf_f32_mul(uint32_t a, uint32_t b) { return f32_mul(u32_to_sf32(a), u32_to_sf32(b)).v; }
uint32_t sf_f32_div(uint32_t a, uint32_t b) { return f32_div(u32_to_sf32(a), u32_to_sf32(b)).v; }
uint32_t sf_f32_sqrt(uint32_t a) { return f32_sqrt(u32_to_sf32(a)).v; }
uint32_t sf_f32_abs(uint32_t a) { return a & 0x7FFFFFFFu; }
uint32_t sf_f32_neg(uint32_t a) { return a ^ 0x80000000u; }
uint32_t sf_f32_copysign(uint32_t a, uint32_t b) { return (a & 0x7FFFFFFFu) | (b & 0x80000000u); }

uint32_t sf_f32_min(uint32_t a, uint32_t b) {
    if (sf32_is_nan(a)) return a;
    if (sf32_is_nan(b)) return b;
    if ((a >> 31) != (b >> 31)) return (a >> 31) ? a : b;
    return f32_lt(u32_to_sf32(a), u32_to_sf32(b)) ? a : b;
}

uint32_t sf_f32_max(uint32_t a, uint32_t b) {
    if (sf32_is_nan(a)) return a;
    if (sf32_is_nan(b)) return b;
    if ((a >> 31) != (b >> 31)) return (a >> 31) ? b : a;
    return f32_lt(u32_to_sf32(a), u32_to_sf32(b)) ? b : a;
}

uint32_t sf_f32_ceil(uint32_t a) {
    int e = (int)((a >> 23) & 0xFFu) - 0x7F;
    if (e >= 23) return a;
    if (e >= 0) {
        uint32_t m = 0x007FFFFFu >> e;
        if ((a & m) == 0u) return a;
        if ((a >> 31) == 0u) a += m;
        a &= ~m;
    } else {
        if (a >> 31) a = 0x80000000u;
        else if (a << 1) a = 0x3F800000u;
    }
    return a;
}

uint32_t sf_f32_floor(uint32_t a) {
    int e = (int)((a >> 23) & 0xFFu) - 0x7F;
    if (e >= 23) return a;
    if (e >= 0) {
        uint32_t m = 0x007FFFFFu >> e;
        if ((a & m) == 0u) return a;
        if (a >> 31) a += m;
        a &= ~m;
    } else {
        if ((a >> 31) == 0u) a = 0u;
        else if (a << 1) a = 0xBF800000u;
    }
    return a;
}

uint32_t sf_f32_trunc(uint32_t a) {
    int e = (int)((a >> 23) & 0xFFu) - 0x7F + 9;
    if (e >= 23 + 9) return a;
    if (e < 9) e = 1;
    uint32_t m = 0xFFFFFFFFu >> e;
    if ((a & m) == 0u) return a;
    return a & ~m;
}

uint32_t sf_f32_nearest(uint32_t a) {
    int e = (int)((a >> 23) & 0xFFu);
    int s = (int)(a >> 31);
    if (e >= 0x7F + 23) return a;
    float32_t y;
    if (s) {
        y = f32_add(f32_sub(u32_to_sf32(a), u32_to_sf32(INV_FLOAT_EPS)), u32_to_sf32(INV_FLOAT_EPS));
    } else {
        y = f32_sub(f32_add(u32_to_sf32(a), u32_to_sf32(INV_FLOAT_EPS)), u32_to_sf32(INV_FLOAT_EPS));
    }
    if (f32_eq(y, u32_to_sf32(0u))) return s ? 0x80000000u : 0u;
    return y.v;
}

uint32_t sf_f32_eq(uint32_t a, uint32_t b) { return f32_eq(u32_to_sf32(a), u32_to_sf32(b)) ? 1u : 0u; }
uint32_t sf_f32_ne(uint32_t a, uint32_t b) { return f32_eq(u32_to_sf32(a), u32_to_sf32(b)) ? 0u : 1u; }
uint32_t sf_f32_lt(uint32_t a, uint32_t b) { return f32_lt(u32_to_sf32(a), u32_to_sf32(b)) ? 1u : 0u; }
uint32_t sf_f32_le(uint32_t a, uint32_t b) { return f32_le(u32_to_sf32(a), u32_to_sf32(b)) ? 1u : 0u; }
uint32_t sf_f32_gt(uint32_t a, uint32_t b) {
    if (sf32_is_nan(a) || sf32_is_nan(b)) return 0u;
    return !f32_le(u32_to_sf32(a), u32_to_sf32(b)) ? 1u : 0u;
}
uint32_t sf_f32_ge(uint32_t a, uint32_t b) {
    if (sf32_is_nan(a) || sf32_is_nan(b)) return 0u;
    return !f32_lt(u32_to_sf32(a), u32_to_sf32(b)) ? 1u : 0u;
}

/* ========================================================================= */
/* 20 f64 operations (Spring softfloat.cpp + Berkeley SoftFloat 8086-SSE)     */
/* ========================================================================= */

uint64_t sf_f64_add(uint64_t a, uint64_t b) { return f64_add(u64_to_sf64(a), u64_to_sf64(b)).v; }
uint64_t sf_f64_sub(uint64_t a, uint64_t b) { return f64_sub(u64_to_sf64(a), u64_to_sf64(b)).v; }
uint64_t sf_f64_mul(uint64_t a, uint64_t b) { return f64_mul(u64_to_sf64(a), u64_to_sf64(b)).v; }
uint64_t sf_f64_div(uint64_t a, uint64_t b) { return f64_div(u64_to_sf64(a), u64_to_sf64(b)).v; }
uint64_t sf_f64_sqrt(uint64_t a) { return f64_sqrt(u64_to_sf64(a)).v; }
uint64_t sf_f64_abs(uint64_t a) { return a & 0x7FFFFFFFFFFFFFFFULL; }
uint64_t sf_f64_neg(uint64_t a) { return a ^ 0x8000000000000000ULL; }
uint64_t sf_f64_copysign(uint64_t a, uint64_t b) {
    return (a & 0x7FFFFFFFFFFFFFFFULL) | (b & 0x8000000000000000ULL);
}

uint64_t sf_f64_min(uint64_t a, uint64_t b) {
    if (sf64_is_nan(a)) return a;
    if (sf64_is_nan(b)) return b;
    if ((a >> 63) != (b >> 63)) return (a >> 63) ? a : b;
    return f64_lt(u64_to_sf64(a), u64_to_sf64(b)) ? a : b;
}

uint64_t sf_f64_max(uint64_t a, uint64_t b) {
    if (sf64_is_nan(a)) return a;
    if (sf64_is_nan(b)) return b;
    if ((a >> 63) != (b >> 63)) return (a >> 63) ? b : a;
    return f64_lt(u64_to_sf64(a), u64_to_sf64(b)) ? b : a;
}

uint64_t sf_f64_ceil(uint64_t a) {
    int e = (int)((a >> 52) & 0x7FFu);
    if (e >= 0x3FF + 52 || f64_eq(u64_to_sf64(a), u64_to_sf64(0ULL))) return a;
    float64_t af = u64_to_sf64(a);
    float64_t y;
    if (a >> 63) {
        y = f64_sub(f64_add(f64_sub(af, u64_to_sf64(INV_DOUBLE_EPS)), u64_to_sf64(INV_DOUBLE_EPS)), af);
    } else {
        y = f64_sub(f64_sub(f64_add(af, u64_to_sf64(INV_DOUBLE_EPS)), u64_to_sf64(INV_DOUBLE_EPS)), af);
    }
    if (e <= 0x3FF - 1) return (a >> 63) ? 0x8000000000000000ULL : 0x3FF0000000000000ULL;
    if (f64_lt(y, u64_to_sf64(0ULL))) {
        return f64_add(f64_add(af, y), u64_to_sf64(0x3FF0000000000000ULL)).v;
    }
    return f64_add(af, y).v;
}

uint64_t sf_f64_floor(uint64_t a) {
    int e = (int)((a >> 52) & 0x7FFu);
    if (a == 0x8000000000000000ULL || e >= 0x3FF + 52 || a == 0ULL) return a;
    float64_t af = u64_to_sf64(a);
    float64_t y;
    if (a >> 63) {
        y = f64_sub(f64_add(f64_sub(af, u64_to_sf64(INV_DOUBLE_EPS)), u64_to_sf64(INV_DOUBLE_EPS)), af);
    } else {
        y = f64_sub(f64_sub(f64_add(af, u64_to_sf64(INV_DOUBLE_EPS)), u64_to_sf64(INV_DOUBLE_EPS)), af);
    }
    if (e <= 0x3FF - 1) return (a >> 63) ? 0xBFF0000000000000ULL : 0ULL;
    if (!f64_le(y, u64_to_sf64(0ULL))) {
        return f64_sub(f64_add(af, y), u64_to_sf64(0x3FF0000000000000ULL)).v;
    }
    return f64_add(af, y).v;
}

uint64_t sf_f64_trunc(uint64_t a) {
    int e = (int)((a >> 52) & 0x7FFu) - 0x3FF + 12;
    if (e >= 52 + 12) return a;
    if (e < 12) e = 1;
    uint64_t m = 0xFFFFFFFFFFFFFFFFULL >> e;
    if ((a & m) == 0ULL) return a;
    return a & ~m;
}

uint64_t sf_f64_nearest(uint64_t a) {
    int e = (int)((a >> 52) & 0x7FFu);
    int s = (int)(a >> 63);
    if (e >= 0x3FF + 52) return a;
    float64_t y;
    if (s) {
        y = f64_add(f64_sub(u64_to_sf64(a), u64_to_sf64(INV_DOUBLE_EPS)), u64_to_sf64(INV_DOUBLE_EPS));
    } else {
        y = f64_sub(f64_add(u64_to_sf64(a), u64_to_sf64(INV_DOUBLE_EPS)), u64_to_sf64(INV_DOUBLE_EPS));
    }
    if (f64_eq(y, u64_to_sf64(0ULL))) return s ? 0x8000000000000000ULL : 0ULL;
    return y.v;
}

uint32_t sf_f64_eq(uint64_t a, uint64_t b) { return f64_eq(u64_to_sf64(a), u64_to_sf64(b)) ? 1u : 0u; }
uint32_t sf_f64_ne(uint64_t a, uint64_t b) { return f64_eq(u64_to_sf64(a), u64_to_sf64(b)) ? 0u : 1u; }
uint32_t sf_f64_lt(uint64_t a, uint64_t b) { return f64_lt(u64_to_sf64(a), u64_to_sf64(b)) ? 1u : 0u; }
uint32_t sf_f64_le(uint64_t a, uint64_t b) { return f64_le(u64_to_sf64(a), u64_to_sf64(b)) ? 1u : 0u; }
uint32_t sf_f64_gt(uint64_t a, uint64_t b) {
    if (sf64_is_nan(a) || sf64_is_nan(b)) return 0u;
    return !f64_le(u64_to_sf64(a), u64_to_sf64(b)) ? 1u : 0u;
}
uint32_t sf_f64_ge(uint64_t a, uint64_t b) {
    if (sf64_is_nan(a) || sf64_is_nan(b)) return 0u;
    return !f64_lt(u64_to_sf64(a), u64_to_sf64(b)) ? 1u : 0u;
}

/* ========================================================================= */
/* 18 conversion operations (Spring softfloat.cpp:355-450)                    */
/* ========================================================================= */

uint64_t sf_f32_promote(uint32_t a) { return f32_to_f64(u32_to_sf32(a)).v; }
uint32_t sf_f64_demote(uint64_t a) { return f64_to_f32(u64_to_sf64(a)).v; }

/* Returns 1 on success (writing *out), 0 on trap (overflow or NaN). */
uint32_t sf_f32_trunc_i32s(uint32_t a, int32_t *out) {
    if (sf_f32_ge(a, 0x4F000000u) || sf_f32_lt(a, 0xCF000000u) || sf32_is_nan(a)) return 0u;
    *out = (int32_t)f32_to_i32(u32_to_sf32(sf_f32_trunc(a)), 0, false);
    return 1u;
}
uint32_t sf_f64_trunc_i32s(uint64_t a, int32_t *out) {
    if (sf_f64_ge(a, 0x41E0000000000000ULL) || sf_f64_lt(a, 0xC1E0000000000000ULL) || sf64_is_nan(a)) return 0u;
    *out = (int32_t)f64_to_i32(u64_to_sf64(sf_f64_trunc(a)), 0, false);
    return 1u;
}
uint32_t sf_f32_trunc_i32u(uint32_t a, uint32_t *out) {
    if (sf_f32_ge(a, 0x4F800000u) || sf_f32_le(a, 0xBF800000u) || sf32_is_nan(a)) return 0u;
    *out = (uint32_t)f32_to_ui32(u32_to_sf32(sf_f32_trunc(a)), 0, false);
    return 1u;
}
uint32_t sf_f64_trunc_i32u(uint64_t a, uint32_t *out) {
    if (sf_f64_ge(a, 0x41F0000000000000ULL) || sf_f64_le(a, 0xBFF0000000000000ULL) || sf64_is_nan(a)) return 0u;
    *out = (uint32_t)f64_to_ui32(u64_to_sf64(sf_f64_trunc(a)), 0, false);
    return 1u;
}
uint32_t sf_f32_trunc_i64s(uint32_t a, int64_t *out) {
    if (sf_f32_ge(a, 0x5F000000u) || sf_f32_lt(a, 0xDF000000u) || sf32_is_nan(a)) return 0u;
    *out = (int64_t)f32_to_i64(u32_to_sf32(sf_f32_trunc(a)), 0, false);
    return 1u;
}
uint32_t sf_f64_trunc_i64s(uint64_t a, int64_t *out) {
    if (sf_f64_ge(a, 0x43E0000000000000ULL) || sf_f64_lt(a, 0xC3E0000000000000ULL) || sf64_is_nan(a)) return 0u;
    *out = (int64_t)f64_to_i64(u64_to_sf64(sf_f64_trunc(a)), 0, false);
    return 1u;
}
uint32_t sf_f32_trunc_i64u(uint32_t a, uint64_t *out) {
    if (sf_f32_ge(a, 0x5F800000u) || sf_f32_le(a, 0xBF800000u) || sf32_is_nan(a)) return 0u;
    *out = (uint64_t)f32_to_ui64(u32_to_sf32(sf_f32_trunc(a)), 0, false);
    return 1u;
}
uint32_t sf_f64_trunc_i64u(uint64_t a, uint64_t *out) {
    if (sf_f64_ge(a, 0x43F0000000000000ULL) || sf_f64_le(a, 0xBFF0000000000000ULL) || sf64_is_nan(a)) return 0u;
    *out = (uint64_t)f64_to_ui64(u64_to_sf64(sf_f64_trunc(a)), 0, false);
    return 1u;
}

uint32_t sf_i32_to_f32(int32_t a) { return i32_to_f32(a).v; }
uint32_t sf_i64_to_f32(int64_t a) { return i64_to_f32(a).v; }
uint32_t sf_ui32_to_f32(uint32_t a) { return ui32_to_f32(a).v; }
uint32_t sf_ui64_to_f32(uint64_t a) { return ui64_to_f32(a).v; }
uint64_t sf_i32_to_f64(int32_t a) { return i32_to_f64(a).v; }
uint64_t sf_i64_to_f64(int64_t a) { return i64_to_f64(a).v; }
uint64_t sf_ui32_to_f64(uint32_t a) { return ui32_to_f64(a).v; }
uint64_t sf_ui64_to_f64(uint64_t a) { return ui64_to_f64(a).v; }

/* ========================================================================= */
/* 34 env.* f128 / compiler-rt float builtins (compiler_builtins.cpp)         */
/* ========================================================================= */

void sf_f128_add(uint64_t la, uint64_t ha, uint64_t lb, uint64_t hb, uint64_t *lo, uint64_t *hi) {
    float128_t r = f128_add(u64x2_to_sf128(la, ha), u64x2_to_sf128(lb, hb));
    *lo = r.v[0]; *hi = r.v[1];
}
void sf_f128_sub(uint64_t la, uint64_t ha, uint64_t lb, uint64_t hb, uint64_t *lo, uint64_t *hi) {
    float128_t r = f128_sub(u64x2_to_sf128(la, ha), u64x2_to_sf128(lb, hb));
    *lo = r.v[0]; *hi = r.v[1];
}
void sf_f128_mul(uint64_t la, uint64_t ha, uint64_t lb, uint64_t hb, uint64_t *lo, uint64_t *hi) {
    float128_t r = f128_mul(u64x2_to_sf128(la, ha), u64x2_to_sf128(lb, hb));
    *lo = r.v[0]; *hi = r.v[1];
}
void sf_f128_div(uint64_t la, uint64_t ha, uint64_t lb, uint64_t hb, uint64_t *lo, uint64_t *hi) {
    float128_t r = f128_div(u64x2_to_sf128(la, ha), u64x2_to_sf128(lb, hb));
    *lo = r.v[0]; *hi = r.v[1];
}
void sf_f128_neg(uint64_t la, uint64_t ha, uint64_t *lo, uint64_t *hi) {
    *lo = la; *hi = ha ^ (1ULL << 63);
}
void sf_f32_to_f128(uint32_t a, uint64_t *lo, uint64_t *hi) {
    float128_t r = f32_to_f128(u32_to_sf32(a));
    *lo = r.v[0]; *hi = r.v[1];
}
void sf_f64_to_f128(uint64_t a, uint64_t *lo, uint64_t *hi) {
    float128_t r = f64_to_f128(u64_to_sf64(a));
    *lo = r.v[0]; *hi = r.v[1];
}
uint64_t sf_f128_to_f64(uint64_t lo, uint64_t hi) { return f128_to_f64(u64x2_to_sf128(lo, hi)).v; }
uint32_t sf_f128_to_f32(uint64_t lo, uint64_t hi) { return f128_to_f32(u64x2_to_sf128(lo, hi)).v; }
int32_t sf_f128_to_i32(uint64_t lo, uint64_t hi) { return (int32_t)f128_to_i32(u64x2_to_sf128(lo, hi), 0, false); }
int64_t sf_f128_to_i64(uint64_t lo, uint64_t hi) { return (int64_t)f128_to_i64(u64x2_to_sf128(lo, hi), 0, false); }
uint32_t sf_f128_to_ui32(uint64_t lo, uint64_t hi) { return (uint32_t)f128_to_ui32(u64x2_to_sf128(lo, hi), 0, false); }
uint64_t sf_f128_to_ui64(uint64_t lo, uint64_t hi) { return (uint64_t)f128_to_ui64(u64x2_to_sf128(lo, hi), 0, false); }

void sf_i32_to_f128(int32_t a, uint64_t *lo, uint64_t *hi) {
    float128_t r = i32_to_f128(a); *lo = r.v[0]; *hi = r.v[1];
}
void sf_i64_to_f128(int64_t a, uint64_t *lo, uint64_t *hi) {
    float128_t r = i64_to_f128(a); *lo = r.v[0]; *hi = r.v[1];
}
void sf_ui32_to_f128(uint32_t a, uint64_t *lo, uint64_t *hi) {
    float128_t r = ui32_to_f128(a); *lo = r.v[0]; *hi = r.v[1];
}
void sf_ui64_to_f128(uint64_t a, uint64_t *lo, uint64_t *hi) {
    float128_t r = ui64_to_f128(a); *lo = r.v[0]; *hi = r.v[1];
}

uint32_t sf_f128_eq(uint64_t la, uint64_t ha, uint64_t lb, uint64_t hb) {
    return f128_eq(u64x2_to_sf128(la, ha), u64x2_to_sf128(lb, hb)) ? 1u : 0u;
}
uint32_t sf_f128_le(uint64_t la, uint64_t ha, uint64_t lb, uint64_t hb) {
    return f128_le(u64x2_to_sf128(la, ha), u64x2_to_sf128(lb, hb)) ? 1u : 0u;
}
uint32_t sf_f128_lt(uint64_t la, uint64_t ha, uint64_t lb, uint64_t hb) {
    return f128_lt(u64x2_to_sf128(la, ha), u64x2_to_sf128(lb, hb)) ? 1u : 0u;
}

static int cmptf2_impl(uint64_t la, uint64_t ha, uint64_t lb, uint64_t hb, int nan_ret) {
    if (sf128_is_nan(la, ha) || sf128_is_nan(lb, hb)) return nan_ret;
    float128_t a = u64x2_to_sf128(la, ha);
    float128_t b = u64x2_to_sf128(lb, hb);
    if (f128_lt(a, b)) return -1;
    if (f128_eq(a, b)) return 0;
    return 1;
}

int32_t sf_cmptf2(uint64_t la, uint64_t ha, uint64_t lb, uint64_t hb) { return cmptf2_impl(la, ha, lb, hb, 1); }
int32_t sf_eqtf2(uint64_t la, uint64_t ha, uint64_t lb, uint64_t hb) { return cmptf2_impl(la, ha, lb, hb, 1); }
int32_t sf_netf2(uint64_t la, uint64_t ha, uint64_t lb, uint64_t hb) { return cmptf2_impl(la, ha, lb, hb, 1); }
int32_t sf_getf2(uint64_t la, uint64_t ha, uint64_t lb, uint64_t hb) { return cmptf2_impl(la, ha, lb, hb, -1); }
int32_t sf_gttf2(uint64_t la, uint64_t ha, uint64_t lb, uint64_t hb) { return cmptf2_impl(la, ha, lb, hb, 0); }
int32_t sf_letf2(uint64_t la, uint64_t ha, uint64_t lb, uint64_t hb) { return cmptf2_impl(la, ha, lb, hb, 1); }
int32_t sf_lttf2(uint64_t la, uint64_t ha, uint64_t lb, uint64_t hb) { return cmptf2_impl(la, ha, lb, hb, 0); }
int32_t sf_unordtf2(uint64_t la, uint64_t ha, uint64_t lb, uint64_t hb) {
    return (sf128_is_nan(la, ha) || sf128_is_nan(lb, hb)) ? 1 : 0;
}

/* 8 compiler-rt 128-bit integer <-> float conversions (LLVM Apache-2.0 WITH LLVM-exception) */
static void split_u128(unsigned __int128 v, uint64_t *lo, uint64_t *hi) {
    *lo = (uint64_t)v;
    *hi = (uint64_t)(v >> 64);
}

void sf_fixtfti(uint64_t lo, uint64_t hi, uint64_t *out_lo, uint64_t *out_hi) {
    const unsigned __int128 rep = ((unsigned __int128)hi << 64) | lo;
    const unsigned __int128 abs_mask = ((~(unsigned __int128)0) >> 1);
    const unsigned __int128 a_abs = rep & abs_mask;
    const int neg = (hi >> 63) != 0;
    const int exponent = (int)(a_abs >> 112) - 16383;
    const unsigned __int128 sig = (a_abs & (((unsigned __int128)1 << 112) - 1)) | ((unsigned __int128)1 << 112);
    __int128 res;
    if (exponent < 0) {
        res = 0;
    } else if ((unsigned)exponent >= 128u) {
        const __int128 fixmax = (__int128)(~(unsigned __int128)0 >> 1);
        res = neg ? (-fixmax - 1) : fixmax;
    } else {
        unsigned __int128 mag = (exponent < 112) ? (sig >> (112 - exponent)) : (sig << (exponent - 112));
        res = neg ? -(__int128)mag : (__int128)mag;
    }
    split_u128((unsigned __int128)res, out_lo, out_hi);
}

void sf_fixunstfti(uint64_t lo, uint64_t hi, uint64_t *out_lo, uint64_t *out_hi) {
    const unsigned __int128 rep = ((unsigned __int128)hi << 64) | lo;
    const unsigned __int128 abs_mask = ((~(unsigned __int128)0) >> 1);
    const unsigned __int128 a_abs = rep & abs_mask;
    const int neg = (hi >> 63) != 0;
    const int exponent = (int)(a_abs >> 112) - 16383;
    const unsigned __int128 sig = (a_abs & (((unsigned __int128)1 << 112) - 1)) | ((unsigned __int128)1 << 112);
    unsigned __int128 res;
    if (neg || exponent < 0) {
        res = 0;
    } else if ((unsigned)exponent >= 128u) {
        res = ~(unsigned __int128)0;
    } else {
        res = (exponent < 112) ? (sig >> (112 - exponent)) : (sig << (exponent - 112));
    }
    split_u128(res, out_lo, out_hi);
}

void sf_fixsfti(uint32_t a, uint64_t *out_lo, uint64_t *out_hi) {
    const uint32_t a_abs = a & 0x7FFFFFFFu;
    const int neg = (a >> 31) != 0;
    const int exponent = (int)(a_abs >> 23) - 127;
    const unsigned __int128 sig = (a_abs & 0x007FFFFFu) | 0x00800000u;
    __int128 res;
    if (exponent < 0) {
        res = 0;
    } else if ((unsigned)exponent >= 128u) {
        const __int128 fixmax = (__int128)(~(unsigned __int128)0 >> 1);
        res = neg ? (-fixmax - 1) : fixmax;
    } else {
        unsigned __int128 mag = (exponent < 23) ? (sig >> (23 - exponent)) : (sig << (exponent - 23));
        res = neg ? -(__int128)mag : (__int128)mag;
    }
    split_u128((unsigned __int128)res, out_lo, out_hi);
}

void sf_fixunssfti(uint32_t a, uint64_t *out_lo, uint64_t *out_hi) {
    const uint32_t a_abs = a & 0x7FFFFFFFu;
    const int neg = (a >> 31) != 0;
    const int exponent = (int)(a_abs >> 23) - 127;
    const unsigned __int128 sig = (a_abs & 0x007FFFFFu) | 0x00800000u;
    unsigned __int128 res;
    if (neg || exponent < 0) {
        res = 0;
    } else if ((unsigned)exponent >= 128u) {
        res = ~(unsigned __int128)0;
    } else {
        res = (exponent < 23) ? (sig >> (23 - exponent)) : (sig << (exponent - 23));
    }
    split_u128(res, out_lo, out_hi);
}

void sf_fixdfti(uint64_t a, uint64_t *out_lo, uint64_t *out_hi) {
    const uint64_t a_abs = a & 0x7FFFFFFFFFFFFFFFULL;
    const int neg = (a >> 63) != 0;
    const int exponent = (int)(a_abs >> 52) - 1023;
    const unsigned __int128 sig = (a_abs & 0x000FFFFFFFFFFFFFULL) | 0x0010000000000000ULL;
    __int128 res;
    if (exponent < 0) {
        res = 0;
    } else if ((unsigned)exponent >= 128u) {
        const __int128 fixmax = (__int128)(~(unsigned __int128)0 >> 1);
        res = neg ? (-fixmax - 1) : fixmax;
    } else {
        unsigned __int128 mag = (exponent < 52) ? (sig >> (52 - exponent)) : (sig << (exponent - 52));
        res = neg ? -(__int128)mag : (__int128)mag;
    }
    split_u128((unsigned __int128)res, out_lo, out_hi);
}

void sf_fixunsdfti(uint64_t a, uint64_t *out_lo, uint64_t *out_hi) {
    const uint64_t a_abs = a & 0x7FFFFFFFFFFFFFFFULL;
    const int neg = (a >> 63) != 0;
    const int exponent = (int)(a_abs >> 52) - 1023;
    const unsigned __int128 sig = (a_abs & 0x000FFFFFFFFFFFFFULL) | 0x0010000000000000ULL;
    unsigned __int128 res;
    if (neg || exponent < 0) {
        res = 0;
    } else if ((unsigned)exponent >= 128u) {
        res = ~(unsigned __int128)0;
    } else {
        res = (exponent < 52) ? (sig >> (52 - exponent)) : (sig << (exponent - 52));
    }
    split_u128(res, out_lo, out_hi);
}

static int clz_u128(unsigned __int128 v) {
    uint64_t hi = (uint64_t)(v >> 64);
    if (hi != 0ULL) return __builtin_clzll(hi);
    return 64 + __builtin_clzll((uint64_t)v);
}

uint64_t sf_floattidf(uint64_t lo, uint64_t hi) {
    __int128 a = (__int128)(((unsigned __int128)hi << 64) | lo);
    if (a == 0) return 0ULL;
    const __int128 s = a >> 127;
    unsigned __int128 mag = (unsigned __int128)((a ^ s) - s);
    int sd = 128 - clz_u128(mag);
    int e = sd - 1;
    if (sd > 53) {
        if (sd == 54) {
            mag <<= 1;
        } else if (sd != 55) {
            mag = (mag >> (sd - 55)) |
                  ((mag & (~(unsigned __int128)0 >> (128 + 55 - sd))) != 0);
        }
        mag |= (mag & 4) != 0;
        ++mag;
        mag >>= 2;
        if (mag & ((unsigned __int128)1 << 53)) {
            mag >>= 1;
            ++e;
        }
    } else {
        mag <<= (53 - sd);
    }
    uint64_t sign_bit = (s != 0) ? (1ULL << 63) : 0ULL;
    return sign_bit | ((uint64_t)(e + 1023) << 52) | ((uint64_t)mag & 0x000FFFFFFFFFFFFFULL);
}

uint64_t sf_floatuntidf(uint64_t lo, uint64_t hi) {
    unsigned __int128 mag = ((unsigned __int128)hi << 64) | lo;
    if (mag == 0) return 0ULL;
    int sd = 128 - clz_u128(mag);
    int e = sd - 1;
    if (sd > 53) {
        if (sd == 54) {
            mag <<= 1;
        } else if (sd != 55) {
            mag = (mag >> (sd - 55)) |
                  ((mag & (~(unsigned __int128)0 >> (128 + 55 - sd))) != 0);
        }
        mag |= (mag & 4) != 0;
        ++mag;
        mag >>= 2;
        if (mag & ((unsigned __int128)1 << 53)) {
            mag >>= 1;
            ++e;
        }
    } else {
        mag <<= (53 - sd);
    }
    return ((uint64_t)(e + 1023) << 52) | ((uint64_t)mag & 0x000FFFFFFFFFFFFFULL);
}
