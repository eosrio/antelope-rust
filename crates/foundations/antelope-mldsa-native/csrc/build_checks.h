/*
 * Compile-time safety guards and ABI/constant drift assertions for antelope-mldsa-native.
 * C-only header (never included by assembly units).
 */

#ifndef ANTELOPE_MLDSA_BUILD_CHECKS_H
#define ANTELOPE_MLDSA_BUILD_CHECKS_H

#if defined(__ASSEMBLER__)
#error "build_checks.h is C-only and must never be included in assembly units"
#endif

/* 1. C translation units must target baseline x86-64 (SSE2 only; 0-%ymm, no post-baseline ISA). */
#if defined(__AVX__) || defined(__AVX2__)
#error "C units must be compiled without -mavx/-mavx2 so non-AVX2 CPUs never hit SIGILL"
#endif

#if defined(__SSE3__) || defined(__SSSE3__) || defined(__SSE4_1__) || defined(__SSE4_2__) || \
    defined(__POPCNT__) || defined(__LZCNT__) || defined(__BMI__) || defined(__BMI2__) || \
    defined(__MOVBE__) || defined(__FMA__) || defined(__F16C__)
#error "C units must target baseline x86-64 (-march=x86-64) without post-baseline ISA extensions"
#endif

/* 2. Native x86-64 AVX2 dispatch must be enabled on C units via -DMLD_SYS_X86_64_AVX2. */
#if !defined(MLD_SYS_X86_64_AVX2)
#error "MLD_SYS_X86_64_AVX2 must be defined on C units so AVX2 dispatch is wired"
#endif

/* 3. Custom runtime capability probe must be active (prevents default return-1 SIGILL). */
#if !defined(MLD_CONFIG_CUSTOM_CAPABILITY_FUNC)
#error "MLD_CONFIG_CUSTOM_CAPABILITY_FUNC must be defined"
#endif

/* 4. Debug assertions (which call fprintf/exit(1)) must never be enabled. */
#if defined(MLDSA_DEBUG)
#error "MLDSA_DEBUG must not be defined in release/production builds"
#endif

/* 5. AVX-512 must stay disabled in Stage 1. */
#if defined(MLD_SYS_X86_64_AVX512) || defined(__AVX512F__) || \
    defined(__AVX512VL__) || defined(__AVX512DQ__)
#error "AVX-512 must not be enabled in Stage 1"
#endif

/* 6. Verify-only and multilevel native backend macros must all be set. */
#if !defined(MLD_CONFIG_NO_KEYPAIR_API) || !defined(MLD_CONFIG_NO_SIGN_API) || \
    !defined(MLD_CONFIG_NO_RANDOMIZED_API)
#error "Verify-only build requires NO_KEYPAIR_API, NO_SIGN_API, and NO_RANDOMIZED_API"
#endif

#if !defined(MLD_CONFIG_MULTILEVEL_BUILD)
#error "MLD_CONFIG_MULTILEVEL_BUILD must be defined"
#endif

#if !defined(MLD_CONFIG_USE_NATIVE_BACKEND_ARITH) || \
    !defined(MLD_CONFIG_USE_NATIVE_BACKEND_FIPS202)
#error "Both native arithmetic and native FIPS-202 backends must be enabled"
#endif

/* Include real upstream public header for all 3 parameter sets to verify prototypes/constants. */
#define MLD_CONFIG_PARAMETER_SET 44
#include "mldsa_native.h"
#undef MLD_CONFIG_PARAMETER_SET
#undef MLD_H

#define MLD_CONFIG_PARAMETER_SET 65
#include "mldsa_native.h"
#undef MLD_CONFIG_PARAMETER_SET
#undef MLD_H

#define MLD_CONFIG_PARAMETER_SET 87
#include "mldsa_native.h"
#undef MLD_CONFIG_PARAMETER_SET

/* Redeclare exact upstream verify prototypes so any upstream ABI drift fails at compile time. */
static int ANTELOPE_MLDSA44_verify(const uint8_t sig[MLDSA44_BYTES],
                                   const uint8_t *m, size_t mlen,
                                   const uint8_t *ctx, size_t ctxlen,
                                   const uint8_t pk[MLDSA44_PUBLICKEYBYTES]);

static int ANTELOPE_MLDSA65_verify(const uint8_t sig[MLDSA65_BYTES],
                                   const uint8_t *m, size_t mlen,
                                   const uint8_t *ctx, size_t ctxlen,
                                   const uint8_t pk[MLDSA65_PUBLICKEYBYTES]);

static int ANTELOPE_MLDSA87_verify(const uint8_t sig[MLDSA87_BYTES],
                                   const uint8_t *m, size_t mlen,
                                   const uint8_t *ctx, size_t ctxlen,
                                   const uint8_t pk[MLDSA87_PUBLICKEYBYTES]);

/* Exported thin C entry points called by Rust FFI. */
int antelope_mldsa44_verify(const uint8_t sig[MLDSA44_BYTES], const uint8_t *m,
                            size_t mlen, const uint8_t *ctx, size_t ctxlen,
                            const uint8_t pk[MLDSA44_PUBLICKEYBYTES]);

int antelope_mldsa65_verify(const uint8_t sig[MLDSA65_BYTES], const uint8_t *m,
                            size_t mlen, const uint8_t *ctx, size_t ctxlen,
                            const uint8_t pk[MLDSA65_PUBLICKEYBYTES]);

int antelope_mldsa87_verify(const uint8_t sig[MLDSA87_BYTES], const uint8_t *m,
                            size_t mlen, const uint8_t *ctx, size_t ctxlen,
                            const uint8_t pk[MLDSA87_PUBLICKEYBYTES]);

#if defined(__GNUC__) || defined(__clang__)
#define ANTELOPE_STATIC_ASSERT(name, cond) \
  typedef char antelope_static_assert_##name[(cond) ? 1 : -1] __attribute__((unused))
#else
#define ANTELOPE_STATIC_ASSERT(name, cond) \
  typedef char antelope_static_assert_##name[(cond) ? 1 : -1]
#endif

/* Static-assert capability enum values matched by Rust's antelope_mldsa_sys_check_capability. */
ANTELOPE_STATIC_ASSERT(cap_x86_64_avx2_is_0, MLD_SYS_CAP_X86_64_AVX2 == 0);
ANTELOPE_STATIC_ASSERT(cap_x86_64_avx512_is_1, MLD_SYS_CAP_X86_64_AVX512 == 1);

/* Static-assert FIPS 204 Table 2 public key and signature byte lengths. */
ANTELOPE_STATIC_ASSERT(mldsa44_pk_len, MLDSA44_PUBLICKEYBYTES == 1312);
ANTELOPE_STATIC_ASSERT(mldsa44_sig_len, MLDSA44_BYTES == 2420);
ANTELOPE_STATIC_ASSERT(mldsa65_pk_len, MLDSA65_PUBLICKEYBYTES == 1952);
ANTELOPE_STATIC_ASSERT(mldsa65_sig_len, MLDSA65_BYTES == 3309);
ANTELOPE_STATIC_ASSERT(mldsa87_pk_len, MLDSA87_PUBLICKEYBYTES == 2592);
ANTELOPE_STATIC_ASSERT(mldsa87_sig_len, MLDSA87_BYTES == 4627);

/* Static-assert upstream verify stack allocation budgets (without MLD_CONFIG_REDUCE_RAM). */
ANTELOPE_STATIC_ASSERT(mldsa44_verify_alloc, MLD_TOTAL_ALLOC_44_VERIFY == 24448);
ANTELOPE_STATIC_ASSERT(mldsa65_verify_alloc, MLD_TOTAL_ALLOC_65_VERIFY == 39872);
ANTELOPE_STATIC_ASSERT(mldsa87_verify_alloc, MLD_TOTAL_ALLOC_87_VERIFY == 68800);

/* Static-assert verify error code constants. */
ANTELOPE_STATIC_ASSERT(err_invalid_sig, MLD_ERR_INVALID_SIGNATURE == -6);
ANTELOPE_STATIC_ASSERT(err_invalid_arg, MLD_ERR_INVALID_ARG == -9);

#undef ANTELOPE_STATIC_ASSERT

#endif /* !ANTELOPE_MLDSA_BUILD_CHECKS_H */
