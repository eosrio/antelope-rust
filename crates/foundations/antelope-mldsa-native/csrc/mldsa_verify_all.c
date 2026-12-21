/*
 * Monolithic multilevel verify-only C compilation unit for ML-DSA-44 / 65 / 87.
 *
 * Compiled strictly WITHOUT -mavx/-mavx2 while defining MLD_SYS_X86_64_AVX2 so
 * C objects contain zero %ymm instructions and dispatch at runtime to the
 * separately assembled AVX2 .S kernels via antelope_mldsa_sys_check_capability.
 */

/* Level 65 owns the shared level-independent C code and lookup tables. */
#define MLD_CONFIG_MULTILEVEL_WITH_SHARED 1
#define MLD_CONFIG_MONOBUILD_KEEP_SHARED_HEADERS 1
#define MLD_CONFIG_PARAMETER_SET 65
#include "mldsa_native.c"
#undef MLD_CONFIG_MULTILEVEL_WITH_SHARED
#undef MLD_CONFIG_PARAMETER_SET

/* Level 44 (level-specific code only). */
#define MLD_CONFIG_MULTILEVEL_NO_SHARED 1
#define MLD_CONFIG_PARAMETER_SET 44
#include "mldsa_native.c"
#undef MLD_CONFIG_PARAMETER_SET

/* Level 87 (level-specific code only). Keep shared headers for build_checks.h below. */
#define MLD_CONFIG_PARAMETER_SET 87
#include "mldsa_native.c"
#undef MLD_CONFIG_PARAMETER_SET
#undef MLD_CONFIG_MULTILEVEL_NO_SHARED

/* Compile-time guardrails, upstream prototype redeclarations, and static assertions. */
#include "build_checks.h"

#if defined(__GNUC__) || defined(__clang__)
#define ANTELOPE_MLDSA_EXPORT __attribute__((visibility("default")))
#else
#define ANTELOPE_MLDSA_EXPORT
#endif

ANTELOPE_MLDSA_EXPORT
int antelope_mldsa44_verify(const uint8_t sig[MLDSA44_BYTES], const uint8_t *m,
                            size_t mlen, const uint8_t *ctx, size_t ctxlen,
                            const uint8_t pk[MLDSA44_PUBLICKEYBYTES])
{
  return ANTELOPE_MLDSA44_verify(sig, m, mlen, ctx, ctxlen, pk);
}

ANTELOPE_MLDSA_EXPORT
int antelope_mldsa65_verify(const uint8_t sig[MLDSA65_BYTES], const uint8_t *m,
                            size_t mlen, const uint8_t *ctx, size_t ctxlen,
                            const uint8_t pk[MLDSA65_PUBLICKEYBYTES])
{
  return ANTELOPE_MLDSA65_verify(sig, m, mlen, ctx, ctxlen, pk);
}

ANTELOPE_MLDSA_EXPORT
int antelope_mldsa87_verify(const uint8_t sig[MLDSA87_BYTES], const uint8_t *m,
                            size_t mlen, const uint8_t *ctx, size_t ctxlen,
                            const uint8_t pk[MLDSA87_PUBLICKEYBYTES])
{
  return ANTELOPE_MLDSA87_verify(sig, m, mlen, ctx, ctxlen, pk);
}
