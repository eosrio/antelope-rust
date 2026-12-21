/*
 * Verify-only multilevel configuration for vendored PQCA mldsa-native v2.1.0.
 *
 * Included via -DMLD_CONFIG_FILE="antelope_mldsa_config.h" by both C and .S units.
 */

#ifndef ANTELOPE_MLDSA_CONFIG_H
#define ANTELOPE_MLDSA_CONFIG_H

#define MLD_CONFIG_NAMESPACE_PREFIX ANTELOPE_MLDSA
#define MLD_CONFIG_MULTILEVEL_BUILD

/* Keep all internal and upstream symbols file-local; only our 3 C verify entry points export. */
#define MLD_CONFIG_INTERNAL_API_QUALIFIER static
#define MLD_CONFIG_EXTERNAL_API_QUALIFIER static

/* Verify-only build: strip keypair, signing, and RNG APIs completely. */
#define MLD_CONFIG_NO_KEYPAIR_API
#define MLD_CONFIG_NO_SIGN_API
#define MLD_CONFIG_NO_RANDOMIZED_API

/* Enable native x86-64 arithmetic and FIPS-202 AVX2 backends with runtime dispatch. */
#define MLD_CONFIG_USE_NATIVE_BACKEND_ARITH
#define MLD_CONFIG_ARITH_BACKEND_FILE "native/meta.h"
#define MLD_CONFIG_USE_NATIVE_BACKEND_FIPS202
#define MLD_CONFIG_FIPS202_BACKEND_FILE "fips202/native/auto.h"

/* Runtime capability dispatch provided by panic-free Rust allow-list probe. */
#define MLD_CONFIG_CUSTOM_CAPABILITY_FUNC

#if !defined(__ASSEMBLER__)
#include "src/sys.h"

extern int antelope_mldsa_sys_check_capability(int cap);

static MLD_INLINE int mld_sys_check_capability(mld_sys_cap cap)
{
  return antelope_mldsa_sys_check_capability((int)cap);
}
#endif /* !__ASSEMBLER__ */

#endif /* !ANTELOPE_MLDSA_CONFIG_H */
