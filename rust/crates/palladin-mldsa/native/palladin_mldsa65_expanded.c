/*
 * Separate from palladin_mldsa65.c, which stays byte-identical to the mobile
 * copy: checks the expanded form of an imported ML-DSA-65 key (RFC 9881
 * `both`) against its seed. The derived key exists only on this stack frame.
 */
#include <stddef.h>
#include <stdint.h>

#include "mldsa_native.h"

/* 0: equal, 1: different, other: key generation failed. */
int palladin_mldsa65_expanded_key_differs(
    const uint8_t expanded[MLDSA65_SECRETKEYBYTES],
    const uint8_t seed[MLDSA_SEEDBYTES])
{
  uint8_t pk[MLDSA65_PUBLICKEYBYTES];
  uint8_t sk[MLDSA65_SECRETKEYBYTES];
  volatile uint8_t *wiped = sk;
  uint8_t difference = 0;
  size_t index;
  int result = PQCP_MLDSA_NATIVE_MLDSA65_keypair_internal(pk, sk, seed);

  for (index = 0; index < sizeof sk; index++)
  {
    difference |= (uint8_t)(sk[index] ^ expanded[index]);
    wiped[index] = 0;
  }
  return result != 0 ? -1 : difference != 0;
}
