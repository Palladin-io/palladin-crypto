/*
 * Thin ML-DSA-65 binding over the vendored mldsa-native
 * (third_party/mldsa-native). Built by hook/build.dart with
 * MLD_CONFIG_PARAMETER_SET=65 and MLD_CONFIG_NO_RANDOMIZED_API: the caller
 * supplies the FIPS 204 KeyGen seed and the signing randomness, so this
 * library never needs its own RNG.
 */
#include <stddef.h>
#include <stdint.h>

#include "mldsa_native.h"

#define PALLADIN_API __attribute__((visibility("default")))

#define PK_BYTES MLDSA65_PUBLICKEYBYTES
#define SK_BYTES MLDSA65_SECRETKEYBYTES
#define SIG_BYTES MLDSA65_BYTES
#define MAX_CONTEXT_BYTES 255

/* The expanded secret key exists only on this stack frame. */
static void wipe(void *buffer, size_t length)
{
  volatile uint8_t *bytes = (volatile uint8_t *)buffer;
  while (length--)
  {
    *bytes++ = 0;
  }
  __asm__ __volatile__("" : : "r"(buffer) : "memory");
}

PALLADIN_API int palladin_mldsa65_public_key(uint8_t pk[PK_BYTES],
                                             const uint8_t seed[MLDSA_SEEDBYTES])
{
  uint8_t sk[SK_BYTES];
  int result = PQCP_MLDSA_NATIVE_MLDSA65_keypair_internal(pk, sk, seed);
  wipe(sk, sizeof sk);
  return result;
}

/* Pure ML-DSA (FIPS 204 Algorithm 2) with caller-supplied rnd. */
PALLADIN_API int palladin_mldsa65_sign(uint8_t sig[SIG_BYTES],
                                       const uint8_t *message,
                                       size_t message_length,
                                       const uint8_t *context,
                                       size_t context_length,
                                       const uint8_t rnd[MLDSA_RNDBYTES],
                                       const uint8_t seed[MLDSA_SEEDBYTES])
{
  uint8_t pk[PK_BYTES];
  uint8_t sk[SK_BYTES];
  uint8_t prefix[2 + MAX_CONTEXT_BYTES];
  size_t index;
  int result;

  if (context_length > MAX_CONTEXT_BYTES)
  {
    return -1;
  }
  prefix[0] = 0;
  prefix[1] = (uint8_t)context_length;
  for (index = 0; index < context_length; index++)
  {
    prefix[2 + index] = context[index];
  }

  result = PQCP_MLDSA_NATIVE_MLDSA65_keypair_internal(pk, sk, seed);
  if (result == 0)
  {
    result = PQCP_MLDSA_NATIVE_MLDSA65_signature_internal(
        sig, message, message_length, prefix, 2 + context_length, rnd, sk, 0);
  }
  wipe(sk, sizeof sk);
  return result;
}

PALLADIN_API int palladin_mldsa65_verify(const uint8_t sig[SIG_BYTES],
                                         const uint8_t *message,
                                         size_t message_length,
                                         const uint8_t *context,
                                         size_t context_length,
                                         const uint8_t pk[PK_BYTES])
{
  return PQCP_MLDSA_NATIVE_MLDSA65_verify(sig, message, message_length,
                                          context, context_length, pk);
}
