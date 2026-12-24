/**
 * ==============================================================================
 * Hardware Pointer Authentication (PAC) Hardened Callbacks
 * Platform Defense: Apple Silicon (arm64e, M1-M4) & Enterprise Linux ARM64e
 * Targets: Mitigation of DarkSword PAC signing oracles, JOP/ROP gadgets,
 *          and unauthorized function pointer hijacking in cryptographic daemons.
 * ==============================================================================
 */

#ifndef PAC_HARDENED_CALLBACKS_H
#define PAC_HARDENED_CALLBACKS_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ------------------------------------------------------------------------------
 * Platform Feature Detection & PAC Header Inclusions
 * --------------------------------------------------------------------------- */
#if defined(__APPLE__) && defined(__arm64e__)
  #if __has_include(<ptrauth.h>)
    #include <ptrauth.h>
    #define PAC_DARWIN_ARM64E_ENABLED 1
  #endif
#elif defined(__aarch64__) && (defined(__ARM_FEATURE_PAUTH) || defined(__ARM_FEATURE_PAC_DEFAULT))
  #define PAC_LINUX_ARM64E_ENABLED 1
#else
  #define PAC_SOFTWARE_EMULATION 1
#endif

/* ------------------------------------------------------------------------------
 * Return Codes & Error Flags
 * --------------------------------------------------------------------------- */
#define PAC_SUCCESS                   0
#define PAC_ERR_NULL_POINTER         -1
#define PAC_ERR_SIGNATURE_INVALID    -2
#define PAC_ERR_ADDRESS_MISMATCH     -3
#define PAC_ERR_EXECUTION_FAILED     -4
#define PAC_ERR_FPAC_TRAP_TRIGGERED  -5

/* ------------------------------------------------------------------------------
 * Function Pointer & Container Definitions
 * --------------------------------------------------------------------------- */

/**
 * Signature for hardened callback routines:
 * Takes an opaque user context pointer and an integer action code, returning int.
 */
typedef int (*auth_callback_fn)(void *ctx, int action_code);

/**
 * Address-Blended Authenticated Callback Container
 * Encapsulates the signed pointer alongside context diversification state.
 */
typedef struct {
    auth_callback_fn raw_function;       /* Unauthenticated function pointer */
    auth_callback_fn signed_function;    /* PAC-authenticated signed function pointer */
    uintptr_t        storage_address;    /* Address where callback structure is stored */
    uint64_t         type_discriminator; /* 64-bit string/type salt */
    uint64_t         blended_context;    /* Address-blended diversification token */
    uint32_t         magic_cookie;       /* 0x50414331 ('PAC1') */
    uint32_t         tamper_flag;        /* Diagnostic flag for simulation tests */
} authenticated_callback_t;

#define PAC_COOKIE_MAGIC 0x50414331

/* ------------------------------------------------------------------------------
 * Public API Declarations
 * --------------------------------------------------------------------------- */

/**
 * Registers and cryptographically signs a function pointer using address-blended
 * context diversification (ptrauth_blend_discriminator).
 *
 * @param cb Pointer to the authenticated_callback_t structure to populate.
 * @param raw_fn The raw function address to be protected.
 * @param context_tag Unique string discriminator (e.g. "com.oracle.pqc.auth_callback").
 * @return PAC_SUCCESS on success, error code otherwise.
 */
int pac_register_callback(
    authenticated_callback_t *cb,
    auth_callback_fn raw_fn,
    const char *context_tag
);

/**
 * Authenticates and executes the signed callback using atomic branch-and-auth
 * (BLRAA / BRAA) instructions, preventing time-of-check to time-of-use (TOCTOU)
 * signature stripping.
 *
 * @param cb Pointer to the authenticated callback structure.
 * @param ctx Arbitrary caller context.
 * @param action_code Integer action identifier.
 * @param out_result Output pointer for function return code.
 * @return PAC_SUCCESS on valid authentication and execution, error code if rejected.
 */
int pac_execute_callback(
    const authenticated_callback_t *cb,
    void *ctx,
    int action_code,
    int *out_result
);

/**
 * Verifies pointer integrity without branching. Proves that the PAC signature
 * matches the bound address context.
 *
 * @param cb Pointer to the authenticated callback structure.
 * @return PAC_SUCCESS if valid, PAC_ERR_SIGNATURE_INVALID if tampered.
 */
int pac_verify_pointer_integrity(const authenticated_callback_t *cb);

/**
 * Simulates pointer tampering (for testing and verification suites) by overwriting
 * the signed pointer with a forged address, verifying that PAC traps the violation.
 *
 * @param cb Pointer to the authenticated callback structure.
 * @param forged_address Injected address to simulate exploit payload.
 * @return PAC_SUCCESS.
 */
int pac_simulate_pointer_tampering(
    authenticated_callback_t *cb,
    uintptr_t forged_address
);

#ifdef __cplusplus
}
#endif

#endif /* PAC_HARDENED_CALLBACKS_H */
