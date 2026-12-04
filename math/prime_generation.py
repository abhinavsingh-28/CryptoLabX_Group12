"""
Cryptographic Prime Generation Using Miller-Rabin Primality Test.
Exposes prime generation algorithms under math/ namespace.
"""

from modern.prime_generator import (
    SMALL_PRIMES,
    baillie_psw_test,
    decompose_n_minus_one,
    demonstrate_bit_length,
    generate_prime_candidate,
    generate_probable_prime,
    is_divisible_by_small_prime,
    jacobi_symbol,
    lucas_selfridge_test,
    miller_rabin_test,
    run_comprehensive_verification,
    solovay_strassen_test,
    verify_with_openssl,
    verify_with_sympy,
)

__all__ = [
    "SMALL_PRIMES",
    "generate_prime_candidate",
    "decompose_n_minus_one",
    "miller_rabin_test",
    "generate_probable_prime",
    "is_divisible_by_small_prime",
    "demonstrate_bit_length",
    "jacobi_symbol",
    "solovay_strassen_test",
    "lucas_selfridge_test",
    "baillie_psw_test",
    "verify_with_sympy",
    "verify_with_openssl",
    "run_comprehensive_verification",
]
