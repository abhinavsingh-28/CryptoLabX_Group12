"""
Unit tests for Cryptographic Prime Generation Using Miller-Rabin (512-bit).
"""

import unittest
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


class TestPrimeGenerationMillerRabin(unittest.TestCase):
    def test_candidate_exact_bit_length_and_oddity(self) -> None:
        """Verify generated candidates are strictly odd and have exact target bit lengths."""
        for bits in (64, 128, 256, 512):
            for _ in range(10):
                c = generate_prime_candidate(bits)
                self.assertEqual(c.bit_length(), bits, f"Expected bit length {bits}, got {c.bit_length()}")
                self.assertEqual(c % 2, 1, "Candidate must be an odd integer")
                self.assertGreaterEqual(c, 1 << (bits - 1), "MSB must be set (lower bound)")
                self.assertLess(c, 1 << bits, "Candidate must be less than 2^bits")

    def test_decomposition_n_minus_one(self) -> None:
        """Verify factorization n - 1 = 2^s * d with d odd."""
        # 5 - 1 = 4 = 2^2 * 1
        s, d = decompose_n_minus_one(5)
        self.assertEqual(s, 2)
        self.assertEqual(d, 1)

        # 17 - 1 = 16 = 2^4 * 1
        s, d = decompose_n_minus_one(17)
        self.assertEqual(s, 4)
        self.assertEqual(d, 1)

        # 21 - 1 = 20 = 2^2 * 5
        s, d = decompose_n_minus_one(21)
        self.assertEqual(s, 2)
        self.assertEqual(d, 5)

        # Random candidate test
        c = generate_prime_candidate(256)
        s, d = decompose_n_minus_one(c)
        self.assertEqual((1 << s) * d + 1, c)
        self.assertEqual(d % 2, 1)

    def test_miller_rabin_known_primes(self) -> None:
        """Verify Miller-Rabin test passes for known primes."""
        primes = [
            2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 257, 65537,
            (1 << 31) - 1,  # 8th Mersenne prime (2147483647)
        ]
        for p in primes:
            passed, _ = miller_rabin_test(p, rounds=20)
            self.assertTrue(passed, f"Failed on prime {p}")

    def test_miller_rabin_known_composites_and_carmichael(self) -> None:
        """
        Verify Miller-Rabin identifies composite numbers, especially Carmichael
        numbers that defeat naive Fermat primality tests.
        """
        composites = [4, 9, 15, 21, 25, 27, 33, 91, 119]
        for c in composites:
            passed, _ = miller_rabin_test(c, rounds=20)
            self.assertFalse(passed, f"Falsely identified composite {c} as prime")

        # Carmichael numbers: 561 = 3 * 11 * 17, 1105 = 5 * 13 * 17, 1729 = 7 * 13 * 19
        carmichael_numbers = [561, 1105, 1729, 2465, 2821]
        for carm in carmichael_numbers:
            passed, _ = miller_rabin_test(carm, rounds=20)
            self.assertFalse(passed, f"Carmichael number {carm} should be rejected as composite")

    def test_small_prime_sieve_filter(self) -> None:
        """Verify small prime trial division filter."""
        # 168 small primes up to 1000
        self.assertEqual(len(SMALL_PRIMES), 168)
        self.assertEqual(SMALL_PRIMES[0], 2)
        self.assertEqual(SMALL_PRIMES[-1], 997)

        # Divisible composites
        self.assertTrue(is_divisible_by_small_prime(9))
        self.assertTrue(is_divisible_by_small_prime(35))
        self.assertTrue(is_divisible_by_small_prime(1001))  # 7 * 11 * 13
        self.assertTrue(is_divisible_by_small_prime(7 * ((1 << 60) + 1)))

        # Actual small primes should not be filtered out
        self.assertFalse(is_divisible_by_small_prime(7))
        self.assertFalse(is_divisible_by_small_prime(997))

    def test_jacobi_symbol_properties(self) -> None:
        """Verify Jacobi symbol calculation against known values."""
        # (2 / 7) = 1 (since 7 = 7 mod 8)
        self.assertEqual(jacobi_symbol(2, 7), 1)
        # (3 / 7) = -1
        self.assertEqual(jacobi_symbol(3, 7), -1)
        # (10 / 21) = (2 / 21) * (5 / 21) = (-1) * (1) = -1
        self.assertEqual(jacobi_symbol(10, 21), -1)

    def test_independent_primality_verifiers(self) -> None:
        """Test Solovay-Strassen, Lucas-Selfridge, and Baillie-PSW algorithms."""
        known_prime = 65537
        self.assertTrue(solovay_strassen_test(known_prime, rounds=20))
        self.assertTrue(lucas_selfridge_test(known_prime))
        self.assertTrue(baillie_psw_test(known_prime))
        self.assertTrue(verify_with_sympy(known_prime))

        known_composite = 561
        self.assertFalse(solovay_strassen_test(known_composite, rounds=20))
        self.assertFalse(lucas_selfridge_test(known_composite))
        self.assertFalse(baillie_psw_test(known_composite))
        self.assertFalse(verify_with_sympy(known_composite))

    def test_generate_probable_prime_512bit_end_to_end(self) -> None:
        """Full end-to-end test of 512-bit prime generation and comprehensive verification."""
        res = generate_probable_prime(bit_length=512, rounds=40, use_prefilter=True)
        prime = res["generated_prime"]

        self.assertEqual(res["assigned_bit_length"], 512)
        self.assertEqual(res["actual_bit_length"], 512)
        self.assertEqual(prime.bit_length(), 512)
        self.assertEqual(prime % 2, 1)
        self.assertGreaterEqual(res["candidates_tested"], 1)
        self.assertGreater(res["total_execution_time"], 0.0)

        # Multi-method verification
        verif = run_comprehensive_verification(prime, expected_bits=512)
        self.assertTrue(verif["all_verifications_passed"])
        self.assertTrue(verif["bit_length_demonstration"]["matches_expected"])
        self.assertTrue(verif["miller_rabin_specified_bases"]["passed"])
        self.assertTrue(verif["independent_solovay_strassen"])
        self.assertTrue(verif["independent_lucas_selfridge"])
        self.assertTrue(verif["independent_baillie_psw"])
        self.assertTrue(verif["trusted_library_sympy"])
        self.assertTrue(verif["trusted_cli_openssl"]["passed"])


if __name__ == "__main__":
    unittest.main()
