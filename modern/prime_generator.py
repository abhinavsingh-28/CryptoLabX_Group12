"""
Cryptographic Prime Generation Using Miller-Rabin Primality Test (512-bit).

Modern Cryptographic Primitives:
1. Cryptographically secure odd candidate generation of exact specified bit length.
2. The Miller-Rabin probabilistic primality test with full round tracing.
3. Fast small-prime pre-filtering (trial division sieve).
4. Multi-method independent verification:
   - Solovay-Strassen primality test (Euler criterion via Jacobi symbol).
   - Lucas-Selfridge probable prime test (Selfridge Method A).
   - Baillie-PSW primality test.
   - SymPy's trusted Baillie-PSW primality engine.
   - OpenSSL CLI (`openssl prime -hex`).
5. Exact bit-length validation and boundary demonstrations.
"""

import os
import secrets
import subprocess
import time
from typing import Any, Dict, List, Optional, Tuple


def get_small_primes(limit: int = 1000) -> List[int]:
    """
    Computes all prime numbers up to `limit` using the Sieve of Eratosthenes.
    Used for rapid pre-filtering of composite candidates prior to modular exponentiation.
    """
    if limit < 2:
        return []
    sieve = [True] * (limit + 1)
    sieve[0] = sieve[1] = False
    for p in range(2, int(limit**0.5) + 1):
        if sieve[p]:
            for i in range(p * p, limit + 1, p):
                sieve[i] = False
    return [p for p, is_p in enumerate(sieve) if is_p]


# Precomputed list of the first 168 small primes (< 1000)
SMALL_PRIMES: List[int] = get_small_primes(1000)


def is_divisible_by_small_prime(n: int) -> bool:
    """
    Returns True if n is divisible by any precomputed small prime < 1000 (and n != prime).
    Eliminates ~89% of random odd composite candidates via fast single-precision modulus.
    """
    for p in SMALL_PRIMES:
        if n % p == 0:
            return n != p
    return False


def generate_prime_candidate(bit_length: int = 512) -> int:
    """
    Generates a random odd candidate integer of exact bit length `bit_length`.

    Guarantees:
      1. Bit (bit_length - 1) is set to 1 (MSB = 1), ensuring 2^(bit_length - 1) <= n < 2^bit_length.
      2. Bit 0 is set to 1 (LSB = 1), ensuring the candidate is odd.
      3. Uses Python's `secrets` module, backed by OS CSPRNG (/dev/urandom / CryptGenRandom).

    Args:
        bit_length: Target bit length (must be >= 2).

    Returns:
        A positive odd integer with candidate.bit_length() == bit_length.
    """
    if bit_length < 2:
        raise ValueError(f"Bit length must be at least 2, got {bit_length}")

    # Generate bit_length random bits
    candidate = secrets.randbits(bit_length)

    # Force MSB to 1 so the integer has strictly `bit_length` bits
    candidate |= (1 << (bit_length - 1))

    # Force LSB to 1 so the candidate is odd
    candidate |= 1

    return candidate


def decompose_n_minus_one(n: int) -> Tuple[int, int]:
    """
    Factors n - 1 into the form: n - 1 = 2^s * d, where d is odd and s >= 1.

    Args:
        n: An odd integer > 2.

    Returns:
        (s, d) where 2^s * d == n - 1 and d % 2 == 1.
    """
    if n <= 2 or n % 2 == 0:
        raise ValueError("n must be an odd integer greater than 2")

    d = n - 1
    s = 0
    while d & 1 == 0:
        d >>= 1
        s += 1
    return s, d


def miller_rabin_test(
    n: int,
    rounds: int = 40,
    bases: Optional[List[int]] = None,
) -> Tuple[bool, List[Dict[str, Any]]]:
    """
    Performs the Miller-Rabin probabilistic primality test on candidate integer n.

    Algorithm:
      1. Factor n - 1 = 2^s * d with d odd.
      2. For each test base a in [2, n - 2]:
         a. Compute x = a^d mod n.
         b. If x == 1 or x == n - 1, the base passes.
         c. Otherwise, repeat s - 1 times:
            i.   x = x^2 mod n
            ii.  If x == n - 1, the base passes.
            iii. If x == 1, n is composite (non-trivial square root of 1 mod n).
         d. If x != n - 1 after s - 1 squarings, n is composite (Fermat's little theorem violation).
      3. If all bases pass, n is a probable prime.

    Args:
        n: Candidate integer to test.
        rounds: Number of random rounds to execute if `bases` is not provided.
        bases: Explicit list of bases to test against.

    Returns:
        Tuple of (is_probable_prime, trace_records).
    """
    if n < 2:
        return False, [{"base": n, "passed": False, "reason": "n < 2"}]
    if n in (2, 3):
        return True, [{"base": n, "passed": True, "reason": "Known small prime"}]
    if n % 2 == 0:
        return False, [{"base": 2, "passed": False, "reason": "Even number > 2"}]

    s, d = decompose_n_minus_one(n)

    # Determine test bases
    if bases is not None:
        test_bases = bases
    else:
        test_bases = []
        seen = set()
        max_bases = min(rounds, max(1, n - 3))
        while len(test_bases) < max_bases:
            a = secrets.randbelow(n - 3) + 2
            if a not in seen:
                seen.add(a)
                test_bases.append(a)

    trace: List[Dict[str, Any]] = []

    for a in test_bases:
        # Base validation
        if a < 2 or a >= n - 1:
            continue

        x = pow(a, d, n)

        # Check initial condition: a^d == 1 (mod n) or a^d == -1 (mod n)
        if x == 1 or x == n - 1:
            trace.append({
                "base": a,
                "passed": True,
                "stage": "initial_power",
                "condition": "x == 1 or x == n - 1",
                "squaring_step": 0,
                "x_value": x,
            })
            continue

        # Repeated squaring: x^(d * 2^r) for r in 1 .. s - 1
        passed_squaring = False
        squaring_step = 0
        for r in range(1, s):
            x = pow(x, 2, n)
            squaring_step = r
            if x == n - 1:
                passed_squaring = True
                break
            if x == 1:
                # Non-trivial square root of 1 modulo n: definitive composite
                trace.append({
                    "base": a,
                    "passed": False,
                    "stage": "non_trivial_sqrt",
                    "condition": "x == 1 encountered before n - 1",
                    "squaring_step": r,
                    "x_value": x,
                })
                return False, trace

        if passed_squaring:
            trace.append({
                "base": a,
                "passed": True,
                "stage": "squaring_reached_minus_one",
                "condition": f"x^(d * 2^{squaring_step}) == n - 1",
                "squaring_step": squaring_step,
                "x_value": x,
            })
        else:
            trace.append({
                "base": a,
                "passed": False,
                "stage": "loop_exhausted",
                "condition": "Never reached n - 1 in s - 1 squarings",
                "squaring_step": s - 1,
                "x_value": x,
            })
            return False, trace

    return True, trace


def generate_probable_prime(
    bit_length: int = 512,
    rounds: int = 40,
    use_prefilter: bool = True,
) -> Dict[str, Any]:
    """
    Generates a probable prime of assigned bit length using the Miller-Rabin primality test.

    Collects full experimental metrics:
      - Assigned bit length
      - Generated prime candidate (integer, hex, binary)
      - Actual bit length of the candidate
      - Number of candidates generated & tested
      - Number of Miller-Rabin rounds applied
      - Total execution time in seconds

    Args:
        bit_length: Bit length of the generated prime (default: 512).
        rounds: Number of Miller-Rabin rounds (default: 40).
        use_prefilter: If True, uses small-prime trial division to reject obvious composites.

    Returns:
        Dictionary containing all experimental metrics.
    """
    t_start = time.perf_counter()
    candidates_tested = 0
    candidates_sieved = 0
    candidates_mr_tested = 0

    while True:
        candidates_tested += 1
        candidate = generate_prime_candidate(bit_length)

        if use_prefilter and is_divisible_by_small_prime(candidate):
            candidates_sieved += 1
            continue

        candidates_mr_tested += 1
        is_prime, trace = miller_rabin_test(candidate, rounds=rounds)
        if is_prime:
            t_end = time.perf_counter()
            total_time = t_end - t_start

            return {
                "assigned_bit_length": bit_length,
                "generated_prime": candidate,
                "generated_prime_hex": hex(candidate)[2:],
                "actual_bit_length": candidate.bit_length(),
                "candidates_tested": candidates_tested,
                "candidates_sieved": candidates_sieved,
                "candidates_mr_tested": candidates_mr_tested,
                "mr_rounds": rounds,
                "total_execution_time": total_time,
                "decomposition_s": decompose_n_minus_one(candidate)[0],
                "decomposition_d": decompose_n_minus_one(candidate)[1],
                "trace": trace,
            }


# =====================================================================
# INDEPENDENT VERIFICATION & DEMONSTRATION FUNCTIONS
# =====================================================================


def demonstrate_bit_length(n: int, expected_bits: int = 512) -> Dict[str, Any]:
    """
    Demonstrates that the candidate number n has strictly the assigned bit length.

    Verifies:
      1. n.bit_length() == expected_bits.
      2. 2^(expected_bits - 1) <= n < 2^expected_bits.
      3. Binary representation has exactly expected_bits characters.
      4. MSB (highest bit) is '1' and LSB (lowest bit) is '1'.
    """
    actual_bits = n.bit_length()
    lower_bound = 1 << (expected_bits - 1)
    upper_bound = (1 << expected_bits) - 1
    bin_str = bin(n)[2:]
    hex_str = hex(n)[2:]

    return {
        "expected_bit_length": expected_bits,
        "actual_bit_length": actual_bits,
        "matches_expected": actual_bits == expected_bits,
        "lower_bound": lower_bound,
        "upper_bound": upper_bound,
        "in_exact_range": lower_bound <= n <= upper_bound,
        "bin_string_length": len(bin_str),
        "msb_is_one": bin_str.startswith("1"),
        "lsb_is_one": bin_str.endswith("1"),
        "is_odd": (n % 2 == 1),
        "hex_digit_count": len(hex_str),
        "decimal_digit_count": len(str(n)),
        "binary_prefix": bin_str[:16] + "...",
        "binary_suffix": "..." + bin_str[-16:],
    }


def jacobi_symbol(a: int, n: int) -> int:
    """
    Calculates the Jacobi symbol (a / n) using reciprocity and binary reduction.
    Used for the independent Solovay-Strassen and Lucas primality tests.
    """
    if n <= 0 or n % 2 == 0:
        return 0
    a = a % n
    t = 1
    while a != 0:
        while a % 2 == 0:
            a //= 2
            r = n % 8
            if r in (3, 5):
                t = -t
        a, n = n, a
        if a % 4 == 3 and n % 4 == 3:
            t = -t
        a = a % n
    return t if n == 1 else 0


def solovay_strassen_test(n: int, rounds: int = 40, bases: Optional[List[int]] = None) -> bool:
    """
    Independent primality test: Solovay-Strassen test.
    Tests Euler's criterion: a^((n - 1) / 2) = (a / n) (mod n).
    """
    if n < 2 or n % 2 == 0:
        return False
    if n in (2, 3):
        return True

    if bases is not None:
        test_bases = bases
    else:
        test_bases = []
        seen = set()
        while len(test_bases) < min(rounds, n - 3):
            b = secrets.randbelow(n - 3) + 2
            if b not in seen:
                seen.add(b)
                test_bases.append(b)

    exp = (n - 1) // 2
    for a in test_bases:
        j = jacobi_symbol(a, n)
        if j == 0:
            return False
        x = pow(a, exp, n)
        expected_mod = (j % n + n) % n
        if x != expected_mod:
            return False

    return True


def lucas_selfridge_test(n: int) -> bool:
    """
    Independent primality test: Lucas Probable Prime test with Selfridge Method A parameters.
    Evaluates the Lucas sequence U_(n+1) mod n.
    """
    if n < 2 or n % 2 == 0:
        return False
    if n in (2, 3):
        return True

    # Check for perfect square
    s = int(n**0.5)
    if s * s == n:
        return False

    # Step 1: Find Selfridge parameter D from sequence 5, -7, 9, -11, 13, -15...
    # such that Jacobi(D, n) == -1
    D = 5
    sign = 1
    chosen_d = None
    for _ in range(1000):
        d_cand = D * sign
        j = jacobi_symbol(d_cand, n)
        if j == -1:
            chosen_d = d_cand
            break
        if j == 0 and abs(d_cand) < n:
            return False  # Non-trivial factor found
        D += 2
        sign = -sign

    if chosen_d is None:
        return False

    P = 1
    Q = (1 - chosen_d) // 4

    # Step 2: Compute Lucas sequence U_(n+1) mod n via binary doubling ladder
    k = n + 1
    bits = bin(k)[2:]
    inv2 = (n + 1) // 2

    u = 1
    v = P
    q_pow = Q

    for bit in bits[1:]:
        u = (u * v) % n
        v = (v * v - 2 * q_pow) % n
        q_pow = (q_pow * q_pow) % n

        if bit == "1":
            u_next = (u * P + v) * inv2 % n
            v_next = (v * P + u * chosen_d) * inv2 % n
            u, v = u_next, v_next
            q_pow = (q_pow * Q) % n

    return (u % n) == 0


def baillie_psw_test(n: int) -> bool:
    """
    Independent primality test: Baillie-PSW Test.
    Combines strong Miller-Rabin test to base 2 with the Lucas-Selfridge test.
    Currently, there are no known composite counterexamples in mathematics.
    """
    if n < 2 or n % 2 == 0:
        return n == 2
    if is_divisible_by_small_prime(n):
        return False

    # 1. Miller-Rabin base 2
    mr_passed, _ = miller_rabin_test(n, bases=[2])
    if not mr_passed:
        return False

    # 2. Lucas-Selfridge test
    return lucas_selfridge_test(n)


def verify_with_sympy(n: int) -> bool:
    """
    Verifies primality using SymPy's trusted `sympy.isprime()` library function.
    SymPy employs a deterministic Baillie-PSW test.
    """
    try:
        import sympy
        return bool(sympy.isprime(n))
    except Exception as exc:
        return False


def verify_with_openssl(n: int) -> Tuple[bool, str]:
    """
    Verifies primality using the system OpenSSL CLI (`openssl prime -hex <hex>`).
    """
    hex_str = hex(n)[2:]
    try:
        res = subprocess.run(
            ["openssl", "prime", "-hex", hex_str],
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
        )
        output = res.stdout.strip()
        is_prime = "is prime" in output.lower()
        return is_prime, output
    except Exception as exc:
        return False, str(exc)


def run_comprehensive_verification(
    n: int,
    expected_bits: int = 512,
    specified_bases: Optional[List[int]] = None,
) -> Dict[str, Any]:
    """
    Executes full multi-method verification on prime candidate n.

    Verifications included:
      1. Exact bit length demonstration.
      2. Miller-Rabin on specified prime bases.
      3. Independent Solovay-Strassen test (40 bases).
      4. Independent Lucas-Selfridge test.
      5. Independent Baillie-PSW test.
      6. Trusted Python library (SymPy isprime).
      7. Trusted system CLI (OpenSSL prime).
    """
    if specified_bases is None:
        # Standard first 15 prime bases
        specified_bases = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47]

    bit_check = demonstrate_bit_length(n, expected_bits)
    mr_passed, mr_trace = miller_rabin_test(n, bases=specified_bases)
    ss_passed = solovay_strassen_test(n, rounds=40)
    lucas_passed = lucas_selfridge_test(n)
    bpsw_passed = baillie_psw_test(n)
    sympy_passed = verify_with_sympy(n)
    openssl_passed, openssl_msg = verify_with_openssl(n)

    all_passed = (
        bit_check["matches_expected"]
        and mr_passed
        and ss_passed
        and lucas_passed
        and bpsw_passed
        and sympy_passed
        and openssl_passed
    )

    return {
        "candidate": n,
        "bit_length_demonstration": bit_check,
        "miller_rabin_specified_bases": {
            "bases": specified_bases,
            "passed": mr_passed,
            "trace": mr_trace,
        },
        "independent_solovay_strassen": ss_passed,
        "independent_lucas_selfridge": lucas_passed,
        "independent_baillie_psw": bpsw_passed,
        "trusted_library_sympy": sympy_passed,
        "trusted_cli_openssl": {
            "passed": openssl_passed,
            "raw_output": openssl_msg,
        },
        "all_verifications_passed": all_passed,
    }
