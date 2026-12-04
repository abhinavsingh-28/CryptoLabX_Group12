# 🔐 Cryptographic Prime Generation Using Miller–Rabin (512-bit)

**Course:** Cryptography & Network Security Laboratory (CryptoLabX — Group 12)  
**Task:** Cryptographic Probable Prime Generation Using the Miller–Rabin Primality Test  
**Objective:** Generate a cryptographically secure probable prime of exact 512-bit length, verify its properties across multiple bases, and confirm primality using independent mathematical algorithms and trusted standard libraries.

---

## 1. 📋 Experimental Results

The following table summarizes the primary experimental run according to the submission specification:

| Parameter | Value |
|:---|:---|
| **Assigned bit length** | **512 bits** |
| **Generated prime candidate (Decimal)** | `11869737948105109135068724499031065639107590852627026930630923709583629074532239309655711584895791555100838778883269855219654657064317391051403779227321621` (155 decimal digits) |
| **Generated prime candidate (Hex)** | `0xE2A2120E6CBB5AC4A536111CB2756DCF8AF606306286001840B826E94E48DBB157AE85B13C05753900D51F2E2A0693BE44DDB39C1C4E7CE14690AE857ED10515` (128 hex digits) |
| **Actual bit length of the candidate** | **512 bits** |
| **Number of candidates tested** | **298 total** (258 sieved out via small-prime trial division, 40 evaluated by full Miller–Rabin) |
| **Number of Miller–Rabin rounds** | **40 rounds** (Cryptographic security parameter: error probability $P(\text{error}) \le 4^{-40} < 10^{-24}$) |
| **Total execution time** | **0.0678 seconds** (67.76 ms) |

---

## 2. 🧮 Mathematical Methodology & Implementation

### 2.1 Candidate Generation
To generate a true $k$-bit odd candidate $n$:
1. $k$ random bits are sampled using Python's `secrets` module (backed by the OS cryptographically secure random number generator: `/dev/urandom` on macOS/Linux or `CryptGenRandom` on Windows).
2. The Most Significant Bit (MSB, bit $k-1$) is forced to `1` by executing `n |= (1 << (k - 1))`. This strictly enforces $2^{k-1} \le n < 2^k$, guaranteeing that $n$ has exactly $k = 512$ bits.
3. The Least Significant Bit (LSB, bit 0) is forced to `1` by executing `n |= 1`. This guarantees that $n$ is odd, eliminating trivial multiples of 2.

### 2.2 Pre-Filtering Optimization (Small Prime Sieve)
By the **Prime Number Theorem**, the density of primes around $2^{512}$ is approximately:
$$\pi(2^{512}) \approx \frac{1}{\ln(2^{512})} = \frac{1}{512 \cdot \ln(2)} \approx \frac{1}{354.9}$$

For odd integers, roughly 1 in every $177.4$ candidates is prime. Testing every candidate with 40 rounds of 512-bit modular exponentiation would be computationally wasteful.

Our implementation performs **trial division by the first 168 small primes ($p < 1000$)**:
$$\prod_{p < 1000} \left(1 - \frac{1}{p}\right) \approx 0.111$$
This fast single-precision sieve eliminates **~88.9% of composite candidates in microseconds**, allowing only ~11.1% of candidates to proceed to full Miller–Rabin testing.

### 2.3 The Miller–Rabin Primality Test
For candidate $n > 2$ odd:
1. Decompose $n - 1$ as:
   $$n - 1 = 2^s \cdot d \quad (d \text{ odd}, s \ge 1)$$
2. For each base $a \in [2, n - 2]$:
   - Compute $x_0 \equiv a^d \pmod n$ using fast binary modular exponentiation.
   - If $x_0 \equiv 1 \pmod n$ or $x_0 \equiv n - 1 \pmod n$, candidate $n$ passes for base $a$.
   - Otherwise, compute consecutive squarings $x_{r} \equiv x_{r-1}^2 \pmod n$ for $r \in \{1, 2, \dots, s - 1\}$:
     - If $x_r \equiv n - 1 \pmod n$, candidate passes for base $a$.
     - If $x_r \equiv 1 \pmod n$, $n$ possesses a non-trivial square root of 1 modulo $n$, proving $n$ is **definitely composite**.
   - If the sequence never reaches $n - 1$, $n$ is **definitely composite**.

---

## 3. 🔍 Verification Suite

### Part A: Demonstration of Assigned Bit Length
- **`n.bit_length()`**: 512 bits (`True`).
- **Range Verification**:
  $$2^{511} \le n \le 2^{512} - 1$$
  - $2^{511} = 670390396497129854978701...$ (154 decimal digits)
  - $n = 118697379481051091350687...$ (155 decimal digits)
  - $2^{512} - 1 = 134078079299425970995740...$ (155 decimal digits)
  - Verdict: **PASSED (Strictly inside 512-bit bounds)**.
- **Binary Representation**:
  - Length: 512 bits.
  - MSB: `1` (Bit 511 is set).
  - LSB: `1` (Bit 0 is set).
  - Prefix / Suffix: `11100010101000100001001000001110 ... 01111110110100010000010100010101`.
- **Hexadecimal Length**:
  - Exactly 128 hexadecimal characters ($512 / 4 = 128$). Starts with `0xE`.

---

### Part B: Miller–Rabin Test on Specified Deterministic Bases

Decomposition of $n - 1$:
- $s = 2$
- $d = 2967434487026277283767181124757766409776897713156756732657730927395907268633059827413927896223947888775209694720817463804913664266079347762850944806830405$
- Check: $(2^2 \cdot d) + 1 = n$ $\rightarrow$ **Exact Match**.

Trace across 20 deterministic small prime bases:

| Base ($a$) | Result | Stage Passed | Squaring Step ($r$) | Verdict |
|:---:|:---:|:---|:---:|:---|
| **2** | PASS | `squaring_reached_minus_one` | 1 | Probable Prime Witness |
| **3** | PASS | `initial_power` ($a^d \equiv 1$) | 0 | Probable Prime Witness |
| **5** | PASS | `squaring_reached_minus_one` | 1 | Probable Prime Witness |
| **7** | PASS | `squaring_reached_minus_one` | 1 | Probable Prime Witness |
| **11** | PASS | `squaring_reached_minus_one` | 1 | Probable Prime Witness |
| **13** | PASS | `initial_power` ($a^d \equiv 1$) | 0 | Probable Prime Witness |
| **17** | PASS | `squaring_reached_minus_one` | 1 | Probable Prime Witness |
| **19** | PASS | `squaring_reached_minus_one` | 1 | Probable Prime Witness |
| **23** | PASS | `squaring_reached_minus_one` | 1 | Probable Prime Witness |
| **29** | PASS | `squaring_reached_minus_one` | 1 | Probable Prime Witness |
| **31** | PASS | `squaring_reached_minus_one` | 1 | Probable Prime Witness |
| **37** | PASS | `squaring_reached_minus_one` | 1 | Probable Prime Witness |
| **41** | PASS | `initial_power` ($a^d \equiv 1$) | 0 | Probable Prime Witness |
| **43** | PASS | `squaring_reached_minus_one` | 1 | Probable Prime Witness |
| **47** | PASS | `initial_power` ($a^d \equiv 1$) | 0 | Probable Prime Witness |
| **53** | PASS | `initial_power` ($a^d \equiv 1$) | 0 | Probable Prime Witness |
| **59** | PASS | `initial_power` ($a^d \equiv 1$) | 0 | Probable Prime Witness |
| **61** | PASS | `squaring_reached_minus_one` | 1 | Probable Prime Witness |
| **67** | PASS | `squaring_reached_minus_one` | 1 | Probable Prime Witness |
| **71** | PASS | `squaring_reached_minus_one` | 1 | Probable Prime Witness |

**Verdict:** All 20 specified bases confirm $n$ is a strong probable prime.

---

### Part C: Independent Primality Verification

To guarantee correctness beyond Miller–Rabin, five independent verification methods were executed:

1. **Independent Solovay–Strassen Test (Euler Criterion)**:
   - Tests $a^{(n-1)/2} \equiv \left(\frac{a}{n}\right) \pmod n$ using the Jacobi symbol across 40 random bases.
   - Result: **PASSED**.
2. **Independent Lucas–Selfridge Test**:
   - Evaluates the Lucas sequence $U_{n+1} \pmod n$ using Selfridge Method A parameters ($D, P=1, Q=(1-D)/4$).
   - Result: **PASSED (Lucas Probable Prime)**.
3. **Independent Baillie–PSW Test**:
   - Combines strong Miller–Rabin base 2 and the strong Lucas–Selfridge test. No composite integer known to mathematics passes Baillie–PSW.
   - Result: **PASSED (Certified Baillie–PSW Probable Prime)**.
4. **Trusted Python Library (`sympy.isprime`)**:
   - SymPy's Baillie–PSW primality verification engine.
   - Result: **`sympy.isprime(n) == True` (PASSED)**.
5. **Trusted System CLI (`openssl prime`)**:
   - Executed: `openssl prime -hex 0xE2A212...`
   - Output: `E2A212... is prime`
   - Result: **PASSED (Confirmed Prime by OpenSSL)**.

---

## 4. 📊 Multi-Trial Statistical Benchmark

Five consecutive independent 512-bit prime generation runs were performed:

| Trial # | Generated Prime (Hex Prefix) | Candidates Tested | Sieved Out | MR Rounds Tested | Execution Time | SymPy | OpenSSL |
|:---:|:---|:---:|:---:|:---:|:---:|:---:|:---:|
| **Trial 1** | `0xebc688f31c77510a97b4686c...` | 105 | 87 | 18 | 0.0477 s | PASS | PASS |
| **Trial 2** | `0x9548400270219eafac2db5aa...` | 266 | 216 | 50 | 0.0758 s | PASS | PASS |
| **Trial 3** | `0xecace938dc5f47346cedb9db...` | 143 | 114 | 29 | 0.0566 s | PASS | PASS |
| **Trial 4** | `0xe65e7bfb22a67c54d3a7ae0b...` | 95 | 77 | 18 | 0.0481 s | PASS | PASS |
| **Trial 5** | `0xfe8b3bc9bfa99bb7d4b580c6...` | 38 | 33 | 5 | 0.0349 s | PASS | PASS |

- **Empirical Average Candidates Generated:** $129.4$ candidates.
- **Theoretical Expectation (Prime Number Theorem):** $\frac{512 \cdot \ln(2)}{2} \approx 177.4$ odd candidates.
- **Average Generation Time:** $\approx 52.6\text{ ms}$ per 512-bit prime.

---

## 5. 🚀 How to Run & Verify

```bash
# Execute the full lab demonstration runner
python3 prime_generation_assignment.py
# Or using the alias script:
python3 miller_rabin_assignment.py

# Run complete unit test suite (14 tests across the project)
python3 -m unittest discover tests
```

