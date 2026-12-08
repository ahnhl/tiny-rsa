/**
 * Tiny RSA Key Generator
 * Zero-dependency educational RSA keypair generator using native BigInt and Web Crypto CSPRNG.
 *
 * Based on: https://en.wikipedia.org/wiki/RSA_cryptosystem
 * @author ahnhl <https://github.com/ahnhl>
 * @license MIT
 */

import {powmod} from './tiny-rsa.js';

/**
 * @typedef {Object} RsaKeyPair
 * @property {import('./tiny-rsa.js').RsaKey} publicKey
 * @property {import('./tiny-rsa.js').RsaKey} privateKey
 */

/** Cached small primes generated via Sieve of Eratosthenes */
let smallPrimesCache = null;

/**
 * Generates an array of small primes up to `limit` using the Sieve of Eratosthenes.
 * Used as a fast pre-filter before running the Miller-Rabin primality test.
 *
 * @param {number} [limit=20000]
 * @returns {bigint[]}
 */
function getSmallPrimes(limit = 20000) {
    if (smallPrimesCache) return smallPrimesCache;

    const sieve = new Uint8Array(limit);
    sieve.fill(1);
    sieve[0] = 0;
    sieve[1] = 0;

    for (let i = 2; i * i < limit; i++) {
        if (!sieve[i]) continue;
        for (let j = i * i; j < limit; j += i) {
            sieve[j] = 0;
        }
    }

    const primes = [];
    for (let i = 2; i < limit; i++) {
        if (sieve[i]) primes.push(BigInt(i));
    }

    smallPrimesCache = primes;
    return primes;
}

/**
 * Generates a cryptographically strong random odd BigInt of exact bit length `bits`.
 *
 * @param {number} bits
 * @returns {bigint}
 */
function randomOddBigInt(bits) {
    const byteLength = Math.ceil(bits / 8);
    const bytes = new Uint8Array(byteLength);
    crypto.getRandomValues(bytes);

    // Mask out excess high bits so the value fits within `bits`
    const excessBits = byteLength * 8 - bits;
    if (excessBits > 0) {
        bytes[0] &= (1 << (8 - excessBits)) - 1;
    }

    // Set the most significant bit to ensure exact bit length
    const topBitIndex = 7 - excessBits;
    bytes[0] |= 1 << topBitIndex;

    // Set the least significant bit to ensure the number is odd
    bytes[byteLength - 1] |= 1;

    let result = 0n;
    for (const byte of bytes) {
        result = (result << 8n) | BigInt(byte);
    }
    return result;
}

/**
 * Single round of the Miller-Rabin probabilistic primality test.
 *
 * @param {bigint} n - Odd integer > 3 to test
 * @param {bigint} base - Witness base
 * @returns {boolean} True if `n` is probably prime to base `base`
 */
function millerRabinPass(n, base) {
    let d = n - 1n;
    let s = 0;
    while ((d & 1n) === 0n) {
        d >>= 1n;
        s++;
    }

    let x = powmod(base, d, n);
    if (x === 1n || x === n - 1n) return true;

    for (let r = 1; r < s; r++) {
        x = (x * x) % n;
        if (x === n - 1n) return true;
        if (x === 1n) return false;
    }

    return false;
}

/**
 * Checks whether a large integer is prime using trial division followed by Miller-Rabin.
 *
 * @param {bigint} n
 * @param {number} [rounds=12] - Number of Miller-Rabin witness bases
 * @returns {boolean}
 */
export function isProbablePrime(n, rounds = 12) {
    if (n < 2n) return false;

    const smallPrimes = getSmallPrimes();
    for (const p of smallPrimes) {
        if (n === p) return true;
        if (n % p === 0n) return false;
    }

    for (let i = 0; i < rounds && i < smallPrimes.length; i++) {
        if (!millerRabinPass(n, smallPrimes[i])) return false;
    }

    return true;
}

/**
 * Generates a random probable prime of exact bit length `bits`.
 *
 * @param {number} bits
 * @param {AbortSignal} [signal]
 * @returns {Promise<bigint|null>}
 */
async function generateRandomPrime(bits, signal) {
    const maxBitValue = (1n << BigInt(bits)) - 1n;

    while (true) {
        if (signal?.aborted) return null;

        let candidate = randomOddBigInt(bits);
        let attempts = 0;

        while (attempts < 5000 && candidate <= maxBitValue) {
            if (isProbablePrime(candidate)) {
                return candidate;
            }
            // Step by 2 (or skip multiples of 5 by stepping +4 after ending in 3)
            candidate += candidate % 10n === 3n ? 4n : 2n;
            attempts++;
        }

        // Yield to the event loop to keep UI responsive during heavy key generation
        await new Promise((resolve) => setTimeout(resolve, 0));
    }
}

/**
 * Iterative Extended Euclidean Algorithm.
 * Solves `a * x + b * y = gcd(a, b)` without recursion stack limits.
 *
 * @param {bigint} a
 * @param {bigint} b
 * @returns {{ gcd: bigint, x: bigint, y: bigint }}
 */
function extendedGcd(a, b) {
    let oldR = a;
    let r = b;
    let oldS = 1n;
    let s = 0n;
    let oldT = 0n;
    let t = 1n;

    while (r !== 0n) {
        const quotient = oldR / r;
        [oldR, r] = [r, oldR - quotient * r];
        [oldS, s] = [s, oldS - quotient * s];
        [oldT, t] = [t, oldT - quotient * t];
    }

    return {gcd: oldR, x: oldS, y: oldT};
}

/**
 * Generates an RSA public/private key pair of the specified bit length.
 *
 * @param {number} [bits=1024] - Desired modulus bit length (minimum 32)
 * @param {Object} [options]
 * @param {bigint} [options.p] - Optional pre-selected prime p
 * @param {bigint} [options.q] - Optional pre-selected prime q
 * @param {AbortSignal} [options.signal] - Optional AbortController signal
 * @returns {Promise<RsaKeyPair|null>}
 */
export async function generateKeys(bits = 1024, {p, q, signal} = {}) {
    if (bits < 32) {
        throw new RangeError('Key size must be at least 32 bits');
    }

    const pBits = Math.ceil(bits / 2);
    const qBits = Math.floor(bits / 2);

    // 1. Select two distinct large primes p and q
    const primeP = p ?? (await generateRandomPrime(pBits, signal));
    if (!primeP) return null;

    let primeQ = q ?? null;
    if (!primeQ) {
        // Ensure |p - q| is sufficiently large to prevent Fermat factorization
        const minDistance = 1n << BigInt(Math.max(1, qBits - 10));
        do {
            primeQ = await generateRandomPrime(qBits, signal);
            if (!primeQ) return null;
        } while (primeP === primeQ || (primeP > primeQ ? primeP - primeQ : primeQ - primeP) < minDistance);
    }

    // 2. Compute modulus n = p * q
    const mod = primeP * primeQ;
    const actualBits = mod.toString(2).length;

    // 3. Compute Euler's totient function φ(n) = (p - 1) * (q - 1)
    const phi = (primeP - 1n) * (primeQ - 1n);

    // 4. Choose public exponent e such that 1 < e < φ(n) and gcd(e, φ(n)) = 1
    // Prefer standard Fermat prime 65537 if valid, otherwise pick a random prime
    const expBits = bits > 51 ? 17 : Math.max(3, Math.floor(bits / 3));
    let publicExp = 65537n < phi ? 65537n : await generateRandomPrime(expBits, signal);
    if (!publicExp) return null;

    let {gcd, x} = extendedGcd(publicExp, phi);
    while (gcd !== 1n) {
        publicExp = await generateRandomPrime(expBits, signal);
        if (!publicExp) return null;
        ({gcd, x} = extendedGcd(publicExp, phi));
    }

    // 5. Compute modular multiplicative inverse d ≡ e⁻¹ (mod φ(n))
    const privateExp = ((x % phi) + phi) % phi;

    if ((publicExp * privateExp) % phi !== 1n) {
        throw new Error('Modular inverse verification failed');
    }

    return {
        publicKey: {exp: publicExp, mod, bits: actualBits},
        privateKey: {exp: privateExp, mod, bits: actualBits},
    };
}
