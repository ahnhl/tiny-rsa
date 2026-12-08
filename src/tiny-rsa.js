/**
 * Tiny RSA Cryptographer
 * Zero-dependency educational RSA implementation using native BigInt.
 *
 * Based on: https://en.wikipedia.org/wiki/RSA_cryptosystem
 * @author ahnhl <https://github.com/ahnhl>
 * @license MIT
 */

const BASE92_CHARS = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_-+=!@#$%^*(){[}]|:,.?/`~&';\"\\";

/**
 * @typedef {Object} RsaKey
 * @property {bigint} exp - Public (e) or private (d) exponent
 * @property {bigint} mod - Modulus (n)
 * @property {number} bits - Key size in bits (e.g., 512, 1024)
 */

/**
 * Converts a string representation of a large integer between bases (up to base 92).
 * @param {string} numericString
 * @param {number} from
 * @param {number} to
 * @returns {string}
 */
function longBaseConvert(numericString, from, to) {
    if (from > BASE92_CHARS.length || to > BASE92_CHARS.length) {
        throw new RangeError(`Base must be <= ${BASE92_CHARS.length}`);
    }
    if (numericString === '0' || numericString === '') return '0';

    const fromString = BASE92_CHARS.slice(0, from);
    const toString = BASE92_CHARS.slice(0, to);

    let length = numericString.length;
    const number = Array.from(numericString, (ch) => fromString.indexOf(ch));
    let result = '';

    let divide, newLength;
    do {
        divide = 0;
        newLength = 0;
        for (let i = 0; i < length; i++) {
            divide = divide * from + number[i];
            if (divide >= to) {
                number[newLength++] = Math.trunc(divide / to);
                divide %= to;
            } else if (newLength > 0) {
                number[newLength++] = 0;
            }
        }
        length = newLength;
        result = toString[divide] + result;
    } while (newLength);

    return result;
}

/**
 * Modular exponentiation: (base ** exp) % mod
 * @param {bigint} base
 * @param {bigint} exp
 * @param {bigint} mod
 * @returns {bigint}
 */
export function powmod(base, exp, mod) {
    let result = 1n;
    base %= mod;
    while (exp > 0n) {
        if (exp % 2n === 1n) {
            result = (result * base) % mod;
        }
        base = (base * base) % mod;
        exp /= 2n;
    }
    return result;
}

/**
 * Converts a non-negative BigInt into an array of bytes (little-endian order).
 *
 * @param {bigint} numeric - Non-negative integer to serialize
 * @returns {number[]} Array of byte values (0–255), least significant byte first
 */
function bigIntToBytes(numeric) {
    const result = [];
    do {
        result.push(Number(numeric % 256n));
        numeric /= 256n;
    } while (numeric > 0n);
    return result;
}

/**
 * Converts a byte sequence (little-endian order) into a non-negative BigInt.
 *
 * @param {Uint8Array|number[]} bytes - Byte sequence, least significant byte first
 * @returns {bigint} Reconstructed BigInt value
 */
function bytesToBigInt(bytes) {
    let result = 0n;
    for (let i = bytes.length - 1; i >= 0; i--) {
        result = result * 256n + BigInt(bytes[i]);
    }
    return result;
}

/**
 * Encrypts binary data into a Base92 space-separated payload.
 *
 * @param {Uint8Array} data - Raw file bytes
 * @param {RsaKey} publicKey - Public key { exp, mod, bits }
 * @param {Object} [options]
 * @param {AbortSignal} [options.signal] - Optional AbortController signal
 * @param {(current: number, total: number) => void} [options.onProgress] - Progress callback
 * @returns {Promise<string|null>} Encrypted string or null if aborted
 */
export async function encrypt(data, publicKey, {signal, onProgress} = {}) {
    const exp = BigInt(publicKey.exp);
    const mod = BigInt(publicKey.mod);
    const blockSize = Math.max(1, Math.floor((publicKey.bits - 1) / 8));
    const totalBlocks = Math.ceil(data.length / blockSize);

    // Empty payload marker (0 bytes)
    if (totalBlocks === 0) return '0';

    const reportStep = Math.max(1, Math.min(Math.floor(totalBlocks / 100), 100));
    const encryptedBlocks = new Array(totalBlocks);
    let lastBlockLength = 0;

    for (let i = 0, offset = 0; i < totalBlocks; i++, offset += blockSize) {
        if (signal?.aborted) return null;

        const block = data.subarray(offset, offset + blockSize);
        lastBlockLength = block.length;

        const numeric = bytesToBigInt(block);
        const encryptedBlock = powmod(numeric, exp, mod);
        encryptedBlocks[i] = longBaseConvert(encryptedBlock.toString(10), 10, 92);

        if (i % reportStep === 0 || i === totalBlocks - 1) {
            onProgress?.(i, totalBlocks - 1);
            await new Promise((resolve) => setTimeout(resolve, 0));
        }
    }

    encryptedBlocks.push(String(lastBlockLength));
    return encryptedBlocks.join(' ');
}

/**
 * Decrypts a Base92 payload back into raw bytes.
 *
 * @param {string} payload - Encrypted string produced by encrypt()
 * @param {RsaKey} privateKey - Private key { exp, mod, bits }
 * @param {Object} [options]
 * @param {AbortSignal} [options.signal] - Optional AbortController signal
 * @param {(current: number, total: number) => void} [options.onProgress] - Progress callback
 * @returns {Promise<Uint8Array|null>} Decrypted bytes or null if aborted
 */
export async function decrypt(payload, privateKey, {signal, onProgress} = {}) {
    const exp = BigInt(privateKey.exp);
    const mod = BigInt(privateKey.mod);
    const blockSize = Math.max(1, Math.floor((privateKey.bits - 1) / 8));

    const blocks = payload.trim().split(' ');
    const lastBlockLength = Number(blocks.pop());

    if (blocks.length === 0 || Number.isNaN(lastBlockLength)) {
        return new Uint8Array(0);
    }

    const totalBlocks = blocks.length;
    const reportStep = Math.max(1, Math.min(Math.floor(totalBlocks / 100), 100));
    const totalBytes = (totalBlocks - 1) * blockSize + lastBlockLength;
    const output = new Uint8Array(totalBytes);

    let writeOffset = 0;

    for (let i = 0; i < totalBlocks; i++) {
        if (signal?.aborted) return null;

        const decimal = longBaseConvert(blocks[i], 92, 10);
        const numeric = powmod(BigInt(decimal), exp, mod);
        const bytes = bigIntToBytes(numeric);
        const expectedLength = i < totalBlocks - 1 ? blockSize : lastBlockLength;

        output.set(bytes.slice(0, expectedLength), writeOffset);
        // Trailing zeros are already 0 in Uint8Array, so just advance the offset
        writeOffset += expectedLength;

        if (i % reportStep === 0 || i === totalBlocks - 1) {
            onProgress?.(i, totalBlocks - 1);
            await new Promise((resolve) => setTimeout(resolve, 0));
        }
    }

    return output;
}
