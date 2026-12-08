/**
 * Unit and integration tests for Tiny RSA
 * Uses built-in Node.js test runner (zero external dependencies).
 *
 * @author ahnhl <https://github.com/ahnhl>
 * @license MIT
 */

import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { powmod, encrypt, decrypt } from '../src/tiny-rsa.js';
import { generateKeys, isProbablePrime } from '../src/key-generator.js';

describe('Math & Primality helpers', () => {
    it('powmod computes modular exponentiation accurately', () => {
        assert.equal(powmod(2n, 10n, 1000n), 24n);
        assert.equal(powmod(4n, 13n, 497n), 445n);
        assert.equal(powmod(123456789n, 0n, 97n), 1n);
    });

    it('isProbablePrime correctly identifies primes and composites', () => {
        // Known primes (including Mersenne prime 2^31 - 1)
        assert.equal(isProbablePrime(2n), true);
        assert.equal(isProbablePrime(7919n), true);
        assert.equal(isProbablePrime(2147483647n), true);

        // Known composites and Carmichael numbers (561, 1105)
        assert.equal(isProbablePrime(1n), false);
        assert.equal(isProbablePrime(15n), false);
        assert.equal(isProbablePrime(561n), false);
        assert.equal(isProbablePrime(1105n), false);
    });
});

describe('KeyGenerator', () => {
    it('generates valid keypair with expected bit length', async () => {
        const { publicKey, privateKey } = await generateKeys(256);

        assert.equal(typeof publicKey.exp, 'bigint');
        assert.equal(typeof publicKey.mod, 'bigint');
        assert.equal(typeof privateKey.exp, 'bigint');
        assert.equal(publicKey.mod, privateKey.mod);
        assert.ok(publicKey.bits >= 255 && publicKey.bits <= 256);
    });

    it('throws RangeError when bit length is too small', async () => {
        await assert.rejects(() => generateKeys(16), RangeError);
    });
});

describe('RSA Encryption & Decryption', () => {
    it('encrypts and decrypts UTF-8 text with emojis and Cyrillic', async () => {
        const { publicKey, privateKey } = await generateKeys(256);
        const originalText = 'Hello, World! Проверка кириллицы и эмодзи 🚀🔐✨';
        const inputBytes = new TextEncoder().encode(originalText);

        const ciphertext = await encrypt(inputBytes, publicKey);
        assert.equal(typeof ciphertext, 'string');
        assert.notEqual(ciphertext, originalText);

        const decryptedBytes = await decrypt(ciphertext, privateKey);
        const decryptedText = new TextDecoder().decode(decryptedBytes);

        assert.equal(decryptedText, originalText);
    });

    it('encrypts and decrypts random binary data including 0x00 and 0xFF bytes', async () => {
        const { publicKey, privateKey } = await generateKeys(256);
        // Generate 512 bytes of arbitrary binary data (covers multiple blocks & edge byte values)
        const binaryData = new Uint8Array(512);
        crypto.getRandomValues(binaryData);
        binaryData[0] = 0x00;
        binaryData[binaryData.length - 1] = 0xff;

        const ciphertext = await encrypt(binaryData, publicKey);
        const decrypted = await decrypt(ciphertext, privateKey);

        assert.deepEqual(decrypted, binaryData);
    });

    it('handles empty Uint8Array gracefully', async () => {
        const { publicKey, privateKey } = await generateKeys(128);
        const empty = new Uint8Array(0);

        const ciphertext = await encrypt(empty, publicKey);
        const decrypted = await decrypt(ciphertext, privateKey);

        assert.deepEqual(decrypted, empty);
    });

    it('reports progress during encryption and decryption', async () => {
        const { publicKey, privateKey } = await generateKeys(128);
        const data = new Uint8Array(100).fill(42);

        let encryptCalls = 0;
        let decryptCalls = 0;

        const ciphertext = await encrypt(data, publicKey, {
            onProgress: (cur, total) => {
                encryptCalls++;
                assert.ok(cur <= total);
            },
        });

        await decrypt(ciphertext, privateKey, {
            onProgress: (cur, total) => {
                decryptCalls++;
                assert.ok(cur <= total);
            },
        });

        assert.ok(encryptCalls > 0);
        assert.ok(decryptCalls > 0);
    });

    it('aborts encryption and returns null when AbortSignal is triggered', async () => {
        const { publicKey } = await generateKeys(128);
        const data = new Uint8Array(200).fill(7);
        const controller = new AbortController();

        controller.abort();
        const result = await encrypt(data, publicKey, { signal: controller.signal });

        assert.equal(result, null);
    });

    it('fails to recover original data when using a wrong private key', async () => {
        const keyPairA = await generateKeys(256);
        const keyPairB = await generateKeys(256);

        const message = new TextEncoder().encode('Secret payload');
        const ciphertext = await encrypt(message, keyPairA.publicKey);
        const wrongDecrypted = await decrypt(ciphertext, keyPairB.privateKey);

        assert.notDeepEqual(wrongDecrypted, message);
    });
});
