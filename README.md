# 🔐 tiny-rsa

▸ **[Live Demo](https://ahnhl.github.io/tiny-rsa/demo/)**

A **zero-dependency**, tiny RSA implementation written in vanilla JS using native `BigInt` and Web Crypto CSPRNG (`crypto.getRandomValues`).

Built from scratch based on the mathematical foundations of the [RSA cryptosystem](https://wikipedia.org/wiki/RSA_cryptosystem).

> ⚠️ **Disclaimer:** This is a tiny educational project demonstrating how RSA cryptography works. It is designed for learning and experimentation rather than production security.
>
> 💡 **Key Size:** 2048+ bits is considered secure for modern use; **512–1024 bits** are used in the demo only for testing.
---

## ✨ Features

- **Zero Dependencies**
- **CSPRNG Key Generation**
- **Binary & Text Support**
- **Base92 Encoding**
- **Non-blocking & Cancellable (`AbortSignal`)**

---

## 🚀 Quick Start

```javascript
import { generateKeys } from './src/key-generator.js';
import { encrypt, decrypt } from './src/tiny-rsa.js';

const { publicKey, privateKey } = await generateKeys(512);

const data = new TextEncoder().encode('Tiny RSA! 🚀');
const ciphertext = await encrypt(data, publicKey);

const decryptedBytes = await decrypt(ciphertext, privateKey);
const plaintext = new TextDecoder().decode(decryptedBytes);

console.log(plaintext); // "Tiny RSA! 🚀"
```

### Cancellation & Progress

```javascript
const controller = new AbortController();

const ciphertext = await encrypt(data, publicKey, {
    signal: controller.signal,
    onProgress: (current, total) => console.log(`${current + 1}/${total + 1}`),
});
```

---

## 🖥️ Demo

Because the project uses native ES Modules (`<script type="module">`), browsers require serving the root directory over HTTP:

```bash
npx serve .
# or
php -S localhost:8000
# or
python3 -m http.server 8000
```

Then open `http://localhost:8000/demo/` in your browser.

---

## 🧪 Tests

```bash
npm test
```

---

## 📄 License

[MIT](./LICENSE)
