/**
 * Playground for Tiny RSA
 *
 * @author ahnhl <https://github.com/ahnhl>
 * @license MIT
 */

import {generateKeys} from '../src/key-generator.js';
import {encrypt, decrypt} from '../src/tiny-rsa.js';

const bitsSelect = document.getElementById('bits');
const btnGenerate = document.getElementById('btn-generate');
const btnCancelKeygen = document.getElementById('btn-cancel-keygen');
const keygenStatus = document.getElementById('keygen-status');
const publicKeyInput = document.getElementById('public-key');
const privateKeyInput = document.getElementById('private-key');
const uploadPublicInput = document.getElementById('upload-public-key');
const uploadPrivateInput = document.getElementById('upload-private-key');
const btnUploadPublic = document.getElementById('btn-upload-public');
const btnDownloadPublic = document.getElementById('btn-download-public');
const btnUploadPrivate = document.getElementById('btn-upload-private');
const btnDownloadPrivate = document.getElementById('btn-download-private');

const textPayload = document.getElementById('text-payload');
const btnTextEncrypt = document.getElementById('btn-text-encrypt');
const btnTextDecrypt = document.getElementById('btn-text-decrypt');
const textStatus = document.getElementById('text-status');

const dropzone = document.getElementById('dropzone');
const fileInput = document.getElementById('file-input');
const fileLabel = document.getElementById('file-label');
const btnFileEncrypt = document.getElementById('btn-file-encrypt');
const btnFileDecrypt = document.getElementById('btn-file-decrypt');
const btnFileDownloadEnc = document.getElementById('btn-file-download-enc');
const btnFileDownloadDec = document.getElementById('btn-file-download-dec');
const btnFileCancel = document.getElementById('btn-file-cancel');

const progressWrapper = document.getElementById('progress-wrapper');
const progressLabel = document.getElementById('progress-label');
const progressPercent = document.getElementById('progress-percent');
const progressBar = document.getElementById('progress-bar');

const fileStats = document.getElementById('file-stats');
const statOriginal = document.getElementById('stat-original');
const statEncrypted = document.getElementById('stat-encrypted');
const statRatio = document.getElementById('stat-ratio');
const fileStatus = document.getElementById('file-status');

const encoder = new TextEncoder();
const decoder = new TextDecoder();

let keygenController = null;
let fileController = null;

/** @type {{ name: string, type: string, bytes: Uint8Array, encryptedEnvelope: string | null, decryptedFile: { name: string, blob: Blob } | null } | null} */
let currentFile = null;

function serializeKey(key) {
    return JSON.stringify({
        exp: key.exp.toString(),
        mod: key.mod.toString(),
        bits: key.bits,
    }, null, 2);
}

function parseKey(raw, label) {
    if (!raw.trim()) {
        throw new Error(`${label} is empty. Generate or paste a key first.`);
    }
    const parsed = JSON.parse(raw);
    return {
        exp: BigInt(parsed.exp),
        mod: BigInt(parsed.mod),
        bits: Number(parsed.bits),
    };
}

function formatBytes(bytes) {
    if (bytes === 0) return '0 B';
    const units = ['B', 'KB', 'MB', 'GB'];
    const i = Math.floor(Math.log(bytes) / Math.log(1024));
    const value = bytes / Math.pow(1024, i);
    return `${value.toFixed(i === 0 ? 0 : 2)} ${units[i]}`;
}

function setStatus(el, message, isError = false) {
    el.textContent = message;
    el.classList.toggle('error', isError);
}

function updateProgress(label, current, total) {
    const pct = total === 0 ? 100 : Math.round(((current + 1) / (total + 1)) * 100);
    progressLabel.textContent = `${label} (block ${current + 1}/${total + 1})`;
    progressPercent.textContent = `${pct}%`;
    progressBar.style.width = `${pct}%`;
}

// --- 1. Key Generation ---
btnGenerate.addEventListener('click', async () => {
    const bits = Number(bitsSelect.value);
    keygenController = new AbortController();

    btnGenerate.disabled = true;
    btnCancelKeygen.classList.remove('hidden');
    setStatus(keygenStatus, `Generating ${bits}-bit RSA key pair...`);

    try {
        const start = performance.now();
        const result = await generateKeys(bits, {signal: keygenController.signal});

        if (!result) {
            setStatus(keygenStatus, 'Key generation cancelled.');
            return;
        }

        const elapsed = Math.round(performance.now() - start);
        publicKeyInput.value = serializeKey(result.publicKey);
        privateKeyInput.value = serializeKey(result.privateKey);
        setStatus(keygenStatus, `Generated ${result.publicKey.bits}-bit keys in ${elapsed} ms.`);
    } catch (err) {
        setStatus(keygenStatus, `Error: ${err.message}`, true);
    } finally {
        btnGenerate.disabled = false;
        btnCancelKeygen.classList.add('hidden');
        keygenController = null;
    }
});

btnCancelKeygen.addEventListener('click', () => {
    keygenController?.abort();
});

function downloadKeyJson(textarea, filename, label) {
    try {
        const key = parseKey(textarea.value, label);
        const formatted = serializeKey(key);
        const blob = new Blob([formatted], { type: 'application/json' });
        triggerDownload(blob, filename);
        setStatus(keygenStatus, `${label} downloaded as ${filename}.`);
    } catch (err) {
        setStatus(keygenStatus, `Error: ${err.message}`, true);
    }
}

async function loadKeyFromFile(file, textarea, label) {
    if (!file) return;
    try {
        const text = await file.text();
        const key = parseKey(text, label); // Validate structure & BigInt values
        textarea.value = serializeKey(key);
        setStatus(keygenStatus, `${label} (${key.bits}-bit) loaded from ${file.name}.`);
    } catch (err) {
        setStatus(keygenStatus, `Invalid key file: ${err.message}`, true);
    }
}

btnDownloadPublic.addEventListener('click', () => {
    downloadKeyJson(publicKeyInput, 'public-key.json', 'Public Key');
});

btnDownloadPrivate.addEventListener('click', () => {
    downloadKeyJson(privateKeyInput, 'private-key.json', 'Private Key');
});

btnUploadPublic.addEventListener('click', () => uploadPublicInput.click());
btnUploadPrivate.addEventListener('click', () => uploadPrivateInput.click());

uploadPublicInput.addEventListener('change', (e) => {
    loadKeyFromFile(e.target.files[0], publicKeyInput, 'Public Key');
    e.target.value = ''; // Allow re-selecting the same file
});

uploadPrivateInput.addEventListener('change', (e) => {
    loadKeyFromFile(e.target.files[0], privateKeyInput, 'Private Key');
    e.target.value = '';
});

// --- 2. Text Playground ---
btnTextEncrypt.addEventListener('click', async () => {
    try {
        const publicKey = parseKey(publicKeyInput.value, 'Public Key');
        const bytes = encoder.encode(textPayload.value);
        setStatus(textStatus, 'Encrypting text...');

        const ciphertext = await encrypt(bytes, publicKey);
        textPayload.value = ciphertext;
        setStatus(textStatus, `Encrypted (${ciphertext.length} chars in Base92).`);
    } catch (err) {
        setStatus(textStatus, `Error: ${err.message}`, true);
    }
});

btnTextDecrypt.addEventListener('click', async () => {
    try {
        const privateKey = parseKey(privateKeyInput.value, 'Private Key');
        setStatus(textStatus, 'Decrypting text...');

        const decryptedBytes = await decrypt(textPayload.value, privateKey);
        textPayload.value = decoder.decode(decryptedBytes);
        setStatus(textStatus, 'Text decrypted successfully.');
    } catch (err) {
        setStatus(textStatus, `Error: ${err.message}`, true);
    }
});

// --- 3. File Handling ---
async function handleFileSelected(file) {
    if (!file) return;

    const buffer = await file.arrayBuffer();
    const bytes = new Uint8Array(buffer);

    // Check if the user uploaded a previously saved .enc envelope
    let encryptedEnvelope = null;
    if (file.name.endsWith('.enc')) {
        try {
            const parsed = JSON.parse(decoder.decode(bytes));
            if (parsed && typeof parsed.payload === 'string') {
                encryptedEnvelope = JSON.stringify(parsed);
            }
        } catch {
            // Treat as raw file if not valid JSON envelope
        }
    }

    currentFile = {
        name: file.name,
        type: file.type || 'application/octet-stream',
        bytes,
        encryptedEnvelope,
        decryptedFile: null,
    };

    fileLabel.textContent = `${file.name} (${formatBytes(bytes.length)})`;
    btnFileEncrypt.disabled = Boolean(encryptedEnvelope);
    btnFileDecrypt.disabled = !encryptedEnvelope;
    btnFileDownloadEnc.classList.add('hidden');
    btnFileDownloadDec.classList.add('hidden');
    progressWrapper.classList.add('hidden');
    fileStats.classList.add('hidden');
    setStatus(
        fileStatus,
        encryptedEnvelope
            ? 'Encrypted .enc file loaded. Paste your Private Key and click "Decrypt".'
            : 'File ready to encrypt.'
    );
}

fileInput.addEventListener('change', (e) => handleFileSelected(e.target.files[0]));

dropzone.addEventListener('dragover', (e) => {
    e.preventDefault();
    dropzone.classList.add('dragover');
});

dropzone.addEventListener('dragleave', () => {
    dropzone.classList.remove('dragover');
});

dropzone.addEventListener('drop', (e) => {
    e.preventDefault();
    dropzone.classList.remove('dragover');
    handleFileSelected(e.dataTransfer.files[0]);
});

function setFileBusy(isBusy) {
    btnFileEncrypt.disabled = isBusy || !currentFile || Boolean(currentFile.encryptedEnvelope && currentFile.name.endsWith('.enc'));
    btnFileDecrypt.disabled = isBusy || !currentFile?.encryptedEnvelope;
    btnFileCancel.classList.toggle('hidden', !isBusy);
}

btnFileEncrypt.addEventListener('click', async () => {
    if (!currentFile) return;

    try {
        const publicKey = parseKey(publicKeyInput.value, 'Public Key');
        fileController = new AbortController();

        setFileBusy(true);
        progressWrapper.classList.remove('hidden');
        fileStats.classList.add('hidden');
        btnFileDownloadDec.classList.add('hidden');
        updateProgress('Encrypting', 0, 1);
        setStatus(fileStatus, '');

        const start = performance.now();
        const payload = await encrypt(currentFile.bytes, publicKey, {
            signal: fileController.signal,
            onProgress: (cur, total) => updateProgress('Encrypting', cur, total),
        });

        if (payload === null) {
            setStatus(fileStatus, 'File encryption cancelled.');
            progressWrapper.classList.add('hidden');
            return;
        }

        const elapsed = Math.round(performance.now() - start);
        const envelope = JSON.stringify({
            name: currentFile.name,
            type: currentFile.type,
            payload,
        });

        currentFile.encryptedEnvelope = envelope;
        const encryptedByteSize = encoder.encode(envelope).length;
        const ratio = currentFile.bytes.length > 0
            ? `${(encryptedByteSize / currentFile.bytes.length).toFixed(2)}x`
            : '—';

        statOriginal.textContent = formatBytes(currentFile.bytes.length);
        statEncrypted.textContent = formatBytes(encryptedByteSize);
        statRatio.textContent = ratio;

        fileStats.classList.remove('hidden');
        btnFileDownloadEnc.classList.remove('hidden');
        setStatus(fileStatus, `Encrypted in ${elapsed} ms. You can download the .enc file or decrypt it now.`);
    } catch (err) {
        setStatus(fileStatus, `Error: ${err.message}`, true);
    } finally {
        fileController = null;
        setFileBusy(false);
    }
});

btnFileDecrypt.addEventListener('click', async () => {
    if (!currentFile?.encryptedEnvelope) return;

    try {
        const privateKey = parseKey(privateKeyInput.value, 'Private Key');
        const envelope = JSON.parse(currentFile.encryptedEnvelope);
        fileController = new AbortController();

        setFileBusy(true);
        progressWrapper.classList.remove('hidden');
        updateProgress('Decrypting', 0, 1);
        setStatus(fileStatus, '');

        const start = performance.now();
        const decryptedBytes = await decrypt(envelope.payload, privateKey, {
            signal: fileController.signal,
            onProgress: (cur, total) => updateProgress('Decrypting', cur, total),
        });

        if (decryptedBytes === null) {
            setStatus(fileStatus, 'File decryption cancelled.');
            progressWrapper.classList.add('hidden');
            return;
        }

        const elapsed = Math.round(performance.now() - start);
        const originalName = envelope.name || currentFile.name.replace(/\.enc$/, '') || 'decrypted-file';
        const blob = new Blob([decryptedBytes], { type: envelope.type || 'application/octet-stream' });

        currentFile.decryptedFile = { name: originalName, blob };
        btnFileDownloadDec.textContent = `Download "${originalName}"`;
        btnFileDownloadDec.classList.remove('hidden');

        // If the user uploaded an .enc file directly, show size comparison after decryption as well
        if (currentFile.name.endsWith('.enc')) {
            const ratio = decryptedBytes.length > 0
                ? `${(currentFile.bytes.length / decryptedBytes.length).toFixed(2)}x`
                : '—';
            statOriginal.textContent = formatBytes(decryptedBytes.length);
            statEncrypted.textContent = formatBytes(currentFile.bytes.length);
            statRatio.textContent = ratio;
            fileStats.classList.remove('hidden');
        }

        const blobUrl = URL.createObjectURL(blob);
        window.open(blobUrl, '_blank', 'noopener,noreferrer');
        setStatus(fileStatus, `Decrypted (${formatBytes(decryptedBytes.length)}) in ${elapsed} ms — opened in a new tab and ready to download.`);
    } catch (err) {
        setStatus(fileStatus, `Error: ${err.message}`, true);
    } finally {
        fileController = null;
        setFileBusy(false);
    }
});

function triggerDownload(blob, filename) {
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = filename;
    link.click();
    URL.revokeObjectURL(url);
}

btnFileDownloadEnc.addEventListener('click', () => {
    if (!currentFile?.encryptedEnvelope) return;
    const blob = new Blob([currentFile.encryptedEnvelope], { type: 'application/json' });
    triggerDownload(blob, `${currentFile.name}.enc`);
});

btnFileDownloadDec.addEventListener('click', () => {
    if (!currentFile?.decryptedFile) return;
    triggerDownload(currentFile.decryptedFile.blob, currentFile.decryptedFile.name);
});

btnFileCancel.addEventListener('click', () => {
    fileController?.abort();
});
