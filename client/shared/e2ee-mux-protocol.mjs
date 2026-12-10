// Isomorphic pure-ESM protocol module for Cloud AGY LS Link E2EE + Multiplexed Transport.
// Uses hybrid post-quantum cryptography by default:
//   - Key Exchange: X25519 + ML-KEM-768 (FIPS 203) hybrid combiner via HKDF-SHA256
//   - Authentication: Composite Ed25519 + ML-DSA-65 (FIPS 204) dual signatures
//   - Data Channel: AES-256-GCM with 96-bit monotonic epoch||seq nonce & AAD header binding
//
// Runs identically in modern browsers (WebCrypto + bundled @noble/post-quantum) and
// Node.js 22+ with zero native C++ addons.

import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';

export const PROTOCOL_NAME = 'cloud-agy-e2ee-mux';
export const PROTOCOL_VERSION = 1;

export const DEVICE_CAPABILITIES = Object.freeze({
    SELF_UPDATE: 'self-update',
    PLATFORM_ARCHIVE: 'platform-archive',
    E2EE_V1: 'e2ee-v1',
    WEBRTC_V1: 'webrtc-v1',
});

export const DEVICE_ARCHIVE_PLATFORMS = Object.freeze([
    'linux-x64',
    'linux-arm64',
    'darwin-arm64',
    'darwin-x64',
    'win32-x64',
]);

export const DEVICE_ARCHIVE_PLATFORM_SET = new Set(DEVICE_ARCHIVE_PLATFORMS);

export function deviceArchivePlatformKey(platform = '', arch = '') {
    const p = String(platform || '').trim().toLowerCase();
    const a = String(arch || '').trim().toLowerCase();
    if (!p || !a) return '';
    const key = `${p}-${a}`;
    return DEVICE_ARCHIVE_PLATFORM_SET.has(key) ? key : '';
}

export const CIPHER_SUITES = Object.freeze({
    HYBRID_PQ_V1: 'x25519-mlkem768-ed25519-mldsa65-aes256gcm',
    HYBRID_KEM_ED25519_V1: 'x25519-mlkem768-ed25519-aes256gcm',
});

export const DEFAULT_CIPHER_SUITE = CIPHER_SUITES.HYBRID_PQ_V1;
export const DEFAULT_SUPPORTED_SUITES = Object.freeze([CIPHER_SUITES.HYBRID_PQ_V1]);
export const KNOWN_CIPHER_SUITES = new Set(Object.values(CIPHER_SUITES));

export const ML_KEM_768_PUB_BYTES = 1184;
export const ML_KEM_768_CT_BYTES = 1088;
export const ML_KEM_768_SS_BYTES = 32;
export const ML_DSA_65_PUB_BYTES = 1952;
export const ML_DSA_65_SIG_BYTES = 3309;
export const ED25519_PUB_BYTES = 32;
export const ED25519_SIG_BYTES = 64;

const COMPOSITE_KEY_TAG_ED25519_ONLY = 0x01;
const COMPOSITE_KEY_TAG_HYBRID_ED25519_MLDSA65 = 0x02;

// 16 KiB max plaintext payload per mux chunk keeps SCTP WebRTC DataChannel frames
// safe across Chromium, Safari/WebKit, and Firefox while limiting head-of-line blocking.
export const MAX_CHUNK_BYTES = 16 * 1024;
export const AEAD_HEADER_BYTES = 16;
export const AEAD_TAG_BYTES = 16;
export const MUX_HEADER_BYTES = 11;
export const MAX_ENCRYPTED_FRAME_BYTES = AEAD_HEADER_BYTES + MUX_HEADER_BYTES + MAX_CHUNK_BYTES + AEAD_TAG_BYTES + 1024;
export const DEFAULT_STREAM_WINDOW_BYTES = 4 * 1024 * 1024;
export const DEFAULT_CONN_WINDOW_BYTES = 8 * 1024 * 1024;
export const MAX_WINDOW_SIZE = 0x7fffffff;
export const DEFAULT_MAX_REASSEMBLED_BYTES = 256 * 1024 * 1024;
export const DEFAULT_MAX_REASSEMBLER_STREAMS = 256;
export const DEFAULT_MAX_REASSEMBLER_TOTAL_BYTES = 384 * 1024 * 1024;
// NIST SP 800-38D recommends capping AES-GCM invocations per key at 2^32.
export const MAX_AEAD_SEQ = 0xffffffffn;

export const FRAME_TYPES = Object.freeze({
    PING: 0x01,
    PONG: 0x02,
    WINDOW_UPDATE: 0x03,
    BIND_TRANSPORT: 0x04,
    RTC_SIGNAL: 0x05,
    SWITCH_TO_RTC: 0x06,
    SWITCH_TO_RTC_ACK: 0x07,
    SWITCH_TO_WSS: 0x08,
    RTC_ACK: 0x09,
    WS_OPEN: 0x10,
    WS_OPEN_ACK: 0x11,
    WS_DATA: 0x12,
    WS_CLOSE: 0x13,
    HTTP_REQ_HEAD: 0x20,
    HTTP_REQ_BODY: 0x21,
    HTTP_RES_HEAD: 0x22,
    HTTP_RES_BODY: 0x23,
    STREAM_RESET: 0x24,
});

export const DEFAULT_WEBRTC_ICE_SERVERS = Object.freeze([
    Object.freeze({ urls: 'stun:stun.l.google.com:19302' }),
    Object.freeze({ urls: 'stun:stun.cloudflare.com:3478' }),
]);

export const FRAME_FLAGS = Object.freeze({
    FIN: 0x01,
    BINARY: 0x02,
    PRIORITY_HIGH: 0x04,
});

export const STREAM_PRIORITY = Object.freeze({
    CONTROL: 0,
    INTERACTIVE: 1,
    BULK: 2,
});

export const E2EE_ERROR_CODES = Object.freeze({
    INVALID_ARGUMENT: 'E2EE_INVALID_ARGUMENT',
    PROTOCOL_VIOLATION: 'E2EE_PROTOCOL_VIOLATION',
    UNSUPPORTED_SUITE: 'E2EE_UNSUPPORTED_SUITE',
    IDENTITY_MISMATCH: 'E2EE_IDENTITY_MISMATCH',
    INVALID_SIGNATURE: 'E2EE_INVALID_SIGNATURE',
    CONFIRM_MISMATCH: 'E2EE_CONFIRM_MISMATCH',
    AUTH_FAILED: 'E2EE_AUTH_FAILED',
    REPLAY_OR_OUT_OF_ORDER: 'E2EE_REPLAY_OR_OUT_OF_ORDER',
    FRAME_TOO_LARGE: 'E2EE_FRAME_TOO_LARGE',
    MESSAGE_TOO_LARGE: 'E2EE_MESSAGE_TOO_LARGE',
    FLOW_CONTROL_VIOLATION: 'E2EE_FLOW_CONTROL_VIOLATION',
    REKEY_REQUIRED: 'E2EE_REKEY_REQUIRED',
});

const SAS_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
const CAPABILITY_PATTERN = /^[a-z0-9_-]{1,32}$/;
const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder('utf-8', { fatal: false });

function protocolError(code, message, extra = undefined) {
    const err = new Error(message);
    err.code = code;
    if (extra && typeof extra === 'object') Object.assign(err, extra);
    return err;
}

function getCrypto() {
    const cryptoApi = globalThis.crypto;
    if (!cryptoApi?.subtle || typeof cryptoApi.getRandomValues !== 'function') {
        throw protocolError(E2EE_ERROR_CODES.PROTOCOL_VIOLATION, 'WebCrypto subtle API is unavailable');
    }
    return cryptoApi;
}

export function randomBytes(length) {
    if (!Number.isInteger(length) || length < 1 || length > 65536) {
        throw protocolError(E2EE_ERROR_CODES.INVALID_ARGUMENT, 'Invalid random byte length');
    }
    const out = new Uint8Array(length);
    getCrypto().getRandomValues(out);
    return out;
}

export function concatByteArray(arrays) {
    let total = 0;
    for (let i = 0; i < arrays.length; i++) total += arrays[i].byteLength;
    const out = new Uint8Array(total);
    let offset = 0;
    for (let i = 0; i < arrays.length; i++) {
        const arr = arrays[i];
        const view = arr instanceof Uint8Array ? arr : new Uint8Array(arr);
        out.set(view, offset);
        offset += view.byteLength;
    }
    return out;
}

export function concatBytes(...arrays) {
    return concatByteArray(arrays);
}

export function constantTimeEqual(a, b) {
    const viewA = a instanceof Uint8Array ? a : new Uint8Array(a);
    const viewB = b instanceof Uint8Array ? b : new Uint8Array(b);
    if (viewA.byteLength !== viewB.byteLength) return false;
    let diff = 0;
    for (let i = 0; i < viewA.byteLength; i++) {
        diff |= viewA[i] ^ viewB[i];
    }
    return diff === 0;
}

export function toBase64Url(bytes) {
    const view = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    if (typeof Buffer === 'function') {
        return Buffer.from(view.buffer, view.byteOffset, view.byteLength).toString('base64url');
    }
    let binary = '';
    const step = 0x8000;
    for (let i = 0; i < view.length; i += step) {
        binary += String.fromCharCode(...view.subarray(i, i + step));
    }
    return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function fromBase64Url(input) {
    if (typeof input !== 'string' || !/^[A-Za-z0-9_-]*$/.test(input)) {
        throw protocolError(E2EE_ERROR_CODES.INVALID_ARGUMENT, 'Invalid base64url string');
    }
    if (typeof Buffer === 'function') {
        return new Uint8Array(Buffer.from(input, 'base64url'));
    }
    const padded = input.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (input.length % 4)) % 4);
    const binary = atob(padded);
    const out = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
    return out;
}

function toHex(bytes) {
    let hex = '';
    for (let i = 0; i < bytes.length; i++) {
        hex += bytes[i].toString(16).padStart(2, '0');
    }
    return hex;
}

function asUint8Array(input, label) {
    if (input instanceof Uint8Array) return input;
    if (input instanceof ArrayBuffer) return new Uint8Array(input);
    if (ArrayBuffer.isView(input)) return new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
    if (typeof input === 'string') return fromBase64Url(input);
    throw protocolError(E2EE_ERROR_CODES.INVALID_ARGUMENT, `Invalid binary input for ${label}`);
}

function suiteUsesMlDsa65(suiteId) {
    return suiteId === CIPHER_SUITES.HYBRID_PQ_V1;
}

function normalizeCipherSuites(suites) {
    const list = Array.isArray(suites) ? suites : [];
    const seen = new Set();
    for (const s of list) {
        if (typeof s === 'string' && KNOWN_CIPHER_SUITES.has(s)) seen.add(s);
    }
    return [...seen];
}

// ============================================================================
// 0. Pluggable FIPS 203 (ML-KEM-768) & FIPS 204 (ML-DSA-65) Providers
// ============================================================================

/**
 * Pure-JS FIPS 203 / FIPS 204 provider backed by @noble/post-quantum.
 * Works identically across Node.js 22+, Node.js 25+, Chrome, Safari/iOS WebKit, and Firefox.
 */
export function createNoblePqcProvider() {
    return {
        name: 'noble-post-quantum',
        async mlKem768Keygen() {
            const { publicKey, secretKey } = ml_kem768.keygen();
            return { publicKey, secretKey };
        },
        async mlKem768Encapsulate(publicKeyRaw) {
            const { cipherText, sharedSecret } = ml_kem768.encapsulate(publicKeyRaw);
            return { ciphertext: cipherText, sharedSecret };
        },
        async mlKem768Decapsulate(ciphertextRaw, secretKey) {
            return ml_kem768.decapsulate(ciphertextRaw, secretKey);
        },
        async mlDsa65KeygenFromSeed(seed32) {
            const seed = seed32 ? asUint8Array(seed32, 'mlDsa65Seed') : randomBytes(32);
            if (seed.byteLength !== 32) {
                throw protocolError(E2EE_ERROR_CODES.INVALID_ARGUMENT, 'ML-DSA-65 seed must be 32 bytes');
            }
            const { publicKey, secretKey } = ml_dsa65.keygen(seed);
            return { publicKey, secretKey, seed };
        },
        async mlDsa65Sign(message, secretKey) {
            return ml_dsa65.sign(message, secretKey);
        },
        async mlDsa65Verify(signature, message, publicKeyRaw) {
            return ml_dsa65.verify(signature, message, publicKeyRaw);
        },
    };
}

/**
 * Optional native WebCrypto FIPS 203 / FIPS 204 provider (supported in Node 25+ / OpenSSL 3.5+
 * and PQC-enabled Chromium). Useful for cross-provider interoperability testing and future
 * zero-JS hardware acceleration once WebCrypto PQC stabilizes across Safari/Node 22 LTS.
 */
export function createNativeWebCryptoPqcProvider() {
    const { subtle } = getCrypto();
    return {
        name: 'native-webcrypto',
        async mlKem768Keygen() {
            const pair = await subtle.generateKey('ML-KEM-768', true, ['encapsulateBits', 'decapsulateBits']);
            const publicKey = new Uint8Array(await subtle.exportKey('raw-public', pair.publicKey));
            return { publicKey, secretKey: pair.privateKey };
        },
        async mlKem768Encapsulate(publicKeyRaw) {
            const pub = await subtle.importKey('raw-public', publicKeyRaw, 'ML-KEM-768', true, ['encapsulateBits']);
            const { ciphertext, sharedKey } = await subtle.encapsulateBits('ML-KEM-768', pub);
            return { ciphertext: new Uint8Array(ciphertext), sharedSecret: new Uint8Array(sharedKey) };
        },
        async mlKem768Decapsulate(ciphertextRaw, secretKey) {
            const ss = await subtle.decapsulateBits('ML-KEM-768', secretKey, ciphertextRaw);
            return new Uint8Array(ss);
        },
        async mlDsa65KeygenFromSeed(seed32) {
            // Native WebCrypto ML-DSA-65 supports raw-seed import cleanly when seed is supplied,
            // or direct generateKey() for fresh keys.
            if (seed32) {
                const seed = asUint8Array(seed32, 'mlDsa65Seed');
                if (seed.byteLength !== 32) {
                    throw protocolError(E2EE_ERROR_CODES.INVALID_ARGUMENT, 'ML-DSA-65 seed must be 32 bytes');
                }
                const derived = ml_dsa65.keygen(seed);
                const privateKey = await subtle.importKey('raw-seed', seed, 'ML-DSA-65', true, ['sign']);
                return { publicKey: derived.publicKey, secretKey: privateKey, seed };
            }
            const pair = await subtle.generateKey('ML-DSA-65', true, ['sign', 'verify']);
            const publicKey = new Uint8Array(await subtle.exportKey('raw-public', pair.publicKey));
            const seed = new Uint8Array(await subtle.exportKey('raw-seed', pair.privateKey));
            return { publicKey, secretKey: pair.privateKey, seed };
        },
        async mlDsa65Sign(message, secretKey) {
            const sig = await subtle.sign('ML-DSA-65', secretKey, message);
            return new Uint8Array(sig);
        },
        async mlDsa65Verify(signature, message, publicKeyRaw) {
            const pub = await subtle.importKey('raw-public', publicKeyRaw, 'ML-DSA-65', true, ['verify']);
            return subtle.verify('ML-DSA-65', pub, signature, message);
        },
    };
}

export const defaultPqcProvider = createNoblePqcProvider();

// ============================================================================
// 1. Capability Contract & Transport Plan Selection
// ============================================================================

export function normalizeDeviceCapabilities(input) {
    const list = Array.isArray(input)
        ? input
        : typeof input === 'string'
            ? input.split(',')
            : [];
    const seen = new Set();
    for (const raw of list) {
        const clean = String(raw ?? '').trim().toLowerCase();
        if (CAPABILITY_PATTERN.test(clean)) seen.add(clean);
        if (seen.size >= 8) break;
    }
    return [...seen];
}

export function supportsDeviceCapability(capabilities, capability) {
    if (!capability) return false;
    const normalized = normalizeDeviceCapabilities(capabilities);
    return normalized.includes(String(capability).trim().toLowerCase());
}

/**
 * Resolves the active LS Link transport mode based on device capabilities and
 * gateway feature flags. Enforces the architectural invariant that WebRTC is
 * NEVER enabled without E2EE, and legacy agents cleanly stay on legacy-wss.
 */
export function selectTransportPlan({
    deviceCapabilities = [],
    e2eeEnabled = false,
    webrtcEnabled = false,
} = {}) {
    const caps = normalizeDeviceCapabilities(deviceCapabilities);
    const deviceSupportsE2ee = caps.includes(DEVICE_CAPABILITIES.E2EE_V1);
    const deviceSupportsWebrtc = caps.includes(DEVICE_CAPABILITIES.WEBRTC_V1);
    const e2ee = Boolean(e2eeEnabled && deviceSupportsE2ee);
    const webrtc = Boolean(e2ee && webrtcEnabled && deviceSupportsWebrtc);
    const mode = webrtc ? 'e2ee-webrtc' : e2ee ? 'e2ee-wss' : 'legacy-wss';
    return {
        mode,
        e2ee,
        webrtc,
        protocolVersion: e2ee ? PROTOCOL_VERSION : 0,
        cipherSuite: e2ee ? DEFAULT_CIPHER_SUITE : null,
        deviceCapabilities: caps,
    };
}

// ============================================================================
// 2. Composite Identity Keys (Ed25519 + ML-DSA-65), Fingerprints & Pinning
// ============================================================================

export function encodeCompositePublicKey({ ed25519PubRaw, mlDsa65PubRaw = null }) {
    const ed = asUint8Array(ed25519PubRaw, 'ed25519PubRaw');
    if (ed.byteLength !== ED25519_PUB_BYTES) {
        throw protocolError(E2EE_ERROR_CODES.INVALID_ARGUMENT, 'Ed25519 public key must be 32 bytes');
    }
    if (!mlDsa65PubRaw) {
        return concatBytes(new Uint8Array([COMPOSITE_KEY_TAG_ED25519_ONLY]), ed);
    }
    const dsa = asUint8Array(mlDsa65PubRaw, 'mlDsa65PubRaw');
    if (dsa.byteLength !== ML_DSA_65_PUB_BYTES) {
        throw protocolError(E2EE_ERROR_CODES.INVALID_ARGUMENT, `ML-DSA-65 public key must be ${ML_DSA_65_PUB_BYTES} bytes`);
    }
    return concatBytes(new Uint8Array([COMPOSITE_KEY_TAG_HYBRID_ED25519_MLDSA65]), ed, dsa);
}

export function decodeCompositePublicKey(input) {
    const raw = asUint8Array(input, 'compositePublicKey');
    if (raw.byteLength < 1) {
        throw protocolError(E2EE_ERROR_CODES.PROTOCOL_VIOLATION, 'Empty composite public key');
    }
    const tag = raw[0];
    if (tag === COMPOSITE_KEY_TAG_ED25519_ONLY) {
        if (raw.byteLength !== 1 + ED25519_PUB_BYTES) {
            throw protocolError(E2EE_ERROR_CODES.PROTOCOL_VIOLATION, 'Invalid Ed25519 composite public key length');
        }
        return {
            tag,
            suiteId: CIPHER_SUITES.HYBRID_KEM_ED25519_V1,
            ed25519PubRaw: raw.subarray(1, 1 + ED25519_PUB_BYTES),
            mlDsa65PubRaw: null,
        };
    }
    if (tag === COMPOSITE_KEY_TAG_HYBRID_ED25519_MLDSA65) {
        if (raw.byteLength !== 1 + ED25519_PUB_BYTES + ML_DSA_65_PUB_BYTES) {
            throw protocolError(E2EE_ERROR_CODES.PROTOCOL_VIOLATION, 'Invalid hybrid Ed25519+ML-DSA-65 public key length');
        }
        return {
            tag,
            suiteId: CIPHER_SUITES.HYBRID_PQ_V1,
            ed25519PubRaw: raw.subarray(1, 1 + ED25519_PUB_BYTES),
            mlDsa65PubRaw: raw.subarray(1 + ED25519_PUB_BYTES),
        };
    }
    throw protocolError(E2EE_ERROR_CODES.PROTOCOL_VIOLATION, `Unknown composite public key tag: ${tag}`);
}

export async function computePublicKeyDigest(compositePubKey) {
    const raw = asUint8Array(compositePubKey, 'compositePubKey');
    decodeCompositePublicKey(raw);
    const { subtle } = getCrypto();
    const digest = new Uint8Array(await subtle.digest('SHA-256', raw));
    return {
        digestRaw: digest,
        digestBase64Url: toBase64Url(digest),
        digestHex: toHex(digest),
    };
}

export async function generateIdentityKeyPair({
    suiteId = DEFAULT_CIPHER_SUITE,
    pqcProvider = defaultPqcProvider,
} = {}) {
    if (!KNOWN_CIPHER_SUITES.has(suiteId)) {
        throw protocolError(E2EE_ERROR_CODES.UNSUPPORTED_SUITE, `Unsupported cipher suite: ${suiteId}`);
    }
    const { subtle } = getCrypto();
    const edPair = await subtle.generateKey('Ed25519', true, ['sign', 'verify']);
    const ed25519PubRaw = new Uint8Array(await subtle.exportKey('raw', edPair.publicKey));
    const ed25519PrivJwk = await subtle.exportKey('jwk', edPair.privateKey);

    let mlDsa65PubRaw = null;
    let mlDsa65SecretKey = null;
    let mlDsa65Seed = null;
    if (suiteUsesMlDsa65(suiteId)) {
        const dsa = await pqcProvider.mlDsa65KeygenFromSeed(randomBytes(32));
        mlDsa65PubRaw = dsa.publicKey;
        mlDsa65SecretKey = dsa.secretKey;
        mlDsa65Seed = dsa.seed;
    }

    const publicKeyRaw = encodeCompositePublicKey({ ed25519PubRaw, mlDsa65PubRaw });
    const { digestBase64Url: publicKeyDigestBase64Url } = await computePublicKeyDigest(publicKeyRaw);

    return {
        suiteId,
        ed25519PublicKey: edPair.publicKey,
        ed25519PrivateKey: edPair.privateKey,
        ed25519PubRaw,
        mlDsa65PubRaw,
        mlDsa65SecretKey,
        publicKeyRaw,
        publicKeyBase64Url: toBase64Url(publicKeyRaw),
        publicKeyDigestBase64Url,
        serializedPrivateKey: {
            v: PROTOCOL_VERSION,
            suiteId,
            ed25519PrivJwk,
            ...(mlDsa65Seed ? { mlDsa65Seed: toBase64Url(mlDsa65Seed) } : {}),
        },
    };
}

export async function importIdentityPrivateKey(serialized, { pqcProvider = defaultPqcProvider } = {}) {
    if (
        !serialized
        || typeof serialized !== 'object'
        || !KNOWN_CIPHER_SUITES.has(serialized.suiteId)
        || !serialized.ed25519PrivJwk
        || serialized.ed25519PrivJwk.crv !== 'Ed25519'
        || typeof serialized.ed25519PrivJwk.d !== 'string'
    ) {
        throw protocolError(E2EE_ERROR_CODES.INVALID_ARGUMENT, 'Invalid serialized hybrid identity private key');
    }
    const { subtle } = getCrypto();
    const edPrivateKey = await subtle.importKey('jwk', serialized.ed25519PrivJwk, 'Ed25519', true, ['sign']);
    const edPubJwk = { kty: 'OKP', crv: 'Ed25519', x: serialized.ed25519PrivJwk.x };
    const edPublicKey = await subtle.importKey('jwk', edPubJwk, 'Ed25519', true, ['verify']);
    const ed25519PubRaw = new Uint8Array(await subtle.exportKey('raw', edPublicKey));

    let mlDsa65PubRaw = null;
    let mlDsa65SecretKey = null;
    if (suiteUsesMlDsa65(serialized.suiteId)) {
        if (typeof serialized.mlDsa65Seed !== 'string') {
            throw protocolError(E2EE_ERROR_CODES.INVALID_ARGUMENT, 'Missing ML-DSA-65 seed for hybrid PQ identity key');
        }
        const dsa = await pqcProvider.mlDsa65KeygenFromSeed(fromBase64Url(serialized.mlDsa65Seed));
        mlDsa65PubRaw = dsa.publicKey;
        mlDsa65SecretKey = dsa.secretKey;
    }

    const publicKeyRaw = encodeCompositePublicKey({ ed25519PubRaw, mlDsa65PubRaw });
    const { digestBase64Url: publicKeyDigestBase64Url } = await computePublicKeyDigest(publicKeyRaw);
    return {
        suiteId: serialized.suiteId,
        ed25519PublicKey: edPublicKey,
        ed25519PrivateKey: edPrivateKey,
        ed25519PubRaw,
        mlDsa65PubRaw,
        mlDsa65SecretKey,
        publicKeyRaw,
        publicKeyBase64Url: toBase64Url(publicKeyRaw),
        publicKeyDigestBase64Url,
        serializedPrivateKey: serialized,
    };
}

export async function computeDeviceFingerprint(compositePubKey, deviceId) {
    if (typeof deviceId !== 'string' || !deviceId.trim()) {
        throw protocolError(E2EE_ERROR_CODES.INVALID_ARGUMENT, 'deviceId is required for fingerprint');
    }
    const raw = asUint8Array(compositePubKey, 'compositePubKey');
    decodeCompositePublicKey(raw);
    const { subtle } = getCrypto();
    const prefix = textEncoder.encode(`cloud-agy-id-v2:${deviceId.trim()}:`);
    const digest = new Uint8Array(await subtle.digest('SHA-256', concatBytes(prefix, raw)));
    const hex = toHex(digest);
    // Derive 8-char unambiguous SAS code (40 bits, XXXX-XXXX) from first 5 bytes of SHA-256.
    const bitStream = (BigInt(digest[0]) << 32n)
        | (BigInt(digest[1]) << 24n)
        | (BigInt(digest[2]) << 16n)
        | (BigInt(digest[3]) << 8n)
        | BigInt(digest[4]);
    let chars = '';
    for (let i = 7; i >= 0; i--) {
        const idx = Number((bitStream >> BigInt(i * 5)) & 31n);
        chars += SAS_ALPHABET[idx];
    }
    const shortCode = `${chars.slice(0, 4)}-${chars.slice(4)}`;
    return { hex, shortCode };
}

/**
 * Verifies a received composite public key against a pinned full composite key OR
 * a compact 32-byte SHA-256 composite public key digest.
 */
export async function verifyPinnedIdentity({ pinnedPubKey, receivedPubKey }) {
    const received = asUint8Array(receivedPubKey, 'receivedPubKey');
    decodeCompositePublicKey(received);
    const { digestRaw: receivedDigest, digestBase64Url: receivedDigestBase64Url } = await computePublicKeyDigest(received);

    if (pinnedPubKey === null || pinnedPubKey === undefined || pinnedPubKey === '') {
        return {
            status: 'tofu',
            publicKeyBase64Url: toBase64Url(received),
            publicKeyDigestBase64Url: receivedDigestBase64Url,
        };
    }

    const pinned = asUint8Array(pinnedPubKey, 'pinnedPubKey');
    let matched = false;
    if (pinned.byteLength === 32) {
        matched = constantTimeEqual(pinned, receivedDigest);
    } else {
        decodeCompositePublicKey(pinned);
        matched = constantTimeEqual(pinned, received);
    }
    return {
        status: matched ? 'match' : 'mismatch',
        publicKeyBase64Url: toBase64Url(received),
        publicKeyDigestBase64Url: receivedDigestBase64Url,
    };
}

// ============================================================================
// 3. Hybrid PQ Handshake State Machine
//    (X25519 + ML-KEM-768) + (Ed25519 + ML-DSA-65) + HKDF-SHA256
// ============================================================================

async function derivePassphrasePsk(passphrase, deviceId, compositeIdPubRaw) {
    if (!passphrase) return null;
    if (typeof passphrase !== 'string' || passphrase.length < 4) {
        throw protocolError(E2EE_ERROR_CODES.INVALID_ARGUMENT, 'Passphrase must be at least 4 characters');
    }
    const { subtle } = getCrypto();
    const baseKey = await subtle.importKey('raw', textEncoder.encode(passphrase), 'PBKDF2', false, ['deriveBits']);
    const salt = concatBytes(textEncoder.encode(`cloud-agy-psk-v2:${deviceId}:`), compositeIdPubRaw);
    const bits = await subtle.deriveBits(
        { name: 'PBKDF2', salt, iterations: 120_000, hash: 'SHA-256' },
        baseKey,
        256,
    );
    return new Uint8Array(bits);
}

async function computeTranscriptHash({
    protocolVersion,
    deviceId,
    clientSupportedSuites,
    selectedSuiteId,
    clientCapabilities,
    capabilities,
    pskMode,
    ephX25519PubB,
    ephMlKem768PubB,
    nonceB,
    ephX25519PubD,
    mlKem768CtD,
    nonceD,
    compositeIdPubD,
    includeClientCapabilities = true,
}) {
    const { subtle } = getCrypto();
    const meta = textEncoder.encode(JSON.stringify({
        protocol: PROTOCOL_NAME,
        v: protocolVersion,
        deviceId,
        clientSupportedSuites,
        selectedSuiteId,
        ...(includeClientCapabilities
            ? { clientCapabilities: normalizeDeviceCapabilities(clientCapabilities).sort() }
            : {}),
        capabilities: normalizeDeviceCapabilities(capabilities).sort(),
        pskMode: pskMode || 'none',
    }));
    const lenBuf = new Uint8Array(4);
    new DataView(lenBuf.buffer).setUint32(0, meta.byteLength, false);
    const payload = concatBytes(
        lenBuf,
        meta,
        ephX25519PubB,
        ephMlKem768PubB,
        nonceB,
        ephX25519PubD,
        mlKem768CtD,
        nonceD,
        compositeIdPubD,
    );
    return new Uint8Array(await subtle.digest('SHA-256', payload));
}

async function hmacSha256(keyBytes, label, data) {
    const { subtle } = getCrypto();
    const key = await subtle.importKey('raw', keyBytes, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
    const mac = await subtle.sign('HMAC', key, concatBytes(textEncoder.encode(label), data));
    return new Uint8Array(mac);
}

/**
 * IND-CCA2 hybrid KEM combiner: feeds BOTH ML-KEM-768 and X25519 shared secrets
 * (plus optional passphrase PSK) into HKDF-SHA256 salted with the full transcript hash
 * covering both public keys, ciphertext, suite negotiation, and nonces.
 */
async function deriveHybridSessionKeys({
    ssMlKem768,
    ssX25519,
    pskBytes,
    transcriptHash,
    suiteId,
}) {
    const { subtle } = getCrypto();
    const ikm = pskBytes
        ? concatBytes(ssMlKem768, ssX25519, pskBytes)
        : concatBytes(ssMlKem768, ssX25519);
    const hkdfKey = await subtle.importKey('raw', ikm, 'HKDF', false, ['deriveBits']);
    const material = new Uint8Array(await subtle.deriveBits(
        {
            name: 'HKDF',
            hash: 'SHA-256',
            salt: transcriptHash,
            info: textEncoder.encode(`${PROTOCOL_NAME}-v${PROTOCOL_VERSION}:${suiteId}:keys`),
        },
        hkdfKey,
        128 * 8, // 4 x 32-byte keys
    ));
    const browserToDeviceRaw = material.slice(0, 32);
    const deviceToBrowserRaw = material.slice(32, 64);
    const confirmKey = material.slice(64, 96);
    const transportBindKey = material.slice(96, 128);
    const browserToDeviceKey = await subtle.importKey('raw', browserToDeviceRaw, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
    const deviceToBrowserKey = await subtle.importKey('raw', deviceToBrowserRaw, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
    return {
        browserToDeviceKey,
        deviceToBrowserKey,
        confirmKey,
        transportBindKey,
        transcriptHash,
    };
}

export async function createBrowserHandshake({
    deviceId,
    supportedSuites = DEFAULT_SUPPORTED_SUITES,
    capabilities = [DEVICE_CAPABILITIES.E2EE_V1],
    pinnedPubKey = null,
    passphrase = null,
    pqcProvider = defaultPqcProvider,
} = {}) {
    if (typeof deviceId !== 'string' || !deviceId.trim()) {
        throw protocolError(E2EE_ERROR_CODES.INVALID_ARGUMENT, 'deviceId is required');
    }
    const cleanSuites = normalizeCipherSuites(supportedSuites);
    if (cleanSuites.length === 0) {
        throw protocolError(E2EE_ERROR_CODES.UNSUPPORTED_SUITE, 'At least one supported cipher suite is required');
    }

    const { subtle } = getCrypto();
    const ephX25519 = await subtle.generateKey('X25519', true, ['deriveBits']);
    const ephX25519PubB = new Uint8Array(await subtle.exportKey('raw', ephX25519.publicKey));
    const ephMlKem768 = await pqcProvider.mlKem768Keygen();
    const ephMlKem768PubB = asUint8Array(ephMlKem768.publicKey, 'ephMlKem768PubB');
    if (ephMlKem768PubB.byteLength !== ML_KEM_768_PUB_BYTES) {
        throw protocolError(E2EE_ERROR_CODES.PROTOCOL_VIOLATION, 'Invalid generated ML-KEM-768 public key length');
    }
    const nonceB = randomBytes(32);
    const pskMode = passphrase ? 'passphrase-v1' : 'none';
    const normalizedCaps = normalizeDeviceCapabilities(capabilities);

    const clientHello = {
        type: 'client_hello',
        v: PROTOCOL_VERSION,
        deviceId: deviceId.trim(),
        supportedSuites: cleanSuites,
        capabilities: normalizedCaps,
        pskMode,
        ephX25519PubB: toBase64Url(ephX25519PubB),
        ephMlKem768PubB: toBase64Url(ephMlKem768PubB),
        nonceB: toBase64Url(nonceB),
    };
    let consumed = false;

    async function processServerHello(serverHello) {
        if (consumed) {
            throw protocolError(E2EE_ERROR_CODES.PROTOCOL_VIOLATION, 'Browser handshake already completed');
        }
        consumed = true;
        if (!serverHello || serverHello.type !== 'server_hello' || serverHello.v !== PROTOCOL_VERSION) {
            throw protocolError(E2EE_ERROR_CODES.PROTOCOL_VIOLATION, 'Invalid ServerHello envelope');
        }
        if (serverHello.deviceId !== clientHello.deviceId) {
            throw protocolError(E2EE_ERROR_CODES.PROTOCOL_VIOLATION, 'ServerHello deviceId mismatch');
        }
        if (!cleanSuites.includes(serverHello.suiteId)) {
            throw protocolError(E2EE_ERROR_CODES.UNSUPPORTED_SUITE, `Server selected unaccepted cipher suite: ${serverHello.suiteId}`);
        }
        if ((serverHello.pskMode || 'none') !== pskMode) {
            throw protocolError(E2EE_ERROR_CODES.PROTOCOL_VIOLATION, 'PSK mode mismatch');
        }

        const selectedSuiteId = serverHello.suiteId;
        const ephX25519PubD = fromBase64Url(serverHello.ephX25519PubD);
        const mlKem768CtD = fromBase64Url(serverHello.mlKem768CtD);
        const nonceD = fromBase64Url(serverHello.nonceD);
        const compositeIdPubD = fromBase64Url(serverHello.idPubD);
        const sigEd25519 = fromBase64Url(serverHello.sigEd25519);
        const sigMlDsa65 = serverHello.sigMlDsa65 ? fromBase64Url(serverHello.sigMlDsa65) : null;
        const serverConfirm = fromBase64Url(serverHello.serverConfirm);

        if (
            ephX25519PubD.byteLength !== 32
            || mlKem768CtD.byteLength !== ML_KEM_768_CT_BYTES
            || nonceD.byteLength !== 32
            || sigEd25519.byteLength !== ED25519_SIG_BYTES
            || serverConfirm.byteLength !== 32
        ) {
            throw protocolError(E2EE_ERROR_CODES.PROTOCOL_VIOLATION, 'Invalid ServerHello field length');
        }

        const decodedIdPub = decodeCompositePublicKey(compositeIdPubD);
        if (decodedIdPub.suiteId !== selectedSuiteId) {
            throw protocolError(E2EE_ERROR_CODES.PROTOCOL_VIOLATION, 'Device identity key type does not match selected cipher suite');
        }
        if (suiteUsesMlDsa65(selectedSuiteId)) {
            if (!sigMlDsa65 || sigMlDsa65.byteLength !== ML_DSA_65_SIG_BYTES || !decodedIdPub.mlDsa65PubRaw) {
                throw protocolError(E2EE_ERROR_CODES.PROTOCOL_VIOLATION, 'Missing ML-DSA-65 signature for hybrid PQ suite');
            }
        }

        const pinResult = await verifyPinnedIdentity({ pinnedPubKey, receivedPubKey: compositeIdPubD });
        if (pinResult.status === 'mismatch') {
            throw protocolError(
                E2EE_ERROR_CODES.IDENTITY_MISMATCH,
                'Remote device composite identity public key changed since last verified connection',
                {
                    receivedPublicKeyBase64Url: pinResult.publicKeyBase64Url,
                    receivedPublicKeyDigestBase64Url: pinResult.publicKeyDigestBase64Url,
                },
            );
        }

        const offeredCapSet = new Set(normalizedCaps);
        const negotiatedCaps = normalizeDeviceCapabilities(serverHello.capabilities);
        if (
            !negotiatedCaps.includes(DEVICE_CAPABILITIES.E2EE_V1)
            || negotiatedCaps.some(cap => !offeredCapSet.has(cap))
        ) {
            throw protocolError(E2EE_ERROR_CODES.PROTOCOL_VIOLATION, 'ServerHello negotiated capabilities outside offered set');
        }
        const transcriptParams = {
            protocolVersion: PROTOCOL_VERSION,
            deviceId: clientHello.deviceId,
            clientSupportedSuites: cleanSuites,
            selectedSuiteId,
            clientCapabilities: normalizedCaps,
            capabilities: negotiatedCaps,
            pskMode,
            ephX25519PubB,
            ephMlKem768PubB,
            nonceB,
            ephX25519PubD,
            mlKem768CtD,
            nonceD,
            compositeIdPubD,
        };
        let transcriptHash = await computeTranscriptHash({ ...transcriptParams, includeClientCapabilities: true });

        // Verify Ed25519 signature (always required).
        // Devices updated prior to PR #523 (e.g. 1be15ba Phase 1 agents) signed the v1 transcript
        // without the clientCapabilities key; fall back to verifying that exact legacy transcript
        // so existing deployed agents keep working seamlessly without weakening anti-downgrade
        // protection for new agents (which always sign with clientCapabilities present).
        const edKey = await subtle.importKey('raw', decodedIdPub.ed25519PubRaw, 'Ed25519', false, ['verify']);
        let edValid = await subtle.verify('Ed25519', edKey, sigEd25519, transcriptHash);
        if (!edValid) {
            const legacyTranscriptHash = await computeTranscriptHash({ ...transcriptParams, includeClientCapabilities: false });
            edValid = await subtle.verify('Ed25519', edKey, sigEd25519, legacyTranscriptHash);
            if (edValid) {
                transcriptHash = legacyTranscriptHash;
            }
        }
        if (!edValid) {
            throw protocolError(E2EE_ERROR_CODES.INVALID_SIGNATURE, 'Invalid device Ed25519 handshake signature');
        }

        // Verify ML-DSA-65 signature (required for HYBRID_PQ_V1; BOTH signatures must pass!)
        if (suiteUsesMlDsa65(selectedSuiteId)) {
            const dsaValid = await pqcProvider.mlDsa65Verify(sigMlDsa65, transcriptHash, decodedIdPub.mlDsa65PubRaw);
            if (!dsaValid) {
                throw protocolError(E2EE_ERROR_CODES.INVALID_SIGNATURE, 'Invalid device ML-DSA-65 handshake signature');
            }
        }

        // Hybrid KEM decapsulation + ECDH
        const peerX25519Key = await subtle.importKey('raw', ephX25519PubD, 'X25519', false, []);
        const ssX25519 = new Uint8Array(await subtle.deriveBits({ name: 'X25519', public: peerX25519Key }, ephX25519.privateKey, 256));
        const ssMlKem768 = asUint8Array(
            await pqcProvider.mlKem768Decapsulate(mlKem768CtD, ephMlKem768.secretKey),
            'ssMlKem768',
        );
        if (ssMlKem768.byteLength !== ML_KEM_768_SS_BYTES) {
            throw protocolError(E2EE_ERROR_CODES.PROTOCOL_VIOLATION, 'Invalid ML-KEM-768 shared secret length');
        }

        const pskBytes = passphrase ? await derivePassphrasePsk(passphrase, clientHello.deviceId, compositeIdPubD) : null;
        const keys = await deriveHybridSessionKeys({
            ssMlKem768,
            ssX25519,
            pskBytes,
            transcriptHash,
            suiteId: selectedSuiteId,
        });

        const expectedServerConfirm = await hmacSha256(keys.confirmKey, 'server-finished:', transcriptHash);
        if (!constantTimeEqual(serverConfirm, expectedServerConfirm)) {
            throw protocolError(E2EE_ERROR_CODES.CONFIRM_MISMATCH, 'Server handshake confirmation failed');
        }

        const clientConfirm = await hmacSha256(keys.confirmKey, 'client-finished:', transcriptHash);
        const fingerprint = await computeDeviceFingerprint(compositeIdPubD, clientHello.deviceId);
        return {
            clientFinished: {
                type: 'client_finished',
                v: PROTOCOL_VERSION,
                suiteId: selectedSuiteId,
                clientConfirm: toBase64Url(clientConfirm),
            },
            suiteId: selectedSuiteId,
            pinStatus: pinResult.status,
            peerIdentityPubKeyBase64Url: pinResult.publicKeyBase64Url,
            peerIdentityDigestBase64Url: pinResult.publicKeyDigestBase64Url,
            fingerprint,
            negotiatedCapabilities: negotiatedCaps,
            session: {
                role: 'browser',
                suiteId: selectedSuiteId,
                sendKey: keys.browserToDeviceKey,
                recvKey: keys.deviceToBrowserKey,
                transportBindKey: keys.transportBindKey,
                transcriptHash,
            },
        };
    }

    return { clientHello, processServerHello };
}

export async function createDeviceHandshake({
    deviceId,
    identityKeyPair,
    supportedSuites = null,
    capabilities = [DEVICE_CAPABILITIES.E2EE_V1],
    passphrase = null,
    pqcProvider = defaultPqcProvider,
    includeClientCapabilities = true,
} = {}) {
    if (typeof deviceId !== 'string' || !deviceId.trim()) {
        throw protocolError(E2EE_ERROR_CODES.INVALID_ARGUMENT, 'deviceId is required');
    }
    if (!identityKeyPair?.ed25519PrivateKey || !identityKeyPair?.publicKeyRaw || !identityKeyPair?.suiteId) {
        throw protocolError(E2EE_ERROR_CODES.INVALID_ARGUMENT, 'Valid hybrid identityKeyPair is required');
    }
    const deviceSuites = normalizeCipherSuites(supportedSuites || [identityKeyPair.suiteId]);
    if (!deviceSuites.includes(identityKeyPair.suiteId)) {
        throw protocolError(E2EE_ERROR_CODES.INVALID_ARGUMENT, 'Device supportedSuites must include identityKeyPair.suiteId');
    }

    const { subtle } = getCrypto();
    const expectedPskMode = passphrase ? 'passphrase-v1' : 'none';
    const deviceCaps = normalizeDeviceCapabilities(capabilities);

    async function processClientHello(clientHello) {
        if (!clientHello || clientHello.type !== 'client_hello' || clientHello.v !== PROTOCOL_VERSION) {
            throw protocolError(E2EE_ERROR_CODES.PROTOCOL_VIOLATION, 'Invalid ClientHello envelope');
        }
        if (clientHello.deviceId !== deviceId.trim()) {
            throw protocolError(E2EE_ERROR_CODES.PROTOCOL_VIOLATION, 'ClientHello deviceId mismatch');
        }
        if ((clientHello.pskMode || 'none') !== expectedPskMode) {
            throw protocolError(E2EE_ERROR_CODES.PROTOCOL_VIOLATION, 'Client PSK mode does not match device policy');
        }

        const clientSuites = normalizeCipherSuites(clientHello.supportedSuites);
        // Select highest-preference mutually supported suite matching the device's identity key
        const selectedSuiteId = clientSuites.find(s => deviceSuites.includes(s) && s === identityKeyPair.suiteId);
        if (!selectedSuiteId) {
            throw protocolError(E2EE_ERROR_CODES.UNSUPPORTED_SUITE, 'No mutually supported cipher suite');
        }

        const ephX25519PubB = fromBase64Url(clientHello.ephX25519PubB);
        const ephMlKem768PubB = fromBase64Url(clientHello.ephMlKem768PubB);
        const nonceB = fromBase64Url(clientHello.nonceB);
        if (
            ephX25519PubB.byteLength !== 32
            || ephMlKem768PubB.byteLength !== ML_KEM_768_PUB_BYTES
            || nonceB.byteLength !== 32
        ) {
            throw protocolError(E2EE_ERROR_CODES.PROTOCOL_VIOLATION, 'Invalid ClientHello field length');
        }

        const normalizedClientCaps = normalizeDeviceCapabilities(clientHello.capabilities);
        const browserCaps = new Set(normalizedClientCaps);
        const negotiatedCaps = deviceCaps.filter(cap => browserCaps.has(cap));
        if (!negotiatedCaps.includes(DEVICE_CAPABILITIES.E2EE_V1)) {
            throw protocolError(E2EE_ERROR_CODES.PROTOCOL_VIOLATION, 'Missing required e2ee-v1 capability');
        }

        // Hybrid ephemeral key agreement: X25519 + ML-KEM-768 encapsulation
        const ephX25519 = await subtle.generateKey('X25519', true, ['deriveBits']);
        const ephX25519PubD = new Uint8Array(await subtle.exportKey('raw', ephX25519.publicKey));
        const peerX25519Key = await subtle.importKey('raw', ephX25519PubB, 'X25519', false, []);
        const ssX25519 = new Uint8Array(await subtle.deriveBits({ name: 'X25519', public: peerX25519Key }, ephX25519.privateKey, 256));

        const kemEncap = await pqcProvider.mlKem768Encapsulate(ephMlKem768PubB);
        const mlKem768CtD = asUint8Array(kemEncap.ciphertext, 'mlKem768CtD');
        const ssMlKem768 = asUint8Array(kemEncap.sharedSecret, 'ssMlKem768');
        if (mlKem768CtD.byteLength !== ML_KEM_768_CT_BYTES || ssMlKem768.byteLength !== ML_KEM_768_SS_BYTES) {
            throw protocolError(E2EE_ERROR_CODES.PROTOCOL_VIOLATION, 'Invalid ML-KEM-768 encapsulation output');
        }

        const nonceD = randomBytes(32);
        const compositeIdPubD = asUint8Array(identityKeyPair.publicKeyRaw, 'identityKeyPair.publicKeyRaw');

        const transcriptHash = await computeTranscriptHash({
            protocolVersion: PROTOCOL_VERSION,
            deviceId: deviceId.trim(),
            clientSupportedSuites: clientSuites,
            selectedSuiteId,
            clientCapabilities: normalizedClientCaps,
            capabilities: negotiatedCaps,
            pskMode: expectedPskMode,
            ephX25519PubB,
            ephMlKem768PubB,
            nonceB,
            ephX25519PubD,
            mlKem768CtD,
            nonceD,
            compositeIdPubD,
            includeClientCapabilities,
        });

        const sigEd25519 = new Uint8Array(await subtle.sign('Ed25519', identityKeyPair.ed25519PrivateKey, transcriptHash));
        let sigMlDsa65 = null;
        if (suiteUsesMlDsa65(selectedSuiteId)) {
            if (!identityKeyPair.mlDsa65SecretKey) {
                throw protocolError(E2EE_ERROR_CODES.INVALID_ARGUMENT, 'Missing ML-DSA-65 secret key for hybrid PQ suite');
            }
            sigMlDsa65 = asUint8Array(
                await pqcProvider.mlDsa65Sign(transcriptHash, identityKeyPair.mlDsa65SecretKey),
                'sigMlDsa65',
            );
        }

        const pskBytes = passphrase ? await derivePassphrasePsk(passphrase, deviceId.trim(), compositeIdPubD) : null;
        const keys = await deriveHybridSessionKeys({
            ssMlKem768,
            ssX25519,
            pskBytes,
            transcriptHash,
            suiteId: selectedSuiteId,
        });

        const serverConfirm = await hmacSha256(keys.confirmKey, 'server-finished:', transcriptHash);
        const expectedClientConfirm = await hmacSha256(keys.confirmKey, 'client-finished:', transcriptHash);
        const serverHello = {
            type: 'server_hello',
            v: PROTOCOL_VERSION,
            deviceId: deviceId.trim(),
            suiteId: selectedSuiteId,
            capabilities: negotiatedCaps,
            pskMode: expectedPskMode,
            ephX25519PubD: toBase64Url(ephX25519PubD),
            mlKem768CtD: toBase64Url(mlKem768CtD),
            nonceD: toBase64Url(nonceD),
            idPubD: toBase64Url(compositeIdPubD),
            sigEd25519: toBase64Url(sigEd25519),
            ...(sigMlDsa65 ? { sigMlDsa65: toBase64Url(sigMlDsa65) } : {}),
            serverConfirm: toBase64Url(serverConfirm),
        };
        let finished = false;

        function verifyClientFinished(clientFinished) {
            if (finished) {
                throw protocolError(E2EE_ERROR_CODES.PROTOCOL_VIOLATION, 'Device handshake already finished');
            }
            finished = true;
            if (
                !clientFinished
                || clientFinished.type !== 'client_finished'
                || clientFinished.v !== PROTOCOL_VERSION
                || clientFinished.suiteId !== selectedSuiteId
            ) {
                throw protocolError(E2EE_ERROR_CODES.PROTOCOL_VIOLATION, 'Invalid ClientFinished envelope');
            }
            const provided = fromBase64Url(clientFinished.clientConfirm);
            if (!constantTimeEqual(provided, expectedClientConfirm)) {
                throw protocolError(E2EE_ERROR_CODES.CONFIRM_MISMATCH, 'Client handshake confirmation failed');
            }
            return {
                suiteId: selectedSuiteId,
                negotiatedCapabilities: negotiatedCaps,
                session: {
                    role: 'device',
                    suiteId: selectedSuiteId,
                    sendKey: keys.deviceToBrowserKey,
                    recvKey: keys.browserToDeviceKey,
                    transportBindKey: keys.transportBindKey,
                    transcriptHash,
                },
            };
        }

        return { serverHello, verifyClientFinished };
    }

    return { processClientHello };
}

export async function createTransportBindProof(transportBindKey, transportId, nonce) {
    const nonceBytes = asUint8Array(nonce, 'nonce');
    const data = concatBytes(textEncoder.encode(`transport:${transportId}:`), nonceBytes);
    const mac = await hmacSha256(asUint8Array(transportBindKey, 'transportBindKey'), 'bind-transport:', data);
    return toBase64Url(mac);
}

export async function verifyTransportBindProof(transportBindKey, transportId, nonce, proofBase64Url) {
    const expected = await createTransportBindProof(transportBindKey, transportId, nonce);
    return constantTimeEqual(fromBase64Url(expected), fromBase64Url(proofBase64Url));
}

/**
 * Derives independent bidirectional AES-256-GCM keys for a WebRTC DataChannel
 * from the session's PQ-hybrid transportBindKey and a fresh 32-byte rtcNonce.
 * Separating RTC keys from WSS keys guarantees zero nonce/seq collisions during
 * simultaneous WSS <-> DataChannel handoffs.
 */
export async function deriveRtcTransportKeys({
    transportBindKey,
    rtcSessionId,
    rtcNonce,
} = {}) {
    const bindKey = asUint8Array(transportBindKey, 'transportBindKey');
    const nonceBytes = asUint8Array(rtcNonce, 'rtcNonce');
    if (bindKey.byteLength !== 32) {
        throw protocolError(E2EE_ERROR_CODES.INVALID_ARGUMENT, 'transportBindKey must be 32 bytes');
    }
    if (nonceBytes.byteLength !== 32) {
        throw protocolError(E2EE_ERROR_CODES.INVALID_ARGUMENT, 'rtcNonce must be 32 bytes');
    }
    if (typeof rtcSessionId !== 'string' || !/^[A-Za-z0-9_-]{8,128}$/.test(rtcSessionId)) {
        throw protocolError(E2EE_ERROR_CODES.INVALID_ARGUMENT, 'Invalid rtcSessionId');
    }
    const { subtle } = getCrypto();
    const hkdfKey = await subtle.importKey('raw', bindKey, 'HKDF', false, ['deriveBits']);
    const material = new Uint8Array(await subtle.deriveBits(
        {
            name: 'HKDF',
            hash: 'SHA-256',
            salt: nonceBytes,
            info: textEncoder.encode(`${PROTOCOL_NAME}-v${PROTOCOL_VERSION}:rtc:${rtcSessionId}`),
        },
        hkdfKey,
        64 * 8,
    ));
    const browserToDeviceKey = await subtle.importKey('raw', material.slice(0, 32), { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
    const deviceToBrowserKey = await subtle.importKey('raw', material.slice(32, 64), { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
    return { browserToDeviceKey, deviceToBrowserKey };
}

const SAFE_ICE_URL_PATTERN = /^(?:stun|stuns|turn|turns):(?!\/\/)[A-Za-z0-9._:@?&=%+~[\]-]{1,256}$/i;
const CONTROL_CHAR_PATTERN = /[\x00-\x1f\x7f]/;

function extractIceHost(url) {
    const colon = url.indexOf(':');
    if (colon < 0) return null;
    let rest = url.slice(colon + 1);
    const qIdx = rest.indexOf('?');
    if (qIdx >= 0) rest = rest.slice(0, qIdx);
    const atIdx = rest.lastIndexOf('@');
    if (atIdx >= 0) rest = rest.slice(atIdx + 1);
    if (!rest) return null;
    let host = rest;
    let portStr = '';
    if (rest.startsWith('[')) {
        const close = rest.indexOf(']');
        if (close < 0) return null;
        host = rest.slice(1, close);
        const after = rest.slice(close + 1);
        if (after) {
            if (!after.startsWith(':')) return null;
            portStr = after.slice(1);
        }
    } else {
        const firstColon = rest.indexOf(':');
        const lastColon = rest.lastIndexOf(':');
        if (firstColon !== lastColon) return null; // unbracketed IPv6 or malformed
        if (firstColon >= 0) {
            host = rest.slice(0, firstColon);
            portStr = rest.slice(firstColon + 1);
        }
    }
    if (!host || host.length > 253) return null;
    if (portStr) {
        if (!/^\d{1,5}$/.test(portStr)) return null;
        const port = Number(portStr);
        if (port < 1 || port > 65535) return null;
    }
    return host.toLowerCase();
}

function isRestrictedLocalIceHost(host) {
    if (!host) return true;
    if (host === 'localhost' || host.endsWith('.localhost') || host === '::1' || host === '::' || host === '0.0.0.0') {
        return true;
    }
    if (/^127\./.test(host) || /^169\.254\./.test(host) || /^0\./.test(host)) {
        return true;
    }
    if (host.startsWith('fe80:') || host.startsWith('fc') && host.includes(':') || host.startsWith('fd') && host.includes(':')) {
        return true;
    }
    if (host.startsWith('::ffff:')) {
        const mapped = host.slice(7);
        if (/^127\.|^169\.254\.|^0\./.test(mapped)) return true;
    }
    return false;
}

function isSafeIceServerUrl(url, { rejectPrivateHosts = false } = {}) {
    if (typeof url !== 'string' || !SAFE_ICE_URL_PATTERN.test(url)) return false;
    const host = extractIceHost(url);
    if (!host) return false;
    if (rejectPrivateHosts && isRestrictedLocalIceHost(host)) return false;
    return true;
}

/**
 * Normalizes and validates WebRTC ICE server entries (STUN/TURN URLs) into
 * W3C RTCIceServer objects suitable for both browsers and native PeerConnection.
 */
export function sanitizeIceServers(input, { fallback = DEFAULT_WEBRTC_ICE_SERVERS, rejectPrivateHosts = false } = {}) {
    if (input === null || input === undefined) {
        return Array.isArray(fallback) ? fallback.map(item => ({ ...item })) : [];
    }
    let list = input;
    if (typeof input === 'string') {
        const trimmed = input.trim();
        if (!trimmed) return Array.isArray(fallback) ? fallback.map(item => ({ ...item })) : [];
        if (trimmed.startsWith('[') || trimmed.startsWith('{')) {
            try {
                list = JSON.parse(trimmed);
            } catch {
                return Array.isArray(fallback) ? fallback.map(item => ({ ...item })) : [];
            }
        } else {
            list = trimmed.split(',').map(s => s.trim()).filter(Boolean);
        }
    }
    if (!Array.isArray(list)) {
        return Array.isArray(fallback) ? fallback.map(item => ({ ...item })) : [];
    }
    const out = [];
    for (const entry of list) {
        if (out.length >= 8) break;
        if (typeof entry === 'string') {
            const url = entry.trim();
            if (isSafeIceServerUrl(url, { rejectPrivateHosts })) out.push({ urls: url });
            continue;
        }
        if (!entry || typeof entry !== 'object') continue;
        const rawUrls = Array.isArray(entry.urls) ? entry.urls : typeof entry.urls === 'string' ? [entry.urls] : [];
        const cleanUrls = rawUrls
            .map(u => String(u ?? '').trim())
            .filter(u => isSafeIceServerUrl(u, { rejectPrivateHosts }))
            .slice(0, 4);
        if (cleanUrls.length === 0) continue;
        const normalized = { urls: cleanUrls.length === 1 ? cleanUrls[0] : cleanUrls };
        if (
            typeof entry.username === 'string'
            && entry.username.length > 0
            && entry.username.length <= 256
            && !CONTROL_CHAR_PATTERN.test(entry.username)
        ) {
            normalized.username = entry.username;
        }
        if (
            typeof entry.credential === 'string'
            && entry.credential.length > 0
            && entry.credential.length <= 512
            && !CONTROL_CHAR_PATTERN.test(entry.credential)
        ) {
            normalized.credential = entry.credential;
        }
        out.push(normalized);
    }
    return out;
}

// ============================================================================
// 4. AEAD Wire Channel (AES-256-GCM + Strict Monotonic Anti-Replay)
// ============================================================================

export function createAeadChannel({
    sendKey,
    recvKey,
    initialEpoch = 0,
    maxEncryptedFrameBytes = MAX_ENCRYPTED_FRAME_BYTES,
} = {}) {
    if (!sendKey || !recvKey) {
        throw protocolError(E2EE_ERROR_CODES.INVALID_ARGUMENT, 'sendKey and recvKey are required');
    }
    const { subtle } = getCrypto();
    let sendEpoch = initialEpoch >>> 0;
    let recvEpoch = initialEpoch >>> 0;
    let sendSeq = 0n;
    let expectedRecvSeq = 0n;
    let encryptChain = Promise.resolve();
    let decryptChain = Promise.resolve();

    function buildHeader(epoch, seq, flags = 0) {
        const header = new Uint8Array(AEAD_HEADER_BYTES);
        const view = new DataView(header.buffer);
        header[0] = PROTOCOL_VERSION;
        header[1] = flags & 0xff;
        view.setUint16(2, 0, false);
        view.setUint32(4, epoch >>> 0, false);
        view.setBigUint64(8, seq, false);
        return header;
    }

    function encryptFrame(plaintext, flags = 0) {
        const plain = asUint8Array(plaintext, 'plaintext');
        if (AEAD_HEADER_BYTES + plain.byteLength + AEAD_TAG_BYTES > maxEncryptedFrameBytes) {
            return Promise.reject(protocolError(E2EE_ERROR_CODES.FRAME_TOO_LARGE, 'Plaintext frame exceeds maximum encrypted frame size'));
        }
        const task = encryptChain.then(async () => {
            if (sendSeq >= MAX_AEAD_SEQ) {
                throw protocolError(E2EE_ERROR_CODES.REKEY_REQUIRED, 'AEAD send sequence limit reached; rekey required');
            }
            const seq = sendSeq;
            sendSeq += 1n;
            const header = buildHeader(sendEpoch, seq, flags);
            const iv = header.subarray(4, 16);
            const ciphertext = new Uint8Array(await subtle.encrypt(
                { name: 'AES-GCM', iv, additionalData: header, tagLength: 128 },
                sendKey,
                plain,
            ));
            return concatBytes(header, ciphertext);
        });
        encryptChain = task.catch(() => {});
        return task;
    }

    function decryptFrame(encryptedFrame) {
        const frame = asUint8Array(encryptedFrame, 'encryptedFrame');
        const task = decryptChain.then(async () => {
            if (frame.byteLength < AEAD_HEADER_BYTES + AEAD_TAG_BYTES) {
                throw protocolError(E2EE_ERROR_CODES.PROTOCOL_VIOLATION, 'Encrypted frame is truncated');
            }
            if (frame.byteLength > maxEncryptedFrameBytes) {
                throw protocolError(E2EE_ERROR_CODES.FRAME_TOO_LARGE, 'Encrypted frame exceeds maximum allowed bytes');
            }
            const header = frame.subarray(0, AEAD_HEADER_BYTES);
            const view = new DataView(frame.buffer, frame.byteOffset, AEAD_HEADER_BYTES);
            const version = header[0];
            const flags = header[1];
            const epoch = view.getUint32(4, false);
            const seq = view.getBigUint64(8, false);
            if (version !== PROTOCOL_VERSION) {
                throw protocolError(E2EE_ERROR_CODES.PROTOCOL_VIOLATION, `Unsupported AEAD frame version: ${version}`);
            }
            if (epoch !== recvEpoch || seq !== expectedRecvSeq) {
                throw protocolError(
                    E2EE_ERROR_CODES.REPLAY_OR_OUT_OF_ORDER,
                    `Unexpected frame epoch/seq: got (${epoch}, ${seq}), expected (${recvEpoch}, ${expectedRecvSeq})`,
                );
            }
            const iv = header.subarray(4, 16);
            const ciphertext = frame.subarray(AEAD_HEADER_BYTES);
            let plainBuffer;
            try {
                plainBuffer = await subtle.decrypt(
                    { name: 'AES-GCM', iv, additionalData: header, tagLength: 128 },
                    recvKey,
                    ciphertext,
                );
            } catch {
                throw protocolError(E2EE_ERROR_CODES.AUTH_FAILED, 'AEAD frame authentication failed');
            }
            expectedRecvSeq += 1n;
            return {
                version,
                flags,
                epoch,
                seq,
                plaintext: new Uint8Array(plainBuffer),
            };
        });
        decryptChain = task.catch(() => {});
        return task;
    }

    function advanceSendEpoch() {
        if (sendEpoch >= 0xffffffff) {
            throw protocolError(E2EE_ERROR_CODES.REKEY_REQUIRED, 'AEAD send epoch exhausted; rekey required');
        }
        sendEpoch = (sendEpoch + 1) >>> 0;
        sendSeq = 0n;
        return sendEpoch;
    }

    function advanceRecvEpoch(nextEpoch) {
        const target = nextEpoch >>> 0;
        if (target <= recvEpoch) {
            throw protocolError(E2EE_ERROR_CODES.REPLAY_OR_OUT_OF_ORDER, 'Receive epoch must strictly increase');
        }
        recvEpoch = target;
        expectedRecvSeq = 0n;
        return recvEpoch;
    }

    return {
        encryptFrame,
        decryptFrame,
        advanceSendEpoch,
        advanceRecvEpoch,
        getStats: () => ({ sendEpoch, recvEpoch, sendSeq, expectedRecvSeq }),
    };
}

// ============================================================================
// 5. Multiplexer Codec, Chunking/Reassembly & Priority Flow Controller
// ============================================================================

export function encodeMuxFrame({
    type,
    flags = 0,
    priority = STREAM_PRIORITY.INTERACTIVE,
    streamId = 0,
    payload = new Uint8Array(0),
}) {
    const body = payload instanceof Uint8Array
        ? payload
        : typeof payload === 'string'
            ? textEncoder.encode(payload)
            : asUint8Array(payload, 'payload');
    if (body.byteLength > MAX_CHUNK_BYTES) {
        throw protocolError(E2EE_ERROR_CODES.FRAME_TOO_LARGE, `Mux payload exceeds ${MAX_CHUNK_BYTES} bytes`);
    }
    const out = new Uint8Array(MUX_HEADER_BYTES + body.byteLength);
    const view = new DataView(out.buffer);
    out[0] = type & 0xff;
    out[1] = flags & 0xff;
    out[2] = priority & 0xff;
    view.setUint32(3, streamId >>> 0, false);
    view.setUint32(7, body.byteLength >>> 0, false);
    out.set(body, MUX_HEADER_BYTES);
    return out;
}

export function decodeMuxFrame(bytes) {
    const buf = asUint8Array(bytes, 'muxFrame');
    if (buf.byteLength < MUX_HEADER_BYTES) {
        throw protocolError(E2EE_ERROR_CODES.PROTOCOL_VIOLATION, 'Truncated mux frame header');
    }
    const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
    const type = buf[0];
    const flags = buf[1];
    const priority = buf[2];
    const streamId = view.getUint32(3, false);
    const payloadLength = view.getUint32(7, false);
    if (payloadLength > MAX_CHUNK_BYTES || buf.byteLength !== MUX_HEADER_BYTES + payloadLength) {
        throw protocolError(E2EE_ERROR_CODES.PROTOCOL_VIOLATION, 'Mux frame length mismatch');
    }
    return {
        type,
        flags,
        priority,
        streamId,
        payload: buf.subarray(MUX_HEADER_BYTES),
    };
}

export function encodeWindowUpdatePayload(incrementBytes) {
    if (!Number.isInteger(incrementBytes) || incrementBytes < 1 || incrementBytes > 0x7fffffff) {
        throw protocolError(E2EE_ERROR_CODES.INVALID_ARGUMENT, 'Invalid window update increment');
    }
    const out = new Uint8Array(4);
    new DataView(out.buffer).setUint32(0, incrementBytes >>> 0, false);
    return out;
}

export function decodeWindowUpdatePayload(payload) {
    const buf = asUint8Array(payload, 'windowUpdatePayload');
    if (buf.byteLength !== 4) {
        throw protocolError(E2EE_ERROR_CODES.PROTOCOL_VIOLATION, 'Invalid WINDOW_UPDATE payload length');
    }
    const increment = new DataView(buf.buffer, buf.byteOffset, 4).getUint32(0, false);
    if (increment < 1) {
        throw protocolError(E2EE_ERROR_CODES.FLOW_CONTROL_VIOLATION, 'WINDOW_UPDATE increment must be positive');
    }
    return increment;
}

export function encodeRtcAckPayload(recvCount) {
    const value = typeof recvCount === 'bigint' ? recvCount : BigInt(recvCount);
    if (value < 0n || value > MAX_AEAD_SEQ + 1n) {
        throw protocolError(E2EE_ERROR_CODES.INVALID_ARGUMENT, 'Invalid RTC_ACK receive count');
    }
    const out = new Uint8Array(8);
    new DataView(out.buffer).setBigUint64(0, value, false);
    return out;
}

export function decodeRtcAckPayload(payload) {
    const buf = asUint8Array(payload, 'rtcAckPayload');
    if (buf.byteLength !== 8) {
        throw protocolError(E2EE_ERROR_CODES.PROTOCOL_VIOLATION, 'Invalid RTC_ACK payload length');
    }
    const value = new DataView(buf.buffer, buf.byteOffset, 8).getBigUint64(0, false);
    if (value > MAX_AEAD_SEQ + 1n) {
        throw protocolError(E2EE_ERROR_CODES.PROTOCOL_VIOLATION, 'RTC_ACK receive count out of range');
    }
    return value;
}

export function readAeadFrameSeq(encryptedFrame) {
    const frame = asUint8Array(encryptedFrame, 'encryptedFrame');
    if (frame.byteLength < AEAD_HEADER_BYTES) {
        throw protocolError(E2EE_ERROR_CODES.PROTOCOL_VIOLATION, 'Encrypted frame is truncated');
    }
    return new DataView(frame.buffer, frame.byteOffset, AEAD_HEADER_BYTES).getBigUint64(8, false);
}

export function isReplayableMuxFrame(frame) {
    if (!frame || typeof frame.type !== 'number') return false;
    switch (frame.type) {
        case FRAME_TYPES.WINDOW_UPDATE:
        case FRAME_TYPES.WS_OPEN:
        case FRAME_TYPES.WS_OPEN_ACK:
        case FRAME_TYPES.WS_DATA:
        case FRAME_TYPES.WS_CLOSE:
        case FRAME_TYPES.HTTP_REQ_HEAD:
        case FRAME_TYPES.HTTP_REQ_BODY:
        case FRAME_TYPES.HTTP_RES_HEAD:
        case FRAME_TYPES.HTTP_RES_BODY:
        case FRAME_TYPES.STREAM_RESET:
            return true;
        default:
            return false;
    }
}

export function chunkPayload(input, maxChunkBytes = MAX_CHUNK_BYTES) {
    if (!Number.isInteger(maxChunkBytes) || maxChunkBytes < 1 || maxChunkBytes > MAX_CHUNK_BYTES) {
        throw protocolError(E2EE_ERROR_CODES.INVALID_ARGUMENT, 'Invalid maxChunkBytes');
    }
    const data = typeof input === 'string' ? textEncoder.encode(input) : asUint8Array(input, 'chunkInput');
    if (data.byteLength === 0) {
        return [{ chunk: new Uint8Array(0), fin: true }];
    }
    const parts = [];
    for (let offset = 0; offset < data.byteLength; offset += maxChunkBytes) {
        const end = Math.min(offset + maxChunkBytes, data.byteLength);
        parts.push({
            chunk: data.subarray(offset, end),
            fin: end >= data.byteLength,
        });
    }
    return parts;
}

export function createStreamReassembler({
    maxMessageBytes = DEFAULT_MAX_REASSEMBLED_BYTES,
    maxStreams = DEFAULT_MAX_REASSEMBLER_STREAMS,
    maxTotalBytes = DEFAULT_MAX_REASSEMBLER_TOTAL_BYTES,
} = {}) {
    const buffers = new Map();
    let aggregateBytes = 0;

    function dropStream(streamId) {
        const entry = buffers.get(streamId);
        if (!entry) return;
        aggregateBytes = Math.max(0, aggregateBytes - entry.totalBytes);
        buffers.delete(streamId);
    }

    function push({ streamId, payload, fin = false, isBinary = true }) {
        const chunk = asUint8Array(payload, 'reassemblerPayload');
        const binaryFlag = Boolean(isBinary);
        let entry = buffers.get(streamId);
        if (!entry) {
            if (buffers.size >= maxStreams) {
                throw protocolError(
                    E2EE_ERROR_CODES.FLOW_CONTROL_VIOLATION,
                    `Too many concurrent reassembly streams (limit ${maxStreams})`,
                );
            }
            entry = { chunks: [], totalBytes: 0, isBinary: binaryFlag };
            buffers.set(streamId, entry);
        } else if (entry.isBinary !== binaryFlag) {
            dropStream(streamId);
            throw protocolError(
                E2EE_ERROR_CODES.PROTOCOL_VIOLATION,
                `Mismatched binary/text flag across chunks on stream ${streamId}`,
            );
        }
        if (entry.totalBytes + chunk.byteLength > maxMessageBytes) {
            dropStream(streamId);
            throw protocolError(
                E2EE_ERROR_CODES.MESSAGE_TOO_LARGE,
                `Reassembled message on stream ${streamId} exceeded ${maxMessageBytes} bytes`,
            );
        }
        if (aggregateBytes + chunk.byteLength > maxTotalBytes) {
            dropStream(streamId);
            throw protocolError(
                E2EE_ERROR_CODES.MESSAGE_TOO_LARGE,
                `Aggregate reassembly buffer exceeded ${maxTotalBytes} bytes`,
            );
        }
        entry.totalBytes += chunk.byteLength;
        aggregateBytes += chunk.byteLength;
        if (chunk.byteLength > 0) entry.chunks.push(chunk);
        if (!fin) return null;
        dropStream(streamId);
        const bytes = concatByteArray(entry.chunks);
        return entry.isBinary
            ? { binary: true, data: bytes }
            : { binary: false, data: textDecoder.decode(bytes) };
    }

    function clear(streamId) {
        if (streamId === undefined) {
            buffers.clear();
            aggregateBytes = 0;
        } else {
            dropStream(streamId);
        }
    }

    return { push, clear, activeStreams: () => buffers.size, bufferedBytes: () => aggregateBytes };
}

/**
 * Priority-aware, credit-based flow controller preventing bulk transfers
 * (e.g. 20 MiB artifact uploads) from starving control or interactive chat frames.
 */
export function createMuxFlowController({
    initialConnWindow = DEFAULT_CONN_WINDOW_BYTES,
    initialStreamWindow = DEFAULT_STREAM_WINDOW_BYTES,
    maxWindowSize = MAX_WINDOW_SIZE,
} = {}) {
    let connWindow = initialConnWindow;
    const streamWindows = new Map();
    const queues = new Map([
        [STREAM_PRIORITY.CONTROL, { items: [], head: 0 }],
        [STREAM_PRIORITY.INTERACTIVE, { items: [], head: 0 }],
        [STREAM_PRIORITY.BULK, { items: [], head: 0 }],
    ]);

    const compactQueue = q => {
        if (q.head > 0 && (q.head >= q.items.length || (q.head >= 256 && q.head * 2 >= q.items.length))) {
            q.items = q.items.slice(q.head);
            q.head = 0;
        }
    };

    const isFlowControlled = frame => frame.type === FRAME_TYPES.WS_DATA
        || frame.type === FRAME_TYPES.HTTP_REQ_BODY
        || frame.type === FRAME_TYPES.HTTP_RES_BODY;

    function getStreamWindow(streamId) {
        if (!streamWindows.has(streamId)) streamWindows.set(streamId, initialStreamWindow);
        return streamWindows.get(streamId);
    }

    function enqueue(frame) {
        const prio = queues.has(frame.priority) ? frame.priority : STREAM_PRIORITY.INTERACTIVE;
        queues.get(prio).items.push(frame);
    }

    /**
     * Re-inserts previously drained (but unsent) frames back to the front of their
     * priority queues in original order and restores their deducted flow-control credits.
     */
    function requeueFront(frames) {
        if (!Array.isArray(frames) || frames.length === 0) return;
        for (let i = frames.length - 1; i >= 0; i--) {
            const frame = frames[i];
            if (!frame) continue;
            if (isFlowControlled(frame)) {
                const cost = frame.payload?.byteLength || 0;
                connWindow = Math.min(maxWindowSize, connWindow + cost);
                if (streamWindows.has(frame.streamId)) {
                    streamWindows.set(frame.streamId, Math.min(maxWindowSize, streamWindows.get(frame.streamId) + cost));
                }
            }
            const prio = queues.has(frame.priority) ? frame.priority : STREAM_PRIORITY.INTERACTIVE;
            const q = queues.get(prio);
            if (q.head > 0) {
                q.head -= 1;
                q.items[q.head] = frame;
            } else {
                q.items.unshift(frame);
            }
        }
    }

    function applyWindowUpdate(streamId, incrementBytes, { requireExistingStream = false } = {}) {
        if (!Number.isInteger(incrementBytes) || incrementBytes < 1 || incrementBytes > maxWindowSize) {
            throw protocolError(E2EE_ERROR_CODES.FLOW_CONTROL_VIOLATION, 'Invalid window update');
        }
        if (streamId === 0) {
            connWindow = Math.min(maxWindowSize, connWindow + incrementBytes);
        } else {
            if (requireExistingStream && !streamWindows.has(streamId)) return;
            streamWindows.set(streamId, Math.min(maxWindowSize, getStreamWindow(streamId) + incrementBytes));
        }
    }

    function closeStream(streamId) {
        streamWindows.delete(streamId);
        for (const q of queues.values()) {
            let writeIdx = q.head;
            for (let i = q.head; i < q.items.length; i++) {
                if (q.items[i].streamId !== streamId) {
                    q.items[writeIdx++] = q.items[i];
                }
            }
            q.items.length = writeIdx;
            compactQueue(q);
        }
    }

    const isTerminalStreamFrame = frame => frame.streamId !== 0 && (
        frame.type === FRAME_TYPES.WS_CLOSE
        || frame.type === FRAME_TYPES.STREAM_RESET
        || (
            Boolean(frame.flags & FRAME_FLAGS.FIN)
            && (
                frame.type === FRAME_TYPES.HTTP_REQ_HEAD
                || frame.type === FRAME_TYPES.HTTP_REQ_BODY
                || frame.type === FRAME_TYPES.HTTP_RES_HEAD
                || frame.type === FRAME_TYPES.HTTP_RES_BODY
            )
        )
    );

    function drain(maxFrames = 64) {
        const ready = [];
        while (ready.length < maxFrames) {
            let picked = null;
            for (const prio of [STREAM_PRIORITY.CONTROL, STREAM_PRIORITY.INTERACTIVE, STREAM_PRIORITY.BULK]) {
                const q = queues.get(prio);
                const len = q.items.length;
                for (let i = q.head; i < len; i++) {
                    const candidate = q.items[i];
                    if (!isFlowControlled(candidate)) {
                        if (i === q.head) {
                            picked = candidate;
                            q.items[q.head++] = undefined;
                            compactQueue(q);
                        } else {
                            picked = q.items.splice(i, 1)[0];
                        }
                        break;
                    }
                    const cost = candidate.payload.byteLength;
                    const sWin = getStreamWindow(candidate.streamId);
                    if (cost <= connWindow && cost <= sWin) {
                        connWindow -= cost;
                        streamWindows.set(candidate.streamId, sWin - cost);
                        if (i === q.head) {
                            picked = candidate;
                            q.items[q.head++] = undefined;
                            compactQueue(q);
                        } else {
                            picked = q.items.splice(i, 1)[0];
                        }
                        break;
                    }
                }
                if (picked) break;
            }
            if (!picked) break;
            if (isTerminalStreamFrame(picked)) {
                streamWindows.delete(picked.streamId);
            }
            ready.push(picked);
        }
        return ready;
    }

    function pendingCount() {
        let total = 0;
        for (const q of queues.values()) total += q.items.length - q.head;
        return total;
    }

    return {
        enqueue,
        requeueFront,
        applyWindowUpdate,
        closeStream,
        drain,
        pendingCount,
        getWindows: streamId => ({
            connWindow,
            ...(streamId !== undefined ? { streamWindow: getStreamWindow(streamId) } : {}),
        }),
    };
}
