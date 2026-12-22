import AsyncStorage from "@react-native-async-storage/async-storage";
import { cbc, gcm } from "@noble/ciphers/aes.js";
import { concatBytes, equalBytes, randomBytes } from "@noble/ciphers/utils.js";
import { hmac } from "@noble/hashes/hmac.js";
import { md5 } from "@noble/hashes/legacy.js";
import { pbkdf2 } from "@noble/hashes/pbkdf2.js";
import { sha256 } from "@noble/hashes/sha2.js";

const VALID_TYPES = new Set(["text", "object"]);
const VALID_FORMATS = new Set(["legacy", "v2", "v3", "v4"]);

const V2_PREFIX = "ENC2$";
const V3_PREFIX = "ENC3$";
const V4_PREFIX = "ENC4$";

const DEFAULT_ITERATIONS = 100000;
const MIN_ITERATIONS = 10000;
const MAX_ITERATIONS = 1000000;

const SALT_BYTES = 16;
const CBC_IV_BYTES = 16;
const GCM_NONCE_BYTES = 12;
const GCM_TAG_BYTES = 16;
const MAC_BYTES = 32;
const AES_BLOCK_BYTES = 16;

// OpenSSL "Salted__" ASCII header used by CryptoJS legacy format.
const OPENSSL_SALTED = new Uint8Array([
  0x53, 0x61, 0x6c, 0x74, 0x65, 0x64, 0x5f, 0x5f,
]);
const OPENSSL_SALT_BYTES = 8;

const BASE64_CHARS =
  "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const BASE64_LOOKUP = new Int8Array(128).fill(-1);
for (let i = 0; i < BASE64_CHARS.length; i++) {
  BASE64_LOOKUP[BASE64_CHARS.charCodeAt(i)] = i;
}
const BASE64_RE =
  /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;

const HAS_TEXT_ENCODER = typeof TextEncoder === "function";
const HAS_TEXT_DECODER = typeof TextDecoder === "function";
const textEncoder = HAS_TEXT_ENCODER ? new TextEncoder() : null;
const textDecoder = HAS_TEXT_DECODER
  ? new TextDecoder("utf-8", { fatal: true })
  : null;

/**
 * @typedef {"text" | "object"} EncryptedStorageType
 * @typedef {"legacy" | "v2" | "v3" | "v4"} EncryptedStorageFormat
 * @typedef {{
 *   storageFormat?: EncryptedStorageFormat;
 *   iterations?: number;
 *   ttlMs?: number;
 * }} EncryptedStorageSetOptions
 * @typedef {{
 *   type: EncryptedStorageType;
 *   key: string;
 *   data: unknown;
 *   options?: EncryptedStorageSetOptions;
 * }} EncryptedStorageSetEntry
 * @typedef {{
 *   type: EncryptedStorageType;
 *   key: string;
 * }} EncryptedStorageGetEntry
 */

function isValidType(type) {
  return VALID_TYPES.has(type);
}

function normalizeKey(key) {
  if (key === null || key === undefined) {
    throw new TypeError("Storage key must not be null or undefined.");
  }
  return key.toString();
}

function normalizeEncryptionKey(encryptionKey) {
  if (encryptionKey === null || encryptionKey === undefined) {
    throw new TypeError("Encryption key must not be null or undefined.");
  }
  return String(encryptionKey);
}

function serializeValue(type, data) {
  if (type === "text") {
    if (data === null || data === undefined) {
      throw new TypeError(
        'Value for type "text" must not be null or undefined.'
      );
    }
    return data.toString();
  }
  const serialized = JSON.stringify(data);
  if (serialized === undefined) {
    throw new TypeError('Value for type "object" is not JSON-serializable.');
  }
  return serialized;
}

/**
 * Pure-JS fallback UTF-8 encoder for older React Native runtimes without TextEncoder.
 * @param {string} str
 * @returns {Uint8Array}
 */
function utf8ToBytes(str) {
  if (textEncoder) {
    return textEncoder.encode(str);
  }
  const out = [];
  for (let i = 0; i < str.length; i++) {
    let cp = str.charCodeAt(i);
    if (cp >= 0xd800 && cp <= 0xdbff && i + 1 < str.length) {
      const low = str.charCodeAt(i + 1);
      if (low >= 0xdc00 && low <= 0xdfff) {
        cp = 0x10000 + ((cp - 0xd800) << 10) + (low - 0xdc00);
        i++;
      }
    } else if (cp >= 0xd800 && cp <= 0xdfff) {
      cp = 0xfffd;
    }
    if (cp < 0x80) {
      out.push(cp);
    } else if (cp < 0x800) {
      out.push(0xc0 | (cp >> 6), 0x80 | (cp & 0x3f));
    } else if (cp < 0x10000) {
      out.push(
        0xe0 | (cp >> 12),
        0x80 | ((cp >> 6) & 0x3f),
        0x80 | (cp & 0x3f)
      );
    } else {
      out.push(
        0xf0 | (cp >> 18),
        0x80 | ((cp >> 12) & 0x3f),
        0x80 | ((cp >> 6) & 0x3f),
        0x80 | (cp & 0x3f)
      );
    }
  }
  return new Uint8Array(out);
}

/**
 * Strict UTF-8 decoder (throws on malformed sequences) with pure-JS fallback.
 * @param {Uint8Array} bytes
 * @returns {string}
 */
function bytesToUtf8Strict(bytes) {
  if (textDecoder) {
    return textDecoder.decode(bytes);
  }
  let result = "";
  let i = 0;
  while (i < bytes.length) {
    const b0 = bytes[i++];
    if (b0 < 0x80) {
      result += String.fromCharCode(b0);
    } else if ((b0 & 0xe0) === 0xc0) {
      if (i >= bytes.length) throw new Error("Malformed UTF-8");
      const b1 = bytes[i++];
      if ((b1 & 0xc0) !== 0x80) throw new Error("Malformed UTF-8");
      const cp = ((b0 & 0x1f) << 6) | (b1 & 0x3f);
      if (cp < 0x80) throw new Error("Malformed UTF-8");
      result += String.fromCharCode(cp);
    } else if ((b0 & 0xf0) === 0xe0) {
      if (i + 1 >= bytes.length) throw new Error("Malformed UTF-8");
      const b1 = bytes[i++];
      const b2 = bytes[i++];
      if ((b1 & 0xc0) !== 0x80 || (b2 & 0xc0) !== 0x80) {
        throw new Error("Malformed UTF-8");
      }
      const cp = ((b0 & 0x0f) << 12) | ((b1 & 0x3f) << 6) | (b2 & 0x3f);
      if (cp < 0x800 || (cp >= 0xd800 && cp <= 0xdfff)) {
        throw new Error("Malformed UTF-8");
      }
      result += String.fromCharCode(cp);
    } else if ((b0 & 0xf8) === 0xf0) {
      if (i + 2 >= bytes.length) throw new Error("Malformed UTF-8");
      const b1 = bytes[i++];
      const b2 = bytes[i++];
      const b3 = bytes[i++];
      if (
        (b1 & 0xc0) !== 0x80 ||
        (b2 & 0xc0) !== 0x80 ||
        (b3 & 0xc0) !== 0x80
      ) {
        throw new Error("Malformed UTF-8");
      }
      const cp =
        ((b0 & 0x07) << 18) |
        ((b1 & 0x3f) << 12) |
        ((b2 & 0x3f) << 6) |
        (b3 & 0x3f);
      if (cp < 0x10000 || cp > 0x10ffff) throw new Error("Malformed UTF-8");
      const shifted = cp - 0x10000;
      result += String.fromCharCode(
        0xd800 + (shifted >> 10),
        0xdc00 + (shifted & 0x3ff)
      );
    } else {
      throw new Error("Malformed UTF-8");
    }
  }
  return result;
}

/**
 * Pure-JS Base64 encoder (independent of global btoa/Buffer for Hermes/JSC).
 * @param {Uint8Array} bytes
 * @returns {string}
 */
function bytesToBase64(bytes) {
  let out = "";
  const len = bytes.length;
  for (let i = 0; i < len; i += 3) {
    const b0 = bytes[i];
    const has1 = i + 1 < len;
    const has2 = i + 2 < len;
    const b1 = has1 ? bytes[i + 1] : 0;
    const b2 = has2 ? bytes[i + 2] : 0;
    out += BASE64_CHARS[b0 >> 2];
    out += BASE64_CHARS[((b0 & 0x03) << 4) | (b1 >> 4)];
    out += has1 ? BASE64_CHARS[((b1 & 0x0f) << 2) | (b2 >> 6)] : "=";
    out += has2 ? BASE64_CHARS[b2 & 0x3f] : "=";
  }
  return out;
}

/**
 * Strict pure-JS Base64 decoder returning null on invalid input.
 * @param {unknown} value
 * @returns {Uint8Array | null}
 */
function parseBase64Strict(value) {
  if (typeof value !== "string" || value.length === 0 || !BASE64_RE.test(value)) {
    return null;
  }
  const len = value.length;
  const pad = value[len - 1] === "=" ? (value[len - 2] === "=" ? 2 : 1) : 0;
  const out = new Uint8Array((len * 3) / 4 - pad);
  let outIdx = 0;
  for (let i = 0; i < len; i += 4) {
    const c0 = value.charCodeAt(i);
    const c1 = value.charCodeAt(i + 1);
    const c2 = value.charCodeAt(i + 2);
    const c3 = value.charCodeAt(i + 3);
    const v0 = c0 < 128 ? BASE64_LOOKUP[c0] : -1;
    const v1 = c1 < 128 ? BASE64_LOOKUP[c1] : -1;
    const v2 = c2 === 61 ? 0 : c2 < 128 ? BASE64_LOOKUP[c2] : -1;
    const v3 = c3 === 61 ? 0 : c3 < 128 ? BASE64_LOOKUP[c3] : -1;
    if (v0 < 0 || v1 < 0 || v2 < 0 || v3 < 0) {
      return null;
    }
    const triple = (v0 << 18) | (v1 << 12) | (v2 << 6) | v3;
    out[outIdx++] = (triple >> 16) & 0xff;
    if (c2 !== 61) out[outIdx++] = (triple >> 8) & 0xff;
    if (c3 !== 61) out[outIdx++] = triple & 0xff;
  }
  return out;
}

/**
 * OpenSSL EVP_BytesToKey (MD5) matching CryptoJS legacy password-based AES-256-CBC.
 * @param {Uint8Array} passwordBytes
 * @param {Uint8Array} salt
 * @returns {{ key: Uint8Array; iv: Uint8Array }}
 */
function evpBytesToKey(passwordBytes, salt) {
  const keyLen = 32;
  const ivLen = CBC_IV_BYTES;
  const totalLen = keyLen + ivLen;
  const derived = new Uint8Array(totalLen);
  let offset = 0;
  let prev = new Uint8Array(0);
  while (offset < totalLen) {
    prev = md5(concatBytes(prev, passwordBytes, salt));
    const take = Math.min(prev.length, totalLen - offset);
    derived.set(prev.subarray(0, take), offset);
    offset += take;
  }
  return {
    key: derived.subarray(0, keyLen),
    iv: derived.subarray(keyLen, totalLen),
  };
}

/**
 * @param {unknown} value
 * @param {boolean} allowUndefined
 * @returns {number | null}
 */
function validateIterations(value, allowUndefined) {
  if (value === undefined) {
    return allowUndefined ? DEFAULT_ITERATIONS : null;
  }
  if (
    typeof value !== "number" ||
    !Number.isInteger(value) ||
    value < MIN_ITERATIONS ||
    value > MAX_ITERATIONS
  ) {
    return null;
  }
  return value;
}

/**
 * @param {string} stored
 * @param {string} prefix
 * @returns {Record<string, unknown> | null}
 */
function parseEnvelope(stored, prefix) {
  if (typeof stored !== "string" || !stored.startsWith(prefix)) {
    return null;
  }
  const bytes = parseBase64Strict(stored.slice(prefix.length));
  if (!bytes) {
    return null;
  }
  let payload;
  try {
    payload = JSON.parse(bytesToUtf8Strict(bytes));
  } catch {
    return null;
  }
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
    return null;
  }
  return payload;
}

/**
 * @param {EncryptedStorageSetOptions | undefined} options
 * @param {EncryptedStorageFormat} [fallbackFormat]
 * @returns {{ format: EncryptedStorageFormat; iterations: number; ttlMs?: number }}
 */
function resolveWriteOptions(options, fallbackFormat = "legacy") {
  if (options !== undefined && (options === null || typeof options !== "object")) {
    throw new TypeError("options must be an object when provided.");
  }
  const hasKdfOrTtlOption =
    options?.ttlMs !== undefined || options?.iterations !== undefined;
  const format =
    options?.storageFormat !== undefined
      ? options.storageFormat
      : hasKdfOrTtlOption
        ? "v4"
        : fallbackFormat;

  if (!VALID_FORMATS.has(format)) {
    throw new TypeError(
      `Invalid storageFormat "${String(format)}". Expected "legacy", "v2", "v3", or "v4".`
    );
  }

  const supportsKdfAndTtl = format === "v3" || format === "v4";
  let iterations = DEFAULT_ITERATIONS;
  if (options?.iterations !== undefined) {
    if (!supportsKdfAndTtl) {
      throw new TypeError(
        'options.iterations is only supported with storageFormat: "v3" or "v4".'
      );
    }
    const valid = validateIterations(options.iterations, false);
    if (valid === null) {
      throw new RangeError(
        `options.iterations must be an integer between ${MIN_ITERATIONS} and ${MAX_ITERATIONS}.`
      );
    }
    iterations = valid;
  }

  let ttlMs;
  if (options?.ttlMs !== undefined) {
    if (!supportsKdfAndTtl) {
      throw new TypeError(
        'options.ttlMs is only supported with storageFormat: "v3" or "v4".'
      );
    }
    if (
      typeof options.ttlMs !== "number" ||
      !Number.isFinite(options.ttlMs) ||
      options.ttlMs <= 0
    ) {
      throw new RangeError("options.ttlMs must be a positive finite number.");
    }
    ttlMs = options.ttlMs;
  }

  return { format, iterations, ttlMs };
}

function buildV3MacInput(iterations, salt, iv, ct) {
  const header = utf8ToBytes(`${V3_PREFIX}${iterations}$`);
  return concatBytes(header, salt, iv, ct);
}

function buildV4Aad(iterations, salt, nonce) {
  const header = utf8ToBytes(`${V4_PREFIX}${iterations}$`);
  return concatBytes(header, salt, nonce);
}

function encodeInnerPayload(plaintext, ttlMs) {
  const inner =
    ttlMs !== undefined
      ? { p: plaintext, e: Date.now() + ttlMs }
      : { p: plaintext };
  return utf8ToBytes(JSON.stringify(inner));
}

function parseInnerPayload(plainBytes) {
  let inner;
  try {
    inner = JSON.parse(bytesToUtf8Strict(plainBytes));
  } catch {
    return { ok: false, value: null, expired: false };
  }
  if (!inner || typeof inner !== "object" || typeof inner.p !== "string") {
    return { ok: false, value: null, expired: false };
  }
  if (inner.e !== undefined) {
    if (typeof inner.e !== "number" || !Number.isFinite(inner.e)) {
      return { ok: false, value: null, expired: false };
    }
    if (Date.now() > inner.e) {
      return { ok: false, value: null, expired: true };
    }
  }
  return { ok: true, value: inner.p, expired: false };
}

function encryptLegacyPlaintext(plaintext, password) {
  const salt = randomBytes(OPENSSL_SALT_BYTES);
  const { key, iv } = evpBytesToKey(utf8ToBytes(password), salt);
  const ct = cbc(key, iv).encrypt(utf8ToBytes(plaintext));
  return bytesToBase64(concatBytes(OPENSSL_SALTED, salt, ct));
}

function decryptLegacyToResult(data, password) {
  const raw = parseBase64Strict(data);
  if (
    !raw ||
    raw.length <= OPENSSL_SALTED.length + OPENSSL_SALT_BYTES ||
    !equalBytes(raw.subarray(0, OPENSSL_SALTED.length), OPENSSL_SALTED)
  ) {
    return { ok: false, value: null, expired: false };
  }
  const salt = raw.subarray(
    OPENSSL_SALTED.length,
    OPENSSL_SALTED.length + OPENSSL_SALT_BYTES
  );
  const ct = raw.subarray(OPENSSL_SALTED.length + OPENSSL_SALT_BYTES);
  if (ct.length === 0 || ct.length % AES_BLOCK_BYTES !== 0) {
    return { ok: false, value: null, expired: false };
  }
  try {
    const { key, iv } = evpBytesToKey(utf8ToBytes(password), salt);
    const plainBytes = cbc(key, iv).decrypt(ct);
    return { ok: true, value: bytesToUtf8Strict(plainBytes), expired: false };
  } catch {
    return { ok: false, value: null, expired: false };
  }
}

function encryptV2Plaintext(plaintext, password) {
  const salt = randomBytes(SALT_BYTES);
  const iv = randomBytes(CBC_IV_BYTES);
  const key = pbkdf2(sha256, utf8ToBytes(password), salt, {
    c: DEFAULT_ITERATIONS,
    dkLen: 32,
  });
  const ct = cbc(key, iv).encrypt(utf8ToBytes(plaintext));
  const mac = hmac(sha256, key, concatBytes(iv, ct));
  const payload = {
    salt: bytesToBase64(salt),
    iv: bytesToBase64(iv),
    ct: bytesToBase64(ct),
    mac: bytesToBase64(mac),
    i: DEFAULT_ITERATIONS,
  };
  return V2_PREFIX + bytesToBase64(utf8ToBytes(JSON.stringify(payload)));
}

function decryptV2ToResult(stored, password) {
  const payload = parseEnvelope(stored, V2_PREFIX);
  if (!payload) {
    return { ok: false, value: null, expired: false };
  }
  const { salt, iv, ct, mac, i } = payload;
  const iterations = validateIterations(i, true);
  if (iterations === null) {
    return { ok: false, value: null, expired: false };
  }
  // Validate fields and byte lengths before running expensive PBKDF2.
  const saltBytes = parseBase64Strict(salt);
  const ivBytes = parseBase64Strict(iv);
  const ctBytes = parseBase64Strict(ct);
  const macExpected = parseBase64Strict(mac);
  if (
    !saltBytes ||
    saltBytes.length !== SALT_BYTES ||
    !ivBytes ||
    ivBytes.length !== CBC_IV_BYTES ||
    !macExpected ||
    macExpected.length !== MAC_BYTES ||
    !ctBytes ||
    ctBytes.length === 0 ||
    ctBytes.length % AES_BLOCK_BYTES !== 0
  ) {
    return { ok: false, value: null, expired: false };
  }
  const key = pbkdf2(sha256, utf8ToBytes(password), saltBytes, {
    c: iterations,
    dkLen: 32,
  });
  const macComputed = hmac(sha256, key, concatBytes(ivBytes, ctBytes));
  if (!equalBytes(macComputed, macExpected)) {
    return { ok: false, value: null, expired: false };
  }
  try {
    const plainBytes = cbc(key, ivBytes).decrypt(ctBytes);
    return { ok: true, value: bytesToUtf8Strict(plainBytes), expired: false };
  } catch {
    return { ok: false, value: null, expired: false };
  }
}

function encryptV3Plaintext(plaintext, password, iterations, ttlMs) {
  const salt = randomBytes(SALT_BYTES);
  const iv = randomBytes(CBC_IV_BYTES);
  const derived = pbkdf2(sha256, utf8ToBytes(password), salt, {
    c: iterations,
    dkLen: 64,
  });
  const encKey = derived.subarray(0, 32);
  const macKey = derived.subarray(32, 64);
  const ct = cbc(encKey, iv).encrypt(encodeInnerPayload(plaintext, ttlMs));
  const mac = hmac(sha256, macKey, buildV3MacInput(iterations, salt, iv, ct));
  const envelope = {
    v: 3,
    s: bytesToBase64(salt),
    iv: bytesToBase64(iv),
    ct: bytesToBase64(ct),
    m: bytesToBase64(mac),
    i: iterations,
  };
  return V3_PREFIX + bytesToBase64(utf8ToBytes(JSON.stringify(envelope)));
}

function decryptV3ToResult(stored, password) {
  const envelope = parseEnvelope(stored, V3_PREFIX);
  if (!envelope || envelope.v !== 3) {
    return { ok: false, value: null, expired: false };
  }
  const { s, iv, ct, m, i } = envelope;
  const iterations = validateIterations(i, false);
  if (iterations === null) {
    return { ok: false, value: null, expired: false };
  }
  // Validate fields and byte lengths before running expensive PBKDF2.
  const saltBytes = parseBase64Strict(s);
  const ivBytes = parseBase64Strict(iv);
  const ctBytes = parseBase64Strict(ct);
  const macExpected = parseBase64Strict(m);
  if (
    !saltBytes ||
    saltBytes.length !== SALT_BYTES ||
    !ivBytes ||
    ivBytes.length !== CBC_IV_BYTES ||
    !macExpected ||
    macExpected.length !== MAC_BYTES ||
    !ctBytes ||
    ctBytes.length === 0 ||
    ctBytes.length % AES_BLOCK_BYTES !== 0
  ) {
    return { ok: false, value: null, expired: false };
  }
  const derived = pbkdf2(sha256, utf8ToBytes(password), saltBytes, {
    c: iterations,
    dkLen: 64,
  });
  const encKey = derived.subarray(0, 32);
  const macKey = derived.subarray(32, 64);
  const macComputed = hmac(
    sha256,
    macKey,
    buildV3MacInput(iterations, saltBytes, ivBytes, ctBytes)
  );
  if (!equalBytes(macComputed, macExpected)) {
    return { ok: false, value: null, expired: false };
  }
  try {
    const plainBytes = cbc(encKey, ivBytes).decrypt(ctBytes);
    return parseInnerPayload(plainBytes);
  } catch {
    return { ok: false, value: null, expired: false };
  }
}

/**
 * Encrypt using v4 format: PBKDF2-SHA256 + AES-256-GCM AEAD with
 * authenticated header (version, iterations, salt, nonce) and optional TTL.
 */
function encryptV4Plaintext(plaintext, password, iterations, ttlMs) {
  const salt = randomBytes(SALT_BYTES);
  const nonce = randomBytes(GCM_NONCE_BYTES);
  const key = pbkdf2(sha256, utf8ToBytes(password), salt, {
    c: iterations,
    dkLen: 32,
  });
  const aad = buildV4Aad(iterations, salt, nonce);
  const ct = gcm(key, nonce, aad).encrypt(encodeInnerPayload(plaintext, ttlMs));
  const envelope = {
    v: 4,
    s: bytesToBase64(salt),
    n: bytesToBase64(nonce),
    ct: bytesToBase64(ct),
    i: iterations,
  };
  return V4_PREFIX + bytesToBase64(utf8ToBytes(JSON.stringify(envelope)));
}

function decryptV4ToResult(stored, password) {
  const envelope = parseEnvelope(stored, V4_PREFIX);
  if (!envelope || envelope.v !== 4) {
    return { ok: false, value: null, expired: false };
  }
  const { s, n, ct, i } = envelope;
  const iterations = validateIterations(i, false);
  if (iterations === null) {
    return { ok: false, value: null, expired: false };
  }
  // Validate fields and byte lengths before running expensive PBKDF2.
  const saltBytes = parseBase64Strict(s);
  const nonceBytes = parseBase64Strict(n);
  const ctBytes = parseBase64Strict(ct);
  if (
    !saltBytes ||
    saltBytes.length !== SALT_BYTES ||
    !nonceBytes ||
    nonceBytes.length !== GCM_NONCE_BYTES ||
    !ctBytes ||
    ctBytes.length < GCM_TAG_BYTES
  ) {
    return { ok: false, value: null, expired: false };
  }
  const key = pbkdf2(sha256, utf8ToBytes(password), saltBytes, {
    c: iterations,
    dkLen: 32,
  });
  try {
    const aad = buildV4Aad(iterations, saltBytes, nonceBytes);
    const plainBytes = gcm(key, nonceBytes, aad).decrypt(ctBytes);
    return parseInnerPayload(plainBytes);
  } catch {
    return { ok: false, value: null, expired: false };
  }
}

/**
 * @param {unknown} data
 * @returns {EncryptedStorageFormat | null}
 */
function detectFormat(data) {
  if (typeof data !== "string") {
    return null;
  }
  if (data.startsWith(V4_PREFIX)) {
    return "v4";
  }
  if (data.startsWith(V3_PREFIX)) {
    return "v3";
  }
  if (data.startsWith(V2_PREFIX)) {
    return "v2";
  }
  return "legacy";
}

function decryptStoredToResult(data, encKey) {
  if (data.startsWith(V4_PREFIX)) {
    return decryptV4ToResult(data, encKey);
  }
  if (data.startsWith(V3_PREFIX)) {
    return decryptV3ToResult(data, encKey);
  }
  if (data.startsWith(V2_PREFIX)) {
    return decryptV2ToResult(data, encKey);
  }
  return decryptLegacyToResult(data, encKey);
}

function encryptValue(type, data, encKey, options, fallbackFormat = "legacy") {
  const { format, iterations, ttlMs } = resolveWriteOptions(
    options,
    fallbackFormat
  );
  const plaintext = serializeValue(type, data);
  if (format === "v4") {
    return encryptV4Plaintext(plaintext, encKey, iterations, ttlMs);
  }
  if (format === "v3") {
    return encryptV3Plaintext(plaintext, encKey, iterations, ttlMs);
  }
  if (format === "v2") {
    return encryptV2Plaintext(plaintext, encKey);
  }
  return encryptLegacyPlaintext(plaintext, encKey);
}

function decodeTypedResult(type, result) {
  if (!result.ok) {
    return null;
  }
  if (type === "text") {
    return result.value;
  }
  try {
    return JSON.parse(result.value);
  } catch {
    return null;
  }
}

/**
 * AsyncStorage v3 (`getMany`) / v1-v2 (`multiGet`) / fallback adapter.
 * @param {string[]} keys
 * @returns {Promise<Record<string, string | null>>}
 */
async function storageGetMany(keys) {
  if (typeof AsyncStorage.getMany === "function") {
    return await AsyncStorage.getMany(keys);
  }
  if (typeof AsyncStorage.multiGet === "function") {
    const pairs = await AsyncStorage.multiGet(keys);
    const out = Object.create(null);
    for (let i = 0; i < pairs.length; i++) {
      const [k, v] = pairs[i];
      out[k] = v;
    }
    return out;
  }
  const values = await Promise.all(keys.map((k) => AsyncStorage.getItem(k)));
  const out = Object.create(null);
  for (let i = 0; i < keys.length; i++) {
    out[keys[i]] = values[i];
  }
  return out;
}

/**
 * AsyncStorage v3 (`setMany`) / v1-v2 (`multiSet`) / fallback adapter.
 * @param {Record<string, string>} entries
 * @returns {Promise<void>}
 */
async function storageSetMany(entries) {
  if (typeof AsyncStorage.setMany === "function") {
    await AsyncStorage.setMany(entries);
    return;
  }
  const pairs = Object.entries(entries);
  if (typeof AsyncStorage.multiSet === "function") {
    await AsyncStorage.multiSet(pairs);
    return;
  }
  await Promise.all(pairs.map(([k, v]) => AsyncStorage.setItem(k, v)));
}

/**
 * AsyncStorage v3 (`removeMany`) / v1-v2 (`multiRemove`) / fallback adapter.
 * @param {string[]} keys
 * @returns {Promise<void>}
 */
async function storageRemoveMany(keys) {
  if (keys.length === 0) {
    return;
  }
  if (typeof AsyncStorage.removeMany === "function") {
    await AsyncStorage.removeMany(keys);
    return;
  }
  if (typeof AsyncStorage.multiRemove === "function") {
    await AsyncStorage.multiRemove(keys);
    return;
  }
  await Promise.all(keys.map((k) => AsyncStorage.removeItem(k)));
}

/**
 * Encrypts and stores a value in AsyncStorage.
 * @param {EncryptedStorageType} type
 * @param {string} key
 * @param {unknown} data
 * @param {string} encryptionKey
 * @param {EncryptedStorageSetOptions} [options]
 * @returns {Promise<boolean | undefined>}
 */
export const Set_Encrypted_AsyncStorage = async (
  type,
  key,
  data,
  encryptionKey,
  options
) => {
  if (!isValidType(type)) {
    return undefined;
  }
  const keyStr = normalizeKey(key);
  const encKey = normalizeEncryptionKey(encryptionKey);
  const encryptedData = encryptValue(type, data, encKey, options, "legacy");
  await AsyncStorage.setItem(keyStr, encryptedData);
  return true;
};

/**
 * Reads and decrypts a value from AsyncStorage (auto-detects legacy, v2, v3, and v4).
 * Automatically removes expired v3/v4 entries and returns null.
 * @param {EncryptedStorageType} type
 * @param {string} key
 * @param {string} encryptionKey
 * @returns {Promise<string | unknown | null | undefined>}
 */
export const Get_Encrypted_AsyncStorage = async (type, key, encryptionKey) => {
  if (!isValidType(type)) {
    return undefined;
  }
  const keyStr = normalizeKey(key);
  const encKey = normalizeEncryptionKey(encryptionKey);
  const data = await AsyncStorage.getItem(keyStr);

  if (data === null || typeof data !== "string") {
    return null;
  }

  const result = decryptStoredToResult(data, encKey);
  if (result.expired) {
    await AsyncStorage.removeItem(keyStr);
    return null;
  }

  return decodeTypedResult(type, result);
};

/**
 * Removes the encrypted value for `key` (same as AsyncStorage.removeItem).
 * @param {string} key
 * @returns {Promise<void>}
 */
export const Remove_Encrypted_AsyncStorage = async (key) => {
  await AsyncStorage.removeItem(normalizeKey(key));
};

/**
 * Returns true if a value is currently stored under `key` without decrypting it.
 * @param {string} key
 * @returns {Promise<boolean>}
 */
export const Has_Encrypted_AsyncStorage = async (key) => {
  const data = await AsyncStorage.getItem(normalizeKey(key));
  return data !== null;
};

/**
 * Detects the stored envelope format for `key` without decrypting it.
 * @param {string} key
 * @returns {Promise<EncryptedStorageFormat | null>}
 */
export const Get_Encrypted_Storage_Format = async (key) => {
  const data = await AsyncStorage.getItem(normalizeKey(key));
  return detectFormat(data);
};

/**
 * Returns all keys currently stored in AsyncStorage.
 * @returns {Promise<string[]>}
 */
export const Get_All_Encrypted_Keys = async () => {
  const keys = await AsyncStorage.getAllKeys();
  return Array.from(keys);
};

/**
 * Encrypts and stores multiple entries in a single batched AsyncStorage write.
 * @param {EncryptedStorageSetEntry[]} entries
 * @param {string} encryptionKey
 * @param {EncryptedStorageSetOptions} [options]
 * @returns {Promise<boolean>}
 */
export const Set_Multiple_Encrypted_AsyncStorage = async (
  entries,
  encryptionKey,
  options
) => {
  if (!Array.isArray(entries)) {
    throw new TypeError("entries must be an array.");
  }
  if (entries.length === 0) {
    return true;
  }
  const encKey = normalizeEncryptionKey(encryptionKey);
  const batch = {};
  for (let i = 0; i < entries.length; i++) {
    const entry = entries[i];
    if (!entry || typeof entry !== "object" || !isValidType(entry.type)) {
      throw new TypeError(
        `Invalid entry at index ${i}: type must be "text" or "object".`
      );
    }
    const keyStr = normalizeKey(entry.key);
    const mergedOptions =
      entry.options !== undefined ? { ...options, ...entry.options } : options;
    const encrypted = encryptValue(
      entry.type,
      entry.data,
      encKey,
      mergedOptions,
      "legacy"
    );
    Object.defineProperty(batch, keyStr, {
      value: encrypted,
      enumerable: true,
      writable: true,
      configurable: true,
    });
  }
  await storageSetMany(batch);
  return true;
};

/**
 * Reads and decrypts multiple entries in a single batched AsyncStorage read.
 * Expired v3/v4 entries are removed in one batched remove call and mapped to null.
 * @param {EncryptedStorageGetEntry[]} entries
 * @param {string} encryptionKey
 * @returns {Promise<Record<string, string | unknown | null | undefined>>}
 */
export const Get_Multiple_Encrypted_AsyncStorage = async (
  entries,
  encryptionKey
) => {
  if (!Array.isArray(entries)) {
    throw new TypeError("entries must be an array.");
  }
  const output = {};
  if (entries.length === 0) {
    return output;
  }
  const encKey = normalizeEncryptionKey(encryptionKey);
  const uniqueKeys = [];
  const seenKeys = new Set();
  const normalizedEntries = entries.map((entry) => {
    if (!entry || typeof entry !== "object") {
      throw new TypeError("Each entry must be an object with type and key.");
    }
    const keyStr = normalizeKey(entry.key);
    if (isValidType(entry.type) && !seenKeys.has(keyStr)) {
      seenKeys.add(keyStr);
      uniqueKeys.push(keyStr);
    }
    return { type: entry.type, keyStr };
  });

  const rawMap = uniqueKeys.length > 0 ? await storageGetMany(uniqueKeys) : {};
  const expiredKeys = new Set();

  for (let i = 0; i < normalizedEntries.length; i++) {
    const { type, keyStr } = normalizedEntries[i];
    let value;
    if (!isValidType(type)) {
      value = undefined;
    } else {
      const raw = Object.prototype.hasOwnProperty.call(rawMap, keyStr)
        ? rawMap[keyStr]
        : null;
      if (raw === null || typeof raw !== "string") {
        value = null;
      } else {
        const result = decryptStoredToResult(raw, encKey);
        if (result.expired) {
          expiredKeys.add(keyStr);
          value = null;
        } else {
          value = decodeTypedResult(type, result);
        }
      }
    }
    Object.defineProperty(output, keyStr, {
      value,
      enumerable: true,
      writable: true,
      configurable: true,
    });
  }

  if (expiredKeys.size > 0) {
    await storageRemoveMany(Array.from(expiredKeys));
  }
  return output;
};

/**
 * Removes multiple keys in a single batched AsyncStorage operation.
 * @param {string[]} keys
 * @returns {Promise<void>}
 */
export const Remove_Multiple_Encrypted_AsyncStorage = async (keys) => {
  if (!Array.isArray(keys)) {
    throw new TypeError("keys must be an array.");
  }
  if (keys.length === 0) {
    return;
  }
  const normalized = keys.map((k) => normalizeKey(k));
  await storageRemoveMany(normalized);
};

/**
 * Migrates an existing stored value to a newer format (defaults to "v4" AES-256-GCM).
 * Returns true if the key exists and is now stored in the target format,
 * or false if missing, expired, corrupt, or unreadable with the provided key.
 * @param {EncryptedStorageType} type
 * @param {string} key
 * @param {string} encryptionKey
 * @param {EncryptedStorageSetOptions} [options]
 * @returns {Promise<boolean>}
 */
export const Migrate_Encrypted_AsyncStorage = async (
  type,
  key,
  encryptionKey,
  options
) => {
  if (!isValidType(type)) {
    return false;
  }
  const keyStr = normalizeKey(key);
  const encKey = normalizeEncryptionKey(encryptionKey);
  const resolved = resolveWriteOptions(options, "v4");
  const raw = await AsyncStorage.getItem(keyStr);
  if (raw === null || typeof raw !== "string") {
    return false;
  }
  const currentFormat = detectFormat(raw);
  if (
    currentFormat === resolved.format &&
    options?.iterations === undefined &&
    options?.ttlMs === undefined
  ) {
    return true;
  }
  const result = decryptStoredToResult(raw, encKey);
  if (result.expired) {
    await AsyncStorage.removeItem(keyStr);
    return false;
  }
  if (!result.ok) {
    return false;
  }
  let parsedData = result.value;
  if (type === "object") {
    try {
      parsedData = JSON.parse(result.value);
    } catch {
      return false;
    }
  }
  const supportsKdfAndTtl = resolved.format === "v3" || resolved.format === "v4";
  const migrated = encryptValue(type, parsedData, encKey, {
    storageFormat: resolved.format,
    ...(supportsKdfAndTtl ? { iterations: resolved.iterations } : {}),
    ...(resolved.ttlMs !== undefined ? { ttlMs: resolved.ttlMs } : {}),
  });
  await AsyncStorage.setItem(keyStr, migrated);
  return true;
};

/**
 * Re-encrypts an existing value under a new encryption key.
 * Preserves the current storage format unless `options.storageFormat` is set
 * (or `options.ttlMs` / `options.iterations` triggers "v4").
 * Returns false without overwriting if the key is missing, expired, or fails decryption.
 * @param {EncryptedStorageType} type
 * @param {string} key
 * @param {string} oldEncryptionKey
 * @param {string} newEncryptionKey
 * @param {EncryptedStorageSetOptions} [options]
 * @returns {Promise<boolean>}
 */
export const Rotate_Encrypted_AsyncStorage_Key = async (
  type,
  key,
  oldEncryptionKey,
  newEncryptionKey,
  options
) => {
  if (!isValidType(type)) {
    return false;
  }
  const keyStr = normalizeKey(key);
  const oldKey = normalizeEncryptionKey(oldEncryptionKey);
  const newKey = normalizeEncryptionKey(newEncryptionKey);
  const raw = await AsyncStorage.getItem(keyStr);
  if (raw === null || typeof raw !== "string") {
    return false;
  }
  const currentFormat = detectFormat(raw) || "v4";
  const resolved = resolveWriteOptions(options, currentFormat);
  const result = decryptStoredToResult(raw, oldKey);
  if (result.expired) {
    await AsyncStorage.removeItem(keyStr);
    return false;
  }
  if (!result.ok) {
    return false;
  }
  let parsedData = result.value;
  if (type === "object") {
    try {
      parsedData = JSON.parse(result.value);
    } catch {
      return false;
    }
  }
  const supportsKdfAndTtl = resolved.format === "v3" || resolved.format === "v4";
  const reencrypted = encryptValue(type, parsedData, newKey, {
    storageFormat: resolved.format,
    ...(supportsKdfAndTtl ? { iterations: resolved.iterations } : {}),
    ...(resolved.ttlMs !== undefined ? { ttlMs: resolved.ttlMs } : {}),
  });
  await AsyncStorage.setItem(keyStr, reencrypted);
  return true;
};

/**
 * Clears all keys in AsyncStorage (including any unencrypted keys).
 * @returns {Promise<void>}
 */
export const Clear_Encrypted_AsyncStorage = async () => {
  await AsyncStorage.clear();
};
