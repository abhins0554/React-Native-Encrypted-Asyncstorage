import AsyncStorage from "@react-native-async-storage/async-storage";
import CryptoJS from "crypto-js";

const VALID_TYPES = new Set(["text", "object"]);
const VALID_FORMATS = new Set(["legacy", "v2", "v3"]);

const V2_PREFIX = "ENC2$";
const V3_PREFIX = "ENC3$";

const DEFAULT_ITERATIONS = 100000;
const MIN_ITERATIONS = 10000;
const MAX_ITERATIONS = 1000000;

const SALT_BYTES = 16;
const IV_BYTES = 16;
const MAC_BYTES = 32;
const AES_BLOCK_BYTES = 16;

const BASE64_RE =
  /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;

/**
 * @typedef {"text" | "object"} EncryptedStorageType
 * @typedef {"legacy" | "v2" | "v3"} EncryptedStorageFormat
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
 * Strict Base64 decoder returning null on invalid input.
 * @param {unknown} value
 * @returns {CryptoJS.lib.WordArray | null}
 */
function parseBase64Strict(value) {
  if (typeof value !== "string" || value.length === 0 || !BASE64_RE.test(value)) {
    return null;
  }
  try {
    return CryptoJS.enc.Base64.parse(value);
  } catch {
    return null;
  }
}

/**
 * Concatenate WordArrays at byte precision without mutating inputs or
 * round-tripping through hex strings.
 * @param {...CryptoJS.lib.WordArray} arrays
 * @returns {CryptoJS.lib.WordArray}
 */
function concatWordArrays(...arrays) {
  let totalBytes = 0;
  for (let idx = 0; idx < arrays.length; idx++) {
    totalBytes += arrays[idx].sigBytes;
  }
  const words = new Array(Math.ceil(totalBytes / 4)).fill(0);
  let offset = 0;
  for (let idx = 0; idx < arrays.length; idx++) {
    const wa = arrays[idx];
    const src = wa.words;
    const len = wa.sigBytes;
    for (let i = 0; i < len; i++) {
      const byte = (src[i >>> 2] >>> (24 - (i % 4) * 8)) & 0xff;
      words[offset >>> 2] |= byte << (24 - (offset % 4) * 8);
      offset++;
    }
  }
  return CryptoJS.lib.WordArray.create(words, totalBytes);
}

/**
 * Constant-time comparison for WordArray digests without string allocations.
 * @param {CryptoJS.lib.WordArray} a
 * @param {CryptoJS.lib.WordArray} b
 * @returns {boolean}
 */
function macTimingSafeEqual(a, b) {
  if (!a || !b || a.sigBytes !== b.sigBytes) {
    return false;
  }
  const len = a.sigBytes;
  let diff = 0;
  for (let i = 0; i < len; i++) {
    const ab = (a.words[i >>> 2] >>> (24 - (i % 4) * 8)) & 0xff;
    const bb = (b.words[i >>> 2] >>> (24 - (i % 4) * 8)) & 0xff;
    diff |= ab ^ bb;
  }
  return diff === 0;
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
  const decodedWA = parseBase64Strict(stored.slice(prefix.length));
  if (!decodedWA) {
    return null;
  }
  let payload;
  try {
    const json = decodedWA.toString(CryptoJS.enc.Utf8);
    payload = JSON.parse(json);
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
  const hasV3OnlyOption =
    options?.ttlMs !== undefined || options?.iterations !== undefined;
  const format =
    options?.storageFormat !== undefined
      ? options.storageFormat
      : hasV3OnlyOption
        ? "v3"
        : fallbackFormat;

  if (!VALID_FORMATS.has(format)) {
    throw new TypeError(
      `Invalid storageFormat "${String(format)}". Expected "legacy", "v2", or "v3".`
    );
  }

  let iterations = DEFAULT_ITERATIONS;
  if (options?.iterations !== undefined) {
    if (format !== "v3") {
      throw new TypeError(
        'options.iterations is only supported with storageFormat: "v3".'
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
    if (format !== "v3") {
      throw new TypeError(
        'options.ttlMs is only supported with storageFormat: "v3".'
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

/**
 * @param {number} iterations
 * @param {CryptoJS.lib.WordArray} salt
 * @param {CryptoJS.lib.WordArray} iv
 * @param {CryptoJS.lib.WordArray} ct
 * @returns {CryptoJS.lib.WordArray}
 */
function buildV3MacInput(iterations, salt, iv, ct) {
  const header = CryptoJS.enc.Utf8.parse(`${V3_PREFIX}${iterations}$`);
  return concatWordArrays(header, salt, iv, ct);
}

/**
 * @param {string} plaintext
 * @param {string} password
 * @returns {string}
 */
function encryptV2Plaintext(plaintext, password) {
  const salt = CryptoJS.lib.WordArray.random(SALT_BYTES);
  const iv = CryptoJS.lib.WordArray.random(IV_BYTES);
  const key = CryptoJS.PBKDF2(password, salt, {
    keySize: 256 / 32,
    iterations: DEFAULT_ITERATIONS,
    hasher: CryptoJS.algo.SHA256,
  });
  const encrypted = CryptoJS.AES.encrypt(plaintext, key, {
    iv,
    mode: CryptoJS.mode.CBC,
    padding: CryptoJS.pad.Pkcs7,
  });
  const ct = encrypted.ciphertext;
  const mac = CryptoJS.HmacSHA256(concatWordArrays(iv, ct), key);
  const payload = {
    salt: CryptoJS.enc.Base64.stringify(salt),
    iv: CryptoJS.enc.Base64.stringify(iv),
    ct: CryptoJS.enc.Base64.stringify(ct),
    mac: CryptoJS.enc.Base64.stringify(mac),
    i: DEFAULT_ITERATIONS,
  };
  return (
    V2_PREFIX +
    CryptoJS.enc.Base64.stringify(CryptoJS.enc.Utf8.parse(JSON.stringify(payload)))
  );
}

/**
 * @param {string} stored
 * @param {string} password
 * @returns {{ ok: boolean; value: string | null; expired: boolean }}
 */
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
  // Validate envelope fields and byte lengths before running expensive PBKDF2.
  const saltWA = parseBase64Strict(salt);
  const ivWA = parseBase64Strict(iv);
  const ctWA = parseBase64Strict(ct);
  const macExpected = parseBase64Strict(mac);
  if (
    !saltWA ||
    saltWA.sigBytes !== SALT_BYTES ||
    !ivWA ||
    ivWA.sigBytes !== IV_BYTES ||
    !macExpected ||
    macExpected.sigBytes !== MAC_BYTES ||
    !ctWA ||
    ctWA.sigBytes <= 0 ||
    ctWA.sigBytes % AES_BLOCK_BYTES !== 0
  ) {
    return { ok: false, value: null, expired: false };
  }
  const key = CryptoJS.PBKDF2(password, saltWA, {
    keySize: 256 / 32,
    iterations,
    hasher: CryptoJS.algo.SHA256,
  });
  const macComputed = CryptoJS.HmacSHA256(concatWordArrays(ivWA, ctWA), key);
  if (!macTimingSafeEqual(macComputed, macExpected)) {
    return { ok: false, value: null, expired: false };
  }
  try {
    const cipherParams = CryptoJS.lib.CipherParams.create({ ciphertext: ctWA });
    const decrypted = CryptoJS.AES.decrypt(cipherParams, key, {
      iv: ivWA,
      mode: CryptoJS.mode.CBC,
      padding: CryptoJS.pad.Pkcs7,
    });
    return { ok: true, value: decrypted.toString(CryptoJS.enc.Utf8), expired: false };
  } catch {
    return { ok: false, value: null, expired: false };
  }
}

/**
 * Encrypt using v3 format: single 512-bit PBKDF2-SHA256 split into separate
 * 256-bit AES and HMAC keys, authenticating header + iterations + salt + IV + ct,
 * with optional encrypted TTL expiration.
 * @param {string} plaintext
 * @param {string} password
 * @param {number} iterations
 * @param {number | undefined} ttlMs
 * @returns {string}
 */
function encryptV3Plaintext(plaintext, password, iterations, ttlMs) {
  const inner = ttlMs !== undefined ? { p: plaintext, e: Date.now() + ttlMs } : { p: plaintext };
  const salt = CryptoJS.lib.WordArray.random(SALT_BYTES);
  const iv = CryptoJS.lib.WordArray.random(IV_BYTES);
  const derived = CryptoJS.PBKDF2(password, salt, {
    keySize: 512 / 32,
    iterations,
    hasher: CryptoJS.algo.SHA256,
  });
  const encKey = CryptoJS.lib.WordArray.create(derived.words.slice(0, 8), 32);
  const macKey = CryptoJS.lib.WordArray.create(derived.words.slice(8, 16), 32);
  const encrypted = CryptoJS.AES.encrypt(JSON.stringify(inner), encKey, {
    iv,
    mode: CryptoJS.mode.CBC,
    padding: CryptoJS.pad.Pkcs7,
  });
  const ct = encrypted.ciphertext;
  const mac = CryptoJS.HmacSHA256(buildV3MacInput(iterations, salt, iv, ct), macKey);
  const envelope = {
    v: 3,
    s: CryptoJS.enc.Base64.stringify(salt),
    iv: CryptoJS.enc.Base64.stringify(iv),
    ct: CryptoJS.enc.Base64.stringify(ct),
    m: CryptoJS.enc.Base64.stringify(mac),
    i: iterations,
  };
  return (
    V3_PREFIX +
    CryptoJS.enc.Base64.stringify(CryptoJS.enc.Utf8.parse(JSON.stringify(envelope)))
  );
}

/**
 * @param {string} stored
 * @param {string} password
 * @returns {{ ok: boolean; value: string | null; expired: boolean }}
 */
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
  // Validate envelope fields and byte lengths before running expensive PBKDF2.
  const saltWA = parseBase64Strict(s);
  const ivWA = parseBase64Strict(iv);
  const ctWA = parseBase64Strict(ct);
  const macExpected = parseBase64Strict(m);
  if (
    !saltWA ||
    saltWA.sigBytes !== SALT_BYTES ||
    !ivWA ||
    ivWA.sigBytes !== IV_BYTES ||
    !macExpected ||
    macExpected.sigBytes !== MAC_BYTES ||
    !ctWA ||
    ctWA.sigBytes <= 0 ||
    ctWA.sigBytes % AES_BLOCK_BYTES !== 0
  ) {
    return { ok: false, value: null, expired: false };
  }
  const derived = CryptoJS.PBKDF2(password, saltWA, {
    keySize: 512 / 32,
    iterations,
    hasher: CryptoJS.algo.SHA256,
  });
  const encKey = CryptoJS.lib.WordArray.create(derived.words.slice(0, 8), 32);
  const macKey = CryptoJS.lib.WordArray.create(derived.words.slice(8, 16), 32);
  const macComputed = CryptoJS.HmacSHA256(
    buildV3MacInput(iterations, saltWA, ivWA, ctWA),
    macKey
  );
  if (!macTimingSafeEqual(macComputed, macExpected)) {
    return { ok: false, value: null, expired: false };
  }
  let inner;
  try {
    const cipherParams = CryptoJS.lib.CipherParams.create({ ciphertext: ctWA });
    const decrypted = CryptoJS.AES.decrypt(cipherParams, encKey, {
      iv: ivWA,
      mode: CryptoJS.mode.CBC,
      padding: CryptoJS.pad.Pkcs7,
    });
    inner = JSON.parse(decrypted.toString(CryptoJS.enc.Utf8));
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

/**
 * @param {unknown} data
 * @returns {EncryptedStorageFormat | null}
 */
function detectFormat(data) {
  if (typeof data !== "string") {
    return null;
  }
  if (data.startsWith(V3_PREFIX)) {
    return "v3";
  }
  if (data.startsWith(V2_PREFIX)) {
    return "v2";
  }
  return "legacy";
}

/**
 * @param {string} data
 * @param {string} encKey
 * @returns {{ ok: boolean; value: string | null; expired: boolean }}
 */
function decryptStoredToResult(data, encKey) {
  if (data.startsWith(V3_PREFIX)) {
    return decryptV3ToResult(data, encKey);
  }
  if (data.startsWith(V2_PREFIX)) {
    return decryptV2ToResult(data, encKey);
  }
  try {
    const bytes = CryptoJS.AES.decrypt(data, encKey);
    return { ok: true, value: bytes.toString(CryptoJS.enc.Utf8), expired: false };
  } catch {
    return { ok: false, value: null, expired: false };
  }
}

/**
 * @param {EncryptedStorageType} type
 * @param {unknown} data
 * @param {string} encKey
 * @param {EncryptedStorageSetOptions | undefined} options
 * @param {EncryptedStorageFormat} [fallbackFormat]
 * @returns {string}
 */
function encryptValue(type, data, encKey, options, fallbackFormat = "legacy") {
  const { format, iterations, ttlMs } = resolveWriteOptions(options, fallbackFormat);
  const plaintext = serializeValue(type, data);
  if (format === "v3") {
    return encryptV3Plaintext(plaintext, encKey, iterations, ttlMs);
  }
  if (format === "v2") {
    return encryptV2Plaintext(plaintext, encKey);
  }
  return CryptoJS.AES.encrypt(plaintext, encKey).toString();
}

/**
 * @param {EncryptedStorageType} type
 * @param {{ ok: boolean; value: string | null; expired: boolean }} result
 * @returns {string | unknown | null}
 */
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
 * Reads and decrypts a value from AsyncStorage (auto-detects legacy, v2, and v3).
 * Automatically removes expired v3 entries and returns null.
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
 * Expired v3 entries are removed in one batched remove call and mapped to null.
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
 * Migrates an existing stored value to a newer format (defaults to "v3").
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
  const resolved = resolveWriteOptions(options, "v3");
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
  const migrated = encryptValue(type, parsedData, encKey, {
    storageFormat: resolved.format,
    ...(resolved.format === "v3" ? { iterations: resolved.iterations } : {}),
    ...(resolved.ttlMs !== undefined ? { ttlMs: resolved.ttlMs } : {}),
  });
  await AsyncStorage.setItem(keyStr, migrated);
  return true;
};

/**
 * Re-encrypts an existing value under a new encryption key.
 * Preserves the current storage format unless `options.storageFormat` is set
 * (or `options.ttlMs` / `options.iterations` triggers "v3").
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
  const currentFormat = detectFormat(raw) || "v3";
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
  const reencrypted = encryptValue(type, parsedData, newKey, {
    storageFormat: resolved.format,
    ...(resolved.format === "v3" ? { iterations: resolved.iterations } : {}),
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
