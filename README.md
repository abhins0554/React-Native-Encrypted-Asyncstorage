<div align="center">

# React Native Encrypted AsyncStorage

**Authenticated AES-256 encryption on top of [AsyncStorage](https://github.com/react-native-async-storage/async-storage) for React Native & Expo** — pure JavaScript, zero native modules, full TypeScript support.

[![npm version](https://img.shields.io/npm/v/react-native-encrypted-asyncstorage?style=flat-square&logo=npm&label=version)](https://www.npmjs.com/package/react-native-encrypted-asyncstorage)
[![npm downloads](https://img.shields.io/npm/dw/react-native-encrypted-asyncstorage?style=flat-square&logo=npm&label=npm%2Fweek)](https://www.npmjs.com/package/react-native-encrypted-asyncstorage)
[![TypeScript](https://img.shields.io/badge/TypeScript-included-3178C6?style=flat-square&logo=typescript&logoColor=white)](./index.d.ts)
[![License](https://img.shields.io/npm/l/react-native-encrypted-asyncstorage?style=flat-square&label=license)](https://github.com/abhins0554/React-Native-Encrypted-Asyncstorage/blob/HEAD/LICENSE)

[![GitHub stars](https://img.shields.io/github/stars/abhins0554/React-Native-Encrypted-Asyncstorage?style=flat-square&logo=github&label=stars)](https://github.com/abhins0554/React-Native-Encrypted-Asyncstorage/stargazers)
[![GitHub forks](https://img.shields.io/github/forks/abhins0554/React-Native-Encrypted-Asyncstorage?style=flat-square&logo=github&label=forks)](https://github.com/abhins0554/React-Native-Encrypted-Asyncstorage/network/members)
[![Last commit](https://img.shields.io/github/last-commit/abhins0554/React-Native-Encrypted-Asyncstorage?style=flat-square&logo=github&label=last%20commit)](https://github.com/abhins0554/React-Native-Encrypted-Asyncstorage/commits)
[![CI](https://github.com/abhins0554/React-Native-Encrypted-Asyncstorage/actions/workflows/ci.yml/badge.svg)](https://github.com/abhins0554/React-Native-Encrypted-Asyncstorage/actions/workflows/ci.yml)

[Features](#features) · [Installation](#installation) · [Quick Start](#quick-start) · [Encryption Formats](#encryption-formats) · [API Reference](#api-reference) · [Security](#security) · [FAQ](#faq)

</div>

---

## Why React Native Encrypted AsyncStorage?

Store sensitive client-side data (auth tokens, user preferences, Redux Persist state, offline caches) in **React Native AsyncStorage** as encrypted ciphertext instead of plaintext — without adding native iOS/Android modules or extra CocoaPods linking.

- **Pure JavaScript** — works with React Native **0.60+**, Expo, and AsyncStorage **v1, v2, and v3**.
- **Backward compatible** — existing `legacy` and `v2` (`ENC2$`) values decrypt automatically with zero breaking changes.
- **Zero native code** — no pods, Gradle edits, or custom Expo config plugins required.

---

## Features

- **Encrypt-then-MAC (`v3`, recommended)** — single PBKDF2-SHA256 derivation (512-bit output) split into independent 256-bit **AES-256-CBC** and **HMAC-SHA256** keys, authenticating version, iterations, salt, IV, and ciphertext.
- **Optional TTL expiration (`ttlMs`)** — expiration timestamp stored inside the encrypted, integrity-protected `v3` envelope; expired keys return `null` and are automatically deleted on read.
- **Safe key rotation** — `Rotate_Encrypted_AsyncStorage_Key` re-encrypts values under a new key without overwriting existing data if decryption fails.
- **In-place migration** — `Migrate_Encrypted_AsyncStorage` upgrades `legacy` or `v2` entries to `v3` (idempotent).
- **Batched operations** — `Set_Multiple_*`, `Get_Multiple_*`, and `Remove_Multiple_*` use AsyncStorage v3 `setMany` / `getMany` / `removeMany`, falling back automatically to v1/v2 `multiSet` / `multiGet` / `multiRemove`.
- **Hardened & optimized** — strict Base64/JSON/byte-length and PBKDF2 iteration bounds (`10,000–1,000,000`) checked *before* key derivation, constant-time byte-level MAC comparison, zero hex-string concatenation overhead, and prototype-pollution-safe batch result maps.
- **Full TypeScript definitions** — bundled in [`index.d.ts`](./index.d.ts).

---

## Encryption Formats

| Format | Prefix | Key Derivation | Keys | Integrity / AAD | TTL | Default? |
| --- | --- | --- | --- | --- | --- | --- |
| **`v3`** *(recommended)* | `ENC3$` | PBKDF2-SHA256 (default `100,000`, configurable `10k–1M`) | Separate 256-bit AES + 256-bit HMAC | HMAC-SHA256 over version, iterations, salt, IV, ciphertext | Yes (`ttlMs`) | Auto when `ttlMs` or `iterations` is set |
| **`v2`** | `ENC2$` | PBKDF2-SHA256 (`100,000` iterations) | Single 256-bit key | HMAC-SHA256 over IV + ciphertext | No | Opt-in (`{ storageFormat: "v2" }`) |
| **`legacy`** | *(none)* | CryptoJS OpenSSL-style EVP_BytesToKey | Single derived key | None | No | Yes (backward compatibility) |

`Get_Encrypted_AsyncStorage` auto-detects `v3`, `v2`, and `legacy` on read — no signature changes needed.

---

## Requirements

- **React Native** `>= 0.60.0`
- **`@react-native-async-storage/async-storage`** `>= 1.17.0` (v1, v2, and v3 supported)
- **CSPRNG (`crypto.getRandomValues`)**: On older Hermes / JavaScriptCore engines that do not provide `global.crypto.getRandomValues`, install [`react-native-get-random-values`](https://github.com/LinusU/react-native-get-random-values) and import it once at the top of your entry file (`index.js` / `App.js`).

---

## Installation

```bash
# npm
npm install react-native-encrypted-asyncstorage

# yarn
yarn add react-native-encrypted-asyncstorage

# pnpm
pnpm add react-native-encrypted-asyncstorage
```

If `@react-native-async-storage/async-storage` is not already configured in your app, follow its [installation guide](https://react-native-async-storage.github.io/async-storage/docs/install/).

---

## Quick Start

```js
import {
  Set_Encrypted_AsyncStorage,
  Get_Encrypted_AsyncStorage,
  Remove_Encrypted_AsyncStorage,
  Has_Encrypted_AsyncStorage,
  Get_Encrypted_Storage_Format,
  Get_All_Encrypted_Keys,
  Set_Multiple_Encrypted_AsyncStorage,
  Get_Multiple_Encrypted_AsyncStorage,
  Remove_Multiple_Encrypted_AsyncStorage,
  Migrate_Encrypted_AsyncStorage,
  Rotate_Encrypted_AsyncStorage_Key,
  Clear_Encrypted_AsyncStorage,
} from "react-native-encrypted-asyncstorage";

const encryptionKey = "load-from-keychain-or-derive-securely";

// Recommended: store using authenticated v3 format (separate AES + HMAC keys)
await Set_Encrypted_AsyncStorage("text", "user_token", token, encryptionKey, {
  storageFormat: "v3",
});

// Store with optional TTL expiration (auto-selects v3; expires after 1 hour)
await Set_Encrypted_AsyncStorage("object", "session", { userId: 42 }, encryptionKey, {
  ttlMs: 60 * 60 * 1000,
});

// Reads auto-detect v3, v2, and legacy — same call signature everywhere
const savedToken = await Get_Encrypted_AsyncStorage("text", "user_token", encryptionKey);
const session = await Get_Encrypted_AsyncStorage("object", "session", encryptionKey);

// Remove a single key
await Remove_Encrypted_AsyncStorage("user_token");
```

### Batch Operations

```js
await Set_Multiple_Encrypted_AsyncStorage(
  [
    { type: "text", key: "access_token", data: "jwt-token" },
    { type: "object", key: "prefs", data: { theme: "dark", locale: "en" } },
  ],
  encryptionKey,
  { storageFormat: "v3" }
);

const values = await Get_Multiple_Encrypted_AsyncStorage(
  [
    { type: "text", key: "access_token" },
    { type: "object", key: "prefs" },
  ],
  encryptionKey
);
// => { access_token: "jwt-token", prefs: { theme: "dark", locale: "en" } }

await Remove_Multiple_Encrypted_AsyncStorage(["access_token", "prefs"]);
```

### Upgrade Legacy Data & Rotate Keys

```js
// Inspect format without decrypting
const format = await Get_Encrypted_Storage_Format("user_token");
// => "legacy" | "v2" | "v3" | null

// Upgrade an existing legacy/v2 entry to v3 (idempotent)
await Migrate_Encrypted_AsyncStorage("text", "user_token", encryptionKey);

// Safely rotate encryption key (returns false without overwriting if oldKey fails)
const rotated = await Rotate_Encrypted_AsyncStorage_Key(
  "object",
  "prefs",
  oldKey,
  newKey,
  { storageFormat: "v3" }
);
```

---

## API Reference

| Function | Returns | Description |
| --- | --- | --- |
| `Set_Encrypted_AsyncStorage(type, key, data, encryptionKey, options?)` | `Promise<boolean \| undefined>` | Encrypt and store `"text"` or `"object"`. Returns `undefined` for invalid `type`. |
| `Get_Encrypted_AsyncStorage(type, key, encryptionKey)` | `Promise<string \| unknown \| null \| undefined>` | Read and decrypt (auto-detects `v3`, `v2`, `legacy`). Removes expired `v3` items and returns `null`. |
| `Remove_Encrypted_AsyncStorage(key)` | `Promise<void>` | Remove a single key. |
| `Has_Encrypted_AsyncStorage(key)` | `Promise<boolean>` | Check if a key exists without decrypting. |
| `Get_Encrypted_Storage_Format(key)` | `Promise<"legacy" \| "v2" \| "v3" \| null>` | Detect the stored format without decrypting. |
| `Get_All_Encrypted_Keys()` | `Promise<string[]>` | List all keys stored in AsyncStorage. |
| `Set_Multiple_Encrypted_AsyncStorage(entries, encryptionKey, options?)` | `Promise<boolean>` | Batch-encrypt and store entries (`setMany` / `multiSet` fallback). |
| `Get_Multiple_Encrypted_AsyncStorage(entries, encryptionKey)` | `Promise<Record<string, ...>>` | Batch-read and decrypt entries (`getMany` / `multiGet` fallback). Batch-removes expired `v3` entries. |
| `Remove_Multiple_Encrypted_AsyncStorage(keys)` | `Promise<void>` | Batch-remove keys (`removeMany` / `multiRemove` fallback). |
| `Migrate_Encrypted_AsyncStorage(type, key, encryptionKey, options?)` | `Promise<boolean>` | Upgrade an entry to `"v3"` (default) or another target format. |
| `Rotate_Encrypted_AsyncStorage_Key(type, key, oldKey, newKey, options?)` | `Promise<boolean>` | Re-encrypt an entry under a new key without overwriting on failure. |
| `Clear_Encrypted_AsyncStorage()` | `Promise<void>` | Clear **all** AsyncStorage data (including unencrypted keys). |

### `EncryptedStorageSetOptions`

```ts
type EncryptedStorageSetOptions = {
  storageFormat?: "legacy" | "v2" | "v3";
  iterations?: number; // v3 only; integer between 10,000 and 1,000,000 (default 100,000)
  ttlMs?: number;      // v3 only; positive finite milliseconds until expiration
};
```

---

## Backward Compatibility

- Omitting `options` on `Set_Encrypted_AsyncStorage` keeps writing the **`legacy`** format so existing apps and multi-version installs continue to work.
- Existing **`legacy`** and **`v2` (`ENC2$`)** payloads continue to decrypt identically.
- Invalid `type` values still return `undefined` from `Set_Encrypted_AsyncStorage` and `Get_Encrypted_AsyncStorage`.
- Batch helpers automatically adapt to AsyncStorage v3 (`getMany`/`setMany`/`removeMany`), v1/v2 (`multiGet`/`multiSet`/`multiRemove`), or per-key fallbacks.

---

## Security

- **Protect your `encryptionKey`**: Never hard-code secrets in your JavaScript bundle. Generate a high-entropy key and store it in OS-backed secure storage such as [`react-native-keychain`](https://github.com/oblador/react-native-keychain) or [`expo-secure-store`](https://docs.expo.dev/versions/latest/sdk/securestore/), or derive it from user credentials.
- **Prefer `storageFormat: "v3"`**: Legacy OpenSSL-style AES lacks an integrity tag (so wrong keys on `"text"` cannot be reliably detected during read or rotation). `v3` provides Encrypt-then-MAC with separate AES-256 and HMAC-SHA256 keys plus authenticated header metadata.
- **DoS & tampering protections**: `v2`/`v3` validate Base64 formatting, JSON structure, version, PBKDF2 iteration bounds (`10,000–1,000,000`), and exact salt/IV/MAC/ciphertext lengths *before* executing PBKDF2, and compare MAC digests in constant time.
- **JavaScript crypto caveat**: This package executes cryptography in JavaScript via [`crypto-js`](https://www.npmjs.com/package/crypto-js) (note: upstream `crypto-js` is no longer actively developed and is kept here for pure-JS React Native compatibility). For hardware-backed key storage or audited native crypto, pair with Keychain/Keystore or a native module.
- **Performance note**: `100,000` PBKDF2-SHA256 iterations in pure JavaScript can take hundreds of milliseconds to over a second per call depending on device CPU. For less sensitive data in `v3`, you can tune `iterations` (minimum `10,000`), and use batch helpers for multi-key storage access.

---

## FAQ

**Does upgrading from 2.x break previously encrypted data?**  
No. `Get_Encrypted_AsyncStorage` auto-detects `legacy`, `v2`, and `v3` payloads. Migrate keys to `v3` gradually with `Migrate_Encrypted_AsyncStorage`.

**Does this package work with AsyncStorage v1, v2, and v3?**  
Yes. Single-key calls use `getItem`/`setItem`/`removeItem`, and batch calls automatically detect `getMany`/`setMany`/`removeMany` (v3) vs `multiGet`/`multiSet`/`multiRemove` (v1/v2).

**Does it work with Expo or require native linking?**  
Yes — it contains no native code, so no pods or custom native builds are needed beyond AsyncStorage itself.

**Why do I see `Native crypto module could not be used to get secure random number`?**  
Your JS runtime does not expose `crypto.getRandomValues`. Install `react-native-get-random-values` and import it before using this library.

**When should I use `react-native-keychain` instead?**  
Use `react-native-keychain` or `expo-secure-store` for OS-backed hardware-protected secrets (or to store the master encryption key used with this package for larger encrypted AsyncStorage payloads).

---

## Testing

```bash
npm test
```

## License

MIT — see [`LICENSE`](LICENSE).
