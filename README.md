<div align="center">

# React Native Encrypted AsyncStorage

**Zero-native, audited AES-256-GCM encrypted [AsyncStorage](https://github.com/react-native-async-storage/async-storage) for React Native & Expo** — powered by [`@noble/ciphers`](https://github.com/paulmillr/noble-ciphers) & [`@noble/hashes`](https://github.com/paulmillr/noble-hashes), zero deprecation warnings, full TypeScript support.

[![npm version](https://img.shields.io/npm/v/react-native-encrypted-asyncstorage?style=flat-square&logo=npm&label=version)](https://www.npmjs.com/package/react-native-encrypted-asyncstorage)
[![npm downloads](https://img.shields.io/npm/dm/react-native-encrypted-asyncstorage?style=flat-square&logo=npm&label=downloads%2Fmonth)](https://www.npmjs.com/package/react-native-encrypted-asyncstorage)
[![Unpacked size](https://img.shields.io/npm/unpacked-size/react-native-encrypted-asyncstorage?style=flat-square&logo=npm&label=size)](https://www.npmjs.com/package/react-native-encrypted-asyncstorage)
[![TypeScript](https://img.shields.io/badge/TypeScript-included-3178C6?style=flat-square&logo=typescript&logoColor=white)](./index.d.ts)
[![License](https://img.shields.io/npm/l/react-native-encrypted-asyncstorage?style=flat-square&label=license)](https://github.com/abhins0554/React-Native-Encrypted-Asyncstorage/blob/HEAD/LICENSE)

[![GitHub stars](https://img.shields.io/github/stars/abhins0554/React-Native-Encrypted-Asyncstorage?style=flat-square&logo=github&label=stars)](https://github.com/abhins0554/React-Native-Encrypted-Asyncstorage/stargazers)
[![GitHub forks](https://img.shields.io/github/forks/abhins0554/React-Native-Encrypted-Asyncstorage?style=flat-square&logo=github&label=forks)](https://github.com/abhins0554/React-Native-Encrypted-Asyncstorage/network/members)
[![Last commit](https://img.shields.io/github/last-commit/abhins0554/React-Native-Encrypted-Asyncstorage?style=flat-square&logo=github&label=last%20commit)](https://github.com/abhins0554/React-Native-Encrypted-Asyncstorage/commits)
[![CI](https://github.com/abhins0554/React-Native-Encrypted-Asyncstorage/actions/workflows/ci.yml/badge.svg)](https://github.com/abhins0554/React-Native-Encrypted-Asyncstorage/actions/workflows/ci.yml)

[Comparison](#comparison) · [Installation](#installation) · [Quick Start](#quick-start) · [Recipes](#integration-recipes) · [Formats](#encryption-formats) · [API](#api-reference) · [Security](#security) · [FAQ](#faq)

</div>

---

## Why React Native Encrypted AsyncStorage?

Store tokens, user preferences, **Zustand** state, **Redux Persist** stores, and **TanStack Query** caches in **React Native AsyncStorage** as authenticated **AES-256-GCM** ciphertext — with **no native modules**, **no CocoaPods**, and **no `crypto-js` deprecation warnings**.

- **Audited pure-JS cryptography** — powered by `@noble/ciphers` & `@noble/hashes` (replaced deprecated `crypto-js` in `2.6.0`).
- **Works everywhere** — React Native **0.60+**, **Expo Go**, Expo dev builds, and AsyncStorage **v1, v2, and v3**.
- **100% backward compatible** — seamlessly decrypts `legacy`, `v2` (`ENC2$`), `v3` (`ENC3$`), and `v4` (`ENC4$`) payloads created by any earlier release.
- **Zero-config native footprint** — no Pods, Gradle edits, or custom Expo config plugins.

---

## Comparison

| Library | Expo Go | Native Code | Encryption | Large Payloads | TTL / Key Rotation |
| --- | --- | --- | --- | --- | --- |
| **`react-native-encrypted-asyncstorage`** | **Yes** | **No** | **AES-256-GCM / Encrypt-then-MAC** | **Yes** (AsyncStorage limits) | **Built-in** |
| Plain `AsyncStorage` | Yes | No | None (plaintext) | Yes | No |
| `expo-secure-store` | Yes | Yes | OS Keychain / Keystore | Limited (~2 KB per key) | No |
| `react-native-keychain` | No | Yes | OS Keychain / Keystore | Small secrets / credentials | No |
| `react-native-mmkv` | No | Yes (C++) | Optional AES-256-CFB | Yes | Manual |

> **Best-practice pattern:** generate a 32-byte random master key, store that tiny key in `expo-secure-store` or `react-native-keychain`, and encrypt arbitrarily large JSON objects/tokens with `react-native-encrypted-asyncstorage`.

---

## Features

- **AES-256-GCM AEAD (`v4`, recommended)** — PBKDF2-SHA256 (default `100,000`, configurable `10k–1M`) with 12-byte random nonce and AAD binding version, iterations, salt, and nonce.
- **Optional TTL expiration (`ttlMs`)** — expiration timestamp hidden inside the encrypted, authenticated envelope; expired keys auto-delete and return `null` on read.
- **Safe key rotation** — `Rotate_Encrypted_AsyncStorage_Key` re-encrypts under a new key without overwriting data if decryption fails.
- **Idempotent migration** — `Migrate_Encrypted_AsyncStorage` upgrades `legacy`, `v2`, or `v3` entries to `v4`.
- **Batched operations** — uses AsyncStorage v3 `setMany` / `getMany` / `removeMany` with automatic fallback to v1/v2 `multiSet` / `multiGet` / `multiRemove`.
- **Pure-JS UTF-8 & Base64** — works on Hermes & JSC without requiring `Buffer`, `atob`, `btoa`, or `TextEncoder` polyfills.
- **Hardened & DoS-resistant** — strict Base64/JSON/byte-length and PBKDF2 iteration checks run *before* key derivation; constant-time digest comparison; prototype-pollution-safe batch result maps.
- **Full TypeScript definitions** — included in [`index.d.ts`](./index.d.ts).

---

## Encryption Formats

| Format | Prefix | Key Derivation | Cipher / Auth | AAD / Metadata Auth | TTL | Default? |
| --- | --- | --- | --- | --- | --- | --- |
| **`v4`** *(recommended)* | `ENC4$` | PBKDF2-SHA256 (`10k–1M`, default `100k`) | **AES-256-GCM** (16-byte tag) | Version, iterations, salt, nonce | Yes (`ttlMs`) | Auto when `ttlMs` or `iterations` is set |
| **`v3`** | `ENC3$` | PBKDF2-SHA256 (512-bit split keys) | AES-256-CBC + HMAC-SHA256 | Version, iterations, salt, IV, ct | Yes (`ttlMs`) | Opt-in (`{ storageFormat: "v3" }`) |
| **`v2`** | `ENC2$` | PBKDF2-SHA256 (`100k`) | AES-256-CBC + HMAC-SHA256 | IV + ciphertext | No | Opt-in (`{ storageFormat: "v2" }`) |
| **`legacy`** | *(none)* | OpenSSL `EVP_BytesToKey` (MD5) | AES-256-CBC (no MAC) | None | No | Yes (backward compatibility) |

`Get_Encrypted_AsyncStorage` auto-detects `v4`, `v3`, `v2`, and `legacy` on read — no code changes needed when upgrading.

---

## Requirements

- **React Native** `>= 0.60.0` (or Expo Go / Expo SDK)
- **`@react-native-async-storage/async-storage`** `>= 1.17.0` (v1, v2, and v3 supported)
- **CSPRNG (`crypto.getRandomValues`)**: Provided natively by modern Hermes, browsers, and Node.js. On older Hermes / JSC runtimes without it, install [`react-native-get-random-values`](https://github.com/LinusU/react-native-get-random-values) and import it once at the top of your entry file (`index.js` / `App.js`).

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

If `@react-native-async-storage/async-storage` is not installed in your app yet, follow its [installation guide](https://react-native-async-storage.github.io/async-storage/docs/install/).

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

const encryptionKey = "load-from-keychain-or-secure-store";

// Recommended: store using AES-256-GCM (v4)
await Set_Encrypted_AsyncStorage("text", "user_token", token, encryptionKey, {
  storageFormat: "v4",
});

// Store with TTL expiration (auto-selects v4; expires after 1 hour)
await Set_Encrypted_AsyncStorage("object", "session", { userId: 42 }, encryptionKey, {
  ttlMs: 60 * 60 * 1000,
});

// Reads auto-detect v4, v3, v2, and legacy — same call signature everywhere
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
  { storageFormat: "v4" }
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
// => "legacy" | "v2" | "v3" | "v4" | null

// Upgrade any legacy/v2/v3 entry to v4 (AES-256-GCM, idempotent)
await Migrate_Encrypted_AsyncStorage("text", "user_token", encryptionKey);

// Safely rotate encryption key (returns false without overwriting if oldKey fails)
const rotated = await Rotate_Encrypted_AsyncStorage_Key(
  "object",
  "prefs",
  oldKey,
  newKey,
  { storageFormat: "v4" }
);
```

---

## Integration Recipes

### Zustand `persist` Middleware (Encrypted State)

```ts
import { create } from "zustand";
import { persist, createJSONStorage, StateStorage } from "zustand/middleware";
import {
  Set_Encrypted_AsyncStorage,
  Get_Encrypted_AsyncStorage,
  Remove_Encrypted_AsyncStorage,
} from "react-native-encrypted-asyncstorage";

const createEncryptedStorage = (encryptionKey: string): StateStorage => ({
  getItem: async (name) =>
    (await Get_Encrypted_AsyncStorage("text", name, encryptionKey)) ?? null,
  setItem: async (name, value) => {
    await Set_Encrypted_AsyncStorage("text", name, value, encryptionKey, {
      storageFormat: "v4",
    });
  },
  removeItem: async (name) => {
    await Remove_Encrypted_AsyncStorage(name);
  },
});

export const useAuthStore = create(
  persist(
    (set) => ({
      token: null as string | null,
      setToken: (token: string | null) => set({ token }),
    }),
    {
      name: "auth-storage",
      storage: createJSONStorage(() => createEncryptedStorage(MASTER_KEY)),
    }
  )
);
```

### Redux Persist Encrypted Storage Adapter

```ts
import {
  Set_Encrypted_AsyncStorage,
  Get_Encrypted_AsyncStorage,
  Remove_Encrypted_AsyncStorage,
} from "react-native-encrypted-asyncstorage";

export const createEncryptedReduxStorage = (encryptionKey: string) => ({
  getItem: async (key: string) =>
    (await Get_Encrypted_AsyncStorage("text", key, encryptionKey)) ?? null,
  setItem: async (key: string, value: string) => {
    await Set_Encrypted_AsyncStorage("text", key, value, encryptionKey, {
      storageFormat: "v4",
    });
  },
  removeItem: async (key: string) => {
    await Remove_Encrypted_AsyncStorage(key);
  },
});

// In redux-persist config:
// const persistConfig = {
//   key: "root",
//   storage: createEncryptedReduxStorage(MASTER_KEY),
// };
```

### Expo SecureStore Master Key + Encrypted AsyncStorage

```ts
import * as SecureStore from "expo-secure-store";
import * as Crypto from "expo-crypto";

const MASTER_KEY_NAME = "app_master_encryption_key";

export async function getOrCreateMasterKey(): Promise<string> {
  const existing = await SecureStore.getItemAsync(MASTER_KEY_NAME);
  if (existing) return existing;

  const bytes = Crypto.getRandomBytes(32);
  const generated = Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
  await SecureStore.setItemAsync(MASTER_KEY_NAME, generated);
  return generated;
}
```

### TanStack Query Persisted Cache

```ts
import { createAsyncStoragePersister } from "@tanstack/query-async-storage-persister";
import { createEncryptedReduxStorage } from "./encryptedStorage";

export const encryptedQueryPersister = createAsyncStoragePersister({
  storage: createEncryptedReduxStorage(MASTER_KEY),
});
```

---

## API Reference

| Function | Returns | Description |
| --- | --- | --- |
| `Set_Encrypted_AsyncStorage(type, key, data, encryptionKey, options?)` | `Promise<boolean \| undefined>` | Encrypt and store `"text"` or `"object"`. Returns `undefined` for invalid `type`. |
| `Get_Encrypted_AsyncStorage(type, key, encryptionKey)` | `Promise<string \| unknown \| null \| undefined>` | Read and decrypt (auto-detects `v4`, `v3`, `v2`, `legacy`). Removes expired `v3`/`v4` items and returns `null`. |
| `Remove_Encrypted_AsyncStorage(key)` | `Promise<void>` | Remove a single key. |
| `Has_Encrypted_AsyncStorage(key)` | `Promise<boolean>` | Check if a key exists without decrypting. |
| `Get_Encrypted_Storage_Format(key)` | `Promise<"legacy" \| "v2" \| "v3" \| "v4" \| null>` | Detect the stored format without decrypting. |
| `Get_All_Encrypted_Keys()` | `Promise<string[]>` | List all keys stored in AsyncStorage. |
| `Set_Multiple_Encrypted_AsyncStorage(entries, encryptionKey, options?)` | `Promise<boolean>` | Batch-encrypt and store entries (`setMany` / `multiSet` fallback). |
| `Get_Multiple_Encrypted_AsyncStorage(entries, encryptionKey)` | `Promise<Record<string, ...>>` | Batch-read and decrypt entries (`getMany` / `multiGet` fallback). Batch-removes expired `v3`/`v4` entries. |
| `Remove_Multiple_Encrypted_AsyncStorage(keys)` | `Promise<void>` | Batch-remove keys (`removeMany` / `multiRemove` fallback). |
| `Migrate_Encrypted_AsyncStorage(type, key, encryptionKey, options?)` | `Promise<boolean>` | Upgrade an entry to `"v4"` (default) or another target format. |
| `Rotate_Encrypted_AsyncStorage_Key(type, key, oldKey, newKey, options?)` | `Promise<boolean>` | Re-encrypt an entry under a new key without overwriting on failure. |
| `Clear_Encrypted_AsyncStorage()` | `Promise<void>` | Clear **all** AsyncStorage data (including unencrypted keys). |

### `EncryptedStorageSetOptions`

```ts
type EncryptedStorageSetOptions = {
  storageFormat?: "legacy" | "v2" | "v3" | "v4";
  iterations?: number; // v3/v4 only; integer between 10,000 and 1,000,000 (default 100,000)
  ttlMs?: number;      // v3/v4 only; positive finite milliseconds until expiration
};
```

---

## Backward Compatibility

- Omitting `options` on `Set_Encrypted_AsyncStorage` keeps writing the **`legacy`** OpenSSL-compatible format so existing apps and multi-version installs continue to work without breaking changes.
- Existing **`legacy`**, **`v2` (`ENC2$`)**, and **`v3` (`ENC3$`)** payloads created with `crypto-js` in earlier versions are verified byte-for-byte with static cross-library test vectors and decrypt identically under `@noble/ciphers` + `@noble/hashes`.
- Invalid `type` values still return `undefined` from `Set_Encrypted_AsyncStorage` and `Get_Encrypted_AsyncStorage`.
- Batch helpers automatically adapt to AsyncStorage v3 (`getMany`/`setMany`/`removeMany`), v1/v2 (`multiGet`/`multiSet`/`multiRemove`), or per-key fallbacks.

---

## Security

- **Protect your `encryptionKey`**: Never hard-code secrets in your JavaScript bundle. Store a generated high-entropy key in [`expo-secure-store`](https://docs.expo.dev/versions/latest/sdk/securestore/) or [`react-native-keychain`](https://github.com/oblador/react-native-keychain), or derive it from user credentials.
- **Prefer `storageFormat: "v4"`**: AES-256-GCM provides authenticated encryption with associated data (AAD), rejecting wrong keys and any tampering with the version, iteration count, salt, nonce, or ciphertext.
- **Audited crypto primitives**: Version `2.6.0+` uses [`@noble/ciphers`](https://github.com/paulmillr/noble-ciphers) and [`@noble/hashes`](https://github.com/paulmillr/noble-hashes) — zero transitive dependencies, actively maintained, and free of `crypto-js` deprecation warnings.
- **DoS & tampering protections**: Strict Base64, JSON object, version, PBKDF2 iteration bounds (`10,000–1,000,000`), and exact salt/IV/nonce/MAC/tag byte-length validation run *before* PBKDF2.
- **Performance note**: `100,000` PBKDF2-SHA256 iterations in pure JavaScript can take hundreds of milliseconds on slower mobile CPUs. For less sensitive data in `v4`, tune `iterations` (minimum `10,000`) and use batch helpers for multi-key operations.
- Report vulnerabilities privately — see [`SECURITY.md`](SECURITY.md).

---

## FAQ

**Does upgrading to 2.6.0 break previously encrypted data?**  
No. All `legacy`, `v2` (`ENC2$`), and `v3` (`ENC3$`) payloads written by `crypto-js` decrypt identically. Migrate keys gradually to `v4` with `Migrate_Encrypted_AsyncStorage`.

**Does this package still depend on `crypto-js`?**  
No — `2.6.0` replaced `crypto-js` with audited `@noble/ciphers` and `@noble/hashes`, eliminating the `crypto-js` deprecation warning on install.

**Does it work with Expo Go and AsyncStorage v1, v2, and v3?**  
Yes — it has zero native code and automatically adapts between AsyncStorage v3 (`getMany`/`setMany`/`removeMany`) and v1/v2 (`multiGet`/`multiSet`/`multiRemove`).

**Why do I see a `crypto.getRandomValues` error?**  
Your JS runtime does not expose a CSPRNG. Install `react-native-get-random-values` and import it once at the top of your entry file.

---

## Contributing & Testing

See [`CONTRIBUTING.md`](CONTRIBUTING.md).

```bash
npm test -- --coverage
```

## License

MIT — see [`LICENSE`](LICENSE).
