# Changelog

## 2.5.0

- **Security & Dependencies**:
  - Updated `@react-native-async-storage/async-storage` (`^3.0.2` → `^3.2.1`), `@babel/core` (`^7.29.0` → `^7.29.21`), `@babel/preset-env` (`^7.29.2` → `^7.29.20`), `babel-jest` (`^30.3.0` → `^30.5.2`), and `jest` (`^30.3.0` → `^30.5.2`).
  - Resolved all 26 Dependabot alerts and brought `npm audit` to **0 vulnerabilities** (including lockfile updates for `shell-quote`, `image-size`, `cross-spawn`, `ws`, `terser`, `js-yaml`, `brace-expansion`, `browserslist`, `baseline-browser-mapping`, `semver`, `@babel/plugin-transform-modules-systemjs`, and `@babel/core`, plus `overrides` for `glob@^15.0.9` and `minimatch@^11.0.21`).
  - Added optional **`storageFormat: "v3"`** (`ENC3$`) — single 512-bit PBKDF2-SHA256 derivation split into separate 256-bit AES-CBC and HMAC-SHA256 keys (Encrypt-then-MAC), authenticating version, iterations, salt, IV, and ciphertext, with configurable `iterations` (`10,000–1,000,000`) and optional encrypted `ttlMs` expiration (auto-removed on read).
  - Hardened `v2` and `v3` decryption: strict Base64 validation, non-null object checks, PBKDF2 iteration bounds (`10,000–1,000,000`), and salt/IV/MAC/ciphertext length validation *before* running PBKDF2; safe UTF-8 decoding; clear `TypeError`/`RangeError` input validation; prototype-pollution-safe batch result maps.
- **Performance & Optimizations**:
  - Replaced hex-string concatenation round-trips with zero-mutation byte-exact `concatWordArrays`.
  - Replaced hex-string allocation in `macTimingSafeEqual` with direct byte-level constant-time comparison.
  - Malformed or tampered `ENC2$`/`ENC3$` envelopes are now rejected before executing PBKDF2.
- **New Functions** (with full TypeScript declarations in `index.d.ts`):
  - `Has_Encrypted_AsyncStorage(key)`
  - `Get_Encrypted_Storage_Format(key)`
  - `Get_All_Encrypted_Keys()`
  - `Set_Multiple_Encrypted_AsyncStorage(entries, encryptionKey, options?)`
  - `Get_Multiple_Encrypted_AsyncStorage(entries, encryptionKey)`
  - `Remove_Multiple_Encrypted_AsyncStorage(keys)`
  - `Migrate_Encrypted_AsyncStorage(type, key, encryptionKey, options?)`
  - `Rotate_Encrypted_AsyncStorage_Key(type, key, oldEncryptionKey, newEncryptionKey, options?)`
  - `Clear_Encrypted_AsyncStorage()`
  - Batch helpers adapt automatically to AsyncStorage v3 (`getMany`/`setMany`/`removeMany`), v1/v2 (`multiGet`/`multiSet`/`multiRemove`), and single-key fallbacks.
- **Docs & SEO**:
  - Rewrote `README.md` with format comparison table, full API reference, migration/rotation/batch examples, security best practices, FAQ, and expanded `package.json` description and keywords.
- **Backward compatibility**:
  - Default writes remain `"legacy"`, existing `legacy` and `ENC2$` payloads continue to decrypt identically, and invalid `type` still returns `undefined` on `Set_*`/`Get_*`.

## 2.4.0

- README refresh: centered layout, npm/GitHub badges (version, weekly downloads, stars, forks, last commit, CI), quick navigation, and a dedicated **Backward compatibility** section.

## 2.3.0

- **Security**: Optional **`storageFormat: "v2"`** on `Set_Encrypted_AsyncStorage` — PBKDF2-SHA256 (100k iterations), AES-256-CBC, HMAC-SHA256 integrity check. Reads auto-detect `ENC2$` payloads; legacy default unchanged.
- Replaced **`react-native-crypto-js`** with **`crypto-js`** so PBKDF2/HMAC are available (the old bundle omitted them).
- MAC is computed over **hex-encoded IV + ciphertext** to avoid `WordArray.concat` inconsistencies after Base64 round-trips.

## 2.2.0

- Documented actual behavior: JavaScript AES on top of AsyncStorage (README aligned with implementation).
- Added TypeScript declarations (`index.d.ts`).
- Added `Remove_Encrypted_AsyncStorage(key)` wrapper around `AsyncStorage.removeItem`.
- `Get_Encrypted_AsyncStorage` with `type === "object"` now returns `null` instead of throwing when decrypted bytes are not valid JSON (for example wrong key or corrupt data).
- Declared `peerDependencies` for `react-native` and `@react-native-async-storage/async-storage`; kept Async Storage as a **dependency** for backward-compatible installs.
- Added `exports` and `files` in `package.json` for cleaner publishing.
- Added Jest tests and GitHub Actions CI.

**Backward compatibility (valid usage)**

- `Set_Encrypted_AsyncStorage("text" | "object", ...)` still resolves to `true` on success.
- `Get_Encrypted_AsyncStorage` for missing keys still returns `null`.
- Invalid `type` still yields `undefined` from both set and get (unchanged from 2.1.x).
