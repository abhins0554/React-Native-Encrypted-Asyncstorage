# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `2.6.x` | Yes |
| `< 2.6.0` | Security fixes are backported to the latest `2.x` release only |

## Reporting a Vulnerability

If you discover a security vulnerability in `react-native-encrypted-asyncstorage`, please report it privately rather than opening a public issue:

- Use **GitHub Private Vulnerability Reporting** under the repository's **Security** tab (`Security` -> `Advisories` -> `Report a vulnerability`), or
- Email the maintainer listed in `package.json` with reproduction steps, affected version, and impact.

Please allow up to 72 hours for an initial acknowledgment.

## Security Model Notes

- For new data, prefer **`storageFormat: "v4"`** (PBKDF2-SHA256 + **AES-256-GCM** with authenticated header metadata and optional encrypted TTL).
- Never hard-code encryption keys inside your JavaScript bundle; store generated master keys in OS-backed storage such as `react-native-keychain` or `expo-secure-store`.
- Ensure `global.crypto.getRandomValues` is available (modern Hermes/Node/browsers provide it; older RN runtimes require `react-native-get-random-values`).
- `legacy` format exists strictly for backward compatibility with older encrypted values and does **not** include an integrity tag. Migrate existing keys using `Migrate_Encrypted_AsyncStorage`.
