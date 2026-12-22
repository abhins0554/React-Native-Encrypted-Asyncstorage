# Contributing

Thank you for contributing to **react-native-encrypted-asyncstorage**!

## Development Setup

```bash
git clone https://github.com/abhins0554/React-Native-Encrypted-Asyncstorage.git
cd React-Native-Encrypted-Asyncstorage
npm ci
npm test
```

## Guidelines

1. **Backward compatibility**: Existing `legacy`, `v2` (`ENC2$`), and `v3` (`ENC3$`) payloads must remain decryptable without breaking existing apps.
2. **Zero native modules**: Keep runtime code pure JavaScript compatible with React Native `0.60+`, Expo, and AsyncStorage `v1`–`v3`.
3. **Tests**: Add or update Jest tests in `__tests__/encrypted.test.js` for every bug fix, format change, or new API. Run `npm test -- --coverage` before opening a PR.
4. **Types & Docs**: Update `index.d.ts`, `README.md`, and `CHANGELOG.md` whenever public APIs or options change.
5. **Security**: Never add unmaintained cryptographic dependencies; prefer audited primitives from `@noble/ciphers` and `@noble/hashes`.

## Pull Request Checklist

- [ ] `npm test` passes
- [ ] `npm audit` reports `0` vulnerabilities
- [ ] `index.d.ts` matches `index.js`
- [ ] `README.md` / `CHANGELOG.md` updated if applicable
