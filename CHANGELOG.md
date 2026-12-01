# Changelog

## 10.1.0

### New

- End-to-end encrypted password sharing for Passky Server 10, through `PasskySession.setUpSharing`, `sharing` and `stopSharing` and the new `SharingClient`:
  - every account gets an Ed25519 signing key and an X-Wing (X25519 + ML-KEM-768) encryption key, created on the device and stored encrypted with the vault key
  - people verify each other with a 30 digit contact code or a QR code before sharing, and sharing stops when a verified contact's key changes
  - shared folders have their own key, sent to each member encrypted for their verified key and signed by the sender
  - the owner signs the member list with roles (owner, editor, viewer), and every item is signed by its author
  - removing a member gives the folder a new key and encrypts every item again
  - revisions protect against a server that sends older member lists, items or sharing state
- `SharingError` with stable codes for every refused key, signature, member list or item.
- The building blocks are exported for other clients: contact codes and QR codes, identities, signed member lists, folder keys and signed items.

### Changed

- `changeMasterPassword` also encrypts the sharing keys and state again with the new key.
- New dependencies: `@rabbit-company/ed25519` and `@rabbit-company/x-wing`.

## 10.0.0

The version follows Passky 10. This release is a rewrite and is not compatible with 8.x.

### New

- `Passky` client for the `/api/v1` REST API of Passky Server 10, with `PasskySession` for everything that needs an account:
  - registration, sign in and username reminders
  - second factors: authenticator apps, YubiKeys, backup codes and security keys
  - session snapshots, and locking and unlocking the vault
  - every vault and account action
- `SecondFactorChallenge` answers a sign in that needs a second factor with a code, a backup code or a security key.
- Keys are derived on the device with Argon2id. One run produces the authentication hash sent to the server and a separate encryption key that never leaves the device.
- Entries are encrypted with XChaCha20-Poly1305. Every field is bound to its name and to its entry, so changed data and fields moved between entries are detected. Fields are padded, so the server only learns rough sizes. Accounts on legacy keys keep working and move to the new format with `upgradeSecurity`.
- Entries hold six item types: logins, SSH keys, PGP keys, passkeys, secure notes and payment cards.
- Sign in refuses a server that asks for weaker key derivation settings than the account uses (`KDF_DOWNGRADE`).
- Every server answer is checked before it is used.
- Every public function, class and type is documented with examples.

### Security

- Partial updates are bound to the item as the session last loaded it, so a server can not move new values into another item.
- YubiKey and security key ids are checked before they are used in a request path.
- `PasskySession.restore` only accepts http and https addresses of the REST API.
- Argon2id memory is limited to 256 MiB, so a server can not make a device run out of memory.
- Every field of an item in the new format must be present, so a server can not blank a folder, a two factor secret or the content of a key or card.
- Responses larger than 128 MiB are refused.

### Breaking changes

- `PasskyAPI` is replaced by `Passky` for Passky Server 10 and newer, and by `PasskyServer` for the legacy `?action=` API of older servers.
- `generateAuthenticationHash` and `generateEncryptionHash` are replaced by `deriveKeys`.
- `encryptPassword`, `decryptPassword`, `encryptPasswords` and `decryptPasswords` are replaced by `encryptEntry`, `decryptEntry`, `decryptEntries`, `reencryptEntries` and `encryptChanges`.
- `Blake2b`, `Argon2id`, `XChaCha20`, `Error` and `Errors` are no longer re-exported. Import the crypto libraries directly, and use `ErrorCode`, `PasskyError` and `PasskyApiError` for errors.
- The `typescript` peer dependency and the `@rabbit-company/password-entropy` dependency were removed.

### Changes

- `@rabbit-company/argon2id`, `@rabbit-company/blake2b`, `@rabbit-company/webauthn` and `@rabbit-company/xchacha20` are regular npm dependencies and are no longer bundled, so the package is 33 kB.
- Added `exports`, `types` and `sideEffects` to `package.json`.
- `PasskyServer` sends the item type and content to Passky Server 10, so items in the new format keep them on the legacy API too. New error codes `ITEMS_NEED_UPDATE` (36), `INVALID_ENCRYPTED_KIND` (307) and `INVALID_ENCRYPTED_DATA` (308).
- Updated the build tools to @rabbit-company/logger 5, bun-plugin-dts 0.4 and @types/bun 1.4.
- Tests cover key derivation, the vault, validation, the legacy API and the REST API against a local Passky Server.
