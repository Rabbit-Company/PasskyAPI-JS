# Changelog

## 10.6.0

### New

- `signIn` takes `ipBound: false` to ask for a session that keeps working when the device changes networks. Servers allow it only for device-bound sessions of apps and extensions. Older servers ignore it.
- `PasskySession.ipBound` tells whether the session is bound to its IP. `snapshot()` keeps it, and `renew()` asks for the same again.
- `PasskySession.bindToIp()` binds a session to the IP it uses now.

## 10.5.0

### New

- New item type `identity`, for a name, contact details and an address. Like cards, identities keep their content in `data`.
- `knownEntryKind(kind)` tells whether this version knows an item type.

### Changed

- Items of a type this version does not know keep their `kind`. Before, they were read as logins, and encrypting them again, such as after a master password change, turned them into logins for good. `EntryKind` now also allows other text, so check it with `knownEntryKind` before you treat an item as one of the known types.
- `validateEntry` accepts any `kind` of up to 32 lowercase letters, digits and hyphens that starts with a letter. `INVALID_ENTRY_KIND` is now only for text that can not be a type.

## 10.4.1

### Fixed

- `passwordChangedAt` of a login now moves only when its password changes. Before, any change to `data` counted as a new password, such as giving the login a name, an email or a linked app. Cards, keys, notes and other items keep their secret in `data`, so there a change to `data` still counts.
- `updatePassword` follows the same rule. Replacing an item without changing its secret keeps the date.
- Vaults without an index, which belong to accounts with legacy encryption, need Passky Server 10.1 for this. On older servers the date still moves as before.

## 10.4.0

### New

- Device-bound sessions with a hybrid post-quantum key exchange. Signing in sends an X448 and ML-KEM-1024 public key (NIST security level 5). When the server binds the session (Passky Server 10.2), both sides derive a 64 byte MAC key with HKDF-SHA-512 that never crosses the network and stays secret while either X448 or ML-KEM-1024 holds. Every request then carries a one-time `Passky-Proof` header with an HMAC-SHA-512 over the method, path, time, token and body, so a session token that leaks without the key is refused, even from the same IP. Older servers ignore the key, and then no proofs are sent.
- New dependencies: `@rabbit-company/curve448` and `@rabbit-company/ml-kem`.
- `PasskySession.deviceBound` tells whether the session is bound to this device.
- `PasskySession.authorizedFetch` sends a request with the token and, for a bound session, its proof, for endpoints the library does not wrap.
- `SessionSnapshot.device` keeps the MAC key, so a restored session keeps proving its requests. Store snapshots only where the platform keeps secrets safe, as before.
- A device whose clock is wrong corrects it with the server time and retries once.

### Changed

- A master password change keeps the new session bound to the same MAC key.

## 10.3.0

### Changed

- A session revoked from another device, or ended by a master password change, is no longer renewed on its own with the keys the session holds. Requests throw `UNAUTHORIZED`, and the app should ask for the master password and sign in again. Sessions that expired or moved to another IP address are still renewed as before. Older servers do not say why a session ended, so with them every session is renewed as before.

### New

- `sessionRevoked(error)` tells whether an error means the session was revoked rather than expired. Passky Server 10.2 sends this as `details.reason` set to `REVOKED` on its `401 UNAUTHORIZED` answer.
- `STORE_UNAVAILABLE` is the new error code Passky Server 10.2 sends with status 503 when it can not reach its session store. Retry after the seconds in `Retry-After`.

## 10.2.0

### Changed

- Sharing is now post-quantum (protocol version 2). Every signature in sharing is a hybrid of Ed25519 and ML-DSA-87 (FIPS 204, NIST category 5, the level CNSA 2.0 requires), and it is valid only when both parts verify, so forging one needs both algorithms broken:
  - identities, member lists, folder key grants and items are all signed this way
  - signing keys are 2,624 bytes (Ed25519 + ML-DSA-87 public keys) and signatures 4,691 bytes
  - folder keys are still sent with X-Wing (X25519 + ML-KEM-768), which is already post-quantum
- Version 1 identities, member lists, grants, items, contact codes and contact QR codes (`passky-contact:1:`) are refused. Contact codes change, so people verify each other again.
- Needs Passky Server 10.1, which removes version 1 sharing data. Everyone who used sharing sets it up again.
- New dependency: `@rabbit-company/ml-dsa`.
- Changes to entries now send their times, and the server stores them exactly, because they are part of each entry's hash in the vault index.
- `MAX_ENTRY_DATA` is now 65,536 characters (was 32,768), and encrypted `data` may be up to 140,000 characters (was 70,000), so post-quantum PGP keys fit in one item: an ML-DSA-87 + Ed448 key pair is about 52,000 characters. Needs Passky Server 10.1. Older servers refuse items above the old limit.

### New

- Vault index: `PasskySession` keeps an encrypted index of every entry and its times on the server, and `passwords` checks the vault against it. The result is `Vault.integrity` (`older`, `missing`, `unexpected`, `damaged`), and `vaultIsIntact` tells whether everything matched. Pass the stored `vaultRevision` as `knownRevision` to notice a vault rolled back to an older state, and call `acceptVault` once the person agreed to keep the vault as the server has it. Needs Passky Server 10.1.
- New error codes: `VAULT_CHECK_FAILED` (changes wait until the person reviewed a vault that does not match its index), `ITEM_CHANGED` (another device changed the same entry) and `CLIENT_UPDATE_REQUIRED` (from the server, for clients without vault index support).
- `itemHash`, `sealIndex`, `openIndex` and `compareVault` for clients that work with the index directly.
- `SharingClient.identityId` and the `knownIdentity` option of `PasskySession.sharing`. Store the identity together with the revision: after sharing is set up again, the lower revision of the new identity is no longer mistaken for a rollback.
- `Validate.byteLimits` and `Validate.entryData`.

### Fixed

- Text with accented letters, other alphabets or emoji passed `validateEntry` and then failed when encrypted, because the limits counted characters while the encrypted fields have a fixed size in bytes. For example, a password of 80 Cyrillic letters was accepted and then refused with `INVALID_ENCRYPTED_PASSWORD`. The website, username, password, note, folder, two factor secret and `data` checks now also count UTF-8 bytes (148 for the short fields, 7,459 for notes, 727 for two factor secrets and 104,959 for `data`), so such text gets a clear error before encryption. Plain English text keeps the character limits.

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
