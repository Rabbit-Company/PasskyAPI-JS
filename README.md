# PasskyAPI-JS

Client library for [Passky Server](https://github.com/Rabbit-Company/Passky-Server). It talks to the server, derives keys from the master password and encrypts every entry before it leaves the device.

## Installation

```bash
bun add @rabbit-company/passky-api
```

## Usage

`Passky` talks to the REST API of Passky Server 10. It derives the keys from the master password, encrypts every entry before it is sent and checks every answer from the server.

```ts
import { Passky, PasskyApiError, emptyEntry } from "@rabbit-company/passky-api";

const passky = new Passky("https://eu.passky.org");

await passky.register({ username: "ana.novak", email: "ana@example.com", password: "4d7f2a9c1e8b" });

const knownKdf = localStorage.getItem("kdf");
const login = await passky.signIn("ana.novak", "4d7f2a9c1e8b", { knownKdf });
const session = login.session ?? (await login.secondFactor.submit({ otp: "123456" }));

if (session.kdf) localStorage.setItem("kdf", session.kdf);

const { entries } = await session.passwords();

const saved = await session.addPassword(emptyEntry({ website: "passky.org", username: "ana.novak", password: "9f3b7c21d6e4" }));
await session.movePasswords([saved.id], "Work");
```

Methods return plain values and throw `PasskyApiError` when something fails. Its `code` comes from the server or the client and never changes, so apps can react to it. Its `message` can be shown to people, and `details.field` names an invalid field.

```ts
try {
	await session.deleteAccount("master password");
} catch (error) {
	if (error instanceof PasskyApiError && error.code === "INVALID_PASSWORD") showWrongPassword();
}
```

Deleting the account or every password, changing the master password and removing a second factor ask for the master password again.

### Two factor authentication

When the account uses two factor authentication, `signIn` returns `secondFactor` instead of `session`. `secondFactor.methods` lists what the account can use: `totp`, `yubikey`, `security-key` and `backup-code`.

```ts
await login.secondFactor.submit({ otp });
await login.secondFactor.submit({ backupCode });
await login.secondFactor.useSecurityKey(authenticate);
```

Security keys are used through a function the app passes in. In browsers it is `authenticate` from `@rabbit-company/webauthn/browser`, and native apps can pass their own. Registering works the same way:

```ts
import { register } from "@rabbit-company/webauthn/browser";

const { backupCodes } = await session.addSecurityKey("Blue key", register);
```

### Ended and revoked sessions

Sessions end when they go unused for too long, when they reach their longest lifetime, or when the IP address changes. The server decides how long: on current servers a web session lasts 4 hours without requests and 24 hours at most, and a device-bound session of an app or extension 14 days and 30 days. Requests then get a new session on their own with the keys the unlocked session holds. When the account uses two factor authentication, they throw `UNAUTHORIZED` instead, and `session.renew()` returns the challenge to submit.

A session revoked from another device, or ended by a master password change, is not renewed. Requests throw `UNAUTHORIZED`, and `sessionRevoked(error)` is true. Ask for the master password and sign in again. This needs Passky Server 10.2.

```ts
import { PasskyApiError, sessionRevoked } from "@rabbit-company/passky-api";

try {
	await session.refresh();
} catch (error) {
	if (sessionRevoked(error)) showSignIn();
	else if (error instanceof PasskyApiError && error.code === "UNAUTHORIZED") await askForSecondFactor(await session.renew());
}
```

### Device-bound sessions

On Passky Server 10.2 and newer, signing in also runs a hybrid post-quantum key exchange (X448 and ML-KEM-1024) that gives the session a MAC key only this device and the server know. Every request then carries a one-time HMAC-SHA-512 proof, so a session token that leaks without the key is useless. `session.deviceBound` tells whether the server bound the session. The key is saved in `session.snapshot()`, so keep snapshots where the platform keeps secrets safe. For an endpoint the library does not wrap, `session.authorizedFetch(method, path, body)` sends the token and the proof.

### Changing networks

Every session is bound to the IP address it signed in from. An app or extension can ask at sign in to keep its session when the device changes networks, such as from Wi-Fi to mobile data:

```ts
const login = await passky.signIn("ana.novak", "4d7f2a9c1e8b", { ipBound: false });
```

The server allows it only for a device-bound session whose client reports an app or extension type, so the token still needs the key on this device. `session.ipBound` tells whether the session is bound to its IP, and the snapshot keeps it. `await session.bindToIp()` binds the session to the IP it uses now. A running session can not be loosened again. That takes a new sign in. Servers without this feature ignore the option and keep the session bound.

### Remembering key derivation settings

Store `session.kdf` after signing in and pass it as `knownKdf` next time. Sign in then fails with `KDF_DOWNGRADE` when a server offers weaker settings than the account uses.

## Legacy API

`PasskyServer` speaks the legacy `?action=` API that every Passky Server supports. Use it only for servers older than version 10.

```ts
import { ErrorCode, PasskyServer, decryptEntries, deriveKeys, emptyEntry, encryptEntry } from "@rabbit-company/passky-api";

const server = new PasskyServer("https://eu.passky.org");

const { kdf } = await server.getKdf("username");
const keys = await deriveKeys("username", "master password", kdf);
const login = await server.getToken("username", keys.authenticationHash);

if (login.error === ErrorCode.SUCCESS) {
	const session = { username: "username", token: login.token };
	const vault = await decryptEntries(login.passwords, keys.vaultKey);

	const entry = emptyEntry({ website: "passky.org", username: "me", password: "secret", folder: "Work" });
	await server.savePassword(session, await encryptEntry(entry, keys.vaultKey));
}
```

Every legacy call returns an object with `error` and `info`. When `error` is `ErrorCode.SUCCESS` the remaining fields are present. Invalid input is rejected before anything is sent.

## Entries

Every entry has nine fields, and all of them are encrypted on the device:

| Field      | Holds                                                                              |
| ---------- | ---------------------------------------------------------------------------------- |
| `website`  | The website of a login, or the title of any other item                             |
| `username` | Login username                                                                     |
| `password` | Login password, or the passphrase of a key                                         |
| `message`  | Note                                                                               |
| `folder`   | Folder name                                                                        |
| `favorite` | Favorite flag                                                                      |
| `otp`      | Two factor secret or `otpauth://` URI                                              |
| `kind`     | `login`, `ssh-key`, `pgp-key`, `passkey`, `note`, `card` or `identity`             |
| `data`     | Content that depends on `kind`, such as a key pair or card, up to 65536 characters |

A vault can also hold item types that a newer app added. They keep their `kind`, and `knownEntryKind` returns `false` for them, so an app can say that it needs an update instead of showing them as logins.

`emptyEntry` creates a login with every field empty and `validateEntry` checks the fields before they are encrypted. Besides the character limits, it checks that each field still fits once encrypted: letters with accents, other alphabets and emoji take 2 to 4 bytes each, so such text holds fewer characters. `Validate.byteLimits` lists the limit of each field in UTF-8 bytes. Servers older than 10 only store the website, username, password and note, and `getKdf` reports `entryFields: false` for them so clients can hide the rest.

## Vault index

The [Passky security whitepaper](https://github.com/Rabbit-Company/Passky-Server/blob/main/docs/security.md) describes the vault index, sharing and key derivation for people who use Passky.

With Passky Server 10.1 every vault has an index: a 16 byte BLAKE2b hash of each encrypted entry with its three times, plus a revision that grows with every change, all encrypted with the vault key. `PasskySession` keeps it up to date with every change, so a server can not drop an entry, bring back an older copy of one or roll the whole vault back without the device noticing.

```ts
const knownRevision = Number(localStorage.getItem("vault-revision") ?? 0);
const vault = await session.passwords({ knownRevision });
localStorage.setItem("vault-revision", String(session.vaultRevision));

if (!vaultIsIntact(vault.integrity)) {
	// vault.integrity: { older, missing, unexpected (entry ids), damaged }
	// Ask the person. To keep the vault as the server has it:
	localStorage.setItem("vault-revision", String(await session.acceptVault()));
}
```

- Store `session.vaultRevision` on the device after loading and after every change, and pass it back as `knownRevision`. Without it, a rollback to an older vault can not be noticed.
- The first time a vault without an index is opened, an index is built from the vault as it is.
- While the vault does not match its index, changes other than deletions fail with `VAULT_CHECK_FAILED`, so nothing is built on top of a vault the person has not reviewed. `acceptVault` protects the vault as it is now with a new index. Only call it after the person agreed.
- When two devices change the vault at the same moment, the second change is rebuilt on top of the first and sent again. When both changed the same entry, the second fails with `ITEM_CHANGED`.
- Once an account has an index, older clients can still read the vault but the server refuses their changes with `CLIENT_UPDATE_REQUIRED`.

## Key derivation

Accounts created by Passky clients before version 9 use the legacy derivation and the original XChaCha20 entry format. `kdf` is `null` for them.

New and upgraded accounts store Argon2id parameters on the server. One Argon2id run produces a master key. Keyed Blake2b turns it into the authentication hash sent to the server and a separate 256 bit encryption key that never leaves the device. Entries are encrypted with XChaCha20-Poly1305, so any change to stored data is detected. Each field is bound to its name and to the encrypted password of its entry, so a server can not move a field into another entry, and fields are padded so the server only learns rough sizes.

Clients should remember the parameters of upgraded accounts and check every login with `isKdfDowngrade`, so a server can not push an account back to weaker settings.

## Upgrading or changing the master password

```ts
await session.upgradeSecurity("master password");
await session.changeMasterPassword("master password", "new master password");
```

Both re-encrypt every entry on the device, verify the result and replace everything on the server in one transaction. Other sessions are signed out. With the legacy API the same is done by hand:

```ts
import { createKdf, deriveKeys, reencryptEntries } from "@rabbit-company/passky-api";

const kdf = createKdf();
const next = await deriveKeys("username", "new master password", kdf);
const passwords = await reencryptEntries(login.passwords, keys.vaultKey, next.vaultKey);

await server.changeMasterPassword("username", keys.authenticationHash, otp, next.authenticationHash, kdf, passwords);
```

The server replaces every entry and the login in one transaction and signs out all sessions. It refuses the change with `ErrorCode.VAULT_CHANGED` when another device added or removed an entry in the meantime.

## Sharing

Sharing is end-to-end encrypted, post-quantum and needs an upgraded account. Folder keys are sent with X-Wing (X25519 + ML-KEM-768), and every identity, member list, key and item is signed with both Ed25519 and ML-DSA-87. Each person sets it up once and shows their contact code, which others compare in person, on a call or through a channel they trust:

```ts
const sharing = await session.setUpSharing("master password");
console.log(sharing.contactCode); // "05843 19274 66310 08452 91736 25048"
```

Verify a contact with their code, or with the text of their QR code, before sharing with them:

```ts
import { emptyEntry } from "@rabbit-company/passky-api";

if (!(await sharing.verifyContact("bob.kovac", "05843 19274 66310 08452 91736 25048"))) throw new Error("The contact code does not match.");

const folderId = await sharing.create("Family", [{ username: "bob.kovac", role: "editor" }]);
await sharing.addItem(folderId, emptyEntry({ website: "bank.example", username: "ana.novak", password: "9f3b7c21d6e4" }));
```

On the next device or after signing in again, open sharing with `session.sharing()`. The other person accepts with `sharing.accept(folderId)` and reads the folder with `sharing.open(folderId)`. Everything the server returns is checked: a changed key, a member list the owner did not sign, an older version or an item from someone who may not edit throws a `SharingError`.

## Development

```bash
bun test
```

The integration tests run against a real Passky Server and look for a clone next to this repository:

```bash
git clone https://github.com/Rabbit-Company/Passky-Server.git ../Passky-Server
cd ../Passky-Server && bun install
```

Without it those tests are skipped and the rest still run. To use a checkout somewhere else, set `PASSKY_SERVER_DIR`, for example in a `.env` file, which Bun loads on its own.
