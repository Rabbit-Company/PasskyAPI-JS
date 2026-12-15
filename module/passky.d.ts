import { AuthenticationResponseJSON, CreationOptionsJSON, RegistrationResponseJSON, RequestOptionsJSON } from '@rabbit-company/webauthn';

/**
 * Error codes of the legacy Passky API and of this library.
 *
 * Codes below 1000 come from Passky Server. Codes from 1000 up are raised by this library before or after
 * talking to the server, for example when an address is invalid or data can not be decrypted.
 */
export declare enum ErrorCode {
	SUCCESS = 0,
	USER_NOT_FOUND = 1,
	PASSWORD_INCORRECT = 2,
	DATABASE_INSERT_FAILED = 3,
	USERNAME_TAKEN = 4,
	INVALID_PASSWORD_HASH = 5,
	INVALID_EMAIL = 6,
	NO_SAVED_PASSWORDS = 8,
	PASSWORD_NOT_OWNED = 10,
	DATABASE_DELETE_FAILED = 11,
	INVALID_USERNAME = 12,
	DATABASE_UPDATE_FAILED = 13,
	INVALID_JSON = 14,
	SERVER_FULL = 15,
	PASSWORD_LIMIT_REACHED = 16,
	EMAIL_NOT_FOUND = 17,
	INVALID_OTP = 19,
	YUBIKEY_LIMIT_REACHED = 20,
	YUBIKEY_ALREADY_LINKED = 21,
	INVALID_YUBIKEY_OTP = 23,
	YUBIKEY_NOT_LINKED = 24,
	INVALID_TOKEN = 25,
	TWO_FACTOR_ALREADY_ENABLED = 26,
	TWO_FACTOR_NOT_ENABLED = 27,
	MAIL_DISABLED = 28,
	INVALID_LICENSE = 29,
	LICENSE_ALREADY_USED = 30,
	REPORT_NOT_READY = 31,
	REPORTS_DISABLED = 32,
	STATS_DISABLED = 33,
	VAULT_CHANGED = 34,
	INVALID_KDF = 35,
	ITEMS_NEED_UPDATE = 36,
	INVALID_ENCRYPTED_WEBSITE = 300,
	INVALID_ENCRYPTED_USERNAME = 301,
	INVALID_ENCRYPTED_PASSWORD = 302,
	INVALID_ENCRYPTED_MESSAGE = 303,
	INVALID_ENCRYPTED_FOLDER = 304,
	INVALID_ENCRYPTED_FAVORITE = 305,
	INVALID_ENCRYPTED_OTP = 306,
	INVALID_ENCRYPTED_KIND = 307,
	INVALID_ENCRYPTED_DATA = 308,
	ACTION_MISSING = 400,
	INVALID_ACTION = 401,
	MISSING_FIELDS = 403,
	API_UNAVAILABLE = 404,
	TOO_MANY_REQUESTS = 429,
	DATABASE_UNAVAILABLE = 505,
	MAIL_SERVER_UNAVAILABLE = 506,
	FORBIDDEN = 999,
	SERVER_UNREACHABLE = 1000,
	INVALID_RESPONSE = 1001,
	INVALID_SERVER_URL = 1002,
	INVALID_WEBSITE = 1003,
	INVALID_ENTRY_USERNAME = 1004,
	INVALID_ENTRY_PASSWORD = 1005,
	INVALID_ENTRY_MESSAGE = 1006,
	UNSAFE_KDF = 1007,
	DECRYPTION_FAILED = 1008,
	KEY_DERIVATION_FAILED = 1009,
	UNSUPPORTED_SERVER = 1010,
	KDF_DOWNGRADE = 1011,
	INVALID_FOLDER = 1012,
	INVALID_OTP_SECRET = 1013,
	INVALID_ENTRY_KIND = 1014,
	INVALID_ENTRY_DATA = 1015
}
/**
 * Returns a readable English message for an error code.
 *
 * @param code - The error code.
 * @returns A message for codes raised by this library, or `Server error <code>.` for server codes.
 *
 * @example
 * ```ts
 * errorMessage(ErrorCode.SERVER_UNREACHABLE); // "Server is unreachable."
 * ```
 */
export declare function errorMessage(code: ErrorCode): string;
/** An error from the legacy API helpers or the vault functions, carrying an {@link ErrorCode}. */
export declare class PasskyError extends Error {
	readonly code: ErrorCode;
	/**
	 * Creates an error with the message of its code.
	 *
	 * @param code - Why the operation failed.
	 */
	constructor(code: ErrorCode);
}
/** The result of a legacy API call that failed. */
export interface Failure {
	/** Why the call failed. Never {@link ErrorCode.SUCCESS}. */
	error: Exclude<ErrorCode, ErrorCode.SUCCESS>;
	/** A readable description of the error. */
	info: string;
}
/**
 * The result of a legacy API call: either success with the extra fields `T`, or a {@link Failure}.
 *
 * @example
 * ```ts
 * import { ErrorCode, PasskyServer } from "@rabbit-company/passky-api";
 *
 * const result = await new PasskyServer("https://eu.passky.org").getInfo();
 * if (result.error === ErrorCode.SUCCESS) console.log(result.version);
 * ```
 */
export type Result<T extends object = object> = ({
	error: ErrorCode.SUCCESS;
	info: string;
} & T) | Failure;
/**
 * The key that encrypts a vault.
 *
 * `legacy` keys belong to accounts that were never upgraded and use the original unauthenticated XChaCha20.
 * `xchacha20poly1305` keys are 32 bytes and use authenticated XChaCha20-Poly1305. Every field is padded, so the server
 * only learns rough sizes, and bound to its name and to the encrypted password of its item, so a field can not be moved
 * to another item.
 */
export type VaultKey = {
	format: "legacy";
	key: string;
} | {
	format: "xchacha20poly1305";
	key: Uint8Array;
};
/** Every item type this version knows. A vault can also hold types that a newer app added. */
export declare const entryKinds: readonly [
	"login",
	"ssh-key",
	"pgp-key",
	"passkey",
	"note",
	"card",
	"identity"
];
/**
 * The type of an item: a login, SSH key, PGP key, passkey, secure note, payment card or identity. Any other text is a
 * type that a newer app added. Show such an item as one that needs an update, and never as a login.
 */
export type EntryKind = (typeof entryKinds)[number] | (string & {});
/**
 * Whether this version knows an item type.
 *
 * @param kind - The {@link Entry.kind} of an item.
 * @returns `false` for types that a newer app added.
 */
export declare function knownEntryKind(kind: string): kind is (typeof entryKinds)[number];
/** Most characters the `data` field of an item may hold before encryption. */
export declare const MAX_ENTRY_DATA = 65536;
/** A decrypted vault item. Create one with {@link emptyEntry}. */
export interface Entry {
	/** Website for logins, or the title of other items. */
	website: string;
	/** Login username. Empty for items that are not logins. */
	username: string;
	/** Login password, or the passphrase of a key. */
	password: string;
	/** Free text note. */
	message: string;
	/** Folder name, or empty for no folder. */
	folder: string;
	/** Whether the item is a favorite. */
	favorite: boolean;
	/** Two factor secret or `otpauth://` URI of a login. */
	otp: string;
	/** The item type. */
	kind: EntryKind;
	/** Type specific content as text, for example a JSON key pair or card. */
	data: string;
}
/** When an item was created and changed, as ISO 8601 times set by the server. */
export interface EntryTimes {
	/** When the item was created. */
	createdAt?: string;
	/** When the item last changed. */
	updatedAt?: string;
	/** When the password of a login last changed, or the password or `data` of any other item. Moving an item to a folder or giving a login a name does not count. */
	passwordChangedAt?: string;
}
/**
 * Picks the valid {@link EntryTimes} out of an object, dropping anything that is not a parseable time.
 *
 * @param value - An object that may hold `createdAt`, `updatedAt` and `passwordChangedAt`.
 * @returns Only the fields that are valid times.
 */
export declare function entryTimes(value: Partial<Record<keyof EntryTimes, unknown>>): EntryTimes;
/** A decrypted item stored on the server. */
export interface StoredEntry extends Entry, EntryTimes {
	/** The server's id for this item. */
	id: number;
}
/** An item as the server stores it: every field encrypted. Optional fields may be empty. */
export interface EncryptedEntry {
	/** Encrypted {@link Entry.website}. */
	website: string;
	/** Encrypted {@link Entry.username}. */
	username: string;
	/** Encrypted {@link Entry.password}. */
	password: string;
	/** Encrypted {@link Entry.message}. */
	message: string;
	/** Encrypted {@link Entry.folder}, or empty. */
	folder: string;
	/** Encrypted {@link Entry.favorite}, or empty. */
	favorite: string;
	/** Encrypted {@link Entry.otp}, or empty. */
	otp: string;
	/** Encrypted {@link Entry.kind}, or empty for logins written by older clients. */
	kind: string;
	/** Encrypted {@link Entry.data}, or empty. */
	data: string;
}
/** An encrypted item stored on the server. */
export interface StoredEncryptedEntry extends EncryptedEntry, EntryTimes {
	/** The server's id for this item. */
	id: number;
}
/** The result of {@link decryptEntries}. */
export interface DecryptedVault {
	/** Items that decrypted correctly. */
	entries: StoredEntry[];
	/** Ids of items that could not be decrypted, for example because they were changed on the server. */
	damaged: number[];
}
/** The names of every encrypted item field, in storage order. */
export declare const entryFields: (keyof EncryptedEntry)[];
/**
 * Creates a login with every field empty, then applies `changes`.
 *
 * @param changes - Fields to set.
 * @returns A complete {@link Entry}.
 *
 * @example
 * ```ts
 * const login = emptyEntry({ website: "github.com", username: "ana.novak", password: "4d7f2a9c1e8b" });
 * const note = emptyEntry({ website: "Home", kind: "note", data: JSON.stringify({ text: "Alarm code 4821" }) });
 * ```
 */
export declare function emptyEntry(changes?: Partial<Entry>): Entry;
/**
 * Checks the fields of an item before it is encrypted.
 *
 * @param entry - The fields to check. Missing fields are skipped.
 * @returns The {@link ErrorCode} of the first invalid field, or `null` when everything is valid.
 *
 * @example
 * ```ts
 * validateEntry({ website: "x" }); // ErrorCode.INVALID_WEBSITE
 * validateEntry(emptyEntry({ website: "github.com", username: "ana.novak", password: "4d7f2a9c1e8b" })); // null
 * ```
 */
export declare function validateEntry(entry: Partial<Entry>): ErrorCode | null;
/**
 * Validates and encrypts every field of an item.
 *
 * @param entry - The item to encrypt.
 * @param key - The vault key from {@link deriveKeys} or a session.
 * @returns The encrypted item, ready to send to the server.
 * @throws {PasskyError} When a field is invalid or too long once encrypted.
 *
 * @example
 * ```ts
 * import { createKdf, deriveKeys, emptyEntry, encryptEntry } from "@rabbit-company/passky-api";
 *
 * const { vaultKey } = await deriveKeys("ana.novak", "4d7f2a9c1e8b", createKdf());
 * const encrypted = await encryptEntry(emptyEntry({ website: "github.com", username: "ana.novak", password: "4d7f2a9c1e8b" }), vaultKey);
 * ```
 */
export declare function encryptEntry(entry: Entry, key: VaultKey): Promise<EncryptedEntry>;
/**
 * Checks and decrypts every field of an item. A stored item keeps its id and times.
 *
 * @param entry - The encrypted item.
 * @param key - The vault key it was encrypted with.
 * @returns The decrypted item.
 * @throws {PasskyError} With {@link ErrorCode.DECRYPTION_FAILED} when any field was changed or the key is wrong.
 *
 * @example
 * ```ts
 * import { createKdf, decryptEntry, deriveKeys, emptyEntry, encryptEntry } from "@rabbit-company/passky-api";
 *
 * const { vaultKey } = await deriveKeys("ana.novak", "4d7f2a9c1e8b", createKdf());
 * const encrypted = await encryptEntry(emptyEntry({ website: "github.com", username: "ana.novak", password: "4d7f2a9c1e8b" }), vaultKey);
 * const entry = await decryptEntry(encrypted, vaultKey);
 * ```
 */
export declare function decryptEntry(entry: StoredEncryptedEntry, key: VaultKey): Promise<StoredEntry>;
/**
 * Checks and decrypts every field of an item.
 *
 * @param entry - The encrypted item.
 * @param key - The vault key it was encrypted with.
 * @returns The decrypted item.
 * @throws {PasskyError} With {@link ErrorCode.DECRYPTION_FAILED} when any field was changed or the key is wrong.
 */
export declare function decryptEntry(entry: EncryptedEntry, key: VaultKey): Promise<Entry>;
/**
 * Decrypts a whole vault. Items that fail to decrypt are reported in `damaged` instead of stopping the rest.
 *
 * @param entries - Encrypted items from the server.
 * @param key - The vault key.
 * @returns The decrypted items and the ids of damaged ones.
 *
 * @example
 * ```ts
 * import { decryptEntries, type StoredEncryptedEntry, type VaultKey } from "@rabbit-company/passky-api";
 *
 * async function open(stored: StoredEncryptedEntry[], vaultKey: VaultKey) {
 * 	const { entries, damaged } = await decryptEntries(stored, vaultKey);
 * 	if (damaged.length > 0) console.warn(`${damaged.length} items could not be decrypted`);
 * 	return entries;
 * }
 * ```
 */
export declare function decryptEntries(entries: StoredEncryptedEntry[], key: VaultKey): Promise<DecryptedVault>;
/**
 * Encrypts every item with a new key, for example after a master password change or an upgrade from a legacy key.
 * Each result is decrypted again and compared before it is returned.
 *
 * @param entries - Encrypted items from the server.
 * @param from - The current vault key.
 * @param to - The new vault key.
 * @returns The items encrypted with `to`, keeping their ids.
 * @throws {PasskyError} When any item fails to decrypt or does not survive the round trip, so nothing is lost.
 */
export declare function reencryptEntries(entries: StoredEncryptedEntry[], from: VaultKey, to: VaultKey): Promise<StoredEncryptedEntry[]>;
/**
 * Validates and encrypts only the fields that changed, for a partial update. The fields are bound to `current`, so
 * they only decrypt as part of that item. A new password changes what every field is bound to, so then the whole item
 * is encrypted again.
 *
 * @param changes - The changed fields.
 * @param key - The vault key.
 * @param current - The item as it is stored, as this device last decrypted it.
 * @returns The encrypted fields, or every field when the password changed.
 * @throws {PasskyError} When a field is invalid or too long once encrypted, or `current` does not decrypt.
 *
 * @example
 * ```ts
 * import { createKdf, deriveKeys, emptyEntry, encryptChanges, encryptEntry } from "@rabbit-company/passky-api";
 *
 * const { vaultKey } = await deriveKeys("ana.novak", "4d7f2a9c1e8b", createKdf());
 * const stored = await encryptEntry(emptyEntry({ website: "github.com", username: "ana.novak", password: "4d7f2a9c1e8b" }), vaultKey);
 * const changes = await encryptChanges({ folder: "Work", favorite: true }, vaultKey, stored);
 * ```
 */
export declare function encryptChanges(changes: Partial<Entry>, key: VaultKey, current: EncryptedEntry): Promise<Partial<EncryptedEntry>>;
/** Argon2id parameters of an account, as stored in its `kdf` string. */
export interface KdfParameters {
	/** Memory cost in KiB. */
	memory: number;
	/** Number of passes over the memory. */
	iterations: number;
	/** Number of lanes. */
	parallelism: number;
	/** Random salt, 22 base64 characters. */
	salt: string;
}
/** The keys derived from a master password. Neither ever leaves the device. */
export interface AccountKeys {
	/** 128 hexadecimal characters sent to the server instead of the master password. */
	authenticationHash: string;
	/** The key that encrypts and decrypts the vault. */
	vaultKey: VaultKey;
}
/** Argon2id parameters for new accounts: 64 MiB of memory, 3 iterations and 4 lanes. */
export declare const DEFAULT_KDF: {
	readonly memory: 65536;
	readonly iterations: 3;
	readonly parallelism: 4;
};
/** The smallest and largest Argon2id parameters this library and Passky Server accept. */
export declare const KDF_LIMITS: {
	readonly memory: {
		readonly min: 19456;
		readonly max: 262144;
	};
	readonly iterations: {
		readonly min: 2;
		readonly max: 16;
	};
	readonly parallelism: {
		readonly min: 1;
		readonly max: 16;
	};
};
/**
 * Parses an Argon2id `kdf` string and checks it against {@link KDF_LIMITS}.
 *
 * @param kdf - A string like `$argon2id$v=19$m=65536,t=3,p=4$<salt>`.
 * @returns The parameters, or `null` when the string is malformed or outside the limits.
 *
 * @example
 * ```ts
 * parseKdf(createKdf()); // { memory: 65536, iterations: 3, parallelism: 4, salt: "..." }
 * parseKdf("$argon2id$v=19$m=1024,t=1,p=1$c29tZXNhbHRzb21lc2FsdA"); // null, too weak
 * ```
 */
export declare function parseKdf(kdf: string): KdfParameters | null;
/**
 * Builds the `kdf` string for a set of parameters.
 *
 * @param parameters - Memory, iterations, parallelism and salt.
 * @returns The `kdf` string.
 */
export declare function formatKdf({ memory, iterations, parallelism, salt }: KdfParameters): string;
/**
 * Creates a `kdf` string with a new random salt, for a new account or a new master password.
 *
 * @param parameters - Argon2id costs. Defaults to {@link DEFAULT_KDF}.
 * @returns The `kdf` string. Throws a {@link PasskyError} with {@link ErrorCode.UNSAFE_KDF} when the costs are outside {@link KDF_LIMITS}.
 *
 * @example
 * ```ts
 * const kdf = createKdf(); // "$argon2id$v=19$m=65536,t=3,p=4$..."
 * ```
 */
export declare function createKdf(parameters?: Omit<KdfParameters, "salt">): string;
/**
 * Checks whether the server offers weaker key derivation than the device saw for this account before.
 *
 * Refusing a downgrade stops a malicious server from making the authentication hash cheaper to brute force.
 *
 * @param known - The `kdf` this device saw last, or `null` when it never signed in.
 * @param offered - The `kdf` the server sends now.
 * @returns `true` when the offered parameters are weaker or missing.
 */
export declare function isKdfDowngrade(known: string | null, offered: string | null): boolean;
/**
 * Derives the authentication hash and the vault key from a master password.
 *
 * Accounts with a `kdf` use Argon2id with those parameters and BLAKE2b to split the result into two keys.
 * Accounts without one (`null`) use the original Passky derivation.
 *
 * @param username - The account username.
 * @param password - The master password.
 * @param kdf - The account's `kdf` string, or `null` for accounts that were never upgraded.
 * @returns The derived keys. Throws a {@link PasskyError} when the parameters are unsafe or memory runs out.
 *
 * @example
 * ```ts
 * const keys = await deriveKeys("ana.novak", "4d7f2a9c1e8b", createKdf());
 * keys.authenticationHash; // 128 hexadecimal characters
 * ```
 */
export declare function deriveKeys(username: string, password: string, kdf: string | null): Promise<AccountKeys>;
/** A signed in legacy API session. */
export interface Session {
	/** The account username. */
	username: string;
	/** The session token from {@link PasskyServer.getToken}. */
	token: string;
}
/** Public information about a Passky server. */
export interface ServerInfo {
	/** Server version. */
	version: string;
	/** Country code where the server runs. */
	location: string;
	/** Number of accounts. */
	users: number;
	/** Most accounts the server accepts, or a negative number for no limit. */
	maxUsers: number;
	/** Number of stored items across all accounts. */
	passwords: number;
	/** Most items a free account may store. */
	maxPasswords: number;
}
/** Load of a Passky server, when its owner made stats public. */
export interface ServerStats {
	/** CPU load. */
	cpu: number;
	/** Number of CPU cores. */
	cores: number;
	/** Used memory in bytes. */
	memoryUsed: number;
	/** Total memory in bytes. */
	memoryTotal: number;
	/** Used disk space in bytes. */
	diskUsed: number;
	/** Total disk space in bytes. */
	diskTotal: number;
}
/** Anonymous usage report of a Passky server, when its owner made reports public. */
export interface ServerReport {
	/** Accounts used recently. */
	activeUsers: number;
	/** New accounts per day. */
	results: {
		date: string;
		newcomers: number;
	}[];
}
/** What the legacy API returns after signing in. */
export interface Login {
	/** Session token for the following calls. */
	token: string;
	/** The account's key derivation parameters, or `null` for accounts that were never upgraded. */
	kdf: string | null;
	/** Whether an authenticator app is required. */
	twoFactor: boolean;
	/** Public ids of linked YubiKeys. */
	yubiKeys: string[];
	/** Most items this account may store. */
	maxPasswords: number;
	/** When premium ends, as `YYYY-MM-DD`, or `null`. */
	premiumExpires: string | null;
	/** The encrypted vault. */
	passwords: StoredEncryptedEntry[];
}
/** A new authenticator app setup from the legacy API. */
export interface TwoFactorSetup {
	/** Base32 secret to enter in the authenticator app. */
	secret: string;
	/** `otpauth://` URI to show as a QR code. */
	uri: string;
	/** One time backup codes. */
	backupCodes: string[];
}
/** The account limits after redeeming a premium license. */
export interface Premium {
	/** Most items the account may store now. */
	maxPasswords: number;
	/** When premium ends, as `YYYY-MM-DD`. */
	premiumExpires: string;
}
/** How many items an import stored. */
export interface ImportSummary {
	/** Items stored. */
	imported: number;
	/** Items the server refused. */
	failed: number;
}
/**
 * Client for the legacy Passky API (`?action=...`), spoken by every Passky Server version.
 *
 * Every method validates its input first and resolves to a {@link Result}. Calls never throw for server errors.
 * New code should use {@link Passky} and the REST API when the server supports it.
 *
 * @example
 * ```ts
 * import { ErrorCode, PasskyServer } from "@rabbit-company/passky-api";
 *
 * const server = new PasskyServer("https://eu.passky.org");
 * const info = await server.getInfo();
 * if (info.error === ErrorCode.SUCCESS) console.log(info.version);
 * ```
 */
export declare class PasskyServer {
	readonly url: string;
	/**
	 * Creates a client for one server.
	 *
	 * @param url - The server address, for example `https://eu.passky.org`.
	 */
	constructor(url: string);
	/** Reads public information about the server. */
	getInfo(): Promise<Result<ServerInfo>>;
	/** Reads the server load, when the owner made it public. */
	getStats(): Promise<Result<ServerStats>>;
	/** Reads the anonymous usage report, when the owner made it public. */
	getReport(): Promise<Result<ServerReport>>;
	/**
	 * Reads the key derivation parameters of an account before signing in.
	 *
	 * @param username - The account username.
	 * @returns The `kdf` string (or `null` for the original derivation) and whether the server stores item types.
	 */
	getKdf(username: string): Promise<Result<{
		kdf: string | null;
		entryFields: boolean;
	}>>;
	/**
	 * Creates an account.
	 *
	 * @param username - 6 to 30 letters, digits, dots or underscores.
	 * @param authenticationHash - From {@link deriveKeys}.
	 * @param email - Used only for username reminders.
	 * @param kdf - From {@link createKdf}, or `null` for the original derivation.
	 */
	createAccount(username: string, authenticationHash: string, email: string, kdf: string | null): Promise<Result>;
	/**
	 * Signs in and loads the encrypted vault.
	 *
	 * @param username - The account username.
	 * @param authenticationHash - From {@link deriveKeys}.
	 * @param otp - Authenticator app code or YubiKey OTP, when the account uses one.
	 */
	getToken(username: string, authenticationHash: string, otp?: string): Promise<Result<Login>>;
	/** Loads the encrypted vault again. */
	getPasswords(session: Session): Promise<Result<{
		passwords: StoredEncryptedEntry[];
	}>>;
	/** Stores a new encrypted item from {@link encryptEntry}. */
	savePassword(session: Session, encrypted: EncryptedEntry): Promise<Result>;
	/** Replaces a stored item with a new encrypted version. */
	editPassword(session: Session, encrypted: StoredEncryptedEntry): Promise<Result>;
	/** Deletes one item by id. */
	deletePassword(session: Session, id: number): Promise<Result>;
	/** Deletes every item of the account. */
	deletePasswords(session: Session): Promise<Result>;
	/** Stores many encrypted items at once. */
	importPasswords(session: Session, encrypted: EncryptedEntry[]): Promise<Result<ImportSummary>>;
	/** Deletes the account and all of its items. */
	deleteAccount(session: Session): Promise<Result>;
	/** Starts an authenticator app setup and returns its secret and backup codes. */
	enableTwoFactor(session: Session): Promise<Result<TwoFactorSetup>>;
	/** Removes the authenticator app. */
	disableTwoFactor(session: Session): Promise<Result>;
	/** Links a YubiKey with one of its OTP codes. */
	addYubiKey(session: Session, otp: string): Promise<Result<{
		yubiKeys: string[];
		backupCodes: string[];
	}>>;
	/** Unlinks a YubiKey with one of its OTP codes. */
	removeYubiKey(session: Session, otp: string): Promise<Result<{
		yubiKeys: string[];
	}>>;
	/** Emails the usernames registered with an address, when the server sends mail. */
	forgotUsername(email: string): Promise<Result>;
	/** Redeems a premium license key. */
	upgradeAccount(session: Session, license: string): Promise<Result<Premium>>;
	/**
	 * Changes the master password and stores every item re-encrypted with the new key in one step.
	 *
	 * @param username - The account username.
	 * @param authenticationHash - Derived from the current master password.
	 * @param otp - Second factor code, when the account uses one.
	 * @param newAuthenticationHash - Derived from the new master password.
	 * @param kdf - The new key derivation parameters.
	 * @param encrypted - Every item re-encrypted with {@link reencryptEntries}. The server refuses a partial vault.
	 */
	changeMasterPassword(username: string, authenticationHash: string, otp: string, newAuthenticationHash: string, kdf: string, encrypted: StoredEncryptedEntry[]): Promise<Result>;
}
/**
 * Input checks that match what Passky Server accepts. Each function returns `true` when the value is valid.
 *
 * @example
 * ```ts
 * Validate.masterUsername("ana.novak"); // true
 * Validate.serverUrl("https://eu.passky.org"); // URL object
 * Validate.serverUrl("javascript:alert(1)"); // null
 * ```
 */
export declare namespace Validate {
	/**
	 * The most UTF-8 bytes each item field holds once encrypted and padded. Letters such as č or ж take 2 bytes and many
	 * emoji 4, so a value within the character limit can still be too long to store.
	 */
	const byteLimits: {
		readonly website: 148;
		readonly username: 148;
		readonly password: 148;
		readonly message: 7459;
		readonly folder: 148;
		readonly otpSecret: 727;
		readonly entryData: 104959;
	};
	/**
	 * Parses a server address. Only `http` and `https` URLs without credentials, query or fragment are accepted.
	 *
	 * @param value - The address the user entered.
	 * @returns The parsed URL, or `null` when it is not a safe server address.
	 */
	function serverUrl(value: string): URL | null;
	/** Checks an account username: 6 to 30 letters, digits, dots or underscores. */
	function masterUsername(username: string): boolean;
	/** Checks that a master password has at least 8 characters. */
	function masterPassword(password: string): boolean;
	/** Checks a 128 character hexadecimal hash, the format of the authentication hash sent to the server. */
	function hash(hash: string): boolean;
	/** Checks an email address the way the server does, at most 200 characters. */
	function email(email: string): boolean;
	/** Checks a second factor code: empty, 6 digits from an authenticator app, or a 44 character YubiKey OTP. */
	function otp(otp: string): boolean;
	/** Checks a legacy API session token: 64 letters or digits. */
	function token(token: string): boolean;
	/** Checks a website or item title: 2 to 100 characters and at most 148 bytes as UTF-8. */
	function website(website: string): boolean;
	/** Checks the username stored in a login: 2 to 100 characters and at most 148 bytes as UTF-8. */
	function username(username: string): boolean;
	/** Checks the password stored in a login: 2 to 100 characters and at most 148 bytes as UTF-8. */
	function password(password: string): boolean;
	/** Checks a note: at most 5000 characters and 7459 bytes as UTF-8. */
	function message(message: string): boolean;
	/** Checks a folder name: at most 64 characters and 148 bytes as UTF-8, without line breaks or other control characters. */
	function folder(folder: string): boolean;
	/** Checks a stored two factor secret or `otpauth://` URI: at most 256 characters and 727 bytes as UTF-8, without control characters. */
	function otpSecret(secret: string): boolean;
	/** Checks the content of an item that is not a login, such as a key pair or card: at most 65536 characters and 104959 bytes as UTF-8. */
	function entryData(data: string): boolean;
	/** Checks a stored item id: a positive safe integer. */
	function passwordId(id: unknown): id is number;
	/** Checks a YubiKey OTP: 44 modhex characters. */
	function yubiKey(otp: string): boolean;
	/** Checks the length of a premium license key: 29 characters. */
	function license(license: string): boolean;
	/**
	 * Checks an encrypted field before it is sent: at least 36 characters, at most `maximum`, and no spaces.
	 *
	 * @param value - The encrypted text.
	 * @param maximum - The longest length the server stores for this field.
	 */
	function encryptedField(value: string, maximum: number): boolean;
}
/** Stable codes of {@link SharingError}. */
export type SharingErrorCode = "LEGACY_KEY" | "INVALID_IDENTITY" | "CONTACT_MISMATCH" | "UNVERIFIED_CONTACT" | "KEY_CHANGED" | "INVALID_MANIFEST" | "ROLLBACK" | "NOT_A_MEMBER" | "NOT_ALLOWED" | "INVALID_GRANT" | "INVALID_ITEM";
/** A sharing check failed. The code says which one, so apps can show the right message. */
export declare class SharingError extends Error {
	readonly code: SharingErrorCode;
	/**
	 * Creates a sharing error.
	 *
	 * @param code - Which check failed.
	 * @param message - Readable description.
	 */
	constructor(code: SharingErrorCode, message: string);
}
/** The public part of a sharing identity, as the server stores and hands it out. */
export interface IdentityBundle {
	/** Protocol version. Version 1 used Ed25519 alone and is no longer accepted. */
	version: 2;
	/** Owner of the identity, in lower case. */
	username: string;
	/** Hybrid Ed25519 + ML-DSA-87 public key in base64. */
	signingKey: string;
	/** X-Wing public key in base64. */
	encryptionKey: string;
}
/** An identity as stored on the server: the public bundle, its self-signature and the encrypted secret keys. */
export interface IdentityRecord {
	/** The public keys. */
	bundle: IdentityBundle;
	/** Hybrid Ed25519 + ML-DSA-87 signature of the bundle by its own signing key, in base64. */
	signature: string;
	/** The secret keys, encrypted with the owner's vault key. Readable only by the owner. */
	secrets: string;
}
/** Someone's public sharing keys. Only share with a contact after {@link matchesContactCode} or {@link matchesContactQr} confirmed it. */
export interface Contact {
	/** Username in lower case. */
	username: string;
	/** Hybrid Ed25519 + ML-DSA-87 public key. */
	signingKey: Uint8Array;
	/** X-Wing public key. */
	encryptionKey: Uint8Array;
}
/** Your own sharing identity with its secret keys. Keep it in memory only. */
export interface Identity extends Contact {
	/** Hybrid Ed25519 + ML-DSA-87 secret key. */
	signingSecret: Uint8Array;
	/** X-Wing secret key. */
	encryptionSecret: Uint8Array;
}
/**
 * Creates a new sharing identity for an account: a hybrid Ed25519 + ML-DSA-87 signing key and an X-Wing encryption key.
 *
 * @param username - The account's username.
 * @param vaultKey - The account's vault key. Legacy keys are refused, upgrade the account first.
 * @returns The identity for this session and the record to store on the server.
 * @throws {SharingError} With `LEGACY_KEY` for accounts that were never upgraded.
 */
export declare function createIdentity(username: string, vaultKey: VaultKey): Promise<{
	identity: Identity;
	record: IdentityRecord;
}>;
/**
 * Checks a public identity record: the username, the key sizes and the self-signature. This proves the keys belong
 * together, not who owns them. Compare the contact code with the person before sharing.
 *
 * @param record - The record from the server.
 * @param username - The username it was requested for.
 * @returns The contact's public keys.
 * @throws {SharingError} With `INVALID_IDENTITY` when anything does not match.
 */
export declare function readContact(record: Pick<IdentityRecord, "bundle" | "signature">, username: string): Promise<Contact>;
/**
 * Opens your own identity record with the vault key and checks that the secret keys belong to the public ones.
 *
 * @param record - The record from the server.
 * @param username - The account's username.
 * @param vaultKey - The account's vault key.
 * @returns The identity with its secret keys.
 * @throws {SharingError} With `INVALID_IDENTITY` when the record was changed or belongs to someone else.
 */
export declare function openIdentity(record: IdentityRecord, username: string, vaultKey: VaultKey): Promise<Identity>;
/**
 * The 32 byte fingerprint of a contact, from the username and the signing key.
 *
 * @param contact - The contact.
 * @returns The fingerprint.
 */
export declare function fingerprint(contact: Pick<Contact, "username" | "signingKey">): Uint8Array;
/**
 * The 30 digit contact code people compare to verify each other, shown as six groups of five digits.
 *
 * @param contact - The contact, or your own identity.
 * @returns For example `05843 19274 66310 08452 91736 25048`.
 *
 * @example
 * ```ts
 * import { contactCode, createIdentity, createKdf, deriveKeys } from "@rabbit-company/passky-api";
 *
 * const { vaultKey } = await deriveKeys("ana.novak", "4d7f2a9c1e8b", createKdf());
 * const { identity } = await createIdentity("ana.novak", vaultKey);
 * contactCode(identity); // six groups of five digits
 * ```
 */
export declare function contactCode(contact: Pick<Contact, "username" | "signingKey">): string;
/**
 * Checks a contact code that the person read out or sent you. Spaces and separators are ignored.
 *
 * @param contact - The contact the server returned.
 * @param code - The code from the person.
 * @returns `true` when it matches.
 */
export declare function matchesContactCode(contact: Pick<Contact, "username" | "signingKey">, code: string): boolean;
/**
 * The text to put into a QR code so another device can verify this contact without typing.
 *
 * @param contact - The contact, or your own identity.
 * @returns A `passky-contact:` string with the username and the full fingerprint.
 */
export declare function contactQr(contact: Pick<Contact, "username" | "signingKey">): string;
/**
 * Checks a scanned contact QR code against the contact the server returned.
 *
 * @param contact - The contact the server returned.
 * @param qr - The scanned text.
 * @returns `true` when the username and the full fingerprint match.
 */
export declare function matchesContactQr(contact: Pick<Contact, "username" | "signingKey">, qr: string): boolean;
/**
 * Reads the username out of a scanned contact QR code, to look the contact up on the server.
 *
 * @param qr - The scanned text.
 * @returns The username, or `null` when it is not a Passky contact code.
 */
export declare function contactQrUsername(qr: string): string | null;
/** What a member of a shared folder may do. Owners manage members, editors change items, viewers only read. */
export type Role = "owner" | "editor" | "viewer";
/** One member in a {@link Manifest}. */
export interface Member {
	/** Username in lower case. */
	username: string;
	/** The member's hybrid Ed25519 + ML-DSA-87 public key in base64, as the owner verified it. */
	signingKey: string;
	/** What the member may do. */
	role: Role;
}
/** The member list of a shared folder, signed by its owner. */
export interface Manifest {
	/** Protocol version. Version 1 used Ed25519 alone and is no longer accepted. */
	version: 2;
	/** Random id chosen by the owner's device. */
	folderId: string;
	/** Grows by one with every change, so an older list can be refused. */
	revision: number;
	/** Grows by one every time the folder key is replaced. */
	epoch: number;
	/** Username of the owner. */
	owner: string;
	/** Every member, the owner included. */
	members: Member[];
	/** Hash of the previous signed list in base64, or `null` for the first one. */
	previous: string | null;
}
/** A {@link Manifest} with the owner's signature. */
export interface SignedManifest {
	/** The member list. */
	manifest: Manifest;
	/** The owner's hybrid Ed25519 + ML-DSA-87 signature in base64. */
	signature: string;
}
/** A folder key encrypted for one member with X-Wing and signed by the sender. */
export interface Grant {
	/** The folder it opens. */
	folderId: string;
	/** The key epoch it opens. */
	epoch: number;
	/** Who can open it. */
	recipient: string;
	/** Who made it. */
	sender: string;
	/** The X-Wing ciphertext in base64. */
	ciphertext: string;
	/** The folder key, encrypted with the key derived from the X-Wing secret. */
	key: string;
	/** The sender's hybrid Ed25519 + ML-DSA-87 signature in base64. */
	signature: string;
}
/** A shared item: its encrypted fields, who wrote it and their signature. */
export interface SignedItem {
	/** Random id chosen by the device that created the item. */
	uid: string;
	/** The folder it belongs to. */
	folderId: string;
	/** The folder key epoch it is encrypted with. */
	epoch: number;
	/** Grows by one with every change, so an older version can be refused. */
	revision: number;
	/** Username of the member who wrote this version. */
	author: string;
	/** The encrypted fields, in the normal item format under the folder key. */
	entry: EncryptedEntry;
	/** The author's hybrid Ed25519 + ML-DSA-87 signature in base64. */
	signature: string;
}
/** Someone to add to a folder: a verified contact and their role. */
export interface Invitee {
	/** The contact, verified with their contact code. */
	contact: Contact;
	/** What they may do. Only the creator is an owner. */
	role: Exclude<Role, "owner">;
}
/** A new folder or a new folder key: everything the owner's device sends to the server. */
export interface FolderChange {
	/** The folder key. Keep it in memory to encrypt items. */
	key: Uint8Array;
	/** The signed member list. */
	manifest: SignedManifest;
	/** One grant per member, the owner included. */
	grants: Grant[];
}
/**
 * The hash of a signed member list, which the next list stores in `previous`.
 *
 * @param signed - The signed member list.
 * @returns The hash in base64.
 */
export declare function manifestHash(signed: SignedManifest): string;
/**
 * The folder key as a vault key, to encrypt and decrypt items with the normal item functions.
 *
 * @param key - The folder key.
 * @returns A vault key for {@link encryptEntry} and {@link decryptEntry}.
 */
export declare function folderVaultKey(key: Uint8Array): VaultKey;
/**
 * Encrypts a folder key for one member. The key is derived from a fresh X-Wing secret together with the folder, the
 * epoch, the recipient and the sender, and the result is signed by the sender.
 *
 * @param sender - Your identity.
 * @param recipient - The member's verified contact.
 * @param folderId - The folder.
 * @param epoch - The key epoch.
 * @param key - The folder key.
 * @returns The grant to store on the server.
 */
export declare function grantKey(sender: Identity, recipient: Contact, folderId: string, epoch: number, key: Uint8Array): Promise<Grant>;
/**
 * Opens a folder key meant for you, after checking that the verified owner signed it for this folder and epoch.
 *
 * @param grant - The grant from the server.
 * @param me - Your identity.
 * @param sender - The verified contact of the folder owner.
 * @param expected - The folder and epoch from the verified member list.
 * @returns The folder key.
 * @throws {SharingError} With `INVALID_GRANT` when anything does not match.
 */
export declare function openGrant(grant: Grant, me: Identity, sender: Contact, expected: {
	folderId: string;
	epoch: number;
}): Promise<Uint8Array>;
/**
 * Creates a shared folder: a random folder key, the first member list signed by you as the owner, and a grant for
 * every member and for yourself.
 *
 * @param owner - Your identity.
 * @param invitees - Verified contacts and their roles.
 * @returns The folder key, the signed member list and the grants.
 */
export declare function createFolder(owner: Identity, invitees: Invitee[]): Promise<FolderChange>;
/**
 * Changes members or roles. Removing a member, or passing `rotate`, replaces the folder key, so removed members can
 * not read anything written afterwards. Items must then be encrypted again with the new key and signed.
 *
 * @param owner - Your identity, the folder owner.
 * @param current - The current verified member list.
 * @param invitees - Every member after the change, except you.
 * @param options - The current folder key, and whether to replace it even without removals.
 * @returns The new member list and grants, and the folder key to use from now on.
 * @throws {SharingError} With `NOT_ALLOWED` when you are not the owner.
 */
export declare function changeMembers(owner: Identity, current: SignedManifest, invitees: Invitee[], options: {
	key: Uint8Array;
	rotate?: boolean;
}): Promise<FolderChange>;
/**
 * Checks a member list from the server: signed by the verified owner, for the expected folder, not older than the
 * last one you saw, and chained to it when it is the next one.
 *
 * @param signed - The signed member list from the server.
 * @param owner - The verified contact of the folder owner.
 * @param known - The folder id, and the last revision and hash you saw, if any.
 * @returns The verified member list.
 * @throws {SharingError} With `INVALID_MANIFEST`, `ROLLBACK` or `NOT_A_MEMBER`.
 */
export declare function verifyManifest(signed: SignedManifest, owner: Contact, known: {
	folderId: string;
	revision?: number;
	hash?: string;
	me?: string;
}): Promise<Manifest>;
/**
 * Signs an encrypted item as its author.
 *
 * @param author - Your identity.
 * @param item - The encrypted item and its place: folder, epoch, uid and revision.
 * @returns The signed item to store on the server.
 */
export declare function signItem(author: Identity, item: Omit<SignedItem, "signature" | "author">): Promise<SignedItem>;
/**
 * Checks a shared item: written by a member who may edit, signed with the key the owner verified, for this folder,
 * at the current epoch, and not older than the version you saw.
 *
 * @param item - The signed item from the server.
 * @param manifest - The verified member list.
 * @param known - The last revision of this item you saw, if any.
 * @throws {SharingError} With `INVALID_ITEM` or `ROLLBACK`.
 */
export declare function verifyItem(item: SignedItem, manifest: Manifest, known?: {
	revision?: number;
}): Promise<void>;
/**
 * Encrypts the folder name with the folder key, bound to the folder.
 *
 * @param name - The folder name.
 * @param key - The folder key.
 * @param folderId - The folder.
 * @returns The encrypted name.
 */
export declare function encryptFolderName(name: string, key: Uint8Array, folderId: string): Promise<string>;
/**
 * Decrypts the folder name.
 *
 * @param sealed - The encrypted name.
 * @param key - The folder key.
 * @param folderId - The folder.
 * @returns The folder name.
 * @throws {SharingError} With `INVALID_MANIFEST` when it was changed.
 */
export declare function decryptFolderName(sealed: string, key: Uint8Array, folderId: string): Promise<string>;
/**
 * A new random id for an item in a shared folder.
 *
 * @returns The id.
 */
export declare function newItemId(): string;
/** Sends one request to the REST API with the session token. */
export type SharingRequest = (method: "GET" | "POST" | "PUT" | "PATCH" | "DELETE", path: string, options?: {
	body?: unknown;
}) => Promise<any>;
/** What this account remembers about one shared folder. */
export interface FolderState {
	/** The last member list revision seen. */
	revision: number;
	/** The hash of that member list, to check the next one continues it. */
	hash: string;
	/** The last revision seen of each item, by item id. */
	items: Record<string, number>;
}
/** What this account remembers between sessions: verified contacts and the last versions it saw. */
export interface SharingState {
	/** Verified contacts: username to hybrid Ed25519 + ML-DSA-87 public key in base64. */
	contacts: Record<string, string>;
	/** The last member list and item revisions seen in each folder. */
	folders: Record<string, FolderState>;
}
/** A shared folder in a list, with what could be verified about it. */
export interface FolderSummary {
	/** The folder id. */
	folderId: string;
	/** Username of the owner. */
	owner: string;
	/** The decrypted folder name, or `null` when it could not be verified. */
	name: string | null;
	/** Your role in the folder. */
	role: Role;
	/** Whether you accepted the invitation. */
	accepted: boolean;
	/** Members and their roles, from the verified member list. Empty when it could not be verified. */
	members: {
		username: string;
		role: Role;
	}[];
	/** `null` when everything checked out, otherwise why the folder can not be used, for example `UNVERIFIED_CONTACT` until you verify the owner. */
	problem: SharingErrorCode | null;
}
/** An item in a shared folder. */
export interface SharedEntry {
	/** The item's id in the folder. */
	uid: string;
	/** The decrypted item. */
	entry: Entry;
	/** Who wrote the current version. */
	author: string;
	/** The item's revision. */
	revision: number;
	/** When it last changed, as an ISO 8601 time. */
	updatedAt: string;
}
/** An opened shared folder: its verified summary, items and the ids of items that failed verification. */
export interface SharedFolder extends FolderSummary {
	/** Items that verified and decrypted. */
	entries: SharedEntry[];
	/** Items that did not verify or decrypt, with the reason. */
	damaged: {
		uid: string;
		problem: SharingErrorCode;
	}[];
}
/**
 * Password sharing for one signed in, unlocked account. Get it from {@link PasskySession.sharing} or
 * {@link PasskySession.setUpSharing}.
 *
 * Every folder, key and item from the server is verified against contacts you verified with their contact code, so a
 * server can not read, change, forge or roll back what you share.
 *
 * @example
 * ```ts
 * import { Passky } from "@rabbit-company/passky-api";
 *
 * const { session } = await new Passky("https://eu.passky.org").signIn("ana.novak", "4d7f2a9c1e8b");
 * const sharing = (await session?.sharing()) ?? (await session?.setUpSharing("4d7f2a9c1e8b"));
 * await sharing?.verifyContact("bob.kovac", "05843 19274 66310 08452 91736 25048");
 * ```
 */
export declare class SharingClient {
	#private;
	private readonly request;
	readonly me: Identity;
	private readonly vaultKey;
	private state;
	private stateRevision;
	/**
	 * Creates a sharing client. Use {@link PasskySession.sharing} instead.
	 *
	 * @param request - Sends a request with the session token.
	 * @param me - Your identity.
	 * @param vaultKey - Your vault key, to encrypt the sharing state.
	 * @param state - The decrypted sharing state.
	 * @param stateRevision - The revision of the stored state.
	 */
	constructor(request: SharingRequest, me: Identity, vaultKey: VaultKey, state: SharingState, stateRevision: number);
	/** Your contact code, to read out or send to people who want to share with you. */
	get contactCode(): string;
	/** Your contact QR text, for people who scan it to verify you. */
	get contactQr(): string;
	/**
	 * Identifies your sharing identity: its full fingerprint in base64url. Remember it together with {@link revision}, so
	 * a new identity after setting up sharing again is not mistaken for a rollback.
	 */
	get identityId(): string;
	/** The revision of the stored sharing state. Remember it and pass it to {@link PasskySession.sharing} to detect a rollback. */
	get revision(): number;
	/** Usernames you verified, in alphabetical order. */
	get contacts(): string[];
	/**
	 * Looks up someone's public sharing keys. Compare {@link contactCodeOf} of the result with the code the person tells you before verifying.
	 *
	 * @param username - Their username.
	 * @returns Their public keys, not yet verified.
	 */
	lookUp(username: string): Promise<Contact>;
	/**
	 * Verifies a contact with the code or QR text the person gave you, and remembers them. Sharing with someone needs
	 * this first.
	 *
	 * @param username - Their username.
	 * @param proof - The 30 digit contact code, or the scanned contact QR text.
	 * @returns `true` when it matched and the contact was saved, `false` when it did not match.
	 */
	verifyContact(username: string, proof: string): Promise<boolean>;
	/**
	 * Forgets a verified contact. Sharing with them needs a new verification.
	 *
	 * @param username - Their username.
	 */
	forgetContact(username: string): Promise<void>;
	/**
	 * Loads a verified contact and checks that the server still has the same key.
	 *
	 * @param username - Their username.
	 * @returns Their verified keys.
	 * @throws {SharingError} With `UNVERIFIED_CONTACT` before verification, or `KEY_CHANGED` when the server now has another key.
	 */
	contact(username: string): Promise<Contact>;
	/**
	 * Lists your shared folders and invitations, verified as far as your verified contacts allow.
	 *
	 * @returns Every folder you belong to.
	 */
	folders(): Promise<FolderSummary[]>;
	/**
	 * Opens a shared folder: verifies the member list, the folder key and every item, and decrypts them.
	 *
	 * @param folderId - The folder.
	 * @returns The folder with its items. Items that fail verification are listed in `damaged`.
	 * @throws {SharingError} When the owner is not verified or the member list or key does not verify.
	 */
	open(folderId: string): Promise<SharedFolder>;
	/**
	 * Creates a shared folder. Every member must be a verified contact.
	 *
	 * @param name - The folder name.
	 * @param members - Usernames and roles of the people to invite.
	 * @returns The new folder id.
	 */
	create(name: string, members: {
		username: string;
		role: Exclude<Role, "owner">;
	}[]): Promise<string>;
	/**
	 * Accepts an invitation after verifying the folder. The owner must be a verified contact.
	 *
	 * @param folderId - The folder.
	 */
	accept(folderId: string): Promise<void>;
	/**
	 * Leaves a folder you were invited to.
	 *
	 * @param folderId - The folder.
	 */
	leave(folderId: string): Promise<void>;
	/**
	 * Deletes a folder you own, with all of its items.
	 *
	 * @param folderId - The folder.
	 */
	delete(folderId: string): Promise<void>;
	/**
	 * Adds an item to a folder you can edit.
	 *
	 * @param folderId - The folder.
	 * @param entry - The item.
	 * @returns The item's id in the folder.
	 */
	addItem(folderId: string, entry: Entry): Promise<string>;
	/**
	 * Replaces an item in a folder you can edit.
	 *
	 * @param folderId - The folder.
	 * @param uid - The item's id.
	 * @param entry - The new content.
	 */
	updateItem(folderId: string, uid: string, entry: Entry): Promise<void>;
	/**
	 * Deletes an item from a folder you can edit.
	 *
	 * @param folderId - The folder.
	 * @param uid - The item's id.
	 */
	deleteItem(folderId: string, uid: string): Promise<void>;
	/**
	 * Changes the members of a folder you own. Removing someone, or `rotate`, replaces the folder key and encrypts every
	 * item again, so they can not read anything new. They may have copied passwords before, so change those passwords.
	 *
	 * @param folderId - The folder.
	 * @param members - Every member after the change, except you. Each must be a verified contact.
	 * @param options - `rotate` to replace the key even without removing anyone.
	 * @returns Whether the folder key was replaced.
	 */
	changeMembers(folderId: string, members: {
		username: string;
		role: Exclude<Role, "owner">;
	}[], options?: {
		rotate?: boolean;
	}): Promise<boolean>;
}
/**
 * The contact code of someone you looked up, to compare with the code they tell you.
 *
 * @param contact - The contact from {@link SharingClient.lookUp}.
 * @returns The 30 digit code in six groups.
 */
export declare function contactCodeOf(contact: Contact): string;
/**
 * The key a device-bound session makes its proofs with, as {@link PasskySession.snapshot} saves it. Store the snapshot
 * only where the platform keeps secrets safe.
 */
export interface StoredDeviceKey {
	/** The 64 byte HMAC-SHA-512 key, base64url. */
	macKey: string;
}
declare class DeviceKey {
	#private;
	readonly stored: StoredDeviceKey;
	/** How far the server's clock is ahead of this device's, in milliseconds. */
	clockOffset: number;
	constructor(stored: StoredDeviceKey);
	/**
	 * Restores a key saved in a snapshot.
	 *
	 * @throws {PasskyApiError} With `INVALID_SNAPSHOT` when the key is damaged.
	 */
	static restore(value: unknown): DeviceKey;
	/**
	 * Makes the proof for one request of the session that `token` belongs to.
	 *
	 * @returns The value of the `Passky-Proof` header.
	 */
	proof(token: string, method: string, path: string, body: string): Promise<string>;
	/**
	 * Takes the server time from an error about a proof, so the next proof uses the server's clock.
	 *
	 * @returns `true` when the error was about a proof and the request may be sent again.
	 */
	correct(error: unknown): boolean;
	/** Takes the server time a sign in answered with. */
	synchronize(serverTime: unknown): void;
}
/** A second factor an account can sign in with. */
export type SecondFactorMethod = "totp" | "yubikey" | "security-key" | "backup-code";
/** Public information about a server, from {@link Passky.info}. */
export interface ServerDetails {
	/** Server version, for example `10.0.0`. */
	version: string;
	/** Two letter country code where the server is hosted. */
	location: string;
	/** Number of accounts, and the limit or `null` for no limit. */
	accounts: {
		count: number;
		max: number | null;
	};
	/** Number of stored items, and the limit per account or `null` for no limit. */
	passwords: {
		count: number;
		maxPerAccount: number | null;
	};
	/** Optional features the server has turned on. */
	features: {
		securityKeys: boolean;
		usernameReminder: boolean;
	};
}
/** The signed in account. */
export interface AccountDetails {
	/** Username in lower case. */
	username: string;
	/** Email address. */
	email: string;
	/** Key derivation settings, or `null` for accounts that were never upgraded. */
	kdf: string | null;
	/** When the account was created, as an ISO 8601 date. */
	created: string;
	/** Number of stored items, and the limit or `null` for no limit. */
	passwords: {
		count: number;
		max: number | null;
	};
	/** When premium ends, as an ISO 8601 date, or `null` without premium. */
	premiumExpires: string | null;
	/** Which second factors are on: authenticator app, YubiKey ids, number of security keys and unused backup codes. */
	secondFactor: {
		totp: boolean;
		yubikeys: string[];
		securityKeys: number;
		backupCodes: number;
	};
}
/** A security key or passkey registered as a second factor. */
export interface SecurityKey {
	/** Credential id. */
	id: string;
	/** Name the user gave it. */
	name: string;
	/** How the browser can reach it, for example `usb`, `nfc` or `internal`. */
	transports: string[];
	/** When it was added, as an ISO 8601 time. */
	created: string;
	/** When it was last used, or `null` if never. */
	lastUsed: string | null;
}
/** A new authenticator app secret from {@link PasskySession.startTotp}. */
export interface TotpSetup {
	/** Base32 secret to type into the app. */
	secret: string;
	/** `otpauth://` URI to show as a QR code. */
	uri: string;
}
/** The answer to a second factor challenge: a 6 digit or YubiKey code, a backup code, or a security key response. */
export type SecondFactor = {
	otp: string;
} | {
	backupCode: string;
} | {
	securityKey: AuthenticationResponseJSON;
};
/** Asks the browser to sign in with a security key, for example `authenticate` from `@rabbit-company/webauthn/browser`. */
export type SecurityKeyAuthenticator = (options: RequestOptionsJSON) => Promise<AuthenticationResponseJSON>;
/** Asks the browser to create a security key credential, for example `register` from `@rabbit-company/webauthn/browser`. */
export type SecurityKeyCreator = (options: CreationOptionsJSON) => Promise<RegistrationResponseJSON>;
/** Fields to change on one item, identified by its id. */
export type EntryChange = {
	id: number;
} & Partial<Entry>;
/**
 * What this device found when it checked the vault against its encrypted index. A server that hides items, brings back
 * an older version of the vault or changes an item shows up here. A vault restored from a backup does too, because
 * changes made after the backup are gone.
 */
export interface VaultIntegrity {
	/** The vault's revision on the server. 0 when the server keeps no index or the account uses legacy encryption. */
	revision: number;
	/** The server's vault is older than the newest one this device saw. */
	older: boolean;
	/** How many items the index lists that the server did not send. */
	missing: number;
	/** Ids of items the server sent that the index does not list, or lists more than once. */
	unexpected: number[];
	/** The index is gone or does not open, although this device saw one before. */
	damaged: boolean;
}
/**
 * Whether a vault check found nothing wrong.
 *
 * @param integrity - The check from {@link PasskySession.passwords}.
 * @returns `true` when the vault matches its index.
 */
export declare function vaultIsIntact(integrity: VaultIntegrity): boolean;
/** The vault from {@link PasskySession.passwords}. */
export interface Vault extends DecryptedVault {
	/** The items as the server sent them, for an offline copy that can be decrypted later with {@link PasskySession.decrypt}. */
	encrypted: StoredEncryptedEntry[];
	/** The result of checking the items against the vault index. */
	integrity: VaultIntegrity;
}
export type Opener = (token: string, account: AccountDetails, device: DeviceKey | null, ipBound: boolean) => PasskySession;
/** A vault key in a form that can be saved as JSON. Xchacha20poly1305 keys are base64. */
export type StoredVaultKey = {
	format: "legacy";
	key: string;
} | {
	format: "xchacha20poly1305";
	key: string;
};
/**
 * A session saved as JSON by {@link PasskySession.snapshot}. It holds the session token and, unless the session is
 * locked, the vault key. Store it only where the platform keeps secrets safe.
 */
export interface SessionSnapshot {
	/** URL of the `/api/v1` endpoint. */
	base: string;
	/** Session token. */
	token: string;
	/** The account when the snapshot was taken. */
	account: AccountDetails;
	/** A hash that confirms the master password on unlock. It can not be used to sign in. */
	check: string;
	/** The keys, or `null` when the session was locked. */
	keys: {
		authenticationHash: string;
		vaultKey: StoredVaultKey;
	} | null;
	/** The newest vault index revision the session saw, from {@link PasskySession.vaultRevision}. */
	vaultRevision?: number;
	/** The key the session is bound to, when the server binds sessions to devices. */
	device?: StoredDeviceKey;
	/** Present and `false` when the session may change networks. See {@link PasskySession.ipBound}. */
	ipBound?: false;
}
/**
 * A sign in that waits for a second factor. Get one from {@link Passky.signIn} or {@link PasskySession.renew}.
 *
 * @example
 * ```ts
 * import { Passky } from "@rabbit-company/passky-api";
 * import { authenticate } from "@rabbit-company/webauthn/browser";
 *
 * const result = await new Passky("https://eu.passky.org").signIn("ana.novak", "4d7f2a9c1e8b");
 * if (result.secondFactor) {
 * 	const session = result.secondFactor.methods.includes("security-key")
 * 		? await result.secondFactor.useSecurityKey(authenticate)
 * 		: await result.secondFactor.submit({ otp: "492039" });
 * }
 * ```
 */
export declare class SecondFactorChallenge {
	private readonly base;
	readonly username: string;
	private readonly kdf;
	private readonly authenticationHash;
	private readonly opener;
	private readonly ipBound;
	/** The second factors the account accepts. */
	methods: SecondFactorMethod[];
	private securityKeyOptions;
	private exchange;
	/**
	 * Creates a challenge. Use {@link Passky.signIn} instead.
	 *
	 * @param base - URL of the `/api/v1` endpoint.
	 * @param username - The account's username.
	 * @param kdf - The account's key derivation settings.
	 * @param authenticationHash - The hash derived from the master password.
	 * @param opener - Turns the new token into a session.
	 * @param ipBound - `false` to ask for a session that keeps working when the device changes networks.
	 */
	constructor(base: URL, username: string, kdf: string | null, authenticationHash: string, opener: Opener, ipBound?: boolean);
	/**
	 * Takes the methods and security key options from a `SECOND_FACTOR_REQUIRED` error.
	 *
	 * @param error - An error thrown while signing in.
	 * @returns `true` when the error asked for a second factor.
	 */
	accept(error: unknown): boolean;
	/**
	 * Sends the sign in request with an optional second factor.
	 *
	 * @param factor - The second factor, or `{}` for none.
	 * @returns The new session.
	 */
	open(factor: SecondFactor | Record<string, never>): Promise<PasskySession>;
	/**
	 * Answers the challenge with a code.
	 *
	 * @param factor - `{ otp }` for an authenticator app or YubiKey, or `{ backupCode }`.
	 * @returns The new session.
	 * @throws {PasskyApiError} When the code is wrong or too many wrong codes were tried.
	 */
	submit(factor: SecondFactor): Promise<PasskySession>;
	/**
	 * Answers the challenge with a security key.
	 *
	 * @param authenticate - Asks the browser for the security key, for example `authenticate` from `@rabbit-company/webauthn/browser`.
	 * @returns The new session.
	 * @throws {PasskyApiError} With `SECURITY_KEY_UNAVAILABLE` when the account or server has no security keys.
	 */
	useSecurityKey(authenticate: SecurityKeyAuthenticator): Promise<PasskySession>;
}
/**
 * A signed in account. It holds the session token and the keys that encrypt the vault. Keys are derived on the
 * device and never sent to the server.
 *
 * @example
 * ```ts
 * import { emptyEntry, Passky } from "@rabbit-company/passky-api";
 *
 * const { session } = await new Passky("https://eu.passky.org").signIn("ana.novak", "4d7f2a9c1e8b");
 * if (session) {
 * 	await session.addPassword(emptyEntry({ website: "github.com", username: "ana.novak", password: "9f3b7c21d6e4" }));
 * 	const { entries } = await session.passwords();
 * 	session.lock();
 * }
 * ```
 */
export declare class PasskySession {
	#private;
	private readonly base;
	private token;
	private details;
	private device;
	private keys;
	private check;
	/**
	 * Creates a session. Use {@link Passky.signIn} or {@link PasskySession.restore} instead.
	 *
	 * @param base - URL of the `/api/v1` endpoint.
	 * @param token - Session token.
	 * @param details - The account.
	 * @param keys - Keys derived from the master password.
	 * @param device - The key the session is bound to, or `null` when the server does not bind sessions.
	 */
	constructor(base: URL, token: string, details: AccountDetails, keys: AccountKeys, device?: DeviceKey | null);
	/**
	 * Restores a session saved with {@link PasskySession.snapshot}.
	 *
	 * @param snapshot - The saved session.
	 * @returns The session, locked when the snapshot was taken while locked.
	 * @throws {PasskyApiError} With `INVALID_SNAPSHOT` when the snapshot is damaged or was changed.
	 */
	static restore(snapshot: SessionSnapshot): PasskySession;
	/**
	 * Saves the session as JSON, for example to keep it across app restarts. Call {@link PasskySession.lock} first to
	 * leave the vault key out.
	 *
	 * @returns The session snapshot.
	 */
	snapshot(): SessionSnapshot;
	/**
	 * Creates the second factor challenge for a sign in. Use {@link Passky.signIn} instead.
	 *
	 * @param base - URL of the `/api/v1` endpoint.
	 * @param username - The account's username.
	 * @param kdf - The account's key derivation settings.
	 * @param keys - Keys derived from the master password.
	 * @param ipBound - `false` to ask for a session that keeps working when the device changes networks.
	 * @returns A challenge that opens a session with these keys.
	 */
	static challenge(base: URL, username: string, kdf: string | null, keys: AccountKeys, ipBound?: boolean): SecondFactorChallenge;
	/** Whether the vault key was removed with {@link PasskySession.lock}. */
	get locked(): boolean;
	/** The account's username. */
	get username(): string;
	/** The account's key derivation settings, or `null` for accounts that were never upgraded. */
	get kdf(): string | null;
	/** A copy of the account details from the last refresh. */
	get account(): AccountDetails;
	/**
	 * Sends a request with this session's token and, when the session is bound to this device, a proof signed with
	 * its key. For endpoints this library does not wrap. It does not renew the session.
	 *
	 * @param method - HTTP method.
	 * @param path - Path after `/api/v1/`, with the query, for example `sessions`.
	 * @param body - Sent as JSON when given.
	 * @returns The response as the server sent it.
	 * @throws {PasskyApiError} With `SERVER_UNREACHABLE` when the server can not be reached, `UNAUTHORIZED` when signed out, or
	 *   `VALIDATION_FAILED` when `path` leads outside the Passky API.
	 */
	authorizedFetch(method: "GET" | "POST" | "PUT" | "PATCH" | "DELETE", path: string, body?: unknown): Promise<Response>;
	/** Whether the server bound this session to a key on this device, so the token alone is useless. */
	get deviceBound(): boolean;
	/**
	 * Whether the server keeps this session on the IP it signed in from. Only a sign in with `ipBound: false` can turn
	 * it off, and the server then still keeps web sessions bound. {@link PasskySession.bindToIp} turns it on again.
	 */
	get ipBound(): boolean;
	/** Binds this session to the IP it uses now. Requests from any other network then need a new sign in. */
	bindToIp(): Promise<void>;
	/**
	 * Checks a master password on the device, without a request.
	 *
	 * @param masterPassword - The password to check.
	 * @returns Whether it is this account's master password.
	 */
	verifyMasterPassword(masterPassword: string): Promise<boolean>;
	/** Wipes the keys from memory. The session stays signed in until {@link PasskySession.signOut}. */
	lock(): void;
	/**
	 * Derives the keys again after {@link PasskySession.lock}, without a request.
	 *
	 * @param masterPassword - The master password.
	 * @returns `false` when the password is wrong.
	 */
	unlock(masterPassword: string): Promise<boolean>;
	/**
	 * Gets a new session token with the keys this session holds. Requests do this on their own when the token expires,
	 * but not when the session was revoked: see {@link sessionRevoked}.
	 *
	 * @returns `null` when renewed, or a challenge when the account needs a second factor.
	 */
	renew(): Promise<SecondFactorChallenge | null>;
	/**
	 * Loads the account details again.
	 *
	 * @returns The fresh details.
	 */
	refresh(): Promise<AccountDetails>;
	/**
	 * Downloads and decrypts the whole vault, and checks it against the encrypted vault index. An account without an
	 * index gets one here, built from the vault as it is now.
	 *
	 * @param options - The newest index revision this device saw before, from {@link PasskySession.vaultRevision}, so a
	 * vault that is older than that is noticed.
	 * @returns Decrypted items, ids of damaged items, the encrypted copy and the result of the check.
	 */
	passwords(options?: {
		knownRevision?: number;
	}): Promise<Vault>;
	/**
	 * The newest vault index revision this session saw. Save it on the device and pass it to
	 * {@link PasskySession.passwords} next time, so an older vault on the server is noticed.
	 */
	get vaultRevision(): number;
	/**
	 * Accepts the vault as the server has it now and protects it with a new index, for example after the server was
	 * restored from a backup. Only call this after the person agreed, because it also accepts anything a dishonest
	 * server changed.
	 *
	 * @returns The new index revision, to save with {@link PasskySession.vaultRevision}.
	 */
	acceptVault(): Promise<number>;
	/**
	 * Decrypts items saved earlier, for example an offline copy from {@link PasskySession.passwords}.
	 *
	 * @param entries - Encrypted items.
	 * @returns The decrypted items and ids of damaged ones.
	 */
	decrypt(entries: StoredEncryptedEntry[]): Promise<DecryptedVault>;
	/**
	 * Downloads and decrypts one item.
	 *
	 * @param id - The item's id.
	 * @returns The decrypted item.
	 */
	password(id: number): Promise<StoredEntry>;
	/**
	 * Encrypts and saves a new item.
	 *
	 * @param entry - The item, for example from {@link emptyEntry}.
	 * @returns The item with its new id.
	 * @throws {PasskyApiError} When a field is invalid or the vault is full.
	 */
	addPassword(entry: Entry): Promise<StoredEntry>;
	/**
	 * Encrypts and replaces every field of an item.
	 *
	 * @param id - The item's id.
	 * @param entry - The new content.
	 * @returns The saved item.
	 */
	updatePassword(id: number, entry: Entry): Promise<StoredEntry>;
	/**
	 * Changes some fields of several items in one request. Each change is bound to the item as this session last
	 * loaded it, so a server can not move the new values into another item.
	 *
	 * @param changes - The id and changed fields of each item.
	 *
	 * @example
	 * ```ts
	 * import { Passky } from "@rabbit-company/passky-api";
	 *
	 * const { session } = await new Passky("https://eu.passky.org").signIn("ana.novak", "4d7f2a9c1e8b");
	 * await session?.changePasswords([{ id: 12, folder: "Work" }, { id: 15, favorite: true }]);
	 * ```
	 */
	changePasswords(changes: EntryChange[]): Promise<void>;
	/**
	 * Moves items to a folder.
	 *
	 * @param ids - Ids of the items.
	 * @param folder - Folder name, or empty for no folder.
	 */
	movePasswords(ids: number[], folder: string): Promise<void>;
	/**
	 * Marks an item as a favorite or not.
	 *
	 * @param id - The item's id.
	 * @param favorite - Whether it is a favorite.
	 */
	setFavorite(id: number, favorite: boolean): Promise<void>;
	/**
	 * Deletes an item.
	 *
	 * @param id - The item's id.
	 */
	deletePassword(id: number): Promise<void>;
	/**
	 * Encrypts and saves many items in one request, keeping their times when given.
	 *
	 * @param entries - The items to import.
	 * @returns How many items the server saved.
	 */
	importPasswords(entries: (Entry & EntryTimes)[]): Promise<number>;
	/**
	 * Deletes every item in the vault.
	 *
	 * @param masterPassword - The master password, to confirm.
	 * @throws {PasskyApiError} With `INVALID_PASSWORD` when it is wrong.
	 */
	deleteAllPasswords(masterPassword: string): Promise<void>;
	/**
	 * Changes the master password. Every item is encrypted again with the new key and checked before anything is sent.
	 * Other sessions are signed out.
	 *
	 * @param current - The current master password.
	 * @param next - The new master password, at least 8 characters.
	 * @param parameters - Key derivation settings. The defaults when left out. Weaker settings than the current ones are refused.
	 * @throws {PasskyApiError} With `INVALID_PASSWORD` or `KDF_DOWNGRADE`.
	 */
	changeMasterPassword(current: string, next: string, parameters?: Omit<KdfParameters, "salt">): Promise<void>;
	/**
	 * Keeps the master password but moves the account to new key derivation settings, and from a legacy key to
	 * XChaCha20-Poly1305.
	 *
	 * @param masterPassword - The master password.
	 * @param parameters - Key derivation settings. The defaults when left out.
	 */
	upgradeSecurity(masterPassword: string, parameters?: Omit<KdfParameters, "salt">): Promise<void>;
	/**
	 * Redeems a premium license key.
	 *
	 * @param license - The 29 character license key.
	 * @returns The account with its new premium end date.
	 */
	redeemLicense(license: string): Promise<AccountDetails>;
	/**
	 * Starts adding an authenticator app. Show the URI as a QR code, then call {@link PasskySession.confirmTotp}.
	 *
	 * @returns The new secret and its `otpauth://` URI.
	 */
	startTotp(): Promise<TotpSetup>;
	/**
	 * Turns on the authenticator app with a code from it.
	 *
	 * @param code - The 6 digit code.
	 * @returns Backup codes when this is the account's first second factor, otherwise `null`. Show them once.
	 */
	confirmTotp(code: string): Promise<string[] | null>;
	/**
	 * Turns off the authenticator app.
	 *
	 * @param masterPassword - The master password, to confirm.
	 */
	removeTotp(masterPassword: string): Promise<void>;
	/**
	 * Adds a YubiKey as a second factor.
	 *
	 * @param otp - A code from touching the YubiKey.
	 * @returns Backup codes when this is the account's first second factor, otherwise `null`.
	 */
	addYubiKey(otp: string): Promise<string[] | null>;
	/**
	 * Removes a YubiKey.
	 *
	 * @param id - The YubiKey id from {@link AccountDetails.secondFactor}.
	 * @param masterPassword - The master password, to confirm.
	 */
	removeYubiKey(id: string, masterPassword: string): Promise<void>;
	/**
	 * Creates new backup codes. The old ones stop working.
	 *
	 * @param masterPassword - The master password, to confirm.
	 * @returns The new codes. Show them once.
	 */
	replaceBackupCodes(masterPassword: string): Promise<string[]>;
	/**
	 * Lists the account's security keys.
	 *
	 * @returns The security keys.
	 */
	securityKeys(): Promise<SecurityKey[]>;
	/**
	 * Registers a security key or passkey as a second factor.
	 *
	 * @param name - A name to recognize it, 1 to 64 characters.
	 * @param create - Asks the browser to create the credential, for example `register` from `@rabbit-company/webauthn/browser`.
	 * @returns The new key, and backup codes when this is the account's first second factor.
	 */
	addSecurityKey(name: string, create: SecurityKeyCreator): Promise<{
		securityKey: SecurityKey;
		backupCodes: string[] | null;
	}>;
	/**
	 * Renames a security key.
	 *
	 * @param id - The key's id.
	 * @param name - The new name, 1 to 64 characters.
	 * @returns The renamed key.
	 */
	renameSecurityKey(id: string, name: string): Promise<SecurityKey>;
	/**
	 * Removes a security key.
	 *
	 * @param id - The key's id.
	 * @param masterPassword - The master password, to confirm.
	 */
	removeSecurityKey(id: string, masterPassword: string): Promise<void>;
	/**
	 * Deletes the account and every item in it. This can not be undone.
	 *
	 * @param masterPassword - The master password, to confirm.
	 */
	deleteAccount(masterPassword: string): Promise<void>;
	/** Signs out this session and wipes its keys. */
	signOut(): Promise<void>;
	/** Signs out every session of the account, this one included. */
	signOutEverywhere(): Promise<void>;
	/**
	 * Sets up password sharing for this account: creates its signing and encryption keys and stores them encrypted with
	 * the vault key. Needs an upgraded (Argon2id) account.
	 *
	 * @param masterPassword - The master password, to confirm.
	 * @returns The sharing client.
	 * @throws {PasskyApiError} With `IDENTITY_EXISTS` when sharing is already set up.
	 */
	setUpSharing(masterPassword: string): Promise<SharingClient>;
	/**
	 * Opens password sharing for this account. Open it again after a master password change.
	 *
	 * @param options - The sharing state revision this device saw last, to detect a server that sends an older state, and
	 * the {@link SharingClient.identityId} it belonged to. When the identity differs, sharing was set up again (only the
	 * account owner can do that, because the secret keys must open with the vault key), so the old revision is ignored.
	 * @returns The sharing client, or `null` when sharing is not set up yet.
	 * @throws {SharingError} With `ROLLBACK` when the stored state is older than `knownRevision`, or `INVALID_IDENTITY` when it was changed.
	 */
	sharing(options?: {
		knownRevision?: number;
		knownIdentity?: string;
	}): Promise<SharingClient | null>;
	/**
	 * Stops sharing: removes this account's sharing keys, the folders it owns and its memberships.
	 *
	 * @param masterPassword - The master password, to confirm.
	 */
	stopSharing(masterPassword: string): Promise<void>;
}
/** What {@link Passky.register} needs to create an account. */
export interface Registration {
	/** 6 to 30 letters, numbers, dots or underscores. */
	username: string;
	/** Email address for username reminders. */
	email: string;
	/** Master password, at least 8 characters. It never leaves the device. */
	password: string;
	/** Key derivation settings from {@link createKdf}. A new random salt with the default settings when left out. */
	kdf?: string;
}
/** Options for {@link Passky.signIn}. */
export interface SignInOptions {
	/** The key derivation settings this device saw last time. Sign in fails with `KDF_DOWNGRADE` when the server asks for weaker ones. */
	knownKdf?: string | null;
	/**
	 * Set to `false` to keep the session working when the device changes networks. Servers allow it only for sessions
	 * bound to this device that report an app or extension as their client, and keep every other session bound to its
	 * IP. Defaults to `true`. See {@link PasskySession.ipBound}.
	 */
	ipBound?: boolean;
}
/** The result of {@link Passky.signIn}: an open session, or a challenge when the account has a second factor. */
export type SignIn = {
	session: PasskySession;
	secondFactor: null;
} | {
	session: null;
	secondFactor: SecondFactorChallenge;
};
/**
 * A client for the `/api/v1` API of a Passky server. Everything that needs an account goes through the
 * {@link PasskySession} returned by {@link Passky.signIn}.
 *
 * @example
 * ```ts
 * const passky = new Passky("https://eu.passky.org");
 * const result = await passky.signIn("ana.novak", "4d7f2a9c1e8b");
 *
 * const session = result.session ?? (await result.secondFactor.submit({ otp: "492039" }));
 * const { entries } = await session.passwords();
 * ```
 */
export declare class Passky {
	readonly server: string;
	/** URL of the `/api/v1` endpoint. */
	readonly base: URL;
	/**
	 * Creates a client. No request is made until a method is called.
	 *
	 * @param server - Server address, for example `https://eu.passky.org`.
	 * @throws {PasskyApiError} When the address is not a valid http or https URL.
	 */
	constructor(server: string);
	/**
	 * Gets public information about the server.
	 *
	 * @returns Version, location, limits and features.
	 */
	info(): Promise<ServerDetails>;
	/**
	 * Gets the key derivation settings of an account. The server answers for unknown usernames too, so this does not
	 * reveal whether an account exists.
	 *
	 * @param name - Username.
	 * @returns The settings, or `null` for accounts that were never upgraded.
	 */
	kdf(name: string): Promise<string | null>;
	/**
	 * Creates an account. Keys are derived on the device and only the authentication hash is sent.
	 *
	 * @param registration - Username, email, master password and optional key derivation settings.
	 * @throws {PasskyApiError} When an input is invalid or the server refuses, for example because the username is taken.
	 *
	 * @example
	 * ```ts
	 * await new Passky("https://eu.passky.org").register({ username: "ana.novak", email: "ana@example.com", password: "4d7f2a9c1e8b" });
	 * ```
	 */
	register({ username: name, email, password, kdf }: Registration): Promise<void>;
	/**
	 * Asks the server to email the usernames registered to an address. Succeeds the same way for unknown addresses.
	 *
	 * @param email - Email address.
	 */
	usernameReminder(email: string): Promise<void>;
	/**
	 * Signs in. When the account has a second factor, the result holds a {@link SecondFactorChallenge} to answer instead of a session.
	 *
	 * @param name - Username.
	 * @param password - Master password.
	 * @param options - Settings to detect a server that asks for weaker key derivation.
	 * @returns An open session, or a second factor challenge.
	 * @throws {PasskyApiError} When the username or password is wrong, or with `KDF_DOWNGRADE`.
	 */
	signIn(name: string, password: string, options?: SignInOptions): Promise<SignIn>;
}
/**
 * An error from the Passky REST API (`/api/v1`) or from checks this library makes before calling it.
 *
 * `code` is a stable machine readable code such as `INVALID_CREDENTIALS`, `SECOND_FACTOR_REQUIRED`,
 * `VALIDATION_FAILED` or `RATE_LIMITED`. `status` is the HTTP status, or 0 when the request was never sent.
 *
 * @example
 * ```ts
 * import { Passky, PasskyApiError } from "@rabbit-company/passky-api";
 *
 * try {
 * 	await new Passky("https://eu.passky.org").signIn("ana.novak", "4d7f2a9c1e8b");
 * } catch (error) {
 * 	if (error instanceof PasskyApiError && error.code === "INVALID_CREDENTIALS") console.log("Wrong password");
 * }
 * ```
 */
export declare class PasskyApiError extends Error {
	readonly code: string;
	readonly status: number;
	readonly details: Record<string, unknown>;
	/**
	 * Creates an API error.
	 *
	 * @param code - Machine readable error code.
	 * @param message - Readable description.
	 * @param status - HTTP status, or 0 when the request was never sent.
	 * @param details - Extra information from the server, such as the invalid `field`.
	 */
	constructor(code: string, message: string, status?: number, details?: Record<string, unknown>);
}
/**
 * Whether the error says the session was revoked, from another device or by a master password change, rather than
 * expired. Ask for a full sign in then instead of calling {@link PasskySession.renew}.
 *
 * @param error - Any caught error.
 */
export declare function sessionRevoked(error: unknown): boolean;
/**
 * The vault index lets a device notice when a server hides items, brings back an older version of an item or changes
 * one. It lists a short hash of every encrypted item, together with a revision that grows with every change, and is
 * encrypted with the vault key, so only the account owner can read or write it.
 */
export interface VaultIndex {
	/** Grows by one with every change to the vault. */
	revision: number;
	/** The hash of every item, from {@link itemHash}. */
	items: Set<string>;
}
/** What a device found when it compared the vault with its index. */
export interface VaultCheck {
	/** Items listed in the index that the server did not send. */
	missing: number;
	/** Ids of items the server sent that the index does not list. */
	unexpected: number[];
}
/**
 * The hash of one encrypted item as the server stores it: every encrypted field and its three times. Every encryption
 * uses a fresh nonce, so two items never share a hash, and any change to a field or a time changes it.
 *
 * @param entry - The encrypted item with its times.
 * @returns 16 bytes in base64.
 */
export declare function itemHash(entry: EncryptedEntry & EntryTimes): string;
/**
 * Encrypts an index for the server.
 *
 * @param index - The revision it will have once saved, and the item hashes.
 * @param username - The account's username, which the encryption is bound to.
 * @param key - The vault key.
 * @returns The encrypted index.
 */
export declare function sealIndex(index: VaultIndex, username: string, key: VaultKey): Promise<string>;
/**
 * Decrypts an index from the server and checks it.
 *
 * @param sealed - The encrypted index.
 * @param revision - The revision the server says it has. The encrypted one must match it.
 * @param username - The account's username.
 * @param key - The vault key.
 * @returns The index.
 * @throws {Error} When it does not decrypt, was changed or does not match the revision.
 */
export declare function openIndex(sealed: string, revision: number, username: string, key: VaultKey): Promise<VaultIndex>;
/**
 * Compares the items from the server with an index.
 *
 * @param index - The index.
 * @param entries - The items the server sent.
 * @returns Which items are missing and which the index does not know.
 */
export declare function compareVault(index: VaultIndex, entries: StoredEncryptedEntry[]): VaultCheck;

export {};
