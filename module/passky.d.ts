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
/** Every item type a vault can hold. */
export declare const entryKinds: readonly [
	"login",
	"ssh-key",
	"pgp-key",
	"passkey",
	"note",
	"card"
];
/** The type of an item: a login, SSH key, PGP key, passkey, secure note or payment card. */
export type EntryKind = (typeof entryKinds)[number];
/** Most characters the `data` field of an item may hold before encryption. */
export declare const MAX_ENTRY_DATA = 32768;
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
	/** When the password or `data` last changed. Moving an item to a folder does not count. */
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
	/** Checks a website or item title: 2 to 100 characters. */
	function website(website: string): boolean;
	/** Checks the username stored in a login: 2 to 100 characters. */
	function username(username: string): boolean;
	/** Checks the password stored in a login: 2 to 100 characters. */
	function password(password: string): boolean;
	/** Checks a note: at most 5000 characters. */
	function message(message: string): boolean;
	/** Checks a folder name: at most 64 characters without line breaks or other control characters. */
	function folder(folder: string): boolean;
	/** Checks a stored two factor secret or `otpauth://` URI: at most 256 characters without control characters. */
	function otpSecret(secret: string): boolean;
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
/** The vault from {@link PasskySession.passwords}. */
export interface Vault extends DecryptedVault {
	/** The items as the server sent them, for an offline copy that can be decrypted later with {@link PasskySession.decrypt}. */
	encrypted: StoredEncryptedEntry[];
}
export type Opener = (token: string, account: AccountDetails) => PasskySession;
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
	/** The second factors the account accepts. */
	methods: SecondFactorMethod[];
	private securityKeyOptions;
	/**
	 * Creates a challenge. Use {@link Passky.signIn} instead.
	 *
	 * @param base - URL of the `/api/v1` endpoint.
	 * @param username - The account's username.
	 * @param kdf - The account's key derivation settings.
	 * @param authenticationHash - The hash derived from the master password.
	 * @param opener - Turns the new token into a session.
	 */
	constructor(base: URL, username: string, kdf: string | null, authenticationHash: string, opener: Opener);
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
	private keys;
	private check;
	/**
	 * Creates a session. Use {@link Passky.signIn} or {@link PasskySession.restore} instead.
	 *
	 * @param base - URL of the `/api/v1` endpoint.
	 * @param token - Session token.
	 * @param details - The account.
	 * @param keys - Keys derived from the master password.
	 */
	constructor(base: URL, token: string, details: AccountDetails, keys: AccountKeys);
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
	 * @returns A challenge that opens a session with these keys.
	 */
	static challenge(base: URL, username: string, kdf: string | null, keys: AccountKeys): SecondFactorChallenge;
	/** Whether the vault key was removed with {@link PasskySession.lock}. */
	get locked(): boolean;
	/** The account's username. */
	get username(): string;
	/** The account's key derivation settings, or `null` for accounts that were never upgraded. */
	get kdf(): string | null;
	/** A copy of the account details from the last refresh. */
	get account(): AccountDetails;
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
	 * Gets a new session token with the keys this session holds. Requests do this on their own when the token expires.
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
	 * Downloads and decrypts the whole vault.
	 *
	 * @returns Decrypted items, ids of damaged items and the encrypted copy.
	 */
	passwords(): Promise<Vault>;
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

export {};
