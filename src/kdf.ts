import Argon2id from "@rabbit-company/argon2id";
import Blake2b from "@rabbit-company/blake2b";

import { ErrorCode, PasskyError } from "./errors.ts";
import { fromHex, toBase64 } from "./encoding.ts";
import type { VaultKey } from "./vault.ts";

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
export const DEFAULT_KDF = { memory: 65_536, iterations: 3, parallelism: 4 } as const;

/** The smallest and largest Argon2id parameters this library and Passky Server accept. */
export const KDF_LIMITS = {
	memory: { min: 19_456, max: 262_144 },
	iterations: { min: 2, max: 16 },
	parallelism: { min: 1, max: 16 },
} as const;

const KDF_PATTERN = /^\$argon2id\$v=19\$m=(\d{1,7}),t=(\d{1,2}),p=(\d{1,2})\$([A-Za-z0-9+/]{22})$/;
const SALT_LENGTH = 16;
const MASTER_KEY_LENGTH = 32;
const ENCRYPTION_KEY_LENGTH = 32;
const AUTHENTICATION_HASH_LENGTH = 64;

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
export function parseKdf(kdf: string): KdfParameters | null {
	const match = KDF_PATTERN.exec(kdf);
	if (!match) return null;

	const parameters = {
		memory: Number(match[1]),
		iterations: Number(match[2]),
		parallelism: Number(match[3]),
		salt: match[4]!,
	};

	return isWithinLimits(parameters) ? parameters : null;
}

function isWithinLimits({ memory, iterations, parallelism }: Omit<KdfParameters, "salt">): boolean {
	return (
		memory >= KDF_LIMITS.memory.min &&
		memory <= KDF_LIMITS.memory.max &&
		iterations >= KDF_LIMITS.iterations.min &&
		iterations <= KDF_LIMITS.iterations.max &&
		parallelism >= KDF_LIMITS.parallelism.min &&
		parallelism <= KDF_LIMITS.parallelism.max &&
		memory >= parallelism * 8
	);
}

/**
 * Builds the `kdf` string for a set of parameters.
 *
 * @param parameters - Memory, iterations, parallelism and salt.
 * @returns The `kdf` string.
 */
export function formatKdf({ memory, iterations, parallelism, salt }: KdfParameters): string {
	return `$argon2id$v=19$m=${memory},t=${iterations},p=${parallelism}$${salt}`;
}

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
export function createKdf(parameters: Omit<KdfParameters, "salt"> = DEFAULT_KDF): string {
	const salt = toBase64(crypto.getRandomValues(new Uint8Array(SALT_LENGTH))).replace(/=+$/, "");
	const kdf = formatKdf({ ...parameters, salt });

	if (!parseKdf(kdf)) throw new PasskyError(ErrorCode.UNSAFE_KDF);

	return kdf;
}

/**
 * Checks whether the server offers weaker key derivation than the device saw for this account before.
 *
 * Refusing a downgrade stops a malicious server from making the authentication hash cheaper to brute force.
 *
 * @param known - The `kdf` this device saw last, or `null` when it never signed in.
 * @param offered - The `kdf` the server sends now.
 * @returns `true` when the offered parameters are weaker or missing.
 */
export function isKdfDowngrade(known: string | null, offered: string | null): boolean {
	if (known === null) return false;
	if (offered === null) return true;

	const previous = parseKdf(known);
	const next = parseKdf(offered);
	if (!previous || !next) return true;

	return next.memory < previous.memory || next.iterations < previous.iterations;
}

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
export async function deriveKeys(username: string, password: string, kdf: string | null): Promise<AccountKeys> {
	if (kdf === null) return guard(deriveLegacyKeys(username.toLowerCase(), password));

	const parameters = parseKdf(kdf);
	if (!parameters) throw new PasskyError(ErrorCode.UNSAFE_KDF);

	return guard(deriveModernKeys(password, parameters));
}

async function guard(derivation: Promise<AccountKeys>): Promise<AccountKeys> {
	try {
		return await derivation;
	} catch {
		throw new PasskyError(ErrorCode.KEY_DERIVATION_FAILED);
	}
}

async function deriveLegacyKeys(username: string, password: string): Promise<AccountKeys> {
	const authenticationHash = await legacyHash(`passky2020-${password}-${username}`, `passky2020-${username}`);
	const encryptionKey = await legacyHash(`${username}-${password}-passky2020`, `${username}-passky2020`);

	return { authenticationHash, vaultKey: { format: "legacy", key: encryptionKey } };
}

function legacyHash(message: string, salt: string): Promise<string> {
	return Argon2id.hash(Blake2b.hash(message), Blake2b.hash(salt), 4, 32, 32, 64);
}

async function deriveModernKeys(password: string, { memory, iterations, parallelism, salt }: KdfParameters): Promise<AccountKeys> {
	const masterKey = fromHex(await Argon2id.hash(password.normalize("NFC"), salt, parallelism, memory, iterations, MASTER_KEY_LENGTH));

	const authenticationHash = Blake2b.hash("authentication", masterKey, AUTHENTICATION_HASH_LENGTH);
	const encryptionKey = fromHex(Blake2b.hash("encryption", masterKey, ENCRYPTION_KEY_LENGTH));
	masterKey.fill(0);

	return { authenticationHash, vaultKey: { format: "xchacha20poly1305", key: encryptionKey } };
}
