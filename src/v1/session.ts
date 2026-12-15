import Blake2b from "@rabbit-company/blake2b";
import type { RequestOptionsJSON } from "@rabbit-company/webauthn";

import { PasskyError } from "../errors.ts";
import { createKdf, deriveKeys, isKdfDowngrade, type AccountKeys, type KdfParameters } from "../kdf.ts";
import Validate from "../validate.ts";
import {
	decryptEntries,
	decryptEntry,
	encryptChanges,
	encryptEntry,
	entryTimes,
	reencryptEntries,
	validateEntry,
	type DecryptedVault,
	type EncryptedEntry,
	type Entry,
	type EntryTimes,
	type StoredEncryptedEntry,
	type StoredEntry,
} from "../vault.ts";
import { toBase64Url } from "../sharing/bytes.ts";
import { compareVault, itemHash, openIndex, sealIndex, type VaultIndex } from "../vault-index.ts";
import { SharingError, createIdentity, fingerprint, openIdentity } from "../sharing/identity.ts";
import { PasskyApiError, invalidInput, sessionRevoked, translated } from "./errors.ts";
import { SharingClient, openState, resealSharing, type SharingRequest } from "./sharing.ts";
import { DeviceKey, DeviceKeyExchange, type StoredDeviceKey } from "./device.ts";
import { call, send, type CallOptions, type Method } from "./http.ts";
import * as shape from "./shape.ts";
import type { AccountDetails, SecondFactor, SecondFactorMethod, SecurityKey, SecurityKeyAuthenticator, SecurityKeyCreator, TotpSetup } from "./types.ts";

/** Fields to change on one item, identified by its id. */
export type EntryChange = { id: number } & Partial<Entry>;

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
export function vaultIsIntact(integrity: VaultIntegrity): boolean {
	return !integrity.older && !integrity.damaged && integrity.missing === 0 && integrity.unexpected.length === 0;
}

/** The vault from {@link PasskySession.passwords}. */
export interface Vault extends DecryptedVault {
	/** The items as the server sent them, for an offline copy that can be decrypted later with {@link PasskySession.decrypt}. */
	encrypted: StoredEncryptedEntry[];
	/** The result of checking the items against the vault index. */
	integrity: VaultIntegrity;
}

/** The encrypted index sent with a change, and the revision the change was based on. */
type IndexUpdate = { data: string; revision: number };

/** One change to the vault: how it changes the index, and the request that makes it. */
interface IndexedChange<T> {
	items(current: Set<string>): Set<string>;
	send(index: IndexUpdate | undefined): Promise<T>;
}

function itemChanged(): PasskyApiError {
	return new PasskyApiError("ITEM_CHANGED", "This item was changed on another device. Load the vault again and retry.", 409);
}

function vaultCheckFailed(): PasskyApiError {
	return new PasskyApiError("VAULT_CHECK_FAILED", "The vault on the server does not match what this device expects. Review it before making changes.", 409);
}

const now = () => new Date().toISOString();

/** The current time, but never before the item was created, as the server stores it. */
const notBefore = (createdAt: string) => new Date(Math.max(Date.now(), Date.parse(createdAt))).toISOString();

type Opener = (token: string, account: AccountDetails, device: DeviceKey | null, ipBound: boolean) => PasskySession;

/** A vault key in a form that can be saved as JSON. Xchacha20poly1305 keys are base64. */
export type StoredVaultKey = { format: "legacy"; key: string } | { format: "xchacha20poly1305"; key: string };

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
	keys: { authenticationHash: string; vaultKey: StoredVaultKey } | null;
	/** The newest vault index revision the session saw, from {@link PasskySession.vaultRevision}. */
	vaultRevision?: number;
	/** The key the session is bound to, when the server binds sessions to devices. */
	device?: StoredDeviceKey;
	/** Present and `false` when the session may change networks. See {@link PasskySession.ipBound}. */
	ipBound?: false;
}

function toBase64(bytes: Uint8Array): string {
	return btoa(String.fromCharCode(...bytes));
}

function fromBase64(text: string): Uint8Array {
	return Uint8Array.from(atob(text), (character) => character.charCodeAt(0));
}

function storedKeys(value: unknown): AccountKeys | null {
	if (value === null) return null;

	const keys = value as SessionSnapshot["keys"];
	const vaultKey = keys?.vaultKey;
	if (!keys || typeof keys.authenticationHash !== "string" || !Validate.hash(keys.authenticationHash) || !vaultKey || typeof vaultKey.key !== "string")
		throw new PasskyApiError("INVALID_SNAPSHOT", "The saved session is damaged.");

	if (vaultKey.format === "legacy" && /^[a-f0-9]{128}$/.test(vaultKey.key))
		return { authenticationHash: keys.authenticationHash, vaultKey: { format: "legacy", key: vaultKey.key } };
	if (vaultKey.format === "xchacha20poly1305") {
		try {
			const key = fromBase64(vaultKey.key);
			if (key.length === 32) return { authenticationHash: keys.authenticationHash, vaultKey: { format: "xchacha20poly1305", key } };
		} catch {}
	}

	throw new PasskyApiError("INVALID_SNAPSHOT", "The saved session is damaged.");
}

function unlockCheck(authenticationHash: string): string {
	return Blake2b.hash(authenticationHash, "passky-unlock");
}

function sameText(a: string, b: string): boolean {
	let difference = a.length ^ b.length;
	for (let index = 0; index < Math.max(a.length, b.length); index += 1) difference |= (a.charCodeAt(index) || 0) ^ (b.charCodeAt(index) || 0);

	return difference === 0;
}

function locked(): PasskyApiError {
	return new PasskyApiError("LOCKED", "Unlock the vault to continue.");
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
export class SecondFactorChallenge {
	/** The second factors the account accepts. */
	methods: SecondFactorMethod[] = [];
	private securityKeyOptions: RequestOptionsJSON | null = null;
	private exchange: DeviceKeyExchange | null | undefined = undefined;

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
	constructor(
		private readonly base: URL,
		readonly username: string,
		private readonly kdf: string | null,
		private readonly authenticationHash: string,
		private readonly opener: Opener,
		private readonly ipBound = true,
	) {}

	/**
	 * Takes the methods and security key options from a `SECOND_FACTOR_REQUIRED` error.
	 *
	 * @param error - An error thrown while signing in.
	 * @returns `true` when the error asked for a second factor.
	 */
	accept(error: unknown): boolean {
		if (!(error instanceof PasskyApiError) || error.code !== "SECOND_FACTOR_REQUIRED") return false;

		this.methods = shape.secondFactorMethods(error.details.methods);
		this.securityKeyOptions = (error.details.securityKey as RequestOptionsJSON | undefined) ?? null;
		return true;
	}

	/**
	 * Sends the sign in request with an optional second factor.
	 *
	 * @param factor - The second factor, or `{}` for none.
	 * @returns The new session.
	 */
	async open(factor: SecondFactor | Record<string, never>): Promise<PasskySession> {
		// One key exchange for every attempt of this sign in. Servers that do not bind sessions ignore the key.
		if (this.exchange === undefined) this.exchange = DeviceKeyExchange.supported ? await DeviceKeyExchange.start().catch(() => null) : null;
		const exchange = this.exchange;
		// Only a session bound to this device may leave its IP, so the choice is sent only with a device key.
		const network = exchange && !this.ipBound ? { ipBound: false } : {};
		const response = await call(this.base, "POST", "sessions", {
			body: { username: this.username, password: this.authenticationHash, ...factor, ...(exchange ? { deviceKey: exchange.publicKey } : {}), ...network },
		});
		const { token } = shape.session(response);
		const account = shape.account(response.account);

		if (account.username !== this.username || account.kdf !== this.kdf) throw new PasskyApiError("INVALID_RESPONSE", "Server sent an invalid response.");

		// The key pair belongs to this sign in only. A later sign in starts a new exchange.
		this.exchange = undefined;
		let device: DeviceKey | null = null;
		if (exchange && response.deviceBound === true) {
			device = await exchange.complete(response.deviceCiphertext);
			device.synchronize(response.serverTime);
		} else exchange?.wipe();
		return this.opener(token, account, device, !(device && response.ipBound === false));
	}

	/**
	 * Answers the challenge with a code.
	 *
	 * @param factor - `{ otp }` for an authenticator app or YubiKey, or `{ backupCode }`.
	 * @returns The new session.
	 * @throws {PasskyApiError} When the code is wrong or too many wrong codes were tried.
	 */
	submit(factor: SecondFactor): Promise<PasskySession> {
		return this.open(factor);
	}

	/**
	 * Answers the challenge with a security key.
	 *
	 * @param authenticate - Asks the browser for the security key, for example `authenticate` from `@rabbit-company/webauthn/browser`.
	 * @returns The new session.
	 * @throws {PasskyApiError} With `SECURITY_KEY_UNAVAILABLE` when the account or server has no security keys.
	 */
	async useSecurityKey(authenticate: SecurityKeyAuthenticator): Promise<PasskySession> {
		if (!this.methods.includes("security-key")) throw new PasskyApiError("SECURITY_KEY_UNAVAILABLE", "This account has no security key.");

		if (!this.securityKeyOptions) {
			try {
				await this.open({});
			} catch (error) {
				if (!this.accept(error)) throw error;
			}
		}

		const options = this.securityKeyOptions;
		this.securityKeyOptions = null;
		if (!options) throw new PasskyApiError("SECURITY_KEY_UNAVAILABLE", "This server does not support security keys.");

		return this.open({ securityKey: await authenticate(options) });
	}
}

function passwordId(id: number): number {
	if (!Validate.passwordId(id)) throw invalidInput("id", "Password id is invalid.");
	return id;
}

function yubiKeyId(id: string): string {
	if (!/^[cbdefghijklnrtuv]{12}$/i.test(id)) throw invalidInput("id", "YubiKey id is invalid.");
	return id;
}

function securityKeyId(id: string): string {
	if (!/^[A-Za-z0-9_-]{1,1400}$/.test(id)) throw invalidInput("id", "Security key id is invalid.");
	return id;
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
export class PasskySession {
	private keys: AccountKeys | null;
	private check: string;
	#shown = new Map<number, StoredEncryptedEntry>();
	/** Whether the server keeps a vault index: unknown until the vault is first loaded. */
	#indexSupported: boolean | null = null;
	/** The index as the server holds it, `null` when there is none or it did not open. */
	#index: VaultIndex | null = null;
	/** The server's index revision as last seen, also when the index did not open. */
	#serverRevision = 0;
	/** The newest index revision this device saw. */
	#known = 0;
	/** Whether the last check found the vault as its index describes it. Changes wait until it does. */
	#intact = true;
	/** Whether the server keeps this session on the IP it signed in from. */
	#ipBound = true;

	/**
	 * Creates a session. Use {@link Passky.signIn} or {@link PasskySession.restore} instead.
	 *
	 * @param base - URL of the `/api/v1` endpoint.
	 * @param token - Session token.
	 * @param details - The account.
	 * @param keys - Keys derived from the master password.
	 * @param device - The key the session is bound to, or `null` when the server does not bind sessions.
	 */
	constructor(
		private readonly base: URL,
		private token: string,
		private details: AccountDetails,
		keys: AccountKeys,
		private device: DeviceKey | null = null,
	) {
		this.keys = keys;
		this.check = unlockCheck(keys.authenticationHash);
	}

	/**
	 * Restores a session saved with {@link PasskySession.snapshot}.
	 *
	 * @param snapshot - The saved session.
	 * @returns The session, locked when the snapshot was taken while locked.
	 * @throws {PasskyApiError} With `INVALID_SNAPSHOT` when the snapshot is damaged or was changed.
	 */
	static restore(snapshot: SessionSnapshot): PasskySession {
		const invalid = () => new PasskyApiError("INVALID_SNAPSHOT", "The saved session is damaged.");
		if (
			!snapshot ||
			typeof snapshot !== "object" ||
			typeof snapshot.base !== "string" ||
			typeof snapshot.token !== "string" ||
			typeof snapshot.check !== "string"
		)
			throw invalid();
		if (!/^[A-Za-z0-9_-]{43}$/.test(snapshot.token) || !/^[a-f0-9]{128}$/.test(snapshot.check)) throw invalid();

		const base = Validate.serverUrl(snapshot.base);
		if (!base?.pathname.endsWith("/api/v1/")) throw invalid();

		const account = shape.account(snapshot.account);
		const keys = storedKeys(snapshot.keys);
		if (keys && !sameText(unlockCheck(keys.authenticationHash), snapshot.check)) throw invalid();

		const device = snapshot.device === undefined ? null : DeviceKey.restore(snapshot.device);
		const session = new PasskySession(base, snapshot.token, account, keys ?? { authenticationHash: "", vaultKey: { format: "legacy", key: "" } }, device);
		session.check = snapshot.check;
		session.#ipBound = !(device && snapshot.ipBound === false);
		session.keys = keys;
		if (Number.isSafeInteger(snapshot.vaultRevision) && snapshot.vaultRevision! > 0) session.#known = snapshot.vaultRevision!;

		return session;
	}

	/**
	 * Saves the session as JSON, for example to keep it across app restarts. Call {@link PasskySession.lock} first to
	 * leave the vault key out.
	 *
	 * @returns The session snapshot.
	 */
	snapshot(): SessionSnapshot {
		const keys = this.keys;
		const vaultKey: StoredVaultKey | null = keys
			? keys.vaultKey.format === "legacy"
				? { format: "legacy", key: keys.vaultKey.key }
				: { format: "xchacha20poly1305", key: toBase64(keys.vaultKey.key) }
			: null;

		return {
			base: this.base.href,
			token: this.token,
			account: this.account,
			check: this.check,
			keys: keys && vaultKey ? { authenticationHash: keys.authenticationHash, vaultKey } : null,
			...(this.#known > 0 ? { vaultRevision: this.#known } : {}),
			...(this.device ? { device: structuredClone(this.device.stored) } : {}),
			...(this.#ipBound ? {} : { ipBound: false as const }),
		};
	}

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
	static challenge(base: URL, username: string, kdf: string | null, keys: AccountKeys, ipBound = true): SecondFactorChallenge {
		return new SecondFactorChallenge(
			base,
			username,
			kdf,
			keys.authenticationHash,
			(token, account, device, bound) => {
				const session = new PasskySession(base, token, account, keys, device);
				session.#ipBound = bound;
				return session;
			},
			ipBound,
		);
	}

	/** Whether the vault key was removed with {@link PasskySession.lock}. */
	get locked(): boolean {
		return this.keys === null;
	}

	/** The account's username. */
	get username(): string {
		return this.details.username;
	}

	/** The account's key derivation settings, or `null` for accounts that were never upgraded. */
	get kdf(): string | null {
		return this.details.kdf;
	}

	/** A copy of the account details from the last refresh. */
	get account(): AccountDetails {
		return structuredClone(this.details);
	}

	#key(): AccountKeys {
		if (!this.token) throw new PasskyApiError("UNAUTHORIZED", "Sign in to continue.", 401);
		if (!this.keys) throw locked();
		return this.keys;
	}

	async #request(method: Method, path: string, options: Omit<CallOptions, "token"> = {}, renewable = true): Promise<any> {
		if (!this.token) throw new PasskyApiError("UNAUTHORIZED", "Sign in to continue.", 401);
		this.#key();

		try {
			return await this.#call(method, path, options);
		} catch (error) {
			if (!renewable || !(error instanceof PasskyApiError) || error.code !== "UNAUTHORIZED") throw error;
			// Someone revoked this session, so a full sign in decides whether it may go on, not the keys it holds.
			if (sessionRevoked(error)) throw error;
			if ((await this.renew().catch(() => error)) !== null) throw error;

			return this.#request(method, path, options, false);
		}
	}

	/** Sends a request with the token and, for a bound session, its proof. Retries once with the server's clock. */
	async #call(method: Method, path: string, options: Omit<CallOptions, "token"> = {}): Promise<any> {
		try {
			return await call(this.base, method, path, this.#credentials(options));
		} catch (error) {
			if (!this.device?.correct(error)) throw error;
			return call(this.base, method, path, this.#credentials(options));
		}
	}

	#credentials(options: Omit<CallOptions, "token">): CallOptions {
		const { token, device } = this;
		return { ...options, token, ...(device ? { proof: (method, path, body) => device.proof(token, method, path, body) } : {}) };
	}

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
	async authorizedFetch(method: "GET" | "POST" | "PUT" | "PATCH" | "DELETE", path: string, body?: unknown): Promise<Response> {
		if (!this.token) throw new PasskyApiError("UNAUTHORIZED", "Sign in to continue.", 401);
		const options = body === undefined ? {} : { body };
		const response = await send(this.base, method, path, this.#credentials(options));
		if (response.status !== 401 || !this.device) return response;

		const error = (await response
			.clone()
			.json()
			.catch(() => null)) as { error?: { details?: Record<string, unknown> } } | null;
		const details = error?.error?.details ?? {};
		if (!this.device.correct(new PasskyApiError("UNAUTHORIZED", "Sign in to continue.", 401, details))) return response;
		return send(this.base, method, path, this.#credentials(options));
	}

	/** Whether the server bound this session to a key on this device, so the token alone is useless. */
	get deviceBound(): boolean {
		return this.device !== null;
	}

	/**
	 * Whether the server keeps this session on the IP it signed in from. Only a sign in with `ipBound: false` can turn
	 * it off, and the server then still keeps web sessions bound. {@link PasskySession.bindToIp} turns it on again.
	 */
	get ipBound(): boolean {
		return this.#ipBound;
	}

	/** Binds this session to the IP it uses now. Requests from any other network then need a new sign in. */
	async bindToIp(): Promise<void> {
		await this.#request("PATCH", "sessions/current", { body: { ipBound: true } });
		this.#ipBound = true;
	}

	async #confirm(masterPassword: string): Promise<string> {
		const { authenticationHash, vaultKey } = await translated(deriveKeys(this.username, masterPassword, this.kdf));
		if (vaultKey.format === "xchacha20poly1305") vaultKey.key.fill(0);
		if (!sameText(unlockCheck(authenticationHash), this.check)) throw new PasskyApiError("INVALID_PASSWORD", "The master password is incorrect.", 403);

		return authenticationHash;
	}

	/**
	 * Checks a master password on the device, without a request.
	 *
	 * @param masterPassword - The password to check.
	 * @returns Whether it is this account's master password.
	 */
	async verifyMasterPassword(masterPassword: string): Promise<boolean> {
		try {
			await this.#confirm(masterPassword);
			return true;
		} catch (error) {
			if (error instanceof PasskyApiError && error.code === "INVALID_PASSWORD") return false;
			throw error;
		}
	}

	/** Wipes the keys from memory. The session stays signed in until {@link PasskySession.signOut}. */
	lock(): void {
		if (this.keys) this.#wipe(this.keys);
		this.keys = null;
	}

	/**
	 * Derives the keys again after {@link PasskySession.lock}, without a request.
	 *
	 * @param masterPassword - The master password.
	 * @returns `false` when the password is wrong.
	 */
	async unlock(masterPassword: string): Promise<boolean> {
		const keys = await translated(deriveKeys(this.username, masterPassword, this.kdf));
		if (!sameText(unlockCheck(keys.authenticationHash), this.check)) {
			this.#wipe(keys);
			return false;
		}

		this.keys = keys;
		return true;
	}

	/**
	 * Gets a new session token with the keys this session holds. Requests do this on their own when the token expires,
	 * but not when the session was revoked: see {@link sessionRevoked}.
	 *
	 * @returns `null` when renewed, or a challenge when the account needs a second factor.
	 */
	async renew(): Promise<SecondFactorChallenge | null> {
		if (!this.token) throw new PasskyApiError("UNAUTHORIZED", "Sign in to continue.", 401);

		const challenge = new SecondFactorChallenge(
			this.base,
			this.username,
			this.kdf,
			this.#key().authenticationHash,
			(token, account, device, ipBound) => {
				this.token = token;
				this.device = device;
				this.details = account;
				this.#ipBound = ipBound;
				return this;
			},
			this.#ipBound,
		);

		try {
			await challenge.open({});
			return null;
		} catch (error) {
			if (!challenge.accept(error)) throw error;
			return challenge;
		}
	}

	/**
	 * Loads the account details again.
	 *
	 * @returns The fresh details.
	 */
	async refresh(): Promise<AccountDetails> {
		const account = shape.account(await this.#request("GET", "account"));
		if (account.username !== this.username) throw new PasskyApiError("INVALID_RESPONSE", "Server sent an invalid response.");

		this.details = account;
		return this.account;
	}

	/**
	 * Downloads and decrypts the whole vault, and checks it against the encrypted vault index. An account without an
	 * index gets one here, built from the vault as it is now.
	 *
	 * @param options - The newest index revision this device saw before, from {@link PasskySession.vaultRevision}, so a
	 * vault that is older than that is noticed.
	 * @returns Decrypted items, ids of damaged items, the encrypted copy and the result of the check.
	 */
	async passwords(options: { knownRevision?: number } = {}): Promise<Vault> {
		if (Number.isSafeInteger(options.knownRevision) && options.knownRevision! > this.#known) this.#known = options.knownRevision!;

		const response = await this.#request("GET", "passwords");
		const encrypted = shape.entries(response);
		const stored = shape.vaultIndex(response);
		const vault = await decryptEntries(encrypted, this.#key().vaultKey);

		this.#shown.clear();
		this.#remember(encrypted, vault);
		return { ...vault, encrypted, integrity: await this.#checkIndex(stored, encrypted) };
	}

	/**
	 * The newest vault index revision this session saw. Save it on the device and pass it to
	 * {@link PasskySession.passwords} next time, so an older vault on the server is noticed.
	 */
	get vaultRevision(): number {
		return this.#known;
	}

	/**
	 * Accepts the vault as the server has it now and protects it with a new index, for example after the server was
	 * restored from a backup. Only call this after the person agreed, because it also accepts anything a dishonest
	 * server changed.
	 *
	 * @returns The new index revision, to save with {@link PasskySession.vaultRevision}.
	 */
	async acceptVault(): Promise<number> {
		await this.passwords();
		if (!this.#indexSupported || this.#key().vaultKey.format !== "xchacha20poly1305") return this.#known;

		await this.#saveIndex(new Set([...this.#shown.values()].map(itemHash)), this.#serverRevision, true);
		this.#intact = true;
		return this.#known;
	}

	async #checkIndex(stored: IndexUpdate | null | undefined, encrypted: StoredEncryptedEntry[]): Promise<VaultIntegrity> {
		const integrity = await this.#check(stored, encrypted);
		this.#intact = vaultIsIntact(integrity);
		return integrity;
	}

	async #check(stored: IndexUpdate | null | undefined, encrypted: StoredEncryptedEntry[]): Promise<VaultIntegrity> {
		const key = this.#key().vaultKey;
		const clean: VaultIntegrity = { revision: 0, older: false, missing: 0, unexpected: [], damaged: false };
		this.#indexSupported = stored !== undefined;
		this.#index = null;
		this.#serverRevision = stored?.revision ?? 0;

		if (stored === undefined || key.format !== "xchacha20poly1305") return clean;
		if (stored === null) {
			if (this.#known > 0) return { ...clean, damaged: true };
			try {
				await this.#saveIndex(new Set(encrypted.map(itemHash)), 0, false);
			} catch (error) {
				// The server has a revision but no index to go with it, so the index was lost.
				if (error instanceof PasskyApiError && error.code === "VAULT_INDEX_CHANGED") return { ...clean, damaged: true };
				throw error;
			}
			return { ...clean, revision: this.#serverRevision };
		}

		let index: VaultIndex;
		try {
			index = await openIndex(stored.data, stored.revision, this.username, key);
		} catch {
			return { ...clean, revision: stored.revision, damaged: true };
		}

		this.#index = index;
		const older = index.revision < this.#known;
		if (!older) this.#known = index.revision;
		return { ...clean, revision: index.revision, older, ...compareVault(index, encrypted) };
	}

	async #saveIndex(items: Set<string>, revision: number, replaceKnown: boolean): Promise<void> {
		const next = revision + 1;
		const data = await sealIndex({ revision: next, items }, this.username, this.#key().vaultKey);
		await this.#request("PUT", "passwords/index", { body: { index: { data, revision } } });

		this.#index = { revision: next, items };
		this.#serverRevision = next;
		this.#known = replaceKnown ? next : Math.max(this.#known, next);
	}

	/**
	 * Makes one change to the vault together with its index. When another device changed the vault first, the vault is
	 * loaded again and the change is rebuilt on top of it. While the vault does not match its index only deletions go
	 * through, so the person can remove items they do not recognise.
	 */
	async #indexed<T>(prepare: () => Promise<IndexedChange<T> | null>, deletion = false): Promise<T | undefined> {
		for (let attempt = 0; ; attempt += 1) {
			if (this.#indexSupported === null) await this.passwords();

			const change = await prepare();
			if (!change) return undefined;
			if (!this.#indexSupported || this.#key().vaultKey.format !== "xchacha20poly1305") return change.send(undefined);

			const index = this.#index;
			if (!index || (!this.#intact && !deletion)) throw vaultCheckFailed();

			const items = change.items(new Set(index.items));
			const revision = index.revision;
			const data = await sealIndex({ revision: revision + 1, items }, this.username, this.#key().vaultKey);
			try {
				const result = await change.send({ data, revision });
				this.#index = { revision: revision + 1, items };
				this.#serverRevision = revision + 1;
				this.#known = Math.max(this.#known, revision + 1);
				return result;
			} catch (error) {
				if (!(error instanceof PasskyApiError) || error.code !== "VAULT_INDEX_CHANGED" || attempt >= 2) throw error;
				if (!vaultIsIntact((await this.passwords()).integrity) && !deletion) throw vaultCheckFailed();
			}
		}
	}

	/** Loads an item for a change, and refuses when it changed since the first attempt of that change. */
	async #base(id: number, first: Map<number, string>): Promise<StoredEncryptedEntry> {
		const current = await this.#current(id);
		const hash = itemHash(current);
		if (first.has(id) && first.get(id) !== hash) throw itemChanged();
		first.set(id, hash);
		return current;
	}

	/**
	 * Whether a change gives an item a new secret. The password of a login is its only secret, because `data` holds
	 * things like its email and its name. Keys, cards and the other items keep their secret in `data`.
	 */
	async #secretChanged(current: StoredEncryptedEntry, changes: Partial<Entry>): Promise<boolean> {
		if (changes.password === undefined && changes.data === undefined) return false;
		try {
			const before = await decryptEntry(current, this.#key().vaultKey);
			const changed = (field: "password" | "data") => changes[field] !== undefined && changes[field] !== before[field];
			return changed("password") || (changed("data") && (before.kind !== "login" || (changes.kind ?? "login") !== "login"));
		} catch {
			return true;
		}
	}

	/** Vaults without an index leave the dates to the server, which can not tell a login from a card. */
	#keepsDate(secretChanged: boolean): boolean {
		return !secretChanged && this.#indexSupported === true;
	}

	/**
	 * Decrypts items saved earlier, for example an offline copy from {@link PasskySession.passwords}.
	 *
	 * @param entries - Encrypted items.
	 * @returns The decrypted items and ids of damaged ones.
	 */
	async decrypt(entries: StoredEncryptedEntry[]): Promise<DecryptedVault> {
		const vault = await decryptEntries(entries, this.#key().vaultKey);
		this.#remember(entries, vault);
		return vault;
	}

	/**
	 * Downloads and decrypts one item.
	 *
	 * @param id - The item's id.
	 * @returns The decrypted item.
	 */
	async password(id: number): Promise<StoredEntry> {
		const row = shape.entry(await this.#request("GET", `passwords/${passwordId(id)}`));
		const entry = await translated(decryptEntry(row, this.#key().vaultKey));

		this.#shown.set(row.id, row);
		return entry;
	}

	/**
	 * Encrypts and saves a new item.
	 *
	 * @param entry - The item, for example from {@link emptyEntry}.
	 * @returns The item with its new id.
	 * @throws {PasskyApiError} When a field is invalid or the vault is full.
	 */
	async addPassword(entry: Entry): Promise<StoredEntry> {
		const sealed = await translated(encryptEntry(entry, this.#key().vaultKey));
		const time = now();
		const row = { ...sealed, createdAt: time, updatedAt: time, passwordChangedAt: time };

		const saved = await this.#indexed(async () => ({
			items: (items) => items.add(itemHash(row)),
			send: async (index) => shape.entry(await this.#request("POST", "passwords", { body: index ? { ...row, index } : sealed })),
		}));
		const { id } = saved!;

		this.#shown.set(id, { ...row, id });
		return { ...entry, ...entryTimes(row), id };
	}

	/**
	 * Encrypts and replaces every field of an item.
	 *
	 * @param id - The item's id.
	 * @param entry - The new content.
	 * @returns The saved item.
	 */
	async updatePassword(id: number, entry: Entry): Promise<StoredEntry> {
		passwordId(id);
		const sealed = await translated(encryptEntry(entry, this.#key().vaultKey));
		const first = new Map<number, string>();
		let row: StoredEncryptedEntry = { ...sealed, id };
		let sendTimes = false;

		await this.#indexed(async () => {
			const current = await this.#base(id, first);
			const createdAt = current.createdAt ?? now();
			const time = notBefore(createdAt);
			const secretChanged = await this.#secretChanged(current, entry);
			sendTimes = this.#keepsDate(secretChanged);
			row = { ...sealed, id, createdAt, updatedAt: time, passwordChangedAt: secretChanged ? time : (current.passwordChangedAt ?? createdAt) };
			return {
				items: (items) => {
					items.delete(itemHash(current));
					return items.add(itemHash(row));
				},
				send: (index) =>
					this.#request("PUT", `passwords/${id}`, {
						body: { ...sealed, ...(index || sendTimes ? entryTimes(row) : {}), ...(index ? { index } : {}) },
					}),
			};
		});

		this.#shown.set(id, row);
		return { ...entry, ...entryTimes(row), id };
	}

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
	async changePasswords(changes: EntryChange[]): Promise<void> {
		if (changes.length === 0) return;

		const key = this.#key().vaultKey;
		const passwords: StoredEncryptedEntry[] = [];
		const changed: (Partial<EncryptedEntry> & EntryTimes)[] = [];
		const sendTimes: boolean[] = [];

		for (const { id, ...fields } of changes) {
			passwordId(id);
			const error = validateEntry(fields);
			if (error !== null) await translated(Promise.reject(new PasskyError(error)));
		}

		const first = new Map<number, string>();
		await this.#indexed(async () => {
			passwords.length = 0;
			changed.length = 0;
			sendTimes.length = 0;
			const previous: StoredEncryptedEntry[] = [];
			for (const { id, ...fields } of changes) {
				const current = await this.#base(id, first);
				const sealed = await translated(encryptChanges(fields, key, current));
				const secretChanged = await this.#secretChanged(current, fields);
				const createdAt = current.createdAt ?? now();
				const time = notBefore(createdAt);
				const times = { createdAt, updatedAt: time, passwordChangedAt: secretChanged ? time : (current.passwordChangedAt ?? createdAt) };

				// Without a new password or data the server keeps the date by itself.
				sendTimes.push(this.#keepsDate(secretChanged) && (fields.password !== undefined || fields.data !== undefined));
				previous.push(current);
				changed.push({ ...sealed, ...times });
				passwords.push({ ...current, ...sealed, ...times });
			}

			return {
				items: (items) => {
					for (const row of previous) items.delete(itemHash(row));
					for (const row of passwords) items.add(itemHash(row));
					return items;
				},
				send: (index) =>
					this.#request("PATCH", "passwords", {
						body: index
							? { passwords: passwords.map(({ id }, position) => ({ id, ...changed[position] })), index }
							: { passwords: passwords.map(({ id }, position) => ({ id, ...(sendTimes[position] ? changed[position] : withoutTimes(changed[position]!)) })) },
					}),
			};
		});
		for (const row of passwords) this.#shown.set(row.id, row);
	}

	/**
	 * Moves items to a folder.
	 *
	 * @param ids - Ids of the items.
	 * @param folder - Folder name, or empty for no folder.
	 */
	movePasswords(ids: number[], folder: string): Promise<void> {
		return this.changePasswords(ids.map((id) => ({ id, folder })));
	}

	/**
	 * Marks an item as a favorite or not.
	 *
	 * @param id - The item's id.
	 * @param favorite - Whether it is a favorite.
	 */
	setFavorite(id: number, favorite: boolean): Promise<void> {
		return this.changePasswords([{ id, favorite }]);
	}

	/**
	 * Deletes an item.
	 *
	 * @param id - The item's id.
	 */
	async deletePassword(id: number): Promise<void> {
		passwordId(id);
		await this.#indexed(async () => {
			let current: StoredEncryptedEntry;
			try {
				current = await this.#current(id);
			} catch (error) {
				if (error instanceof PasskyApiError && error.code === "NOT_FOUND") return null;
				throw error;
			}
			return {
				items: (items) => {
					items.delete(itemHash(current));
					return items;
				},
				send: (index) => this.#request("DELETE", `passwords/${id}`, index ? { body: { index } } : {}),
			};
		}, true);
		this.#shown.delete(id);
	}

	/**
	 * Encrypts and saves many items in one request, keeping their times when given.
	 *
	 * @param entries - The items to import.
	 * @returns How many items the server saved.
	 */
	async importPasswords(entries: (Entry & EntryTimes)[]): Promise<number> {
		const passwords: (EncryptedEntry & EntryTimes)[] = [];
		const time = Date.now();
		for (const entry of entries) passwords.push({ ...(await translated(encryptEntry(entry, this.#key().vaultKey))), ...importTimes(entry, time) });

		const response = await this.#indexed(async () => ({
			items: (items) => {
				for (const row of passwords) items.add(itemHash(row));
				return items;
			},
			send: (index) => this.#request("POST", "passwords/import", { body: index ? { passwords, index } : { passwords } }),
		}));
		return Number(response?.imported ?? 0);
	}

	/**
	 * Deletes every item in the vault.
	 *
	 * @param masterPassword - The master password, to confirm.
	 * @throws {PasskyApiError} With `INVALID_PASSWORD` when it is wrong.
	 */
	async deleteAllPasswords(masterPassword: string): Promise<void> {
		const password = await this.#confirm(masterPassword);
		await this.#indexed(
			async () => ({
				items: () => new Set<string>(),
				send: (index) => this.#request("DELETE", "passwords", { body: index ? { password, index } : { password } }),
			}),
			true,
		);
		this.#shown.clear();
	}

	/**
	 * Changes the master password. Every item is encrypted again with the new key and checked before anything is sent.
	 * Other sessions are signed out.
	 *
	 * @param current - The current master password.
	 * @param next - The new master password, at least 8 characters.
	 * @param parameters - Key derivation settings. The defaults when left out. Weaker settings than the current ones are refused.
	 * @throws {PasskyApiError} With `INVALID_PASSWORD` or `KDF_DOWNGRADE`.
	 */
	async changeMasterPassword(current: string, next: string, parameters?: Omit<KdfParameters, "salt">): Promise<void> {
		const password = await this.#confirm(current);
		if (!Validate.masterPassword(next)) throw invalidInput("newPassword", "Master password must be at least 8 characters long.");

		const kdf = await translated(Promise.resolve().then(() => createKdf(parameters)));
		if (isKdfDowngrade(this.kdf, kdf)) throw new PasskyApiError("KDF_DOWNGRADE", "The new settings are weaker than the ones this account uses.");

		const keys = await translated(deriveKeys(this.username, next, kdf));
		let token: string;
		let index: VaultIndex | null = null;
		try {
			const vault = await this.passwords();
			if (!vaultIsIntact(vault.integrity)) throw vaultCheckFailed();

			const rows = vault.encrypted;
			const passwords = await translated(reencryptEntries(rows, this.#key().vaultKey, keys.vaultKey));
			const identity = await this.#sharingRecord();
			const sharing = identity ? await resealSharing(identity, this.username, this.#key().vaultKey, keys.vaultKey) : undefined;

			let indexUpdate: IndexUpdate | undefined;
			if (this.#indexSupported && keys.vaultKey.format === "xchacha20poly1305") {
				const revision = this.#serverRevision;
				index = { revision: revision + 1, items: new Set(passwords.map((row, position) => itemHash({ ...row, ...entryTimes(rows[position]!) }))) };
				indexUpdate = { data: await sealIndex(index, this.username, keys.vaultKey), revision };
			}

			const response = await this.#request("PUT", "account/master-password", {
				body: {
					password,
					newPassword: keys.authenticationHash,
					kdf,
					passwords,
					...(sharing ? { sharing } : {}),
					...(indexUpdate ? { index: indexUpdate } : {}),
				},
			});
			token = shape.session(response).token;
			// The new session stays bound to this device's key on servers that bind sessions.
			if (response.deviceBound !== true) this.device = null;
			// The server binds the new session to the IP of this request.
			this.#ipBound = true;
		} catch (error) {
			this.#wipe(keys);
			throw error;
		}

		if (index) {
			this.#index = index;
			this.#serverRevision = index.revision;
			this.#known = Math.max(this.#known, index.revision);
		}

		this.token = token;
		this.lock();
		this.keys = keys;
		this.check = unlockCheck(keys.authenticationHash);
		this.details = { ...this.details, kdf };
		this.#shown.clear();
		await this.refresh();
	}

	/**
	 * Keeps the master password but moves the account to new key derivation settings, and from a legacy key to
	 * XChaCha20-Poly1305.
	 *
	 * @param masterPassword - The master password.
	 * @param parameters - Key derivation settings. The defaults when left out.
	 */
	upgradeSecurity(masterPassword: string, parameters?: Omit<KdfParameters, "salt">): Promise<void> {
		return this.changeMasterPassword(masterPassword, masterPassword, parameters);
	}

	/**
	 * Redeems a premium license key.
	 *
	 * @param license - The 29 character license key.
	 * @returns The account with its new premium end date.
	 */
	async redeemLicense(license: string): Promise<AccountDetails> {
		if (!Validate.license(license)) throw invalidInput("license", "License key must be 29 characters long.");

		this.details = shape.account(await this.#request("POST", "account/license", { body: { license } }));
		return this.account;
	}

	/**
	 * Starts adding an authenticator app. Show the URI as a QR code, then call {@link PasskySession.confirmTotp}.
	 *
	 * @returns The new secret and its `otpauth://` URI.
	 */
	async startTotp(): Promise<TotpSetup> {
		const response = await this.#request("POST", "account/totp", { body: { password: this.#key().authenticationHash } });
		if (typeof response?.secret !== "string" || typeof response?.uri !== "string")
			throw new PasskyApiError("INVALID_RESPONSE", "Server sent an invalid response.");

		return { secret: response.secret, uri: response.uri };
	}

	/**
	 * Turns on the authenticator app with a code from it.
	 *
	 * @param code - The 6 digit code.
	 * @returns Backup codes when this is the account's first second factor, otherwise `null`. Show them once.
	 */
	async confirmTotp(code: string): Promise<string[] | null> {
		if (!/^\d{6}$/.test(code)) throw invalidInput("code", "Enter the 6 digit code from the authenticator app.");

		const codes = shape.backupCodes(await this.#request("POST", "account/totp/confirm", { body: { code } }));
		await this.refresh();
		return codes;
	}

	/**
	 * Turns off the authenticator app.
	 *
	 * @param masterPassword - The master password, to confirm.
	 */
	async removeTotp(masterPassword: string): Promise<void> {
		await this.#request("DELETE", "account/totp", { body: { password: await this.#confirm(masterPassword) } });
		await this.refresh();
	}

	/**
	 * Adds a YubiKey as a second factor.
	 *
	 * @param otp - A code from touching the YubiKey.
	 * @returns Backup codes when this is the account's first second factor, otherwise `null`.
	 */
	async addYubiKey(otp: string): Promise<string[] | null> {
		if (!Validate.yubiKey(otp)) throw invalidInput("otp", "Touch the YubiKey to enter its code.");

		const codes = shape.backupCodes(await this.#request("POST", "account/yubikeys", { body: { password: this.#key().authenticationHash, otp } }));
		await this.refresh();
		return codes;
	}

	/**
	 * Removes a YubiKey.
	 *
	 * @param id - The YubiKey id from {@link AccountDetails.secondFactor}.
	 * @param masterPassword - The master password, to confirm.
	 */
	async removeYubiKey(id: string, masterPassword: string): Promise<void> {
		await this.#request("DELETE", `account/yubikeys/${yubiKeyId(id)}`, { body: { password: await this.#confirm(masterPassword) } });
		await this.refresh();
	}

	/**
	 * Creates new backup codes. The old ones stop working.
	 *
	 * @param masterPassword - The master password, to confirm.
	 * @returns The new codes. Show them once.
	 */
	async replaceBackupCodes(masterPassword: string): Promise<string[]> {
		const codes = shape.backupCodes(await this.#request("POST", "account/backup-codes", { body: { password: await this.#confirm(masterPassword) } }));
		if (!codes) throw new PasskyApiError("INVALID_RESPONSE", "Server sent an invalid response.");

		await this.refresh();
		return codes;
	}

	/**
	 * Lists the account's security keys.
	 *
	 * @returns The security keys.
	 */
	async securityKeys(): Promise<SecurityKey[]> {
		const list = (await this.#request("GET", "account/security-keys"))?.securityKeys;
		if (!Array.isArray(list)) throw new PasskyApiError("INVALID_RESPONSE", "Server sent an invalid response.");

		return list.map(shape.securityKey);
	}

	/**
	 * Registers a security key or passkey as a second factor.
	 *
	 * @param name - A name to recognize it, 1 to 64 characters.
	 * @param create - Asks the browser to create the credential, for example `register` from `@rabbit-company/webauthn/browser`.
	 * @returns The new key, and backup codes when this is the account's first second factor.
	 */
	async addSecurityKey(name: string, create: SecurityKeyCreator): Promise<{ securityKey: SecurityKey; backupCodes: string[] | null }> {
		const label = name.trim();
		if (label.length === 0 || label.length > 64) throw invalidInput("name", "Name must be 1 to 64 characters.");

		const options = await this.#request("POST", "account/security-keys/options", { body: { password: this.#key().authenticationHash } });
		const credential = await create(options);
		const response = await this.#request("POST", "account/security-keys", { body: { name: label, credential } });

		const result = { securityKey: shape.securityKey(response?.securityKey), backupCodes: shape.backupCodes(response) };
		await this.refresh();
		return result;
	}

	/**
	 * Renames a security key.
	 *
	 * @param id - The key's id.
	 * @param name - The new name, 1 to 64 characters.
	 * @returns The renamed key.
	 */
	async renameSecurityKey(id: string, name: string): Promise<SecurityKey> {
		const label = name.trim();
		if (label.length === 0 || label.length > 64) throw invalidInput("name", "Name must be 1 to 64 characters.");

		return shape.securityKey(await this.#request("PATCH", `account/security-keys/${securityKeyId(id)}`, { body: { name: label } }));
	}

	/**
	 * Removes a security key.
	 *
	 * @param id - The key's id.
	 * @param masterPassword - The master password, to confirm.
	 */
	async removeSecurityKey(id: string, masterPassword: string): Promise<void> {
		await this.#request("DELETE", `account/security-keys/${securityKeyId(id)}`, { body: { password: await this.#confirm(masterPassword) } });
		await this.refresh();
	}

	/**
	 * Deletes the account and every item in it. This can not be undone.
	 *
	 * @param masterPassword - The master password, to confirm.
	 */
	async deleteAccount(masterPassword: string): Promise<void> {
		await this.#request("DELETE", "account", { body: { password: await this.#confirm(masterPassword) } });
		this.#close();
	}

	/** Signs out this session and wipes its keys. */
	async signOut(): Promise<void> {
		if (!this.token) return this.#close();
		const options = this.#credentials({});
		this.#close();
		await call(this.base, "DELETE", "sessions/current", options);
	}

	/** Signs out every session of the account, this one included. */
	async signOutEverywhere(): Promise<void> {
		await this.#request("DELETE", "sessions");
		this.#close();
	}

	async #current(id: number): Promise<StoredEncryptedEntry> {
		if (!this.#shown.has(id)) await this.password(id);
		return this.#shown.get(id)!;
	}

	#remember(rows: StoredEncryptedEntry[], vault: DecryptedVault): void {
		const damaged = new Set(vault.damaged);
		for (const row of rows) if (!damaged.has(row.id)) this.#shown.set(row.id, row);
	}

	/**
	 * Sets up password sharing for this account: creates its signing and encryption keys and stores them encrypted with
	 * the vault key. Needs an upgraded (Argon2id) account.
	 *
	 * @param masterPassword - The master password, to confirm.
	 * @returns The sharing client.
	 * @throws {PasskyApiError} With `IDENTITY_EXISTS` when sharing is already set up.
	 */
	async setUpSharing(masterPassword: string): Promise<SharingClient> {
		const password = await this.#confirm(masterPassword);
		const vaultKey = this.#key().vaultKey;
		const { identity, record } = await createIdentity(this.username, vaultKey);
		await this.#request("PUT", "sharing/identity", { body: { password, ...record } });

		return new SharingClient(this.#sharingRequest(), identity, vaultKey, { contacts: {}, folders: {} }, 0);
	}

	/**
	 * Opens password sharing for this account. Open it again after a master password change.
	 *
	 * @param options - The sharing state revision this device saw last, to detect a server that sends an older state, and
	 * the {@link SharingClient.identityId} it belonged to. When the identity differs, sharing was set up again (only the
	 * account owner can do that, because the secret keys must open with the vault key), so the old revision is ignored.
	 * @returns The sharing client, or `null` when sharing is not set up yet.
	 * @throws {SharingError} With `ROLLBACK` when the stored state is older than `knownRevision`, or `INVALID_IDENTITY` when it was changed.
	 */
	async sharing(options: { knownRevision?: number; knownIdentity?: string } = {}): Promise<SharingClient | null> {
		const record = await this.#sharingRecord();
		if (!record) return null;

		const vaultKey = this.#key().vaultKey;
		const identity = await openIdentity({ bundle: record.bundle, signature: record.signature, secrets: record.secrets }, this.username, vaultKey);
		const revision = Number(record.stateRevision);
		const sameIdentity = options.knownIdentity === undefined || options.knownIdentity === toBase64Url(fingerprint(identity));
		if (!Number.isSafeInteger(revision) || (sameIdentity && options.knownRevision !== undefined && revision < options.knownRevision))
			throw new SharingError("ROLLBACK", "The server sent an older sharing state.");

		return new SharingClient(this.#sharingRequest(), identity, vaultKey, await openState(record.state ?? null, this.username, vaultKey), revision);
	}

	/**
	 * Stops sharing: removes this account's sharing keys, the folders it owns and its memberships.
	 *
	 * @param masterPassword - The master password, to confirm.
	 */
	async stopSharing(masterPassword: string): Promise<void> {
		await this.#request("DELETE", "sharing/identity", { body: { password: await this.#confirm(masterPassword) } });
	}

	async #sharingRecord(): Promise<{ bundle: never; signature: string; secrets: string; state: string | null; stateRevision: number } | null> {
		try {
			return await this.#request("GET", "sharing/identity");
		} catch (error) {
			if (error instanceof PasskyApiError && error.code === "NOT_FOUND") return null;
			throw error;
		}
	}

	#sharingRequest(): SharingRequest {
		return (method, path, options = {}) => this.#request(method, path, options);
	}

	#close(): void {
		this.#shown.clear();
		this.token = "";
		this.device = null;
		this.lock();
	}

	#wipe(keys: AccountKeys): void {
		if (keys.vaultKey.format === "xchacha20poly1305") keys.vaultKey.key.fill(0);
	}
}

function withoutTimes<T extends EntryTimes>(row: T): Omit<T, keyof EntryTimes> {
	const { createdAt: _created, updatedAt: _updated, passwordChangedAt: _changed, ...rest } = row;
	return rest;
}

/**
 * The times an imported item is stored with: the ones it brings, never in the future, never changed before it was
 * created, and now for the ones it does not have. The server stores exactly these, so they are part of the item's hash.
 */
function importTimes(entry: EntryTimes, time: number): Required<EntryTimes> {
	const read = (value: string | undefined) => {
		const parsed = value === undefined ? NaN : Date.parse(value);
		return Number.isFinite(parsed) ? Math.min(parsed, time) : undefined;
	};
	const created = read(entry.createdAt);
	const updated = read(entry.updatedAt);
	const changed = read(entry.passwordChangedAt);
	const known = [updated, changed].filter((value): value is number => value !== undefined);
	const start = created ?? (known.length > 0 ? Math.min(...known) : time);
	const iso = (value: number) => new Date(value).toISOString();

	return { createdAt: iso(start), updatedAt: iso(Math.max(updated ?? start, start)), passwordChangedAt: iso(Math.max(changed ?? start, start)) };
}
