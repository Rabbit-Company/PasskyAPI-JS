import { ErrorCode } from "./errors.ts";
import { failure, isFailure, request, type Failure, type RawResponse, type Result } from "./http.ts";
import { parseKdf } from "./kdf.ts";
import type { ImportSummary, Login, Premium, ServerInfo, ServerReport, ServerStats, Session, TwoFactorSetup } from "./types.ts";
import Validate from "./validate.ts";
import { entryFields, optionalEntryFields, type EncryptedEntry, type StoredEncryptedEntry } from "./vault.ts";

const success = { error: ErrorCode.SUCCESS as const, info: "Successful" };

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
export class PasskyServer {
	/**
	 * Creates a client for one server.
	 *
	 * @param url - The server address, for example `https://eu.passky.org`.
	 */
	constructor(readonly url: string) {}

	/** Reads public information about the server. */
	async getInfo(): Promise<Result<ServerInfo>> {
		const response = await request(this.url, "getInfo");
		if (isFailure(response)) return response;

		const info = {
			version: response.version,
			location: response.location,
			users: response.users,
			maxUsers: response.maxUsers,
			passwords: response.passwords,
			maxPasswords: response.maxPasswords,
		};

		if (typeof info.version !== "string" || typeof info.location !== "string") return failure(ErrorCode.INVALID_RESPONSE);
		if (![info.users, info.maxUsers, info.passwords, info.maxPasswords].every(Number.isFinite)) return failure(ErrorCode.INVALID_RESPONSE);

		return { ...success, ...(info as ServerInfo) };
	}

	/** Reads the server load, when the owner made it public. */
	async getStats(): Promise<Result<ServerStats>> {
		const response = await request(this.url, "getStats");
		if (isFailure(response)) return response;

		const stats = {
			cpu: response.cpu,
			cores: response.cores,
			memoryUsed: response.memoryUsed,
			memoryTotal: response.memoryTotal,
			diskUsed: response.diskUsed,
			diskTotal: response.diskTotal,
		};

		if (!Object.values(stats).every(Number.isFinite)) return failure(ErrorCode.INVALID_RESPONSE);

		return { ...success, ...(stats as ServerStats) };
	}

	/** Reads the anonymous usage report, when the owner made it public. */
	async getReport(): Promise<Result<ServerReport>> {
		const response = await request(this.url, "getReport");
		if (isFailure(response)) return response;

		const results = response.results;
		const valid =
			Number.isFinite(response.activeUsers) &&
			Array.isArray(results) &&
			results.every((row) => row && typeof row.date === "string" && Number.isFinite(row.newcomers));

		if (!valid) return failure(ErrorCode.INVALID_RESPONSE);

		return { ...success, activeUsers: response.activeUsers as number, results: results as ServerReport["results"] };
	}

	/**
	 * Reads the key derivation parameters of an account before signing in.
	 *
	 * @param username - The account username.
	 * @returns The `kdf` string (or `null` for the original derivation) and whether the server stores item types.
	 */
	async getKdf(username: string): Promise<Result<{ kdf: string | null; entryFields: boolean }>> {
		if (!Validate.masterUsername(username)) return failure(ErrorCode.INVALID_USERNAME);

		const response = await request(this.url, "getKdf", { fields: { username } });
		if (response.error === ErrorCode.INVALID_ACTION) return { ...success, kdf: null, entryFields: false };
		if (isFailure(response)) return response;

		const kdf = readKdf(response.kdf);
		if (kdf === undefined) return failure(typeof response.kdf === "string" ? ErrorCode.UNSAFE_KDF : ErrorCode.INVALID_RESPONSE);

		return { ...success, kdf, entryFields: true };
	}

	/**
	 * Creates an account.
	 *
	 * @param username - 6 to 30 letters, digits, dots or underscores.
	 * @param authenticationHash - From {@link deriveKeys}.
	 * @param email - Used only for username reminders.
	 * @param kdf - From {@link createKdf}, or `null` for the original derivation.
	 */
	async createAccount(username: string, authenticationHash: string, email: string, kdf: string | null): Promise<Result> {
		if (!Validate.masterUsername(username)) return failure(ErrorCode.INVALID_USERNAME);
		if (!Validate.hash(authenticationHash)) return failure(ErrorCode.INVALID_PASSWORD_HASH);
		if (!Validate.email(email)) return failure(ErrorCode.INVALID_EMAIL);
		if (kdf !== null && !parseKdf(kdf)) return failure(ErrorCode.UNSAFE_KDF);

		const fields: Record<string, string> = { email };
		if (kdf !== null) fields.kdf = kdf;

		return plain(await request(this.url, "createAccount", { credentials: { username, password: authenticationHash }, fields }));
	}

	/**
	 * Signs in and loads the encrypted vault.
	 *
	 * @param username - The account username.
	 * @param authenticationHash - From {@link deriveKeys}.
	 * @param otp - Authenticator app code or YubiKey OTP, when the account uses one.
	 */
	async getToken(username: string, authenticationHash: string, otp = ""): Promise<Result<Login>> {
		if (!Validate.masterUsername(username)) return failure(ErrorCode.INVALID_USERNAME);
		if (!Validate.hash(authenticationHash)) return failure(ErrorCode.INVALID_PASSWORD_HASH);
		if (!Validate.otp(otp)) return failure(ErrorCode.INVALID_OTP);

		const response = await request(this.url, "getToken", { credentials: { username, password: authenticationHash }, fields: { otp } });
		if (isFailure(response, ErrorCode.NO_SAVED_PASSWORDS)) return response;

		const passwords = readEntries(response, "passwords");
		const kdf = readKdf(response.kdf);
		const yubiKeys = readYubiKeys(response.yubico);

		if (typeof response.token !== "string" || !Validate.token(response.token)) return failure(ErrorCode.INVALID_RESPONSE);
		if (!passwords || kdf === undefined || !yubiKeys || typeof response.auth !== "boolean" || !Number.isFinite(response.max_passwords)) {
			return failure(ErrorCode.INVALID_RESPONSE);
		}

		return {
			...success,
			token: response.token,
			kdf,
			twoFactor: response.auth,
			yubiKeys,
			maxPasswords: response.max_passwords as number,
			premiumExpires: typeof response.premium_expires === "string" ? response.premium_expires : null,
			passwords,
		};
	}

	/** Loads the encrypted vault again. */
	async getPasswords(session: Session): Promise<Result<{ passwords: StoredEncryptedEntry[] }>> {
		if (!isSessionValid(session)) return failure(ErrorCode.INVALID_TOKEN);

		const response = await request(this.url, "getPasswords", { credentials: credentials(session) });
		if (isFailure(response, ErrorCode.NO_SAVED_PASSWORDS)) return response;

		const passwords = readEntries(response, "passwords");
		if (!passwords) return failure(ErrorCode.INVALID_RESPONSE);

		return { ...success, passwords };
	}

	/** Stores a new encrypted item from {@link encryptEntry}. */
	async savePassword(session: Session, encrypted: EncryptedEntry): Promise<Result> {
		if (!isSessionValid(session)) return failure(ErrorCode.INVALID_TOKEN);

		return plain(await request(this.url, "savePassword", { credentials: credentials(session), fields: serialize(encrypted) }));
	}

	/** Replaces a stored item with a new encrypted version. */
	async editPassword(session: Session, encrypted: StoredEncryptedEntry): Promise<Result> {
		if (!isSessionValid(session)) return failure(ErrorCode.INVALID_TOKEN);
		if (!Validate.passwordId(encrypted.id)) return failure(ErrorCode.PASSWORD_NOT_OWNED);

		const fields = { password_id: String(encrypted.id), ...serialize(encrypted) };

		return plain(await request(this.url, "editPassword", { credentials: credentials(session), fields }));
	}

	/** Deletes one item by id. */
	async deletePassword(session: Session, id: number): Promise<Result> {
		if (!isSessionValid(session)) return failure(ErrorCode.INVALID_TOKEN);
		if (!Validate.passwordId(id)) return failure(ErrorCode.PASSWORD_NOT_OWNED);

		return plain(await request(this.url, "deletePassword", { credentials: credentials(session), fields: { password_id: String(id) } }));
	}

	/** Deletes every item of the account. */
	async deletePasswords(session: Session): Promise<Result> {
		if (!isSessionValid(session)) return failure(ErrorCode.INVALID_TOKEN);

		return plain(await request(this.url, "deletePasswords", { credentials: credentials(session) }));
	}

	/** Stores many encrypted items at once. */
	async importPasswords(session: Session, encrypted: EncryptedEntry[]): Promise<Result<ImportSummary>> {
		if (!isSessionValid(session)) return failure(ErrorCode.INVALID_TOKEN);

		const response = await request(this.url, "importPasswords", { credentials: credentials(session), json: encrypted.map(serialize) });
		if (isFailure(response)) return response;

		if (!Number.isInteger(response.import_success) || !Number.isInteger(response.import_error)) return failure(ErrorCode.INVALID_RESPONSE);

		return { ...success, imported: response.import_success as number, failed: response.import_error as number };
	}

	/** Deletes the account and all of its items. */
	async deleteAccount(session: Session): Promise<Result> {
		if (!isSessionValid(session)) return failure(ErrorCode.INVALID_TOKEN);

		return plain(await request(this.url, "deleteAccount", { credentials: credentials(session) }));
	}

	/** Starts an authenticator app setup and returns its secret and backup codes. */
	async enableTwoFactor(session: Session): Promise<Result<TwoFactorSetup>> {
		if (!isSessionValid(session)) return failure(ErrorCode.INVALID_TOKEN);

		const response = await request(this.url, "enable2fa", { credentials: credentials(session) });
		if (isFailure(response)) return response;

		const backupCodes = readBackupCodes(response.codes);
		if (typeof response.secret !== "string" || typeof response.qrcode !== "string" || !backupCodes) return failure(ErrorCode.INVALID_RESPONSE);

		return { ...success, secret: response.secret, uri: response.qrcode, backupCodes };
	}

	/** Removes the authenticator app. */
	async disableTwoFactor(session: Session): Promise<Result> {
		if (!isSessionValid(session)) return failure(ErrorCode.INVALID_TOKEN);

		return plain(await request(this.url, "disable2fa", { credentials: credentials(session) }));
	}

	/** Links a YubiKey with one of its OTP codes. */
	async addYubiKey(session: Session, otp: string): Promise<Result<{ yubiKeys: string[]; backupCodes: string[] }>> {
		if (!isSessionValid(session)) return failure(ErrorCode.INVALID_TOKEN);
		if (!Validate.yubiKey(otp)) return failure(ErrorCode.INVALID_YUBIKEY_OTP);

		const response = await request(this.url, "addYubiKey", { credentials: credentials(session), fields: { id: otp } });
		if (isFailure(response)) return response;

		const yubiKeys = readYubiKeys(response.yubico);
		const backupCodes = readBackupCodes(response.codes);
		if (!yubiKeys || !backupCodes) return failure(ErrorCode.INVALID_RESPONSE);

		return { ...success, yubiKeys, backupCodes };
	}

	/** Unlinks a YubiKey with one of its OTP codes. */
	async removeYubiKey(session: Session, otp: string): Promise<Result<{ yubiKeys: string[] }>> {
		if (!isSessionValid(session)) return failure(ErrorCode.INVALID_TOKEN);
		if (!Validate.yubiKey(otp)) return failure(ErrorCode.INVALID_YUBIKEY_OTP);

		const response = await request(this.url, "removeYubiKey", { credentials: credentials(session), fields: { id: otp } });
		if (isFailure(response)) return response;

		const yubiKeys = readYubiKeys(response.yubico);
		if (!yubiKeys) return failure(ErrorCode.INVALID_RESPONSE);

		return { ...success, yubiKeys };
	}

	/** Emails the usernames registered with an address, when the server sends mail. */
	async forgotUsername(email: string): Promise<Result> {
		if (!Validate.email(email)) return failure(ErrorCode.INVALID_EMAIL);

		return plain(await request(this.url, "forgotUsername", { fields: { email } }));
	}

	/** Redeems a premium license key. */
	async upgradeAccount(session: Session, license: string): Promise<Result<Premium>> {
		if (!isSessionValid(session)) return failure(ErrorCode.INVALID_TOKEN);
		if (!Validate.license(license)) return failure(ErrorCode.INVALID_LICENSE);

		const response = await request(this.url, "upgradeAccount", { credentials: credentials(session), fields: { license } });
		if (isFailure(response)) return response;

		if (!Number.isFinite(response.max_passwords) || typeof response.premium_expires !== "string") return failure(ErrorCode.INVALID_RESPONSE);

		return { ...success, maxPasswords: response.max_passwords as number, premiumExpires: response.premium_expires };
	}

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
	async changeMasterPassword(
		username: string,
		authenticationHash: string,
		otp: string,
		newAuthenticationHash: string,
		kdf: string,
		encrypted: StoredEncryptedEntry[],
	): Promise<Result> {
		if (!Validate.masterUsername(username)) return failure(ErrorCode.INVALID_USERNAME);
		if (!Validate.hash(authenticationHash) || !Validate.hash(newAuthenticationHash)) return failure(ErrorCode.INVALID_PASSWORD_HASH);
		if (!Validate.otp(otp)) return failure(ErrorCode.INVALID_OTP);
		if (!parseKdf(kdf)) return failure(ErrorCode.UNSAFE_KDF);
		if (!encrypted.every((entry) => Validate.passwordId(entry.id))) return failure(ErrorCode.PASSWORD_NOT_OWNED);

		const passwords = JSON.stringify(encrypted.map((entry) => ({ id: entry.id, ...serialize(entry) })));
		const response = await request(this.url, "changeMasterPassword", {
			credentials: { username, password: authenticationHash },
			fields: { otp, new_password: newAuthenticationHash, kdf, passwords },
		});

		if (response.error === ErrorCode.INVALID_ACTION) return failure(ErrorCode.UNSUPPORTED_SERVER);

		return plain(response);
	}
}

function plain(response: RawResponse | Failure): Result {
	return isFailure(response) ? response : success;
}

function credentials(session: Session) {
	return { username: session.username, password: session.token };
}

function isSessionValid(session: Session): boolean {
	return Validate.masterUsername(session.username) && Validate.token(session.token);
}

function serialize(entry: EncryptedEntry): Record<keyof EncryptedEntry, string> {
	return {
		website: entry.website,
		username: entry.username,
		password: entry.password,
		message: entry.message,
		folder: entry.folder,
		favorite: entry.favorite,
		otp: entry.otp,
		kind: entry.kind,
		data: entry.data,
	};
}

function readKdf(value: unknown): string | null | undefined {
	if (value === null || value === undefined) return null;
	if (typeof value === "string" && parseKdf(value)) return value;

	return undefined;
}

function readYubiKeys(value: unknown): string[] | null {
	if (value === null || value === undefined || value === "") return [];
	if (typeof value !== "string") return null;

	return value.split(";").filter(Boolean);
}

function readBackupCodes(value: unknown): string[] | null {
	if (typeof value !== "string") return null;

	return value.split(";").filter(Boolean);
}

function readEntries(response: RawResponse, key: string): StoredEncryptedEntry[] | null {
	const value = response[key];
	if (value === undefined && response.error === ErrorCode.NO_SAVED_PASSWORDS) return [];
	if (!Array.isArray(value)) return null;

	const entries: StoredEncryptedEntry[] = [];

	for (const item of value) {
		if (!item || typeof item !== "object") return null;

		const candidate = item as Record<string, unknown>;
		if (!Validate.passwordId(candidate.id)) return null;

		const entry = { id: candidate.id } as StoredEncryptedEntry;
		for (const field of entryFields) {
			const text = candidate[field] ?? (optionalEntryFields.includes(field) ? "" : undefined);
			if (typeof text !== "string") return null;
			entry[field] = text;
		}

		entries.push(entry);
	}

	return entries;
}
