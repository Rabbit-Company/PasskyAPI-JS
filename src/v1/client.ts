import { createKdf, deriveKeys, isKdfDowngrade } from "../kdf.ts";
import Validate from "../validate.ts";
import { PasskyApiError, invalidInput, translated } from "./errors.ts";
import { apiBase, call } from "./http.ts";
import { PasskySession, type SecondFactorChallenge } from "./session.ts";
import * as shape from "./shape.ts";
import type { ServerDetails } from "./types.ts";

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
export type SignIn = { session: PasskySession; secondFactor: null } | { session: null; secondFactor: SecondFactorChallenge };

function username(value: string): string {
	if (!Validate.masterUsername(value)) throw invalidInput("username", "Username must be 6 to 30 letters, numbers, dots or underscores.");
	return value.toLowerCase();
}

function masterPassword(value: string): string {
	if (!Validate.masterPassword(value)) throw invalidInput("password", "Master password must be at least 8 characters long.");
	return value;
}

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
export class Passky {
	/** URL of the `/api/v1` endpoint. */
	readonly base: URL;

	/**
	 * Creates a client. No request is made until a method is called.
	 *
	 * @param server - Server address, for example `https://eu.passky.org`.
	 * @throws {PasskyApiError} When the address is not a valid http or https URL.
	 */
	constructor(readonly server: string) {
		this.base = apiBase(server);
	}

	/**
	 * Gets public information about the server.
	 *
	 * @returns Version, location, limits and features.
	 */
	async info(): Promise<ServerDetails> {
		return shape.server(await call(this.base, "GET", "server"));
	}

	/**
	 * Gets the key derivation settings of an account. The server answers for unknown usernames too, so this does not
	 * reveal whether an account exists.
	 *
	 * @param name - Username.
	 * @returns The settings, or `null` for accounts that were never upgraded.
	 */
	async kdf(name: string): Promise<string | null> {
		const response = await call(this.base, "GET", `accounts/${encodeURIComponent(username(name))}/kdf`);
		return shape.kdfValue(response?.kdf);
	}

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
	async register({ username: name, email, password, kdf = createKdf() }: Registration): Promise<void> {
		const account = username(name);
		if (!Validate.email(email)) throw invalidInput("email", "Email address is invalid.");
		masterPassword(password);

		const keys = await translated(deriveKeys(account, password, kdf));
		await call(this.base, "POST", "accounts", { body: { username: account, email, password: keys.authenticationHash, kdf } });
	}

	/**
	 * Asks the server to email the usernames registered to an address. Succeeds the same way for unknown addresses.
	 *
	 * @param email - Email address.
	 */
	async usernameReminder(email: string): Promise<void> {
		if (!Validate.email(email)) throw invalidInput("email", "Email address is invalid.");
		await call(this.base, "POST", "accounts/username-reminder", { body: { email } });
	}

	/**
	 * Signs in. When the account has a second factor, the result holds a {@link SecondFactorChallenge} to answer instead of a session.
	 *
	 * @param name - Username.
	 * @param password - Master password.
	 * @param options - Settings to detect a server that asks for weaker key derivation.
	 * @returns An open session, or a second factor challenge.
	 * @throws {PasskyApiError} When the username or password is wrong, or with `KDF_DOWNGRADE`.
	 */
	async signIn(name: string, password: string, options: SignInOptions = {}): Promise<SignIn> {
		const account = username(name);
		masterPassword(password);

		const kdf = await this.kdf(account);
		if (isKdfDowngrade(options.knownKdf ?? null, kdf)) throw new PasskyApiError("KDF_DOWNGRADE", "Server asked for weaker security than this account uses.");

		const keys = await translated(deriveKeys(account, password, kdf));
		const challenge = PasskySession.challenge(this.base, account, kdf, keys, options.ipBound !== false);

		try {
			return { session: await challenge.open({}), secondFactor: null };
		} catch (error) {
			if (!challenge.accept(error)) throw error;
			return { session: null, secondFactor: challenge };
		}
	}
}
