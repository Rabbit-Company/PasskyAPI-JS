import type { AuthenticationResponseJSON, CreationOptionsJSON, RegistrationResponseJSON, RequestOptionsJSON } from "@rabbit-company/webauthn";

/** A second factor an account can sign in with. */
export type SecondFactorMethod = "totp" | "yubikey" | "security-key" | "backup-code";

/** Public information about a server, from {@link Passky.info}. */
export interface ServerDetails {
	/** Server version, for example `10.0.0`. */
	version: string;
	/** Two letter country code where the server is hosted. */
	location: string;
	/** Number of accounts, and the limit or `null` for no limit. */
	accounts: { count: number; max: number | null };
	/** Number of stored items, and the limit per account or `null` for no limit. */
	passwords: { count: number; maxPerAccount: number | null };
	/** Optional features the server has turned on. */
	features: { securityKeys: boolean; usernameReminder: boolean };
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
	passwords: { count: number; max: number | null };
	/** When premium ends, as an ISO 8601 date, or `null` without premium. */
	premiumExpires: string | null;
	/** Which second factors are on: authenticator app, YubiKey ids, number of security keys and unused backup codes. */
	secondFactor: { totp: boolean; yubikeys: string[]; securityKeys: number; backupCodes: number };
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
export type SecondFactor = { otp: string } | { backupCode: string } | { securityKey: AuthenticationResponseJSON };

/** Asks the browser to sign in with a security key, for example `authenticate` from `@rabbit-company/webauthn/browser`. */
export type SecurityKeyAuthenticator = (options: RequestOptionsJSON) => Promise<AuthenticationResponseJSON>;
/** Asks the browser to create a security key credential, for example `register` from `@rabbit-company/webauthn/browser`. */
export type SecurityKeyCreator = (options: CreationOptionsJSON) => Promise<RegistrationResponseJSON>;
