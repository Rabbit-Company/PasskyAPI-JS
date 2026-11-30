import type { StoredEncryptedEntry } from "./vault.ts";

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
	results: { date: string; newcomers: number }[];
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
