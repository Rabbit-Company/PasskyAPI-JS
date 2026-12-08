import { ErrorCode, PasskyError } from "../errors.ts";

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
export class PasskyApiError extends Error {
	/**
	 * Creates an API error.
	 *
	 * @param code - Machine readable error code.
	 * @param message - Readable description.
	 * @param status - HTTP status, or 0 when the request was never sent.
	 * @param details - Extra information from the server, such as the invalid `field`.
	 */
	constructor(
		readonly code: string,
		message: string,
		readonly status = 0,
		readonly details: Record<string, unknown> = {},
	) {
		super(message);
		this.name = "PasskyApiError";
	}
}

/**
 * Whether the error says the session was revoked, from another device or by a master password change, rather than
 * expired. Ask for a full sign in then instead of calling {@link PasskySession.renew}.
 *
 * @param error - Any caught error.
 */
export function sessionRevoked(error: unknown): boolean {
	return error instanceof PasskyApiError && error.code === "UNAUTHORIZED" && error.details.reason === "REVOKED";
}

export function invalidInput(field: string, message: string): PasskyApiError {
	return new PasskyApiError("VALIDATION_FAILED", message, 0, { field });
}

export function invalidResponse(): PasskyApiError {
	return new PasskyApiError("INVALID_RESPONSE", "Server sent an invalid response.");
}

const entryFieldErrors: Partial<Record<ErrorCode, string>> = {
	[ErrorCode.INVALID_WEBSITE]: "website",
	[ErrorCode.INVALID_ENTRY_USERNAME]: "username",
	[ErrorCode.INVALID_ENTRY_PASSWORD]: "password",
	[ErrorCode.INVALID_ENTRY_MESSAGE]: "message",
	[ErrorCode.INVALID_FOLDER]: "folder",
	[ErrorCode.INVALID_OTP_SECRET]: "otp",
	[ErrorCode.INVALID_ENCRYPTED_WEBSITE]: "website",
	[ErrorCode.INVALID_ENCRYPTED_USERNAME]: "username",
	[ErrorCode.INVALID_ENCRYPTED_PASSWORD]: "password",
	[ErrorCode.INVALID_ENCRYPTED_MESSAGE]: "message",
	[ErrorCode.INVALID_ENCRYPTED_FOLDER]: "folder",
	[ErrorCode.INVALID_ENCRYPTED_FAVORITE]: "favorite",
	[ErrorCode.INVALID_ENCRYPTED_OTP]: "otp",
	[ErrorCode.INVALID_ENCRYPTED_KIND]: "kind",
	[ErrorCode.INVALID_ENCRYPTED_DATA]: "data",
	[ErrorCode.INVALID_ENTRY_KIND]: "kind",
	[ErrorCode.INVALID_ENTRY_DATA]: "data",
};

const clientCodes: Partial<Record<ErrorCode, string>> = {
	[ErrorCode.UNSAFE_KDF]: "UNSAFE_KDF",
	[ErrorCode.KDF_DOWNGRADE]: "KDF_DOWNGRADE",
	[ErrorCode.DECRYPTION_FAILED]: "DECRYPTION_FAILED",
	[ErrorCode.KEY_DERIVATION_FAILED]: "KEY_DERIVATION_FAILED",
};

export async function translated<T>(work: Promise<T>): Promise<T> {
	try {
		return await work;
	} catch (error) {
		if (!(error instanceof PasskyError)) throw error;

		const field = entryFieldErrors[error.code];
		if (field) throw invalidInput(field, error.message);

		throw new PasskyApiError(clientCodes[error.code] ?? "INVALID_INPUT", error.message);
	}
}
