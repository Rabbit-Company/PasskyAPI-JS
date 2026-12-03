/**
 * Error codes of the legacy Passky API and of this library.
 *
 * Codes below 1000 come from Passky Server. Codes from 1000 up are raised by this library before or after
 * talking to the server, for example when an address is invalid or data can not be decrypted.
 */
export enum ErrorCode {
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
	INVALID_ENTRY_DATA = 1015,
}

const clientMessages: Partial<Record<ErrorCode, string>> = {
	[ErrorCode.SERVER_UNREACHABLE]: "Server is unreachable.",
	[ErrorCode.INVALID_RESPONSE]: "Server sent an invalid response.",
	[ErrorCode.INVALID_SERVER_URL]: "Server address is invalid.",
	[ErrorCode.INVALID_WEBSITE]: "Website must be between 2 and 100 characters long, fewer with accented letters, other alphabets or emoji.",
	[ErrorCode.INVALID_ENTRY_USERNAME]: "Username must be between 2 and 100 characters long, fewer with accented letters, other alphabets or emoji.",
	[ErrorCode.INVALID_ENTRY_PASSWORD]: "Password must be between 2 and 100 characters long, fewer with accented letters, other alphabets or emoji.",
	[ErrorCode.INVALID_ENTRY_MESSAGE]: "Note can be at most 5000 characters long, fewer with other alphabets or emoji.",
	[ErrorCode.UNSAFE_KDF]: "Server asked for key derivation parameters that are not safe.",
	[ErrorCode.DECRYPTION_FAILED]: "Data could not be decrypted. It may have been changed.",
	[ErrorCode.KEY_DERIVATION_FAILED]: "Keys could not be derived. The device may not have enough memory.",
	[ErrorCode.UNSUPPORTED_SERVER]: "Server does not support this feature yet.",
	[ErrorCode.KDF_DOWNGRADE]: "Server asked for weaker security than this account uses.",
	[ErrorCode.INVALID_FOLDER]: "Folder name can be at most 64 characters long, fewer with some alphabets or emoji, and can not contain line breaks.",
	[ErrorCode.INVALID_OTP_SECRET]: "Two factor secret can be at most 256 characters long, fewer with some alphabets or emoji.",
	[ErrorCode.INVALID_ENTRY_KIND]: "Item type is not supported.",
	[ErrorCode.INVALID_ENTRY_DATA]: "Item content can be at most 65536 characters long, fewer with accented letters, other alphabets or emoji.",
};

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
export function errorMessage(code: ErrorCode): string {
	return clientMessages[code] ?? `Server error ${code}.`;
}

/** An error from the legacy API helpers or the vault functions, carrying an {@link ErrorCode}. */
export class PasskyError extends Error {
	/**
	 * Creates an error with the message of its code.
	 *
	 * @param code - Why the operation failed.
	 */
	constructor(readonly code: ErrorCode) {
		super(errorMessage(code));
		this.name = "PasskyError";
	}
}
