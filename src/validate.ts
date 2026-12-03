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
export namespace Validate {
	const encoder = new TextEncoder();

	/**
	 * The most UTF-8 bytes each item field holds once encrypted and padded. Letters such as č or ж take 2 bytes and many
	 * emoji 4, so a value within the character limit can still be too long to store.
	 */
	export const byteLimits = { website: 148, username: 148, password: 148, message: 7_459, folder: 148, otpSecret: 727, entryData: 104_959 } as const;

	function fits(value: string, bytes: number): boolean {
		return value.length * 3 <= bytes || encoder.encode(value).length <= bytes;
	}

	/**
	 * Parses a server address. Only `http` and `https` URLs without credentials, query or fragment are accepted.
	 *
	 * @param value - The address the user entered.
	 * @returns The parsed URL, or `null` when it is not a safe server address.
	 */
	export function serverUrl(value: string): URL | null {
		let url: URL;

		try {
			url = new URL(value);
		} catch {
			return null;
		}

		if (url.protocol !== "https:" && url.protocol !== "http:") return null;
		if (url.username !== "" || url.password !== "" || url.search !== "" || url.hash !== "") return null;

		return url;
	}

	/** Checks an account username: 6 to 30 letters, digits, dots or underscores. */
	export function masterUsername(username: string): boolean {
		return /^[a-z0-9._]{6,30}$/i.test(username);
	}

	/** Checks that a master password has at least 8 characters. */
	export function masterPassword(password: string): boolean {
		return password.length >= 8;
	}

	/** Checks a 128 character hexadecimal hash, the format of the authentication hash sent to the server. */
	export function hash(hash: string): boolean {
		return /^[a-f0-9]{128}$/i.test(hash);
	}

	/** Checks an email address the way the server does, at most 200 characters. */
	export function email(email: string): boolean {
		return email.length <= 200 && /^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z0-9-]{2,}$/.test(email);
	}

	/** Checks a second factor code: empty, 6 digits from an authenticator app, or a 44 character YubiKey OTP. */
	export function otp(otp: string): boolean {
		return otp === "" || /^\d{6}$/.test(otp) || /^[cbdefghijklnrtuv]{44}$/i.test(otp);
	}

	/** Checks a legacy API session token: 64 letters or digits. */
	export function token(token: string): boolean {
		return /^[a-z0-9]{64}$/i.test(token);
	}

	/** Checks a website or item title: 2 to 100 characters and at most 148 bytes as UTF-8. */
	export function website(website: string): boolean {
		return website.length >= 2 && website.length <= 100 && fits(website, byteLimits.website);
	}

	/** Checks the username stored in a login: 2 to 100 characters and at most 148 bytes as UTF-8. */
	export function username(username: string): boolean {
		return username.length >= 2 && username.length <= 100 && fits(username, byteLimits.username);
	}

	/** Checks the password stored in a login: 2 to 100 characters and at most 148 bytes as UTF-8. */
	export function password(password: string): boolean {
		return password.length >= 2 && password.length <= 100 && fits(password, byteLimits.password);
	}

	/** Checks a note: at most 5000 characters and 7459 bytes as UTF-8. */
	export function message(message: string): boolean {
		return message.length <= 5000 && fits(message, byteLimits.message);
	}

	/** Checks a folder name: at most 64 characters and 148 bytes as UTF-8, without line breaks or other control characters. */
	export function folder(folder: string): boolean {
		return folder.length <= 64 && fits(folder, byteLimits.folder) && !/[\u0000-\u001f\u007f]/.test(folder);
	}

	/** Checks a stored two factor secret or `otpauth://` URI: at most 256 characters and 727 bytes as UTF-8, without control characters. */
	export function otpSecret(secret: string): boolean {
		return secret.length <= 256 && fits(secret, byteLimits.otpSecret) && !/[\u0000-\u001f\u007f]/.test(secret);
	}

	/** Checks the content of an item that is not a login, such as a key pair or card: at most 65536 characters and 104959 bytes as UTF-8. */
	export function entryData(data: string): boolean {
		return typeof data === "string" && data.length <= 65_536 && fits(data, byteLimits.entryData);
	}

	/** Checks a stored item id: a positive safe integer. */
	export function passwordId(id: unknown): id is number {
		return Number.isSafeInteger(id) && (id as number) >= 1;
	}

	/** Checks a YubiKey OTP: 44 modhex characters. */
	export function yubiKey(otp: string): boolean {
		return /^[cbdefghijklnrtuv]{44}$/i.test(otp);
	}

	/** Checks the length of a premium license key: 29 characters. */
	export function license(license: string): boolean {
		return license.length === 29;
	}

	/**
	 * Checks an encrypted field before it is sent: at least 36 characters, at most `maximum`, and no spaces.
	 *
	 * @param value - The encrypted text.
	 * @param maximum - The longest length the server stores for this field.
	 */
	export function encryptedField(value: string, maximum: number): boolean {
		return value.length >= 36 && value.length <= maximum && !value.includes(" ");
	}
}

export default Validate;
