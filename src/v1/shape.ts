import { parseKdf } from "../kdf.ts";
import type { StoredEncryptedEntry } from "../vault.ts";
import { entryFields, entryTimes } from "../vault.ts";
import { invalidResponse } from "./errors.ts";
import type { AccountDetails, SecondFactorMethod, SecurityKey, ServerDetails } from "./types.ts";

type Value = Record<string, any>;

const isObject = (value: unknown): value is Value => typeof value === "object" && value !== null && !Array.isArray(value);
const isCount = (value: unknown) => Number.isSafeInteger(value) && (value as number) >= 0;
const isLimit = (value: unknown) => value === null || isCount(value);
const isText = (value: unknown) => typeof value === "string";
const isOptionalText = (value: unknown) => value === null || isText(value);
const methods = new Set<SecondFactorMethod>(["totp", "yubikey", "security-key", "backup-code"]);

function check<T>(valid: boolean, value: unknown): T {
	if (!valid) throw invalidResponse();
	return value as T;
}

export function kdfValue(value: unknown): string | null {
	return check(value === null || (isText(value) && parseKdf(value as string) !== null), value);
}

export function server(value: unknown): ServerDetails {
	const v = value as Value;
	return check(
		isObject(v) &&
			isText(v.version) &&
			isText(v.location) &&
			isObject(v.accounts) &&
			isCount(v.accounts.count) &&
			isLimit(v.accounts.max) &&
			isObject(v.passwords) &&
			isCount(v.passwords.count) &&
			isLimit(v.passwords.maxPerAccount) &&
			isObject(v.features) &&
			typeof v.features.securityKeys === "boolean" &&
			typeof v.features.usernameReminder === "boolean",
		value,
	);
}

export function account(value: unknown): AccountDetails {
	const v = value as Value;
	const factor = v?.secondFactor;
	return check(
		isObject(v) &&
			isText(v.username) &&
			isText(v.email) &&
			(v.kdf === null || (isText(v.kdf) && parseKdf(v.kdf) !== null)) &&
			isText(v.created) &&
			isObject(v.passwords) &&
			isCount(v.passwords.count) &&
			isLimit(v.passwords.max) &&
			isOptionalText(v.premiumExpires) &&
			isObject(factor) &&
			typeof factor.totp === "boolean" &&
			Array.isArray(factor.yubikeys) &&
			factor.yubikeys.every(isText) &&
			isCount(factor.securityKeys) &&
			isCount(factor.backupCodes),
		value,
	);
}

export function session(value: unknown): { token: string; expiresAt: string } {
	const v = value as Value;
	return check(isObject(v) && isText(v.token) && /^[A-Za-z0-9_-]{43}$/.test(v.token) && isText(v.expiresAt), value);
}

export function entry(value: unknown): StoredEncryptedEntry {
	const v = value as Value;
	const valid = isObject(v) && Number.isSafeInteger(v.id) && v.id >= 1 && entryFields.every((field) => isText(v[field]));
	check(valid, value);

	return {
		id: v.id,
		website: v.website,
		username: v.username,
		password: v.password,
		message: v.message,
		folder: v.folder,
		favorite: v.favorite,
		otp: v.otp,
		kind: v.kind,
		data: v.data,
		...entryTimes(v),
	};
}

export function entries(value: unknown): StoredEncryptedEntry[] {
	const list = (value as Value)?.passwords;
	return check<unknown[]>(Array.isArray(list), list).map(entry);
}

/** The encrypted vault index from `GET /passwords`, `null` when the account has none yet, `undefined` from servers that do not keep one. */
export function vaultIndex(value: unknown): { data: string; revision: number } | null | undefined {
	const index = (value as Value)?.index;
	if (index === undefined) return undefined;
	return check(index === null || (isObject(index) && isText(index.data) && Number.isSafeInteger(index.revision) && index.revision >= 1), index);
}

export function securityKey(value: unknown): SecurityKey {
	const v = value as Value;
	return check(
		isObject(v) &&
			isText(v.id) &&
			isText(v.name) &&
			Array.isArray(v.transports) &&
			v.transports.every(isText) &&
			isText(v.created) &&
			isOptionalText(v.lastUsed),
		value,
	);
}

export function backupCodes(value: unknown): string[] | null {
	const codes = (value as Value)?.backupCodes;
	return check(codes === null || (Array.isArray(codes) && codes.every(isText)), codes);
}

export function secondFactorMethods(value: unknown): SecondFactorMethod[] {
	return check(Array.isArray(value) && value.length > 0 && value.every((method) => methods.has(method)), value);
}
