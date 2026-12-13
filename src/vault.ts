import XChaCha20 from "@rabbit-company/xchacha20";
import XChaCha20Poly1305 from "@rabbit-company/xchacha20/poly1305";

import { ErrorCode, PasskyError } from "./errors.ts";
import Validate from "./validate.ts";

/**
 * The key that encrypts a vault.
 *
 * `legacy` keys belong to accounts that were never upgraded and use the original unauthenticated XChaCha20.
 * `xchacha20poly1305` keys are 32 bytes and use authenticated XChaCha20-Poly1305. Every field is padded, so the server
 * only learns rough sizes, and bound to its name and to the encrypted password of its item, so a field can not be moved
 * to another item.
 */
export type VaultKey = { format: "legacy"; key: string } | { format: "xchacha20poly1305"; key: Uint8Array };

/** Every item type this version knows. A vault can also hold types that a newer app added. */
export const entryKinds = ["login", "ssh-key", "pgp-key", "passkey", "note", "card", "identity"] as const;

/**
 * The type of an item: a login, SSH key, PGP key, passkey, secure note, payment card or identity. Any other text is a
 * type that a newer app added. Show such an item as one that needs an update, and never as a login.
 */
export type EntryKind = (typeof entryKinds)[number] | (string & {});

const KIND = /^[a-z][a-z0-9-]{0,31}$/;

/**
 * Whether this version knows an item type.
 *
 * @param kind - The {@link Entry.kind} of an item.
 * @returns `false` for types that a newer app added.
 */
export function knownEntryKind(kind: string): kind is (typeof entryKinds)[number] {
	return (entryKinds as readonly string[]).includes(kind);
}

/** Most characters the `data` field of an item may hold before encryption. */
export const MAX_ENTRY_DATA = 65_536;

/** A decrypted vault item. Create one with {@link emptyEntry}. */
export interface Entry {
	/** Website for logins, or the title of other items. */
	website: string;
	/** Login username. Empty for items that are not logins. */
	username: string;
	/** Login password, or the passphrase of a key. */
	password: string;
	/** Free text note. */
	message: string;
	/** Folder name, or empty for no folder. */
	folder: string;
	/** Whether the item is a favorite. */
	favorite: boolean;
	/** Two factor secret or `otpauth://` URI of a login. */
	otp: string;
	/** The item type. */
	kind: EntryKind;
	/** Type specific content as text, for example a JSON key pair or card. */
	data: string;
}

/** When an item was created and changed, as ISO 8601 times set by the server. */
export interface EntryTimes {
	/** When the item was created. */
	createdAt?: string;
	/** When the item last changed. */
	updatedAt?: string;
	/** When the password of a login last changed, or the password or `data` of any other item. Moving an item to a folder or giving a login a name does not count. */
	passwordChangedAt?: string;
}

/** The names of the {@link EntryTimes} fields. */
export const entryTimeFields = ["createdAt", "updatedAt", "passwordChangedAt"] as const;

/**
 * Picks the valid {@link EntryTimes} out of an object, dropping anything that is not a parseable time.
 *
 * @param value - An object that may hold `createdAt`, `updatedAt` and `passwordChangedAt`.
 * @returns Only the fields that are valid times.
 */
export function entryTimes(value: Partial<Record<keyof EntryTimes, unknown>>): EntryTimes {
	const times: EntryTimes = {};
	for (const field of entryTimeFields) {
		const time = value[field];
		if (typeof time === "string" && Number.isFinite(Date.parse(time))) times[field] = time;
	}
	return times;
}

/** A decrypted item stored on the server. */
export interface StoredEntry extends Entry, EntryTimes {
	/** The server's id for this item. */
	id: number;
}

/** An item as the server stores it: every field encrypted. Optional fields may be empty. */
export interface EncryptedEntry {
	/** Encrypted {@link Entry.website}. */
	website: string;
	/** Encrypted {@link Entry.username}. */
	username: string;
	/** Encrypted {@link Entry.password}. */
	password: string;
	/** Encrypted {@link Entry.message}. */
	message: string;
	/** Encrypted {@link Entry.folder}, or empty. */
	folder: string;
	/** Encrypted {@link Entry.favorite}, or empty. */
	favorite: string;
	/** Encrypted {@link Entry.otp}, or empty. */
	otp: string;
	/** Encrypted {@link Entry.kind}, or empty for logins written by older clients. */
	kind: string;
	/** Encrypted {@link Entry.data}, or empty. */
	data: string;
}

/** An encrypted item stored on the server. */
export interface StoredEncryptedEntry extends EncryptedEntry, EntryTimes {
	/** The server's id for this item. */
	id: number;
}

/** The result of {@link decryptEntries}. */
export interface DecryptedVault {
	/** Items that decrypted correctly. */
	entries: StoredEntry[];
	/** Ids of items that could not be decrypted, for example because they were changed on the server. */
	damaged: number[];
}

type Field = keyof EncryptedEntry;

/** The names of every encrypted item field, in storage order. */
export const entryFields: (keyof EncryptedEntry)[] = ["website", "username", "password", "message", "folder", "favorite", "otp", "kind", "data"];

/** Item fields that may be stored empty in the legacy format, for items written by older clients. The new format encrypts every field. */
export const optionalEntryFields: (keyof EncryptedEntry)[] = ["folder", "favorite", "otp", "kind", "data"];

const encryptedLimits: Record<Field, { maximum: number; error: ErrorCode }> = {
	website: { maximum: 255, error: ErrorCode.INVALID_ENCRYPTED_WEBSITE },
	username: { maximum: 255, error: ErrorCode.INVALID_ENCRYPTED_USERNAME },
	password: { maximum: 255, error: ErrorCode.INVALID_ENCRYPTED_PASSWORD },
	message: { maximum: 10_000, error: ErrorCode.INVALID_ENCRYPTED_MESSAGE },
	folder: { maximum: 255, error: ErrorCode.INVALID_ENCRYPTED_FOLDER },
	favorite: { maximum: 255, error: ErrorCode.INVALID_ENCRYPTED_FAVORITE },
	otp: { maximum: 1_024, error: ErrorCode.INVALID_ENCRYPTED_OTP },
	kind: { maximum: 255, error: ErrorCode.INVALID_ENTRY_KIND },
	data: { maximum: 140_000, error: ErrorCode.INVALID_ENTRY_DATA },
};

const paddingBlocks: Record<Field, number> = {
	website: 32,
	username: 32,
	password: 32,
	message: 256,
	folder: 32,
	favorite: 32,
	otp: 32,
	kind: 32,
	data: 256,
};

const NONCE_AND_TAG_LENGTH = XChaCha20Poly1305.NONCE_LENGTH + XChaCha20Poly1305.TAG_LENGTH;
const PADDING_MARKER = "\u0001";
const encoder = new TextEncoder();

/**
 * Creates a login with every field empty, then applies `changes`.
 *
 * @param changes - Fields to set.
 * @returns A complete {@link Entry}.
 *
 * @example
 * ```ts
 * const login = emptyEntry({ website: "github.com", username: "ana.novak", password: "4d7f2a9c1e8b" });
 * const note = emptyEntry({ website: "Home", kind: "note", data: JSON.stringify({ text: "Alarm code 4821" }) });
 * ```
 */
export function emptyEntry(changes: Partial<Entry> = {}): Entry {
	return { website: "", username: "", password: "", message: "", folder: "", favorite: false, otp: "", kind: "login", data: "", ...changes };
}

const plainChecks: Record<Field, { valid: (value: never) => boolean; error: ErrorCode }> = {
	website: { valid: Validate.website, error: ErrorCode.INVALID_WEBSITE },
	username: { valid: Validate.username, error: ErrorCode.INVALID_ENTRY_USERNAME },
	password: { valid: Validate.password, error: ErrorCode.INVALID_ENTRY_PASSWORD },
	message: { valid: Validate.message, error: ErrorCode.INVALID_ENTRY_MESSAGE },
	folder: { valid: Validate.folder, error: ErrorCode.INVALID_FOLDER },
	favorite: { valid: (value: boolean) => typeof value === "boolean", error: ErrorCode.INVALID_ENCRYPTED_FAVORITE },
	otp: { valid: Validate.otpSecret, error: ErrorCode.INVALID_OTP_SECRET },
	kind: { valid: (value: string) => KIND.test(value), error: ErrorCode.INVALID_ENTRY_KIND },
	data: { valid: Validate.entryData, error: ErrorCode.INVALID_ENTRY_DATA },
};

/**
 * Checks the fields of an item before it is encrypted.
 *
 * @param entry - The fields to check. Missing fields are skipped.
 * @returns The {@link ErrorCode} of the first invalid field, or `null` when everything is valid.
 *
 * @example
 * ```ts
 * validateEntry({ website: "x" }); // ErrorCode.INVALID_WEBSITE
 * validateEntry(emptyEntry({ website: "github.com", username: "ana.novak", password: "4d7f2a9c1e8b" })); // null
 * ```
 */
export function validateEntry(entry: Partial<Entry>): ErrorCode | null {
	const keyItem = entry.kind !== undefined && entry.kind !== "login";

	for (const field of entryFields) {
		const value = entry[field];
		if (value === undefined) continue;
		if (keyItem && (field === "username" || field === "password") && value === "") continue;
		if (!plainChecks[field].valid(value as never)) return plainChecks[field].error;
	}

	return null;
}

/**
 * Validates and encrypts every field of an item.
 *
 * @param entry - The item to encrypt.
 * @param key - The vault key from {@link deriveKeys} or a session.
 * @returns The encrypted item, ready to send to the server.
 * @throws {PasskyError} When a field is invalid or too long once encrypted.
 *
 * @example
 * ```ts
 * import { createKdf, deriveKeys, emptyEntry, encryptEntry } from "@rabbit-company/passky-api";
 *
 * const { vaultKey } = await deriveKeys("ana.novak", "4d7f2a9c1e8b", createKdf());
 * const encrypted = await encryptEntry(emptyEntry({ website: "github.com", username: "ana.novak", password: "4d7f2a9c1e8b" }), vaultKey);
 * ```
 */
export async function encryptEntry(entry: Entry, key: VaultKey): Promise<EncryptedEntry> {
	const error = validateEntry(entry);
	if (error !== null) throw new PasskyError(error);

	return seal(entry, key);
}

/**
 * Checks and decrypts every field of an item. A stored item keeps its id and times.
 *
 * @param entry - The encrypted item.
 * @param key - The vault key it was encrypted with.
 * @returns The decrypted item.
 * @throws {PasskyError} With {@link ErrorCode.DECRYPTION_FAILED} when any field was changed or the key is wrong.
 *
 * @example
 * ```ts
 * import { createKdf, decryptEntry, deriveKeys, emptyEntry, encryptEntry } from "@rabbit-company/passky-api";
 *
 * const { vaultKey } = await deriveKeys("ana.novak", "4d7f2a9c1e8b", createKdf());
 * const encrypted = await encryptEntry(emptyEntry({ website: "github.com", username: "ana.novak", password: "4d7f2a9c1e8b" }), vaultKey);
 * const entry = await decryptEntry(encrypted, vaultKey);
 * ```
 */
export async function decryptEntry(entry: StoredEncryptedEntry, key: VaultKey): Promise<StoredEntry>;
/**
 * Checks and decrypts every field of an item.
 *
 * @param entry - The encrypted item.
 * @param key - The vault key it was encrypted with.
 * @returns The decrypted item.
 * @throws {PasskyError} With {@link ErrorCode.DECRYPTION_FAILED} when any field was changed or the key is wrong.
 */
export async function decryptEntry(entry: EncryptedEntry, key: VaultKey): Promise<Entry>;
export async function decryptEntry(entry: EncryptedEntry & { id?: number }, key: VaultKey): Promise<Entry & { id?: number }> {
	const text: Partial<Record<Field, string>> = {};
	const anchor = entry.password;
	const optional = key.format === "legacy" ? optionalEntryFields : [];

	for (const field of entryFields) {
		const value = entry[field];
		text[field] = (value === "" || value === undefined) && optional.includes(field) ? "" : await decryptField(value, field, key, anchor);
	}

	const decrypted: Entry & { id?: number } = {
		website: text.website!,
		username: text.username!,
		password: text.password!,
		message: text.message!,
		folder: text.folder!,
		favorite: text.favorite === "1",
		otp: text.otp!,
		// Types from newer apps stay as they are, so encrypting the item again does not turn it into a login.
		kind: KIND.test(text.kind!) ? text.kind! : "login",
		data: text.data!,
	};
	if (entry.id !== undefined) decrypted.id = entry.id;

	return { ...decrypted, ...entryTimes(entry as EntryTimes) };
}

/**
 * Decrypts a whole vault. Items that fail to decrypt are reported in `damaged` instead of stopping the rest.
 *
 * @param entries - Encrypted items from the server.
 * @param key - The vault key.
 * @returns The decrypted items and the ids of damaged ones.
 *
 * @example
 * ```ts
 * import { decryptEntries, type StoredEncryptedEntry, type VaultKey } from "@rabbit-company/passky-api";
 *
 * async function open(stored: StoredEncryptedEntry[], vaultKey: VaultKey) {
 * 	const { entries, damaged } = await decryptEntries(stored, vaultKey);
 * 	if (damaged.length > 0) console.warn(`${damaged.length} items could not be decrypted`);
 * 	return entries;
 * }
 * ```
 */
export async function decryptEntries(entries: StoredEncryptedEntry[], key: VaultKey): Promise<DecryptedVault> {
	const vault: DecryptedVault = { entries: [], damaged: [] };

	for (const entry of entries) {
		try {
			vault.entries.push(await decryptEntry(entry, key));
		} catch {
			vault.damaged.push(entry.id);
		}
	}

	return vault;
}

/**
 * Encrypts every item with a new key, for example after a master password change or an upgrade from a legacy key.
 * Each result is decrypted again and compared before it is returned.
 *
 * @param entries - Encrypted items from the server.
 * @param from - The current vault key.
 * @param to - The new vault key.
 * @returns The items encrypted with `to`, keeping their ids.
 * @throws {PasskyError} When any item fails to decrypt or does not survive the round trip, so nothing is lost.
 */
export async function reencryptEntries(entries: StoredEncryptedEntry[], from: VaultKey, to: VaultKey): Promise<StoredEncryptedEntry[]> {
	const reencrypted: StoredEncryptedEntry[] = [];

	for (const entry of entries) {
		const plain = await decryptEntry(entry, from);
		const sealed = { ...(await seal(plain, to)), id: entry.id };
		const check = await decryptEntry(sealed, to);

		if (entryFields.some((field) => check[field] !== plain[field])) throw new PasskyError(ErrorCode.DECRYPTION_FAILED);

		reencrypted.push(sealed);
	}

	return reencrypted;
}

/**
 * Validates and encrypts only the fields that changed, for a partial update. The fields are bound to `current`, so
 * they only decrypt as part of that item. A new password changes what every field is bound to, so then the whole item
 * is encrypted again.
 *
 * @param changes - The changed fields.
 * @param key - The vault key.
 * @param current - The item as it is stored, as this device last decrypted it.
 * @returns The encrypted fields, or every field when the password changed.
 * @throws {PasskyError} When a field is invalid or too long once encrypted, or `current` does not decrypt.
 *
 * @example
 * ```ts
 * import { createKdf, deriveKeys, emptyEntry, encryptChanges, encryptEntry } from "@rabbit-company/passky-api";
 *
 * const { vaultKey } = await deriveKeys("ana.novak", "4d7f2a9c1e8b", createKdf());
 * const stored = await encryptEntry(emptyEntry({ website: "github.com", username: "ana.novak", password: "4d7f2a9c1e8b" }), vaultKey);
 * const changes = await encryptChanges({ folder: "Work", favorite: true }, vaultKey, stored);
 * ```
 */
export async function encryptChanges(changes: Partial<Entry>, key: VaultKey, current: EncryptedEntry): Promise<Partial<EncryptedEntry>> {
	const error = validateEntry(changes);
	if (error !== null) throw new PasskyError(error);

	if (key.format === "xchacha20poly1305" && changes.password !== undefined) {
		const entry = await decryptEntry(current, key);
		return encryptEntry({ ...entry, ...changes }, key);
	}

	const sealed: Partial<EncryptedEntry> = {};
	for (const field of entryFields) {
		const value = changes[field];
		if (value !== undefined) sealed[field] = await sealField(field, typeof value === "boolean" ? (value ? "1" : "0") : value, key, current.password);
	}

	return sealed;
}

async function sealField(field: Field, plain: string, key: VaultKey, anchor: string): Promise<string> {
	const sealed = await encryptField(plain, field, key, anchor);

	const limit = encryptedLimits[field];
	if (!Validate.encryptedField(sealed, limit.maximum)) throw new PasskyError(limit.error);

	return sealed;
}

async function seal(entry: Entry, key: VaultKey): Promise<EncryptedEntry> {
	const plain: Record<Field, string> = {
		website: entry.website,
		username: entry.username,
		password: entry.password,
		message: entry.message,
		folder: entry.folder,
		favorite: entry.favorite ? "1" : "0",
		otp: entry.otp,
		kind: entry.kind,
		data: entry.data,
	};
	const anchor = await sealField("password", plain.password, key, "");
	const sealed = {} as EncryptedEntry;

	for (const field of entryFields) sealed[field] = field === "password" ? anchor : await sealField(field, plain[field], key, anchor);

	return sealed;
}

function encryptField(value: string, field: Field, key: VaultKey, anchor: string): Promise<string> {
	if (key.format === "legacy") return Promise.resolve(XChaCha20.encrypt(value, key.key));

	return XChaCha20Poly1305.encrypt(pad(value, field), key.key, associatedData(field, anchor));
}

async function decryptField(value: string, field: Field, key: VaultKey, anchor: string): Promise<string> {
	try {
		if (key.format === "legacy") return XChaCha20.decrypt(value, key.key).replace(/\u0000+$/, "");

		return unpad(await XChaCha20Poly1305.decrypt(value, key.key, associatedData(field, anchor)));
	} catch {
		throw new PasskyError(ErrorCode.DECRYPTION_FAILED);
	}
}

function associatedData(field: Field, anchor: string): string {
	return field === "password" ? "passky-password" : `passky-${field}:${anchor}`;
}

function capacity(field: Field): number {
	return Math.floor(encryptedLimits[field].maximum / 4) * 3 - NONCE_AND_TAG_LENGTH;
}

function pad(value: string, field: Field): string {
	const length = encoder.encode(value).length + PADDING_MARKER.length;
	const block = paddingBlocks[field];
	const padded = Math.min(Math.ceil(length / block) * block, Math.max(length, capacity(field)));

	return value + PADDING_MARKER + "\u0000".repeat(padded - length);
}

function unpad(value: string): string {
	const trimmed = value.replace(/\u0000+$/, "");
	if (!trimmed.endsWith(PADDING_MARKER)) throw new Error("invalid padding");

	return trimmed.slice(0, -PADDING_MARKER.length);
}
