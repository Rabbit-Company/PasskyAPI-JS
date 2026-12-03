import Blake2b from "@rabbit-company/blake2b";
import XChaCha20Poly1305 from "@rabbit-company/xchacha20/poly1305";

import { fromHex, toBase64 } from "./encoding.ts";
import { fromBase64, transcript } from "./sharing/bytes.ts";
import { entryFields, entryTimeFields, type EncryptedEntry, type EntryTimes, type StoredEncryptedEntry, type VaultKey } from "./vault.ts";

/**
 * The vault index lets a device notice when a server hides items, brings back an older version of an item or changes
 * one. It lists a short hash of every encrypted item, together with a revision that grows with every change, and is
 * encrypted with the vault key, so only the account owner can read or write it.
 */
export interface VaultIndex {
	/** Grows by one with every change to the vault. */
	revision: number;
	/** The hash of every item, from {@link itemHash}. */
	items: Set<string>;
}

/** What a device found when it compared the vault with its index. */
export interface VaultCheck {
	/** Items listed in the index that the server did not send. */
	missing: number;
	/** Ids of items the server sent that the index does not list. */
	unexpected: number[];
}

const VERSION = 1;
const HASH_LENGTH = 16;

function label(username: string): string {
	return `passky-vault-index-v1:${username.toLowerCase()}`;
}

function time(value: string | undefined): string {
	if (value === undefined) return "";
	const parsed = Date.parse(value);
	return Number.isFinite(parsed) ? String(parsed) : "";
}

/**
 * The hash of one encrypted item as the server stores it: every encrypted field and its three times. Every encryption
 * uses a fresh nonce, so two items never share a hash, and any change to a field or a time changes it.
 *
 * @param entry - The encrypted item with its times.
 * @returns 16 bytes in base64.
 */
export function itemHash(entry: EncryptedEntry & EntryTimes): string {
	const parts = [...entryFields.map((field) => entry[field] ?? ""), ...entryTimeFields.map((field) => time(entry[field]))];
	return toBase64(fromHex(Blake2b.hash(transcript("passky-vault-item-v1", ...parts), undefined, HASH_LENGTH)));
}

function modernKey(key: VaultKey): Uint8Array {
	if (key.format !== "xchacha20poly1305") throw new Error("the vault index needs an XChaCha20-Poly1305 vault key");
	return key.key;
}

/**
 * Encrypts an index for the server.
 *
 * @param index - The revision it will have once saved, and the item hashes.
 * @param username - The account's username, which the encryption is bound to.
 * @param key - The vault key.
 * @returns The encrypted index.
 */
export function sealIndex(index: VaultIndex, username: string, key: VaultKey): Promise<string> {
	const hashes = [...index.items].sort();
	const bytes = new Uint8Array(hashes.length * HASH_LENGTH);
	hashes.forEach((hash, position) => bytes.set(fromBase64(hash), position * HASH_LENGTH));

	return XChaCha20Poly1305.encrypt(JSON.stringify({ version: VERSION, revision: index.revision, items: toBase64(bytes) }), modernKey(key), label(username));
}

/**
 * Decrypts an index from the server and checks it.
 *
 * @param sealed - The encrypted index.
 * @param revision - The revision the server says it has. The encrypted one must match it.
 * @param username - The account's username.
 * @param key - The vault key.
 * @returns The index.
 * @throws {Error} When it does not decrypt, was changed or does not match the revision.
 */
export async function openIndex(sealed: string, revision: number, username: string, key: VaultKey): Promise<VaultIndex> {
	const value = JSON.parse(await XChaCha20Poly1305.decrypt(sealed, modernKey(key), label(username)));
	if (value?.version !== VERSION || value.revision !== revision || !Number.isSafeInteger(revision) || revision < 1 || typeof value.items !== "string")
		throw new Error("invalid vault index");

	const bytes = fromBase64(value.items);
	if (bytes.length % HASH_LENGTH !== 0) throw new Error("invalid vault index");

	const items = new Set<string>();
	for (let offset = 0; offset < bytes.length; offset += HASH_LENGTH) items.add(toBase64(bytes.subarray(offset, offset + HASH_LENGTH)));
	if (items.size * HASH_LENGTH !== bytes.length) throw new Error("invalid vault index");

	return { revision, items };
}

/**
 * Compares the items from the server with an index.
 *
 * @param index - The index.
 * @param entries - The items the server sent.
 * @returns Which items are missing and which the index does not know.
 */
export function compareVault(index: VaultIndex, entries: StoredEncryptedEntry[]): VaultCheck {
	const seen = new Set<string>();
	const unexpected: number[] = [];

	for (const entry of entries) {
		const hash = itemHash(entry);
		if (!index.items.has(hash) || seen.has(hash)) unexpected.push(entry.id);
		seen.add(hash);
	}

	let missing = 0;
	for (const hash of index.items) if (!seen.has(hash)) missing += 1;

	return { missing, unexpected };
}
