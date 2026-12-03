import XWing from "@rabbit-company/x-wing";
import XChaCha20Poly1305 from "@rabbit-company/xchacha20/poly1305";

import type { VaultKey } from "../vault.ts";
import { digest, equalBytes, fromBase64, fromBase64Url, toBase64, toBase64Url, transcript } from "./bytes.ts";
import { SIGNING_KEY_LENGTH, generateSigningKeys, hybridSign, hybridVerify, signingPublicKey } from "./signing.ts";

/** Stable codes of {@link SharingError}. */
export type SharingErrorCode =
	| "LEGACY_KEY"
	| "INVALID_IDENTITY"
	| "CONTACT_MISMATCH"
	| "UNVERIFIED_CONTACT"
	| "KEY_CHANGED"
	| "INVALID_MANIFEST"
	| "ROLLBACK"
	| "NOT_A_MEMBER"
	| "NOT_ALLOWED"
	| "INVALID_GRANT"
	| "INVALID_ITEM";

/** A sharing check failed. The code says which one, so apps can show the right message. */
export class SharingError extends Error {
	/**
	 * Creates a sharing error.
	 *
	 * @param code - Which check failed.
	 * @param message - Readable description.
	 */
	constructor(
		readonly code: SharingErrorCode,
		message: string,
	) {
		super(message);
		this.name = "SharingError";
	}
}

/** The public part of a sharing identity, as the server stores and hands it out. */
export interface IdentityBundle {
	/** Protocol version. Version 1 used Ed25519 alone and is no longer accepted. */
	version: 2;
	/** Owner of the identity, in lower case. */
	username: string;
	/** Hybrid Ed25519 + ML-DSA-87 public key in base64. */
	signingKey: string;
	/** X-Wing public key in base64. */
	encryptionKey: string;
}

/** An identity as stored on the server: the public bundle, its self-signature and the encrypted secret keys. */
export interface IdentityRecord {
	/** The public keys. */
	bundle: IdentityBundle;
	/** Hybrid Ed25519 + ML-DSA-87 signature of the bundle by its own signing key, in base64. */
	signature: string;
	/** The secret keys, encrypted with the owner's vault key. Readable only by the owner. */
	secrets: string;
}

/** Someone's public sharing keys. Only share with a contact after {@link matchesContactCode} or {@link matchesContactQr} confirmed it. */
export interface Contact {
	/** Username in lower case. */
	username: string;
	/** Hybrid Ed25519 + ML-DSA-87 public key. */
	signingKey: Uint8Array;
	/** X-Wing public key. */
	encryptionKey: Uint8Array;
}

/** Your own sharing identity with its secret keys. Keep it in memory only. */
export interface Identity extends Contact {
	/** Hybrid Ed25519 + ML-DSA-87 secret key. */
	signingSecret: Uint8Array;
	/** X-Wing secret key. */
	encryptionSecret: Uint8Array;
}

const USERNAME = /^[a-z0-9._]{6,30}$/;

function bundleMessage(bundle: IdentityBundle): Uint8Array {
	return transcript("passky-identity-v2", bundle.version, bundle.username, fromBase64(bundle.signingKey), fromBase64(bundle.encryptionKey));
}

function secretsData(username: string): string {
	return `passky-identity-secrets:${username}`;
}

function modernKey(vaultKey: VaultKey): Uint8Array {
	if (vaultKey.format !== "xchacha20poly1305") throw new SharingError("LEGACY_KEY", "Upgrade the account security before sharing.");
	return vaultKey.key;
}

/**
 * Creates a new sharing identity for an account: a hybrid Ed25519 + ML-DSA-87 signing key and an X-Wing encryption key.
 *
 * @param username - The account's username.
 * @param vaultKey - The account's vault key. Legacy keys are refused, upgrade the account first.
 * @returns The identity for this session and the record to store on the server.
 * @throws {SharingError} With `LEGACY_KEY` for accounts that were never upgraded.
 */
export async function createIdentity(username: string, vaultKey: VaultKey): Promise<{ identity: Identity; record: IdentityRecord }> {
	const key = modernKey(vaultKey);
	const name = username.toLowerCase();
	const signing = await generateSigningKeys();
	const encryption = await XWing.generateKeyPair();
	const bundle: IdentityBundle = { version: 2, username: name, signingKey: toBase64(signing.publicKey), encryptionKey: toBase64(encryption.publicKey) };
	const signature = toBase64(await hybridSign(bundleMessage(bundle), signing.secretKey));
	const secrets = await XChaCha20Poly1305.encrypt(
		JSON.stringify({ signing: toBase64(signing.secretKey), encryption: toBase64(encryption.secretKey) }),
		key,
		secretsData(name),
	);

	return {
		identity: {
			username: name,
			signingKey: signing.publicKey,
			encryptionKey: encryption.publicKey,
			signingSecret: signing.secretKey,
			encryptionSecret: encryption.secretKey,
		},
		record: { bundle, signature, secrets },
	};
}

/**
 * Checks a public identity record: the username, the key sizes and the self-signature. This proves the keys belong
 * together, not who owns them. Compare the contact code with the person before sharing.
 *
 * @param record - The record from the server.
 * @param username - The username it was requested for.
 * @returns The contact's public keys.
 * @throws {SharingError} With `INVALID_IDENTITY` when anything does not match.
 */
export async function readContact(record: Pick<IdentityRecord, "bundle" | "signature">, username: string): Promise<Contact> {
	const invalid = () => new SharingError("INVALID_IDENTITY", "The server sent an invalid identity.");
	const bundle = record?.bundle;
	if (!bundle || bundle.version !== 2 || bundle.username !== username.toLowerCase() || !USERNAME.test(bundle.username)) throw invalid();

	let signingKey: Uint8Array;
	let encryptionKey: Uint8Array;
	let signature: Uint8Array;
	try {
		signingKey = fromBase64(bundle.signingKey);
		encryptionKey = fromBase64(bundle.encryptionKey);
		signature = fromBase64(record.signature);
	} catch {
		throw invalid();
	}
	if (signingKey.length !== SIGNING_KEY_LENGTH || encryptionKey.length !== XWing.PUBLIC_KEY_LENGTH) throw invalid();
	if (!(await hybridVerify(signature, bundleMessage(bundle), signingKey))) throw invalid();

	return { username: bundle.username, signingKey, encryptionKey };
}

/**
 * Opens your own identity record with the vault key and checks that the secret keys belong to the public ones.
 *
 * @param record - The record from the server.
 * @param username - The account's username.
 * @param vaultKey - The account's vault key.
 * @returns The identity with its secret keys.
 * @throws {SharingError} With `INVALID_IDENTITY` when the record was changed or belongs to someone else.
 */
export async function openIdentity(record: IdentityRecord, username: string, vaultKey: VaultKey): Promise<Identity> {
	const contact = await readContact(record, username);
	const invalid = () => new SharingError("INVALID_IDENTITY", "Your sharing identity was changed on the server.");

	let secrets: { signing: string; encryption: string };
	try {
		secrets = JSON.parse(await XChaCha20Poly1305.decrypt(record.secrets, modernKey(vaultKey), secretsData(contact.username)));
	} catch (error) {
		if (error instanceof SharingError) throw error;
		throw invalid();
	}

	let signingSecret: Uint8Array;
	let encryptionSecret: Uint8Array;
	try {
		signingSecret = fromBase64(secrets.signing);
		encryptionSecret = fromBase64(secrets.encryption);
		if (!equalBytes(await signingPublicKey(signingSecret), contact.signingKey) || !equalBytes(await XWing.publicKey(encryptionSecret), contact.encryptionKey))
			throw invalid();
	} catch {
		throw invalid();
	}

	return { ...contact, signingSecret, encryptionSecret };
}

/**
 * The 32 byte fingerprint of a contact, from the username and the signing key.
 *
 * @param contact - The contact.
 * @returns The fingerprint.
 */
export function fingerprint(contact: Pick<Contact, "username" | "signingKey">): Uint8Array {
	return digest(transcript("passky-contact-v2", contact.username, contact.signingKey));
}

/**
 * The 30 digit contact code people compare to verify each other, shown as six groups of five digits.
 *
 * @param contact - The contact, or your own identity.
 * @returns For example `05843 19274 66310 08452 91736 25048`.
 *
 * @example
 * ```ts
 * import { contactCode, createIdentity, createKdf, deriveKeys } from "@rabbit-company/passky-api";
 *
 * const { vaultKey } = await deriveKeys("ana.novak", "4d7f2a9c1e8b", createKdf());
 * const { identity } = await createIdentity("ana.novak", vaultKey);
 * contactCode(identity); // six groups of five digits
 * ```
 */
export function contactCode(contact: Pick<Contact, "username" | "signingKey">): string {
	const bytes = fingerprint(contact);
	const groups: string[] = [];
	for (let index = 0; index < 6; index += 1) {
		let value = 0;
		for (const byte of bytes.subarray(index * 5, index * 5 + 5)) value = value * 256 + byte;
		groups.push(String(value % 100_000).padStart(5, "0"));
	}

	return groups.join(" ");
}

/**
 * Checks a contact code that the person read out or sent you. Spaces and separators are ignored.
 *
 * @param contact - The contact the server returned.
 * @param code - The code from the person.
 * @returns `true` when it matches.
 */
export function matchesContactCode(contact: Pick<Contact, "username" | "signingKey">, code: string): boolean {
	const digits = code.replace(/[\s-]/g, "");
	return /^\d{30}$/.test(digits) && equalBytes(new TextEncoder().encode(digits), new TextEncoder().encode(contactCode(contact).replace(/ /g, "")));
}

/**
 * The text to put into a QR code so another device can verify this contact without typing.
 *
 * @param contact - The contact, or your own identity.
 * @returns A `passky-contact:` string with the username and the full fingerprint.
 */
export function contactQr(contact: Pick<Contact, "username" | "signingKey">): string {
	return `passky-contact:2:${contact.username}:${toBase64Url(fingerprint(contact))}`;
}

/**
 * Checks a scanned contact QR code against the contact the server returned.
 *
 * @param contact - The contact the server returned.
 * @param qr - The scanned text.
 * @returns `true` when the username and the full fingerprint match.
 */
export function matchesContactQr(contact: Pick<Contact, "username" | "signingKey">, qr: string): boolean {
	const match = /^passky-contact:2:([a-z0-9._]{6,30}):([A-Za-z0-9_-]{43})$/.exec(qr.trim());
	if (!match || match[1] !== contact.username) return false;

	try {
		return equalBytes(fromBase64Url(match[2]!), fingerprint(contact));
	} catch {
		return false;
	}
}

/**
 * Reads the username out of a scanned contact QR code, to look the contact up on the server.
 *
 * @param qr - The scanned text.
 * @returns The username, or `null` when it is not a Passky contact code.
 */
export function contactQrUsername(qr: string): string | null {
	return /^passky-contact:2:([a-z0-9._]{6,30}):[A-Za-z0-9_-]{43}$/.exec(qr.trim())?.[1] ?? null;
}
