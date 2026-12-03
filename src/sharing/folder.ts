import XWing from "@rabbit-company/x-wing";
import XChaCha20Poly1305 from "@rabbit-company/xchacha20/poly1305";

import { entryFields, type EncryptedEntry, type VaultKey } from "../vault.ts";
import { digest, equalBytes, fromBase64, randomId, toBase64, transcript } from "./bytes.ts";
import { SharingError, type Contact, type Identity } from "./identity.ts";
import { hybridSign, hybridVerify } from "./signing.ts";

/** What a member of a shared folder may do. Owners manage members, editors change items, viewers only read. */
export type Role = "owner" | "editor" | "viewer";

/** One member in a {@link Manifest}. */
export interface Member {
	/** Username in lower case. */
	username: string;
	/** The member's hybrid Ed25519 + ML-DSA-87 public key in base64, as the owner verified it. */
	signingKey: string;
	/** What the member may do. */
	role: Role;
}

/** The member list of a shared folder, signed by its owner. */
export interface Manifest {
	/** Protocol version. Version 1 used Ed25519 alone and is no longer accepted. */
	version: 2;
	/** Random id chosen by the owner's device. */
	folderId: string;
	/** Grows by one with every change, so an older list can be refused. */
	revision: number;
	/** Grows by one every time the folder key is replaced. */
	epoch: number;
	/** Username of the owner. */
	owner: string;
	/** Every member, the owner included. */
	members: Member[];
	/** Hash of the previous signed list in base64, or `null` for the first one. */
	previous: string | null;
}

/** A {@link Manifest} with the owner's signature. */
export interface SignedManifest {
	/** The member list. */
	manifest: Manifest;
	/** The owner's hybrid Ed25519 + ML-DSA-87 signature in base64. */
	signature: string;
}

/** A folder key encrypted for one member with X-Wing and signed by the sender. */
export interface Grant {
	/** The folder it opens. */
	folderId: string;
	/** The key epoch it opens. */
	epoch: number;
	/** Who can open it. */
	recipient: string;
	/** Who made it. */
	sender: string;
	/** The X-Wing ciphertext in base64. */
	ciphertext: string;
	/** The folder key, encrypted with the key derived from the X-Wing secret. */
	key: string;
	/** The sender's hybrid Ed25519 + ML-DSA-87 signature in base64. */
	signature: string;
}

/** A shared item: its encrypted fields, who wrote it and their signature. */
export interface SignedItem {
	/** Random id chosen by the device that created the item. */
	uid: string;
	/** The folder it belongs to. */
	folderId: string;
	/** The folder key epoch it is encrypted with. */
	epoch: number;
	/** Grows by one with every change, so an older version can be refused. */
	revision: number;
	/** Username of the member who wrote this version. */
	author: string;
	/** The encrypted fields, in the normal item format under the folder key. */
	entry: EncryptedEntry;
	/** The author's hybrid Ed25519 + ML-DSA-87 signature in base64. */
	signature: string;
}

/** Someone to add to a folder: a verified contact and their role. */
export interface Invitee {
	/** The contact, verified with their contact code. */
	contact: Contact;
	/** What they may do. Only the creator is an owner. */
	role: Exclude<Role, "owner">;
}

/** A new folder or a new folder key: everything the owner's device sends to the server. */
export interface FolderChange {
	/** The folder key. Keep it in memory to encrypt items. */
	key: Uint8Array;
	/** The signed member list. */
	manifest: SignedManifest;
	/** One grant per member, the owner included. */
	grants: Grant[];
}

const roles = new Set<Role>(["owner", "editor", "viewer"]);
const FOLDER_ID = /^[A-Za-z0-9_-]{22}$/;

function manifestMessage(manifest: Manifest): Uint8Array {
	const members = manifest.members.flatMap((member) => [member.username, fromBase64(member.signingKey), member.role]);
	return transcript(
		"passky-manifest-v2",
		manifest.version,
		manifest.folderId,
		manifest.revision,
		manifest.epoch,
		manifest.owner,
		manifest.previous ?? "",
		manifest.members.length,
		...members,
	);
}

function grantLabel(grant: Pick<Grant, "folderId" | "epoch" | "recipient" | "sender">): string {
	return `passky-grant-v2:${grant.folderId}:${grant.epoch}:${grant.recipient}:${grant.sender}`;
}

function grantMessage(grant: Omit<Grant, "signature">): Uint8Array {
	return transcript("passky-grant-v2", grant.folderId, grant.epoch, grant.recipient, grant.sender, fromBase64(grant.ciphertext), grant.key);
}

function itemMessage(item: Omit<SignedItem, "signature">): Uint8Array {
	return transcript("passky-item-v2", item.uid, item.folderId, item.epoch, item.revision, item.author, ...entryFields.map((field) => item.entry[field] ?? ""));
}

/**
 * The hash of a signed member list, which the next list stores in `previous`.
 *
 * @param signed - The signed member list.
 * @returns The hash in base64.
 */
export function manifestHash(signed: SignedManifest): string {
	return toBase64(digest(transcript("passky-manifest-hash-v2", manifestMessage(signed.manifest), fromBase64(signed.signature))));
}

/**
 * The folder key as a vault key, to encrypt and decrypt items with the normal item functions.
 *
 * @param key - The folder key.
 * @returns A vault key for {@link encryptEntry} and {@link decryptEntry}.
 */
export function folderVaultKey(key: Uint8Array): VaultKey {
	return { format: "xchacha20poly1305", key };
}

async function sign(identity: Identity, message: Uint8Array): Promise<string> {
	return toBase64(await hybridSign(message, identity.signingSecret));
}

async function signManifest(owner: Identity, manifest: Manifest): Promise<SignedManifest> {
	return { manifest, signature: await sign(owner, manifestMessage(manifest)) };
}

/**
 * Encrypts a folder key for one member. The key is derived from a fresh X-Wing secret together with the folder, the
 * epoch, the recipient and the sender, and the result is signed by the sender.
 *
 * @param sender - Your identity.
 * @param recipient - The member's verified contact.
 * @param folderId - The folder.
 * @param epoch - The key epoch.
 * @param key - The folder key.
 * @returns The grant to store on the server.
 */
export async function grantKey(sender: Identity, recipient: Contact, folderId: string, epoch: number, key: Uint8Array): Promise<Grant> {
	const { ciphertext, sharedSecret } = await XWing.encapsulate(recipient.encryptionKey);
	const base = { folderId, epoch, recipient: recipient.username, sender: sender.username };
	const wrapping = digest(transcript("passky-grant-key-v2", grantLabel(base), ciphertext), sharedSecret);
	sharedSecret.fill(0);

	const unsigned = { ...base, ciphertext: toBase64(ciphertext), key: await XChaCha20Poly1305.encrypt(toBase64(key), wrapping, grantLabel(base)) };
	wrapping.fill(0);

	return { ...unsigned, signature: await sign(sender, grantMessage(unsigned)) };
}

/**
 * Opens a folder key meant for you, after checking that the verified owner signed it for this folder and epoch.
 *
 * @param grant - The grant from the server.
 * @param me - Your identity.
 * @param sender - The verified contact of the folder owner.
 * @param expected - The folder and epoch from the verified member list.
 * @returns The folder key.
 * @throws {SharingError} With `INVALID_GRANT` when anything does not match.
 */
export async function openGrant(grant: Grant, me: Identity, sender: Contact, expected: { folderId: string; epoch: number }): Promise<Uint8Array> {
	const invalid = () => new SharingError("INVALID_GRANT", "The folder key was changed or is not meant for you.");
	if (grant?.folderId !== expected.folderId || grant.epoch !== expected.epoch || grant.recipient !== me.username || grant.sender !== sender.username)
		throw invalid();

	try {
		const { signature, ...unsigned } = grant;
		if (!(await hybridVerify(fromBase64(signature), grantMessage(unsigned), sender.signingKey))) throw invalid();

		const ciphertext = fromBase64(grant.ciphertext);
		const sharedSecret = await XWing.decapsulate(ciphertext, me.encryptionSecret);
		const wrapping = digest(transcript("passky-grant-key-v2", grantLabel(grant), ciphertext), sharedSecret);
		sharedSecret.fill(0);

		const key = fromBase64(await XChaCha20Poly1305.decrypt(grant.key, wrapping, grantLabel(grant)));
		wrapping.fill(0);
		if (key.length !== XChaCha20Poly1305.KEY_LENGTH) throw invalid();

		return key;
	} catch {
		throw invalid();
	}
}

/**
 * Creates a shared folder: a random folder key, the first member list signed by you as the owner, and a grant for
 * every member and for yourself.
 *
 * @param owner - Your identity.
 * @param invitees - Verified contacts and their roles.
 * @returns The folder key, the signed member list and the grants.
 */
export async function createFolder(owner: Identity, invitees: Invitee[]): Promise<FolderChange> {
	const folderId = randomId();
	const key = crypto.getRandomValues(new Uint8Array(XChaCha20Poly1305.KEY_LENGTH));
	const members: Member[] = [
		{ username: owner.username, signingKey: toBase64(owner.signingKey), role: "owner" },
		...invitees.map(({ contact, role }) => ({ username: contact.username, signingKey: toBase64(contact.signingKey), role })),
	];
	const manifest = await signManifest(owner, { version: 2, folderId, revision: 1, epoch: 1, owner: owner.username, members, previous: null });
	checkMembers(manifest.manifest);

	const grants = [
		await grantKey(owner, owner, folderId, 1, key),
		...(await Promise.all(invitees.map(({ contact }) => grantKey(owner, contact, folderId, 1, key)))),
	];

	return { key, manifest, grants };
}

/**
 * Changes members or roles. Removing a member, or passing `rotate`, replaces the folder key, so removed members can
 * not read anything written afterwards. Items must then be encrypted again with the new key and signed.
 *
 * @param owner - Your identity, the folder owner.
 * @param current - The current verified member list.
 * @param invitees - Every member after the change, except you.
 * @param options - The current folder key, and whether to replace it even without removals.
 * @returns The new member list and grants, and the folder key to use from now on.
 * @throws {SharingError} With `NOT_ALLOWED` when you are not the owner.
 */
export async function changeMembers(
	owner: Identity,
	current: SignedManifest,
	invitees: Invitee[],
	options: { key: Uint8Array; rotate?: boolean },
): Promise<FolderChange> {
	const previous = current.manifest;
	if (previous.owner !== owner.username) throw new SharingError("NOT_ALLOWED", "Only the folder owner can change members.");

	const staying = new Set(invitees.map(({ contact }) => contact.username));
	const removed = previous.members.some((member) => member.role !== "owner" && !staying.has(member.username));
	const rotate = removed || options.rotate === true;
	const epoch = rotate ? previous.epoch + 1 : previous.epoch;
	const key = rotate ? crypto.getRandomValues(new Uint8Array(XChaCha20Poly1305.KEY_LENGTH)) : options.key;
	const members: Member[] = [
		{ username: owner.username, signingKey: toBase64(owner.signingKey), role: "owner" },
		...invitees.map(({ contact, role }) => ({ username: contact.username, signingKey: toBase64(contact.signingKey), role })),
	];
	const manifest = await signManifest(owner, {
		version: 2,
		folderId: previous.folderId,
		revision: previous.revision + 1,
		epoch,
		owner: owner.username,
		members,
		previous: manifestHash(current),
	});
	checkMembers(manifest.manifest);

	const known = new Set(previous.members.map((member) => member.username));
	const needGrant = rotate ? invitees : invitees.filter(({ contact }) => !known.has(contact.username));
	const grants = await Promise.all(
		[...(rotate ? [{ contact: owner as Contact }] : []), ...needGrant].map(({ contact }) => grantKey(owner, contact, previous.folderId, epoch, key)),
	);

	return { key, manifest, grants };
}

function checkMembers(manifest: Manifest): void {
	const invalid = () => new SharingError("INVALID_MANIFEST", "The member list is invalid.");
	if (
		manifest.version !== 2 ||
		!FOLDER_ID.test(manifest.folderId) ||
		!Number.isSafeInteger(manifest.revision) ||
		manifest.revision < 1 ||
		!Number.isSafeInteger(manifest.epoch) ||
		manifest.epoch < 1
	)
		throw invalid();
	if (!Array.isArray(manifest.members) || manifest.members.length > 100) throw invalid();

	const names = new Set<string>();
	for (const member of manifest.members) {
		if (!roles.has(member.role) || names.has(member.username) || !/^[a-z0-9._]{6,30}$/.test(member.username)) throw invalid();
		names.add(member.username);
	}
	const owners = manifest.members.filter((member) => member.role === "owner");
	if (owners.length !== 1 || owners[0]!.username !== manifest.owner) throw invalid();
}

/**
 * Checks a member list from the server: signed by the verified owner, for the expected folder, not older than the
 * last one you saw, and chained to it when it is the next one.
 *
 * @param signed - The signed member list from the server.
 * @param owner - The verified contact of the folder owner.
 * @param known - The folder id, and the last revision and hash you saw, if any.
 * @returns The verified member list.
 * @throws {SharingError} With `INVALID_MANIFEST`, `ROLLBACK` or `NOT_A_MEMBER`.
 */
export async function verifyManifest(
	signed: SignedManifest,
	owner: Contact,
	known: { folderId: string; revision?: number; hash?: string; me?: string },
): Promise<Manifest> {
	const invalid = () => new SharingError("INVALID_MANIFEST", "The member list was changed on the server.");
	const manifest = signed?.manifest;
	if (!manifest || manifest.folderId !== known.folderId || manifest.owner !== owner.username) throw invalid();
	checkMembers(manifest);

	const ownerMember = manifest.members.find((member) => member.role === "owner")!;
	let valid = false;
	try {
		valid =
			equalBytes(fromBase64(ownerMember.signingKey), owner.signingKey) &&
			(await hybridVerify(fromBase64(signed.signature), manifestMessage(manifest), owner.signingKey));
	} catch {
		valid = false;
	}
	if (!valid) throw invalid();

	if (known.revision !== undefined) {
		if (manifest.revision < known.revision) throw new SharingError("ROLLBACK", "The server sent an older member list.");
		if (manifest.revision === known.revision && known.hash !== undefined && manifestHash(signed) !== known.hash) throw invalid();
		if (manifest.revision === known.revision + 1 && known.hash !== undefined && manifest.previous !== known.hash) throw invalid();
	}
	if (known.me !== undefined && !manifest.members.some((member) => member.username === known.me))
		throw new SharingError("NOT_A_MEMBER", "You are no longer a member of this folder.");

	return manifest;
}

/**
 * Signs an encrypted item as its author.
 *
 * @param author - Your identity.
 * @param item - The encrypted item and its place: folder, epoch, uid and revision.
 * @returns The signed item to store on the server.
 */
export async function signItem(author: Identity, item: Omit<SignedItem, "signature" | "author">): Promise<SignedItem> {
	const unsigned = { ...item, author: author.username };
	return { ...unsigned, signature: await sign(author, itemMessage(unsigned)) };
}

/**
 * Checks a shared item: written by a member who may edit, signed with the key the owner verified, for this folder,
 * at the current epoch, and not older than the version you saw.
 *
 * @param item - The signed item from the server.
 * @param manifest - The verified member list.
 * @param known - The last revision of this item you saw, if any.
 * @throws {SharingError} With `INVALID_ITEM` or `ROLLBACK`.
 */
export async function verifyItem(item: SignedItem, manifest: Manifest, known: { revision?: number } = {}): Promise<void> {
	const invalid = () => new SharingError("INVALID_ITEM", "This shared item was changed by someone who may not edit it.");
	if (item?.folderId !== manifest.folderId || item.epoch !== manifest.epoch || !Number.isSafeInteger(item.revision) || item.revision < 1) throw invalid();

	const author = manifest.members.find((member) => member.username === item.author);
	if (!author || author.role === "viewer") throw invalid();

	try {
		const { signature, ...unsigned } = item;
		if (!(await hybridVerify(fromBase64(signature), itemMessage(unsigned), fromBase64(author.signingKey)))) throw invalid();
	} catch {
		throw invalid();
	}

	if (known.revision !== undefined && item.revision < known.revision) throw new SharingError("ROLLBACK", "The server sent an older version of this item.");
}

/**
 * Encrypts the folder name with the folder key, bound to the folder.
 *
 * @param name - The folder name.
 * @param key - The folder key.
 * @param folderId - The folder.
 * @returns The encrypted name.
 */
export function encryptFolderName(name: string, key: Uint8Array, folderId: string): Promise<string> {
	return XChaCha20Poly1305.encrypt(name, key, `passky-folder-name:${folderId}`);
}

/**
 * Decrypts the folder name.
 *
 * @param sealed - The encrypted name.
 * @param key - The folder key.
 * @param folderId - The folder.
 * @returns The folder name.
 * @throws {SharingError} With `INVALID_MANIFEST` when it was changed.
 */
export async function decryptFolderName(sealed: string, key: Uint8Array, folderId: string): Promise<string> {
	try {
		return await XChaCha20Poly1305.decrypt(sealed, key, `passky-folder-name:${folderId}`);
	} catch {
		throw new SharingError("INVALID_MANIFEST", "The folder name was changed on the server.");
	}
}

/**
 * A new random id for an item in a shared folder.
 *
 * @returns The id.
 */
export function newItemId(): string {
	return randomId();
}
