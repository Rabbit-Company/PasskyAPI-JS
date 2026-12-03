import XChaCha20Poly1305 from "@rabbit-company/xchacha20/poly1305";

import { toBase64, toBase64Url } from "../sharing/bytes.ts";
import {
	changeMembers,
	createFolder,
	decryptFolderName,
	encryptFolderName,
	folderVaultKey,
	manifestHash,
	newItemId,
	openGrant,
	signItem,
	verifyItem,
	verifyManifest,
	type Grant,
	type Manifest,
	type Role,
	type SignedItem,
	type SignedManifest,
} from "../sharing/folder.ts";
import {
	SharingError,
	contactCode,
	contactQr,
	fingerprint,
	matchesContactCode,
	matchesContactQr,
	readContact,
	type Contact,
	type Identity,
	type SharingErrorCode,
} from "../sharing/identity.ts";
import { decryptEntry, encryptEntry, type Entry, type VaultKey } from "../vault.ts";
import { PasskyApiError } from "./errors.ts";

/** Sends one request to the REST API with the session token. */
export type SharingRequest = (method: "GET" | "POST" | "PUT" | "PATCH" | "DELETE", path: string, options?: { body?: unknown }) => Promise<any>;

/** What this account remembers about one shared folder. */
export interface FolderState {
	/** The last member list revision seen. */
	revision: number;
	/** The hash of that member list, to check the next one continues it. */
	hash: string;
	/** The last revision seen of each item, by item id. */
	items: Record<string, number>;
}

/** What this account remembers between sessions: verified contacts and the last versions it saw. */
export interface SharingState {
	/** Verified contacts: username to hybrid Ed25519 + ML-DSA-87 public key in base64. */
	contacts: Record<string, string>;
	/** The last member list and item revisions seen in each folder. */
	folders: Record<string, FolderState>;
}

/** A shared folder in a list, with what could be verified about it. */
export interface FolderSummary {
	/** The folder id. */
	folderId: string;
	/** Username of the owner. */
	owner: string;
	/** The decrypted folder name, or `null` when it could not be verified. */
	name: string | null;
	/** Your role in the folder. */
	role: Role;
	/** Whether you accepted the invitation. */
	accepted: boolean;
	/** Members and their roles, from the verified member list. Empty when it could not be verified. */
	members: { username: string; role: Role }[];
	/** `null` when everything checked out, otherwise why the folder can not be used, for example `UNVERIFIED_CONTACT` until you verify the owner. */
	problem: SharingErrorCode | null;
}

/** An item in a shared folder. */
export interface SharedEntry {
	/** The item's id in the folder. */
	uid: string;
	/** The decrypted item. */
	entry: Entry;
	/** Who wrote the current version. */
	author: string;
	/** The item's revision. */
	revision: number;
	/** When it last changed, as an ISO 8601 time. */
	updatedAt: string;
}

/** An opened shared folder: its verified summary, items and the ids of items that failed verification. */
export interface SharedFolder extends FolderSummary {
	/** Items that verified and decrypted. */
	entries: SharedEntry[];
	/** Items that did not verify or decrypt, with the reason. */
	damaged: { uid: string; problem: SharingErrorCode }[];
}

interface Loaded {
	signed: SignedManifest;
	manifest: Manifest;
	key: Uint8Array;
	items: SignedItem[];
	updated: Map<string, string>;
	raw: { role: Role; accepted: boolean; name: string; members: { username: string; role: Role; accepted: boolean }[] };
}

const emptyState = (): SharingState => ({ contacts: {}, folders: {} });

function stateLabel(username: string): string {
	return `passky-sharing-state-v2:${username}`;
}

function modernKey(vaultKey: VaultKey): Uint8Array {
	if (vaultKey.format !== "xchacha20poly1305") throw new SharingError("LEGACY_KEY", "Upgrade the account security before sharing.");
	return vaultKey.key;
}

export async function openState(sealed: string | null, username: string, vaultKey: VaultKey): Promise<SharingState> {
	if (sealed === null) return emptyState();
	try {
		const state = JSON.parse(await XChaCha20Poly1305.decrypt(sealed, modernKey(vaultKey), stateLabel(username)));
		return { contacts: state.contacts ?? {}, folders: state.folders ?? {} };
	} catch (error) {
		if (error instanceof SharingError) throw error;
		throw new SharingError("INVALID_IDENTITY", "Your sharing state was changed on the server.");
	}
}

function sealState(state: SharingState, username: string, vaultKey: VaultKey): Promise<string> {
	return XChaCha20Poly1305.encrypt(JSON.stringify(state), modernKey(vaultKey), stateLabel(username));
}

/**
 * Encrypts the sharing secrets and state again with a new vault key, for a master password change.
 *
 * @param record - The identity record from the server.
 * @param username - The account's username.
 * @param from - The current vault key.
 * @param to - The new vault key.
 * @returns The secrets and state to send with the master password change.
 */
export async function resealSharing(
	record: { secrets: string; state: string | null },
	username: string,
	from: VaultKey,
	to: VaultKey,
): Promise<{ secrets: string; state: string | null }> {
	const label = `passky-identity-secrets:${username}`;
	const secrets = await XChaCha20Poly1305.encrypt(await XChaCha20Poly1305.decrypt(record.secrets, modernKey(from), label), modernKey(to), label);
	const state = record.state === null ? null : await sealState(await openState(record.state, username, from), username, to);

	return { secrets, state };
}

function merge(mine: SharingState, theirs: SharingState): SharingState {
	const contacts: Record<string, string> = { ...theirs.contacts };
	for (const [username, key] of Object.entries(mine.contacts)) {
		if (contacts[username] === undefined) contacts[username] = key;
		else if (contacts[username] !== key) delete contacts[username];
	}

	const folders: Record<string, FolderState> = { ...theirs.folders };
	for (const [folderId, folder] of Object.entries(mine.folders)) {
		const other = folders[folderId];
		if (!other) {
			folders[folderId] = folder;
			continue;
		}
		const newer = folder.revision >= other.revision ? folder : other;
		const items = { ...other.items };
		for (const [uid, revision] of Object.entries(folder.items)) items[uid] = Math.max(items[uid] ?? 0, revision);
		folders[folderId] = { revision: newer.revision, hash: newer.hash, items };
	}

	return { contacts, folders };
}

/**
 * Password sharing for one signed in, unlocked account. Get it from {@link PasskySession.sharing} or
 * {@link PasskySession.setUpSharing}.
 *
 * Every folder, key and item from the server is verified against contacts you verified with their contact code, so a
 * server can not read, change, forge or roll back what you share.
 *
 * @example
 * ```ts
 * import { Passky } from "@rabbit-company/passky-api";
 *
 * const { session } = await new Passky("https://eu.passky.org").signIn("ana.novak", "4d7f2a9c1e8b");
 * const sharing = (await session?.sharing()) ?? (await session?.setUpSharing("4d7f2a9c1e8b"));
 * await sharing?.verifyContact("bob.kovac", "05843 19274 66310 08452 91736 25048");
 * ```
 */
export class SharingClient {
	/**
	 * Creates a sharing client. Use {@link PasskySession.sharing} instead.
	 *
	 * @param request - Sends a request with the session token.
	 * @param me - Your identity.
	 * @param vaultKey - Your vault key, to encrypt the sharing state.
	 * @param state - The decrypted sharing state.
	 * @param stateRevision - The revision of the stored state.
	 */
	constructor(
		private readonly request: SharingRequest,
		readonly me: Identity,
		private readonly vaultKey: VaultKey,
		private state: SharingState,
		private stateRevision: number,
	) {}

	/** Your contact code, to read out or send to people who want to share with you. */
	get contactCode(): string {
		return contactCode(this.me);
	}

	/** Your contact QR text, for people who scan it to verify you. */
	get contactQr(): string {
		return contactQr(this.me);
	}

	/**
	 * Identifies your sharing identity: its full fingerprint in base64url. Remember it together with {@link revision}, so
	 * a new identity after setting up sharing again is not mistaken for a rollback.
	 */
	get identityId(): string {
		return toBase64Url(fingerprint(this.me));
	}

	/** The revision of the stored sharing state. Remember it and pass it to {@link PasskySession.sharing} to detect a rollback. */
	get revision(): number {
		return this.stateRevision;
	}

	/** Usernames you verified, in alphabetical order. */
	get contacts(): string[] {
		return Object.keys(this.state.contacts).sort();
	}

	/**
	 * Looks up someone's public sharing keys. Compare {@link contactCodeOf} of the result with the code the person tells you before verifying.
	 *
	 * @param username - Their username.
	 * @returns Their public keys, not yet verified.
	 */
	async lookUp(username: string): Promise<Contact> {
		const name = username.toLowerCase();
		return readContact(await this.request("GET", `sharing/identities/${encodeURIComponent(name)}`), name);
	}

	/**
	 * Verifies a contact with the code or QR text the person gave you, and remembers them. Sharing with someone needs
	 * this first.
	 *
	 * @param username - Their username.
	 * @param proof - The 30 digit contact code, or the scanned contact QR text.
	 * @returns `true` when it matched and the contact was saved, `false` when it did not match.
	 */
	async verifyContact(username: string, proof: string): Promise<boolean> {
		const contact = await this.lookUp(username);
		const matches = proof.trim().startsWith("passky-contact:") ? matchesContactQr(contact, proof) : matchesContactCode(contact, proof);
		if (!matches) return false;

		this.state.contacts[contact.username] = toBase64(contact.signingKey);
		await this.#save();
		return true;
	}

	/**
	 * Forgets a verified contact. Sharing with them needs a new verification.
	 *
	 * @param username - Their username.
	 */
	async forgetContact(username: string): Promise<void> {
		delete this.state.contacts[username.toLowerCase()];
		await this.#save();
	}

	/**
	 * Loads a verified contact and checks that the server still has the same key.
	 *
	 * @param username - Their username.
	 * @returns Their verified keys.
	 * @throws {SharingError} With `UNVERIFIED_CONTACT` before verification, or `KEY_CHANGED` when the server now has another key.
	 */
	async contact(username: string): Promise<Contact> {
		const name = username.toLowerCase();
		if (name === this.me.username) return this.me;

		const pinned = this.state.contacts[name];
		if (pinned === undefined) throw new SharingError("UNVERIFIED_CONTACT", `Verify ${name} with their contact code first.`);

		const contact = await this.lookUp(name);
		if (toBase64(contact.signingKey) !== pinned) throw new SharingError("KEY_CHANGED", `The key of ${name} changed. Verify them again before sharing.`);

		return contact;
	}

	/**
	 * Lists your shared folders and invitations, verified as far as your verified contacts allow.
	 *
	 * @returns Every folder you belong to.
	 */
	async folders(): Promise<FolderSummary[]> {
		const { folders } = await this.request("GET", "sharing/folders");
		const summaries: FolderSummary[] = [];
		let changed = false;

		for (const folder of Array.isArray(folders) ? folders : []) {
			const base = {
				folderId: String(folder?.folderId),
				owner: String(folder?.owner),
				name: null,
				role: folder?.role as Role,
				accepted: folder?.accepted === true,
				members: [],
			};
			try {
				const owner = await this.contact(base.owner);
				const manifest = await this.#verify(folder.manifest as SignedManifest, owner);
				const key = await openGrant(folder.grant as Grant, this.me, owner, { folderId: manifest.folderId, epoch: manifest.epoch });
				changed = this.#remember(folder.manifest as SignedManifest, manifest) || changed;
				summaries.push({
					...base,
					name: await decryptFolderName(String(folder.name), key, manifest.folderId),
					members: manifest.members.map(({ username, role }) => ({ username, role })),
					problem: null,
				});
			} catch (error) {
				if (!(error instanceof SharingError)) throw error;
				summaries.push({ ...base, problem: error.code });
			}
		}

		if (changed) await this.#save();
		return summaries;
	}

	/**
	 * Opens a shared folder: verifies the member list, the folder key and every item, and decrypts them.
	 *
	 * @param folderId - The folder.
	 * @returns The folder with its items. Items that fail verification are listed in `damaged`.
	 * @throws {SharingError} When the owner is not verified or the member list or key does not verify.
	 */
	async open(folderId: string): Promise<SharedFolder> {
		const loaded = await this.#load(folderId);
		const known = this.state.folders[folderId]?.items ?? {};
		const entries: SharedEntry[] = [];
		const damaged: SharedFolder["damaged"] = [];

		for (const item of loaded.items) {
			try {
				await verifyItem(item, loaded.manifest, { revision: known[item.uid] });
				entries.push({
					uid: item.uid,
					entry: await decryptEntry(item.entry, folderVaultKey(loaded.key)),
					author: item.author,
					revision: item.revision,
					updatedAt: loaded.updated.get(item.uid) ?? "",
				});
				known[item.uid] = item.revision;
			} catch (error) {
				damaged.push({ uid: String(item?.uid), problem: error instanceof SharingError ? error.code : "INVALID_ITEM" });
			}
		}

		this.state.folders[folderId] = { ...this.state.folders[folderId]!, items: known };
		await this.#save();

		return {
			folderId,
			owner: loaded.manifest.owner,
			name: await decryptFolderName(loaded.raw.name, loaded.key, folderId),
			role: loaded.raw.role,
			accepted: loaded.raw.accepted,
			members: loaded.manifest.members.map(({ username, role }) => ({ username, role })),
			problem: null,
			entries,
			damaged,
		};
	}

	/**
	 * Creates a shared folder. Every member must be a verified contact.
	 *
	 * @param name - The folder name.
	 * @param members - Usernames and roles of the people to invite.
	 * @returns The new folder id.
	 */
	async create(name: string, members: { username: string; role: Exclude<Role, "owner"> }[]): Promise<string> {
		const invitees = await Promise.all(members.map(async ({ username, role }) => ({ contact: await this.contact(username), role })));
		const folder = await createFolder(this.me, invitees);
		const folderId = folder.manifest.manifest.folderId;

		await this.request("POST", "sharing/folders", {
			body: { manifest: folder.manifest, name: await encryptFolderName(name, folder.key, folderId), grants: folder.grants },
		});
		this.#remember(folder.manifest, folder.manifest.manifest);
		await this.#save();

		return folderId;
	}

	/**
	 * Accepts an invitation after verifying the folder. The owner must be a verified contact.
	 *
	 * @param folderId - The folder.
	 */
	async accept(folderId: string): Promise<void> {
		await this.#load(folderId);
		await this.request("POST", `sharing/folders/${folderId}/accept`);
	}

	/**
	 * Leaves a folder you were invited to.
	 *
	 * @param folderId - The folder.
	 */
	async leave(folderId: string): Promise<void> {
		await this.request("DELETE", `sharing/folders/${folderId}/membership`);
		delete this.state.folders[folderId];
		await this.#save();
	}

	/**
	 * Deletes a folder you own, with all of its items.
	 *
	 * @param folderId - The folder.
	 */
	async delete(folderId: string): Promise<void> {
		await this.request("DELETE", `sharing/folders/${folderId}`);
		delete this.state.folders[folderId];
		await this.#save();
	}

	/**
	 * Adds an item to a folder you can edit.
	 *
	 * @param folderId - The folder.
	 * @param entry - The item.
	 * @returns The item's id in the folder.
	 */
	async addItem(folderId: string, entry: Entry): Promise<string> {
		const loaded = await this.#load(folderId);
		const uid = newItemId();
		const item = await signItem(this.me, {
			uid,
			folderId,
			epoch: loaded.manifest.epoch,
			revision: 1,
			entry: await encryptEntry(entry, folderVaultKey(loaded.key)),
		});

		await this.request("POST", `sharing/folders/${folderId}/items`, { body: { item } });
		await this.#seen(folderId, uid, 1);
		return uid;
	}

	/**
	 * Replaces an item in a folder you can edit.
	 *
	 * @param folderId - The folder.
	 * @param uid - The item's id.
	 * @param entry - The new content.
	 */
	async updateItem(folderId: string, uid: string, entry: Entry): Promise<void> {
		const loaded = await this.#load(folderId);
		const current = loaded.items.find((item) => item.uid === uid);
		if (!current) throw new PasskyApiError("NOT_FOUND", "This shared item does not exist.", 404);
		await verifyItem(current, loaded.manifest, { revision: this.state.folders[folderId]?.items[uid] });

		const revision = current.revision + 1;
		const item = await signItem(this.me, {
			uid,
			folderId,
			epoch: loaded.manifest.epoch,
			revision,
			entry: await encryptEntry(entry, folderVaultKey(loaded.key)),
		});
		await this.request("PUT", `sharing/folders/${folderId}/items/${uid}`, { body: { item } });
		await this.#seen(folderId, uid, revision);
	}

	/**
	 * Deletes an item from a folder you can edit.
	 *
	 * @param folderId - The folder.
	 * @param uid - The item's id.
	 */
	async deleteItem(folderId: string, uid: string): Promise<void> {
		await this.request("DELETE", `sharing/folders/${folderId}/items/${uid}`);
		delete this.state.folders[folderId]?.items[uid];
		await this.#save();
	}

	/**
	 * Changes the members of a folder you own. Removing someone, or `rotate`, replaces the folder key and encrypts every
	 * item again, so they can not read anything new. They may have copied passwords before, so change those passwords.
	 *
	 * @param folderId - The folder.
	 * @param members - Every member after the change, except you. Each must be a verified contact.
	 * @param options - `rotate` to replace the key even without removing anyone.
	 * @returns Whether the folder key was replaced.
	 */
	async changeMembers(folderId: string, members: { username: string; role: Exclude<Role, "owner"> }[], options: { rotate?: boolean } = {}): Promise<boolean> {
		const loaded = await this.#load(folderId);
		const invitees = await Promise.all(members.map(async ({ username, role }) => ({ contact: await this.contact(username), role })));
		const change = await changeMembers(this.me, loaded.signed, invitees, { key: loaded.key, ...options });
		const rotated = change.manifest.manifest.epoch !== loaded.manifest.epoch;

		let items: SignedItem[] | undefined;
		if (rotated) {
			items = [];
			for (const item of loaded.items) {
				await verifyItem(item, loaded.manifest, { revision: this.state.folders[folderId]?.items[item.uid] });
				const entry = await decryptEntry(item.entry, folderVaultKey(loaded.key));
				items.push(
					await signItem(this.me, {
						uid: item.uid,
						folderId,
						epoch: change.manifest.manifest.epoch,
						revision: item.revision + 1,
						entry: await encryptEntry(entry, folderVaultKey(change.key)),
					}),
				);
			}
		}

		const name = rotated ? await encryptFolderName(await decryptFolderName(loaded.raw.name, loaded.key, folderId), change.key, folderId) : undefined;
		await this.request("PUT", `sharing/folders/${folderId}`, {
			body: { manifest: change.manifest, grants: change.grants, ...(name ? { name } : {}), ...(items ? { items } : {}) },
		});

		this.#remember(change.manifest, change.manifest.manifest);
		for (const item of items ?? []) this.state.folders[folderId]!.items[item.uid] = item.revision;
		await this.#save();

		return rotated;
	}

	async #verify(signed: SignedManifest, owner: Contact): Promise<Manifest> {
		const known = this.state.folders[signed?.manifest?.folderId ?? ""];
		return verifyManifest(signed, owner, { folderId: signed?.manifest?.folderId, revision: known?.revision, hash: known?.hash, me: this.me.username });
	}

	#remember(signed: SignedManifest, manifest: Manifest): boolean {
		const known = this.state.folders[manifest.folderId];
		if (known && known.revision === manifest.revision) return false;

		this.state.folders[manifest.folderId] = { revision: manifest.revision, hash: manifestHash(signed), items: known?.items ?? {} };
		return true;
	}

	async #load(folderId: string): Promise<Loaded> {
		const folder = await this.request("GET", `sharing/folders/${encodeURIComponent(folderId)}`);
		const signed = folder?.manifest as SignedManifest;
		const owner = await this.contact(String(folder?.owner));
		const manifest = await this.#verify(signed, owner);
		if (manifest.folderId !== folderId) throw new SharingError("INVALID_MANIFEST", "The server sent another folder.");

		const key = await openGrant(folder.grant as Grant, this.me, owner, { folderId, epoch: manifest.epoch });
		this.#remember(signed, manifest);

		const items = Array.isArray(folder.items) ? (folder.items as (SignedItem & { updatedAt?: string })[]) : [];
		return {
			signed,
			manifest,
			key,
			items,
			updated: new Map(items.map((item) => [String(item.uid), String(item.updatedAt ?? "")])),
			raw: { role: folder.role, accepted: folder.accepted === true, name: String(folder.name), members: Array.isArray(folder.members) ? folder.members : [] },
		};
	}

	async #seen(folderId: string, uid: string, revision: number): Promise<void> {
		const folder = this.state.folders[folderId];
		if (folder) folder.items[uid] = revision;
		await this.#save();
	}

	async #save(attempt = 0): Promise<void> {
		const revision = this.stateRevision + 1;
		try {
			await this.request("PUT", "sharing/state", { body: { state: await sealState(this.state, this.me.username, this.vaultKey), revision } });
			this.stateRevision = revision;
		} catch (error) {
			if (attempt > 2 || !(error instanceof PasskyApiError) || error.code !== "STATE_CHANGED") throw error;

			const record = await this.request("GET", "sharing/identity");
			this.state = merge(this.state, await openState(record?.state ?? null, this.me.username, this.vaultKey));
			this.stateRevision = Number(record?.stateRevision ?? this.stateRevision);
			await this.#save(attempt + 1);
		}
	}
}

/**
 * The contact code of someone you looked up, to compare with the code they tell you.
 *
 * @param contact - The contact from {@link SharingClient.lookUp}.
 * @returns The 30 digit code in six groups.
 */
export function contactCodeOf(contact: Contact): string {
	return contactCode(contact);
}
