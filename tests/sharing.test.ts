import { describe, expect, test } from "bun:test";
import Ed25519 from "@rabbit-company/ed25519";
import MlDsa from "@rabbit-company/ml-dsa";
import XChaCha20Poly1305 from "@rabbit-company/xchacha20/poly1305";

import { decryptEntry, emptyEntry, encryptEntry, type VaultKey } from "../src/vault.ts";
import { SIGNATURE_LENGTH, SIGNING_KEY_LENGTH, SIGNING_SECRET_LENGTH, generateSigningKeys, hybridSign, hybridVerify } from "../src/sharing/signing.ts";
import {
	changeMembers,
	contactCode,
	contactQr,
	contactQrUsername,
	createFolder,
	createIdentity,
	decryptFolderName,
	encryptFolderName,
	folderVaultKey,
	grantKey,
	manifestHash,
	matchesContactCode,
	matchesContactQr,
	newItemId,
	openGrant,
	openIdentity,
	readContact,
	signItem,
	verifyItem,
	verifyManifest,
	SharingError,
	type Contact,
	type Identity,
	type SignedItem,
} from "../src/passky.ts";

const vaultKey = (): VaultKey => ({ format: "xchacha20poly1305", key: XChaCha20Poly1305.generateKey() });

async function person(username: string) {
	const key = vaultKey();
	const { identity, record } = await createIdentity(username, key);
	return { identity, record, key };
}

const contactOf = (identity: Identity): Contact => ({ username: identity.username, signingKey: identity.signingKey, encryptionKey: identity.encryptionKey });

async function code(promise: Promise<unknown>): Promise<string> {
	const error = await promise.then(
		() => null,
		(caught) => caught,
	);
	expect(error).toBeInstanceOf(SharingError);
	return (error as SharingError).code;
}

async function sharedItem(
	author: Identity,
	folder: { manifest: { manifest: { folderId: string; epoch: number } }; key: Uint8Array },
	website = "bank.example",
	revision = 1,
	uid = newItemId(),
): Promise<SignedItem> {
	const entry = await encryptEntry(emptyEntry({ website, username: "ana.novak", password: "9f3b7c21d6e4" }), folderVaultKey(folder.key));
	return signItem(author, { uid, folderId: folder.manifest.manifest.folderId, epoch: folder.manifest.manifest.epoch, revision, entry });
}

describe("identities", () => {
	test("open on the owner's devices and check that the secret keys belong to the public ones", async () => {
		const ana = await person("ana.novak");
		const opened = await openIdentity(ana.record, "ana.novak", ana.key);

		expect(opened.signingSecret).toEqual(ana.identity.signingSecret);
		expect(opened.encryptionSecret).toEqual(ana.identity.encryptionSecret);
	});

	test("refuse legacy vault keys", async () => {
		expect(await code(createIdentity("ana.novak", { format: "legacy", key: "a".repeat(128) }))).toBe("LEGACY_KEY");
	});

	test("refuse a record that was changed, renamed or swapped by the server", async () => {
		const ana = await person("ana.novak");
		const bob = await person("bob.kovac");

		expect(await code(readContact(ana.record, "bob.kovac"))).toBe("INVALID_IDENTITY");
		expect(await code(readContact({ ...ana.record, bundle: { ...ana.record.bundle, encryptionKey: bob.record.bundle.encryptionKey } }, "ana.novak"))).toBe(
			"INVALID_IDENTITY",
		);
		expect(await code(readContact({ ...ana.record, bundle: { ...ana.record.bundle, username: "bob.kovac" } }, "bob.kovac"))).toBe("INVALID_IDENTITY");
		expect(await code(openIdentity({ ...ana.record, secrets: bob.record.secrets }, "ana.novak", ana.key))).toBe("INVALID_IDENTITY");
		expect(await code(openIdentity(ana.record, "ana.novak", vaultKey()))).toBe("INVALID_IDENTITY");
	});
});

describe("contact codes", () => {
	test("are 30 digits in six groups, the same on both sides", async () => {
		const ana = await person("ana.novak");
		const contact = await readContact(ana.record, "ana.novak");

		expect(contactCode(ana.identity)).toMatch(/^\d{5}( \d{5}){5}$/);
		expect(contactCode(contact)).toBe(contactCode(ana.identity));
		expect(matchesContactCode(contact, contactCode(ana.identity))).toBe(true);
		expect(matchesContactCode(contact, contactCode(ana.identity).replace(/ /g, "-"))).toBe(true);
		expect(matchesContactQr(contact, contactQr(ana.identity))).toBe(true);
		expect(contactQrUsername(contactQr(ana.identity))).toBe("ana.novak");
	});

	test("catch a server that hands out someone else's keys under a name", async () => {
		const bob = await person("bob.kovac");
		const impostor = await person("bob.kovac");
		const fromServer = await readContact(impostor.record, "bob.kovac");

		expect(matchesContactCode(fromServer, contactCode(bob.identity))).toBe(false);
		expect(matchesContactQr(fromServer, contactQr(bob.identity))).toBe(false);
	});

	test("refuse codes that are almost right or malformed", async () => {
		const ana = await person("ana.novak");
		const digits = contactCode(ana.identity).replace(/ /g, "");
		const off = digits.slice(0, -1) + String((Number(digits.at(-1)) + 1) % 10);

		for (const attempt of [off, digits.slice(1), `${digits}0`, "", "x".repeat(30)]) expect(matchesContactCode(ana.identity, attempt)).toBe(false);
		for (const attempt of [
			"passky-contact:2:ana.novak:short",
			contactQr(ana.identity).replace("passky-contact:2:", "passky-contact:1:"),
			contactQr(ana.identity).replace("ana.novak", "bob.kovac"),
			"https://evil.example",
		])
			expect(matchesContactQr(ana.identity, attempt)).toBe(false);
	});
});

describe("folder keys", () => {
	test("reach every member and the owner's other devices", async () => {
		const ana = await person("ana.novak");
		const bob = await person("bob.kovac");
		const folder = await createFolder(ana.identity, [{ contact: contactOf(bob.identity), role: "editor" }]);
		const expected = { folderId: folder.manifest.manifest.folderId, epoch: 1 };

		const forBob = folder.grants.find((grant) => grant.recipient === "bob.kovac")!;
		const forAna = folder.grants.find((grant) => grant.recipient === "ana.novak")!;
		expect(await openGrant(forBob, bob.identity, contactOf(ana.identity), expected)).toEqual(folder.key);
		expect(await openGrant(forAna, ana.identity, contactOf(ana.identity), expected)).toEqual(folder.key);
	});

	test("refuse a grant that another member received, a forged one, or one for another folder or epoch", async () => {
		const ana = await person("ana.novak");
		const bob = await person("bob.kovac");
		const eve = await person("eve.server");
		const folder = await createFolder(ana.identity, [
			{ contact: contactOf(bob.identity), role: "viewer" },
			{ contact: contactOf(eve.identity), role: "viewer" },
		]);
		const expected = { folderId: folder.manifest.manifest.folderId, epoch: 1 };
		const forBob = folder.grants.find((grant) => grant.recipient === "bob.kovac")!;

		expect(await code(openGrant(forBob, eve.identity, contactOf(ana.identity), expected))).toBe("INVALID_GRANT");
		expect(await code(openGrant({ ...forBob, recipient: "eve.server" }, eve.identity, contactOf(ana.identity), expected))).toBe("INVALID_GRANT");
		expect(await code(openGrant(forBob, bob.identity, contactOf(ana.identity), { ...expected, epoch: 2 }))).toBe("INVALID_GRANT");
		expect(await code(openGrant(forBob, bob.identity, contactOf(ana.identity), { ...expected, folderId: "A".repeat(22) }))).toBe("INVALID_GRANT");

		const planted = await grantKey(eve.identity, contactOf(bob.identity), expected.folderId, 1, crypto.getRandomValues(new Uint8Array(32)));
		expect(await code(openGrant({ ...planted, sender: "ana.novak" }, bob.identity, contactOf(ana.identity), expected))).toBe("INVALID_GRANT");
		expect(await code(openGrant(planted, bob.identity, contactOf(ana.identity), expected))).toBe("INVALID_GRANT");

		for (const field of ["ciphertext", "key", "signature"] as const) {
			const value = forBob[field];
			const changed = value.slice(0, 10) + (value[10] === "A" ? "B" : "A") + value.slice(11);
			expect(await code(openGrant({ ...forBob, [field]: changed }, bob.identity, contactOf(ana.identity), expected))).toBe("INVALID_GRANT");
		}
	});
});

describe("member lists", () => {
	test("verify against the owner and refuse a member the server added", async () => {
		const ana = await person("ana.novak");
		const bob = await person("bob.kovac");
		const eve = await person("eve.server");
		const folder = await createFolder(ana.identity, [{ contact: contactOf(bob.identity), role: "viewer" }]);
		const known = { folderId: folder.manifest.manifest.folderId, me: "bob.kovac" };

		expect((await verifyManifest(folder.manifest, contactOf(ana.identity), known)).members.map((member) => member.username)).toEqual([
			"ana.novak",
			"bob.kovac",
		]);

		const injected = {
			...folder.manifest,
			manifest: {
				...folder.manifest.manifest,
				members: [...folder.manifest.manifest.members, { username: "eve.server", signingKey: eve.record.bundle.signingKey, role: "editor" as const }],
			},
		};
		expect(await code(verifyManifest(injected, contactOf(ana.identity), known))).toBe("INVALID_MANIFEST");

		const promoted = {
			...folder.manifest,
			manifest: {
				...folder.manifest.manifest,
				members: folder.manifest.manifest.members.map((member) => (member.username === "bob.kovac" ? { ...member, role: "editor" as const } : member)),
			},
		};
		expect(await code(verifyManifest(promoted, contactOf(ana.identity), known))).toBe("INVALID_MANIFEST");
	});

	test("refuse a list signed by anyone but the verified owner", async () => {
		const ana = await person("ana.novak");
		const eve = await person("eve.server");
		const folder = await createFolder(ana.identity, []);
		const forged = await createFolder(eve.identity, []);
		const renamed = { ...forged.manifest, manifest: { ...forged.manifest.manifest, folderId: folder.manifest.manifest.folderId, owner: "ana.novak" } };

		expect(await code(verifyManifest(renamed, contactOf(ana.identity), { folderId: folder.manifest.manifest.folderId }))).toBe("INVALID_MANIFEST");
		expect(await code(verifyManifest(forged.manifest, contactOf(ana.identity), { folderId: forged.manifest.manifest.folderId }))).toBe("INVALID_MANIFEST");
	});

	test("refuse an older list, a different list with the same revision and a broken chain", async () => {
		const ana = await person("ana.novak");
		const bob = await person("bob.kovac");
		const carol = await person("carol.horvat");
		const first = await createFolder(ana.identity, [{ contact: contactOf(bob.identity), role: "viewer" }]);
		const second = await changeMembers(
			ana.identity,
			first.manifest,
			[
				{ contact: contactOf(bob.identity), role: "viewer" },
				{ contact: contactOf(carol.identity), role: "viewer" },
			],
			{ key: first.key },
		);
		const folderId = first.manifest.manifest.folderId;
		const owner = contactOf(ana.identity);

		expect((await verifyManifest(second.manifest, owner, { folderId, revision: 1, hash: manifestHash(first.manifest) })).revision).toBe(2);
		expect(await code(verifyManifest(first.manifest, owner, { folderId, revision: 2, hash: manifestHash(second.manifest) }))).toBe("ROLLBACK");

		const other = await changeMembers(ana.identity, first.manifest, [], { key: first.key });
		expect(await code(verifyManifest(other.manifest, owner, { folderId, revision: 2, hash: manifestHash(second.manifest) }))).toBe("INVALID_MANIFEST");

		const branch = await changeMembers(ana.identity, other.manifest, [], { key: first.key });
		expect(await code(verifyManifest(branch.manifest, owner, { folderId, revision: 2, hash: manifestHash(second.manifest) }))).toBe("INVALID_MANIFEST");
	});

	test("tell a removed member they are no longer in the folder", async () => {
		const ana = await person("ana.novak");
		const bob = await person("bob.kovac");
		const first = await createFolder(ana.identity, [{ contact: contactOf(bob.identity), role: "viewer" }]);
		const removed = await changeMembers(ana.identity, first.manifest, [], { key: first.key });

		expect(await code(verifyManifest(removed.manifest, contactOf(ana.identity), { folderId: first.manifest.manifest.folderId, me: "bob.kovac" }))).toBe(
			"NOT_A_MEMBER",
		);
	});

	test("only the owner can change members", async () => {
		const ana = await person("ana.novak");
		const bob = await person("bob.kovac");
		const folder = await createFolder(ana.identity, [{ contact: contactOf(bob.identity), role: "editor" }]);

		expect(await code(changeMembers(bob.identity, folder.manifest, [], { key: folder.key }))).toBe("NOT_ALLOWED");
	});
});

describe("shared items", () => {
	test("are readable by members and accepted from editors and the owner", async () => {
		const ana = await person("ana.novak");
		const bob = await person("bob.kovac");
		const folder = await createFolder(ana.identity, [{ contact: contactOf(bob.identity), role: "editor" }]);
		const manifest = folder.manifest.manifest;

		const fromAna = await sharedItem(ana.identity, folder);
		const fromBob = await sharedItem(bob.identity, folder, "shop.example");
		await verifyItem(fromAna, manifest);
		await verifyItem(fromBob, manifest);

		const bobKey = await openGrant(
			folder.grants.find((grant) => grant.recipient === "bob.kovac")!,
			bob.identity,
			contactOf(ana.identity),
			{ folderId: manifest.folderId, epoch: 1 },
		);
		expect((await decryptEntry(fromAna.entry, folderVaultKey(bobKey))).password).toBe("9f3b7c21d6e4");
	});

	test("refuse edits by viewers, by the server and by people outside the folder", async () => {
		const ana = await person("ana.novak");
		const bob = await person("bob.kovac");
		const eve = await person("eve.server");
		const folder = await createFolder(ana.identity, [{ contact: contactOf(bob.identity), role: "viewer" }]);
		const manifest = folder.manifest.manifest;

		expect(await code(verifyItem(await sharedItem(bob.identity, folder), manifest))).toBe("INVALID_ITEM");
		expect(await code(verifyItem(await sharedItem(eve.identity, folder), manifest))).toBe("INVALID_ITEM");

		const signedByEve = await sharedItem(eve.identity, folder);
		expect(await code(verifyItem({ ...signedByEve, author: "ana.novak" }, manifest))).toBe("INVALID_ITEM");
	});

	test("refuse items with a changed field, moved to another folder or epoch, or renamed", async () => {
		const ana = await person("ana.novak");
		const folder = await createFolder(ana.identity, []);
		const other = await createFolder(ana.identity, []);
		const item = await sharedItem(ana.identity, folder);
		const manifest = folder.manifest.manifest;

		expect(await code(verifyItem({ ...item, entry: { ...item.entry, password: (await sharedItem(ana.identity, folder)).entry.password } }, manifest))).toBe(
			"INVALID_ITEM",
		);
		expect(await code(verifyItem({ ...item, folderId: other.manifest.manifest.folderId }, other.manifest.manifest))).toBe("INVALID_ITEM");
		expect(await code(verifyItem({ ...item, epoch: 2 }, { ...manifest, epoch: 2 }))).toBe("INVALID_ITEM");
		expect(await code(verifyItem({ ...item, uid: newItemId() }, manifest))).toBe("INVALID_ITEM");
		expect(await code(verifyItem({ ...item, revision: 5 }, manifest))).toBe("INVALID_ITEM");
	});

	test("refuse an older version of an item", async () => {
		const ana = await person("ana.novak");
		const folder = await createFolder(ana.identity, []);
		const uid = newItemId();
		const first = await sharedItem(ana.identity, folder, "bank.example", 1, uid);
		const second = await sharedItem(ana.identity, folder, "bank.example", 2, uid);

		await verifyItem(second, folder.manifest.manifest, { revision: 1 });
		expect(await code(verifyItem(first, folder.manifest.manifest, { revision: 2 }))).toBe("ROLLBACK");
	});
});

describe("removing a member", () => {
	test("replaces the folder key so the removed member can not open anything new", async () => {
		const ana = await person("ana.novak");
		const bob = await person("bob.kovac");
		const carol = await person("carol.horvat");
		const first = await createFolder(ana.identity, [
			{ contact: contactOf(bob.identity), role: "editor" },
			{ contact: contactOf(carol.identity), role: "viewer" },
		]);
		const second = await changeMembers(ana.identity, first.manifest, [{ contact: contactOf(carol.identity), role: "viewer" }], { key: first.key });

		expect(second.manifest.manifest.epoch).toBe(2);
		expect(second.key).not.toEqual(first.key);
		expect(second.grants.map((grant) => grant.recipient).sort()).toEqual(["ana.novak", "carol.horvat"]);

		const expected = { folderId: first.manifest.manifest.folderId, epoch: 2 };
		expect(
			await openGrant(
				second.grants.find((grant) => grant.recipient === "carol.horvat")!,
				carol.identity,
				contactOf(ana.identity),
				expected,
			),
		).toEqual(second.key);

		const item = await sharedItem(ana.identity, second);
		await expect(decryptEntry(item.entry, folderVaultKey(first.key))).rejects.toThrow();
		expect(await code(verifyItem(await sharedItem(bob.identity, second), second.manifest.manifest))).toBe("INVALID_ITEM");
	});

	test("keeps the key when only roles or new members change", async () => {
		const ana = await person("ana.novak");
		const bob = await person("bob.kovac");
		const carol = await person("carol.horvat");
		const first = await createFolder(ana.identity, [{ contact: contactOf(bob.identity), role: "viewer" }]);
		const second = await changeMembers(
			ana.identity,
			first.manifest,
			[
				{ contact: contactOf(bob.identity), role: "editor" },
				{ contact: contactOf(carol.identity), role: "viewer" },
			],
			{ key: first.key },
		);

		expect(second.manifest.manifest.epoch).toBe(1);
		expect(second.key).toEqual(first.key);
		expect(second.grants.map((grant) => grant.recipient)).toEqual(["carol.horvat"]);
	});
});

describe("folder names", () => {
	test("are encrypted with the folder key and bound to the folder", async () => {
		const ana = await person("ana.novak");
		const folder = await createFolder(ana.identity, []);
		const other = await createFolder(ana.identity, []);
		const sealed = await encryptFolderName("Family", folder.key, folder.manifest.manifest.folderId);

		expect(await decryptFolderName(sealed, folder.key, folder.manifest.manifest.folderId)).toBe("Family");
		expect(await code(decryptFolderName(sealed, folder.key, other.manifest.manifest.folderId))).toBe("INVALID_MANIFEST");
	});
});

describe("post-quantum signatures", () => {
	const message = new TextEncoder().encode("4d7f2a9c1e8b");

	test("use Ed25519 and ML-DSA-87 together", async () => {
		const { publicKey, secretKey } = await generateSigningKeys();
		const signature = await hybridSign(message, secretKey);

		expect(SIGNING_KEY_LENGTH).toBe(32 + 2592);
		expect(SIGNING_SECRET_LENGTH).toBe(32 + 32);
		expect(SIGNATURE_LENGTH).toBe(64 + 4627);
		expect(publicKey).toHaveLength(SIGNING_KEY_LENGTH);
		expect(secretKey).toHaveLength(SIGNING_SECRET_LENGTH);
		expect(signature).toHaveLength(SIGNATURE_LENGTH);
		expect(await hybridVerify(signature, message, publicKey)).toBe(true);
		expect(await hybridVerify(signature, new TextEncoder().encode("4d7f2a9c1e8c"), publicKey)).toBe(false);
	});

	test("need both parts: a valid Ed25519 or ML-DSA signature alone is refused", async () => {
		const { publicKey, secretKey } = await generateSigningKeys();
		const other = await generateSigningKeys();
		const signature = await hybridSign(message, secretKey);
		const forged = await hybridSign(message, other.secretKey);

		const classicOnly = signature.slice();
		classicOnly.set(forged.subarray(64), 64);
		const quantumOnly = signature.slice();
		quantumOnly.set(forged.subarray(0, 64), 0);
		expect(await hybridVerify(classicOnly, message, publicKey)).toBe(false);
		expect(await hybridVerify(quantumOnly, message, publicKey)).toBe(false);

		for (const index of [0, 63, 64, 1000, SIGNATURE_LENGTH - 1]) {
			const changed = signature.slice();
			changed[index]! ^= 1;
			expect(await hybridVerify(changed, message, publicKey)).toBe(false);
		}
		expect(await hybridVerify(signature.subarray(1), message, publicKey)).toBe(false);
		expect(await hybridVerify(signature, message, publicKey.subarray(1))).toBe(false);
	});

	test("refuse a plain Ed25519 or ML-DSA signature of the same message", async () => {
		const { publicKey, secretKey } = await generateSigningKeys();
		const classic = await Ed25519.sign(message, secretKey.subarray(0, 32));
		const quantum = await MlDsa.ML_DSA_87.sign(message, secretKey.subarray(32));

		expect(await hybridVerify(new Uint8Array([...classic, ...quantum]), message, publicKey)).toBe(false);
	});

	test("identities are version 2 with hybrid keys, and version 1 records are refused", async () => {
		const ana = await person("ana.novak");
		expect(ana.record.bundle.version).toBe(2);
		expect(ana.identity.signingKey).toHaveLength(SIGNING_KEY_LENGTH);
		expect(ana.identity.signingSecret).toHaveLength(SIGNING_SECRET_LENGTH);
		expect(contactQr(ana.identity)).toStartWith("passky-contact:2:ana.novak:");

		const legacy = { ...ana.record, bundle: { ...ana.record.bundle, version: 1 as unknown as 2 } };
		expect(await code(readContact(legacy, "ana.novak"))).toBe("INVALID_IDENTITY");

		const signingKey = await Ed25519.generateKeyPair();
		const ed25519Only = { ...ana.record.bundle, signingKey: btoa(String.fromCharCode(...signingKey.publicKey)) };
		expect(await code(readContact({ bundle: ed25519Only, signature: ana.record.signature }, "ana.novak"))).toBe("INVALID_IDENTITY");
	});

	test("a member list signed with only the owner's Ed25519 key is refused", async () => {
		const ana = await person("ana.novak");
		const folder = await createFolder(ana.identity, []);
		const signature = Uint8Array.from(atob(folder.manifest.signature), (character) => character.charCodeAt(0));
		signature.fill(0, 64);
		const stripped = { ...folder.manifest, signature: btoa(String.fromCharCode(...signature)) };

		expect(await code(verifyManifest(stripped, contactOf(ana.identity), { folderId: folder.manifest.manifest.folderId }))).toBe("INVALID_MANIFEST");
		expect(await verifyManifest(folder.manifest, contactOf(ana.identity), { folderId: folder.manifest.manifest.folderId })).toMatchObject({ version: 2 });
	});
});
