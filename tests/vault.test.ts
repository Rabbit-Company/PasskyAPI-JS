import { describe, expect, spyOn, test } from "bun:test";
import XChaCha20 from "@rabbit-company/xchacha20";
import XChaCha20Poly1305 from "@rabbit-company/xchacha20/poly1305";

import { ErrorCode, PasskyError } from "../src/errors.ts";
import {
	decryptEntries,
	decryptEntry,
	emptyEntry,
	encryptChanges,
	encryptEntry,
	knownEntryKind,
	entryFields,
	reencryptEntries,
	validateEntry,
	type Entry,
	type StoredEncryptedEntry,
	type VaultKey,
} from "../src/vault.ts";
import fixture from "./fixtures/passky-desktop-8.1.3.json";

const legacyKey: VaultKey = { format: "legacy", key: fixture.encryptionKey };
const modernKey = (): VaultKey => ({ format: "xchacha20poly1305", key: XChaCha20Poly1305.generateKey() });
const oldRows: StoredEncryptedEntry[] = fixture.entries.map((entry) => ({ ...entry, folder: "", favorite: "", otp: "", kind: "", data: "" }));
const oldPlaintext = fixture.plaintext.map((entry) => emptyEntry(entry));

const entry: Entry = emptyEntry({
	website: "passky.org",
	username: "testuser",
	password: "Secret-Password-1!",
	message: "Recovery codes are in the safe.",
	folder: "Work",
	favorite: true,
	otp: "otpauth://totp/Passky:testuser?secret=JBSWY3DPEHPK3PXP&issuer=Passky",
});

const bytes = (base64: string) => Uint8Array.from(atob(base64), (character) => character.charCodeAt(0));

async function expectCode(promise: Promise<unknown>, code: ErrorCode): Promise<void> {
	const error = await promise.then(
		() => null,
		(caught) => caught,
	);

	expect(error).toBeInstanceOf(PasskyError);
	expect(error.code).toBe(code);
}

describe("entries written by Passky Desktop 8.1.3", () => {
	test("decrypt without padding and with defaults for the new fields", async () => {
		const vault = await decryptEntries(oldRows, legacyKey);

		expect(vault.damaged).toEqual([]);
		expect(vault.entries.map(({ id, ...plain }) => plain)).toEqual(oldPlaintext);
		expect(vault.entries.map((decrypted) => decrypted.id)).toEqual(fixture.entries.map((stored) => stored.id));
	});

	test("stay readable by the old cipher after a legacy save", async () => {
		const sealed = await encryptEntry(entry, legacyKey);

		expect(XChaCha20.decrypt(sealed.password, fixture.encryptionKey)).toBe(entry.password);
		expect(XChaCha20.decrypt(sealed.folder, fixture.encryptionKey)).toBe("Work");
	});
});

describe.each([
	["legacy", () => legacyKey],
	["xchacha20poly1305", modernKey],
])("%s entries", (_format, key) => {
	test("round trip every field", async () => {
		const vaultKey = key();
		const sealed = await encryptEntry(entry, vaultKey);

		expect(await decryptEntry(sealed, vaultKey)).toEqual(entry);
		for (const field of ["website", "username", "password", "message", "folder", "otp"] as const) expect(sealed[field]).not.toContain(entry[field]);
	});

	test("always encrypt the new fields so empty values do not stand out", async () => {
		const vaultKey = key();
		const plain = await encryptEntry(emptyEntry({ website: "passky.org", username: "me", password: "secret" }), vaultKey);

		for (const field of ["folder", "favorite", "otp"] as const) expect(plain[field].length).toBeGreaterThanOrEqual(36);
		expect(await decryptEntry(plain, vaultKey)).toMatchObject({ folder: "", favorite: false, otp: "" });
	});

	test("keep markup and unicode exactly as typed", async () => {
		const vaultKey = key();
		const tricky = emptyEntry({ website: "x'onerror='alert(1)'", username: "<img src=x onerror=alert(1)>", password: "č ž 🔑 日本", folder: "<b>Družina</b>" });

		expect(await decryptEntry(await encryptEntry(tricky, vaultKey), vaultKey)).toEqual(tricky);
	});

	test("do not change the input", async () => {
		const input = { ...entry };
		await encryptEntry(input, key());

		expect(input).toEqual(entry);
	});
});

describe("xchacha20poly1305 entries", () => {
	test("hide whether an entry is a favorite", async () => {
		const vaultKey = modernKey();
		const favorite = await encryptEntry({ ...entry, favorite: true }, vaultKey);
		const other = await encryptEntry({ ...entry, favorite: false }, vaultKey);

		expect(favorite.favorite.length).toBe(other.favorite.length);
	});

	test("refuse modified ciphertext", async () => {
		const vaultKey = modernKey();
		const sealed = await encryptEntry(entry, vaultKey);
		const changed = bytes(sealed.folder);
		changed[30]! ^= 1;

		await expectCode(decryptEntry({ ...sealed, folder: btoa(String.fromCharCode(...changed)) }, vaultKey), ErrorCode.DECRYPTION_FAILED);
	});

	test.each([
		["website", "password"],
		["folder", "website"],
		["favorite", "folder"],
		["otp", "message"],
	] as const)("refuse %s replaced by %s", async (target, source) => {
		const vaultKey = modernKey();
		const sealed = await encryptEntry(entry, vaultKey);

		await expectCode(decryptEntry({ ...sealed, [target]: sealed[source] }, vaultKey), ErrorCode.DECRYPTION_FAILED);
	});

	test("refuse another key and legacy ciphertext", async () => {
		await expectCode(decryptEntry(await encryptEntry(entry, modernKey()), modernKey()), ErrorCode.DECRYPTION_FAILED);
		await expectCode(decryptEntry(oldRows[0]!, modernKey()), ErrorCode.DECRYPTION_FAILED);
	});
});

describe("xchacha20poly1305 entries are bound to their entry", () => {
	const bank = emptyEntry({ website: "bank.example", username: "ana.novak", password: "9f3b7c21d6e4", otp: "JBSWY3DPEHPK3PXP", kind: "login" });
	const shop = emptyEntry({ website: "shop.example", username: "ana.novak", password: "1a2b3c4d5e6f", message: "Order history" });

	test.each(entryFields)("refuse %s moved from another entry", async (field) => {
		const vaultKey = modernKey();
		const [fromBank, fromShop] = [await encryptEntry(bank, vaultKey), await encryptEntry(shop, vaultKey)];

		await expectCode(decryptEntry({ ...fromShop, [field]: fromBank[field] }, vaultKey), ErrorCode.DECRYPTION_FAILED);
	});

	test("refuse the website of another entry moved in together with its password", async () => {
		const vaultKey = modernKey();
		const [fromBank, fromShop] = [await encryptEntry(bank, vaultKey), await encryptEntry(shop, vaultKey)];

		await expectCode(decryptEntry({ ...fromShop, website: fromBank.website, password: fromBank.password }, vaultKey), ErrorCode.DECRYPTION_FAILED);
	});

	test("bind changes to the entry they were made for", async () => {
		const vaultKey = modernKey();
		const [fromBank, fromShop] = [await encryptEntry(bank, vaultKey), await encryptEntry(shop, vaultKey)];
		const renamed = await encryptChanges({ website: "bank.example.org", folder: "Money" }, vaultKey, fromBank);

		expect(Object.keys(renamed).sort()).toEqual(["folder", "website"]);
		expect(await decryptEntry({ ...fromBank, ...renamed }, vaultKey)).toMatchObject({ website: "bank.example.org", folder: "Money" });
		await expectCode(decryptEntry({ ...fromShop, ...renamed }, vaultKey), ErrorCode.DECRYPTION_FAILED);
	});

	test("encrypt the whole entry again when its password changes", async () => {
		const vaultKey = modernKey();
		const fromBank = await encryptEntry(bank, vaultKey);
		const changed = await encryptChanges({ password: "7e6d5c4b3a29" }, vaultKey, fromBank);

		expect(Object.keys(changed).sort()).toEqual([...entryFields].sort());
		expect(await decryptEntry({ ...fromBank, ...changed }, vaultKey)).toEqual({ ...bank, password: "7e6d5c4b3a29" });
		await expectCode(decryptEntry({ ...fromBank, password: changed.password! }, vaultKey), ErrorCode.DECRYPTION_FAILED);
	});

	test("refuse a password change for an entry that does not decrypt", async () => {
		const vaultKey = modernKey();
		const fromBank = await encryptEntry(bank, vaultKey);

		await expectCode(encryptChanges({ password: "7e6d5c4b3a29" }, vaultKey, { ...fromBank, website: fromBank.username }), ErrorCode.DECRYPTION_FAILED);
	});
});

describe("xchacha20poly1305 entries hide lengths", () => {
	test.each(["website", "username", "password", "folder", "otp"] as const)("%s of 1 to 31 bytes encrypts to the same size", async (field) => {
		const vaultKey = modernKey();
		const sizes = new Set<number>();

		for (const length of [2, 8, 16, 24, 30]) sizes.add((await encryptEntry({ ...entry, [field]: "a".repeat(length) }, vaultKey))[field].length);

		expect(sizes.size).toBe(1);
	});

	test("notes and item content are padded in steps of 256 bytes", async () => {
		const vaultKey = modernKey();
		const short = await encryptEntry({ ...entry, message: "a", data: "b" }, vaultKey);
		const longer = await encryptEntry({ ...entry, message: "a".repeat(250), data: "b".repeat(250) }, vaultKey);

		expect(longer.message.length).toBe(short.message.length);
		expect(longer.data.length).toBe(short.data.length);
	});

	test("keep the longest values within the server limits", async () => {
		const vaultKey = modernKey();
		const longest = emptyEntry({
			website: "w".repeat(100),
			username: "u".repeat(100),
			password: "ž".repeat(74),
			message: "m".repeat(5000),
			folder: "f".repeat(64),
			otp: "o".repeat(256),
			kind: "note",
			data: "d".repeat(65_536),
		});

		expect(await decryptEntry(await encryptEntry(longest, vaultKey), vaultKey)).toEqual(longest);
	});

	test("keep text that ends in zero characters", async () => {
		const vaultKey = modernKey();
		const unusual = { ...entry, message: "ends with nulls\u0000\u0000", password: "x\u0001" };

		expect(await decryptEntry(await encryptEntry(unusual, vaultKey), vaultKey)).toEqual(unusual);
	});
});

describe("decryptEntries", () => {
	test("keeps readable entries and reports damaged ones", async () => {
		const vaultKey = modernKey();
		const good = { ...(await encryptEntry(entry, vaultKey)), id: 1 };

		const vault = await decryptEntries(
			[good, { ...good, id: 2, website: good.password }, { ...good, id: 3, message: "not encrypted at all" }, { ...good, id: 4, website: "" }],
			vaultKey,
		);

		expect(vault.entries).toEqual([{ ...entry, id: 1 }]);
		expect(vault.damaged).toEqual([2, 3, 4]);
	});
});

describe("validateEntry", () => {
	test.each([
		[{ website: "x" }, ErrorCode.INVALID_WEBSITE],
		[{ website: "x".repeat(101) }, ErrorCode.INVALID_WEBSITE],
		[{ username: "" }, ErrorCode.INVALID_ENTRY_USERNAME],
		[{ password: "p" }, ErrorCode.INVALID_ENTRY_PASSWORD],
		[{ password: "p".repeat(101) }, ErrorCode.INVALID_ENTRY_PASSWORD],
		[{ message: "m".repeat(5001) }, ErrorCode.INVALID_ENTRY_MESSAGE],
		[{ folder: "f".repeat(65) }, ErrorCode.INVALID_FOLDER],
		[{ folder: "Work\nPersonal" }, ErrorCode.INVALID_FOLDER],
		[{ otp: "o".repeat(257) }, ErrorCode.INVALID_OTP_SECRET],
	] as [Partial<Entry>, ErrorCode][])("rejects %p", async (changes, code) => {
		const invalid = { ...entry, ...changes };

		expect(validateEntry(invalid)).toBe(code);
		await expectCode(encryptEntry(invalid, modernKey()), code);
	});

	test("accepts the limits themselves", () => {
		expect(validateEntry(emptyEntry({ website: "ab", username: "ab", password: "ab" }))).toBeNull();
		expect(
			validateEntry(
				emptyEntry({
					website: "w".repeat(100),
					username: "u".repeat(100),
					password: "p".repeat(100),
					message: "m".repeat(5000),
					folder: "f".repeat(64),
					otp: "o".repeat(256),
				}),
			),
		).toBeNull();
	});

	test.each([
		[{ website: "🔑".repeat(38) }, ErrorCode.INVALID_WEBSITE],
		[{ username: "日".repeat(50) }, ErrorCode.INVALID_ENTRY_USERNAME],
		[{ password: "ж".repeat(74) + "a" }, ErrorCode.INVALID_ENTRY_PASSWORD],
		[{ password: "日".repeat(100) }, ErrorCode.INVALID_ENTRY_PASSWORD],
		[{ message: "ж".repeat(3730) }, ErrorCode.INVALID_ENTRY_MESSAGE],
		[{ folder: "日".repeat(50) }, ErrorCode.INVALID_FOLDER],
		[{ otp: "日".repeat(243) }, ErrorCode.INVALID_OTP_SECRET],
		[{ data: "ж".repeat(52_480) }, ErrorCode.INVALID_ENTRY_DATA],
	] as [Partial<Entry>, ErrorCode][])("rejects text within the character limit that is too long once encrypted: %p", async (changes, code) => {
		const invalid = { ...entry, ...changes };

		expect(validateEntry(invalid)).toBe(code);
		await expectCode(encryptEntry(invalid, modernKey()), code);
		await expectCode(encryptEntry(invalid, legacyKey), code);
	});

	const fullest = emptyEntry({
		website: "🔑".repeat(37),
		username: "日".repeat(49) + "a",
		password: "ж".repeat(74),
		message: "ж".repeat(3729) + "a",
		folder: "日".repeat(49) + "a",
		otp: "日".repeat(242) + "a",
		data: "ж".repeat(52_479) + "a",
	});

	test("stores every field at its byte limit", async () => {
		const key = modernKey();

		expect(validateEntry(fullest)).toBeNull();
		expect(await decryptEntry(await encryptEntry(fullest, key), key)).toEqual(fullest);
	});

	test.each(["website", "username", "password", "message", "folder", "otp"] as const)("the legacy format also stores %s at its byte limit", async (field) => {
		const stored = await encryptEntry({ ...entry, [field]: fullest[field] }, legacyKey);

		expect((await decryptEntry(stored, legacyKey))[field]).toBe(fullest[field]);
	});
});

describe("reencryptEntries", () => {
	test("moves a legacy vault to the new format and keeps every id", async () => {
		const target = modernKey();
		const moved = await reencryptEntries(oldRows, legacyKey, target);

		expect(moved.map((stored) => stored.id)).toEqual(fixture.entries.map((stored) => stored.id));
		expect(moved.every((stored) => stored.folder.length >= 36 && stored.favorite.length >= 36 && stored.otp.length >= 36)).toBe(true);
		expect((await decryptEntries(moved, target)).entries.map(({ id, ...plain }) => plain)).toEqual(oldPlaintext);
		await expectCode(decryptEntry(moved[0]!, legacyKey), ErrorCode.DECRYPTION_FAILED);
	});

	test("keeps folders, favorites and one time password secrets", async () => {
		const source = modernKey();
		const target = modernKey();
		const stored: StoredEncryptedEntry[] = [{ ...(await encryptEntry(entry, source)), id: 7 }];

		const moved = await reencryptEntries(stored, source, target);

		expect(await decryptEntry(moved[0]!, target)).toEqual({ ...entry, id: 7 });
	});

	test("keeps entries that older clients imported outside the current limits", async () => {
		const encrypt = (value: string) => XChaCha20.encrypt(value, fixture.encryptionKey);
		const stored = {
			id: 9,
			website: encrypt("x"),
			username: encrypt("u"),
			password: encrypt("p"),
			message: encrypt(""),
			folder: "",
			favorite: "",
			otp: "",
			kind: "",
			data: "",
		};
		const target = modernKey();

		const [moved] = await reencryptEntries([stored], legacyKey, target);
		expect(await decryptEntry(moved!, target)).toMatchObject({ id: 9, website: "x", username: "u", password: "p", kind: "login" });
	});

	test("refuses to continue when encryption produced different text", async () => {
		const source = modernKey();
		const stored = [{ ...(await encryptEntry(entry, source)), id: 1 }];
		const encrypt = XChaCha20Poly1305.encrypt;
		const faulty = spyOn(XChaCha20Poly1305, "encrypt").mockImplementation((plaintext, key, associatedData) => encrypt(`${plaintext}!`, key, associatedData));

		try {
			await expectCode(reencryptEntries(stored, source, modernKey()), ErrorCode.DECRYPTION_FAILED);
		} finally {
			faulty.mockRestore();
		}
	});

	test("stops at the first entry that can not be decrypted", async () => {
		const source = modernKey();
		const good = { ...(await encryptEntry(entry, source)), id: 1 };

		await expectCode(reencryptEntries([good, { ...good, id: 2, website: good.password }], source, modernKey()), ErrorCode.DECRYPTION_FAILED);
	});
});

describe("items that are not logins", () => {
	const sshKey = emptyEntry({
		website: "GitHub deploy key",
		kind: "ssh-key",
		data: JSON.stringify({ privateKey: "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----", publicKey: "ssh-ed25519 AAAA test" }),
	});

	test("keep their type and content through encryption", async () => {
		const key = modernKey();
		const sealed = await encryptEntry(sshKey, key);

		expect(sealed.kind).not.toContain("ssh");
		expect(sealed.data).not.toContain("OPENSSH");
		expect(await decryptEntry({ ...sealed, id: 1 }, key)).toEqual({ ...sshKey, id: 1 });
	});

	test("may leave the username and password empty but logins may not", () => {
		expect(validateEntry(sshKey)).toBeNull();
		expect(validateEntry({ ...sshKey, kind: "pgp-key" })).toBeNull();
		expect(validateEntry({ ...sshKey, kind: "login" })).toBe(ErrorCode.INVALID_ENTRY_USERNAME);
		expect(validateEntry({ ...sshKey, website: "x" })).toBe(ErrorCode.INVALID_WEBSITE);
	});

	test("refuse unknown types and oversized content", () => {
		expect(validateEntry({ ...sshKey, kind: "Credit card" })).toBe(ErrorCode.INVALID_ENTRY_KIND);
		expect(validateEntry({ ...sshKey, data: "x".repeat(65_537) })).toBe(ErrorCode.INVALID_ENTRY_DATA);
		expect(validateEntry({ ...sshKey, data: "x".repeat(65_536) })).toBeNull();
	});

	test("fit 65536 characters of content within the server limit with either cipher", async () => {
		const big = { ...sshKey, data: "x".repeat(65_536) };

		expect((await encryptEntry(big, modernKey())).data.length).toBeLessThanOrEqual(140_000);
		expect((await encryptEntry(big, legacyKey)).data.length).toBeLessThanOrEqual(140_000);
	});

	test("from a newer app keep their type, also when they are encrypted again", async () => {
		const [source, target] = [modernKey(), modernKey()];
		const future = emptyEntry({ website: "Home Wi-Fi", kind: "wifi-network", data: "{}" });
		const stored = { ...(await encryptEntry(future, source)), id: 1 };
		const [moved] = await reencryptEntries([stored], source, target);

		expect(await decryptEntry(moved!, target)).toEqual({ ...future, id: 1 });
		expect(knownEntryKind("wifi-network")).toBe(false);
		expect(knownEntryKind("identity")).toBe(true);
	});

	test("read legacy rows from older servers and clients as logins", async () => {
		const sealed = await encryptEntry(emptyEntry({ website: "passky.org", username: "me", password: "secret" }), legacyKey);
		const { kind: _kind, data: _data, ...older } = sealed;

		expect(await decryptEntry({ ...older, kind: "", data: "", id: 3 }, legacyKey)).toMatchObject({ kind: "login", data: "" });
		expect(await decryptEntry({ ...(older as typeof sealed), id: 3 }, legacyKey)).toMatchObject({ kind: "login", data: "" });
	});

	test.each(["folder", "favorite", "otp", "kind", "data"] as const)("refuse a blanked %s in the new format", async (field) => {
		const key = modernKey();
		const sealed = await encryptEntry(
			emptyEntry({ website: "GitHub deploy key", kind: "ssh-key", data: "4d7f2a9c1e8b", folder: "Keys", otp: "JBSWY3DPEHPK3PXP" }),
			key,
		);

		await expectCode(decryptEntry({ ...sealed, [field]: "" }, key), ErrorCode.DECRYPTION_FAILED);
	});

	test("detect content moved from another field", async () => {
		const key = modernKey();
		const sealed = await encryptEntry(sshKey, key);

		await expect(decryptEntry({ ...sealed, data: sealed.message }, key)).rejects.toThrow();
		await expect(decryptEntry({ ...sealed, kind: sealed.website }, key)).rejects.toThrow();
	});

	test("are re-encrypted with the rest of the vault", async () => {
		const from = modernKey();
		const to = modernKey();
		const sealed = { ...(await encryptEntry(sshKey, from)), id: 5 };

		const [moved] = await reencryptEntries([sealed], from, to);
		expect(await decryptEntry(moved!, to)).toEqual({ ...sshKey, id: 5 });
	});
});
