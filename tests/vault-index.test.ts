import { afterAll, afterEach, beforeAll, describe, expect, test } from "bun:test";

import { createKdf } from "../src/kdf.ts";
import { Passky, PasskyApiError, PasskySession, vaultIsIntact } from "../src/passky.ts";
import { compareVault, itemHash, openIndex, sealIndex } from "../src/vault-index.ts";
import { emptyEntry, type Entry, type StoredEncryptedEntry, type VaultKey } from "../src/vault.ts";
import { serverMissing, startServer, type RunningServer } from "./support/server.ts";

const masterPassword = "4d7f2a9c1e8b";
const kdf = () => createKdf({ memory: 19_456, iterations: 2, parallelism: 1 });
const entry = (website: string, changes: Partial<Entry> = {}): Entry =>
	emptyEntry({ website, username: "rabbit", password: `Secret-${website}`, message: `Note for ${website}`, ...changes });

let running: RunningServer;
let passky: Passky;
let counter = 0;
const originalFetch = globalThis.fetch;

async function account(): Promise<{ username: string; session: PasskySession }> {
	counter += 1;
	const username = `indexuser${counter}`;
	await passky.register({ username, email: `${username}@example.com`, password: masterPassword, kdf: kdf() });
	return { username, session: await signIn(username) };
}

async function signIn(username: string, password = masterPassword): Promise<PasskySession> {
	const login = await passky.signIn(username, password);
	expect(login.secondFactor).toBeNull();
	return login.session!;
}

async function failure(work: Promise<unknown>, code: string): Promise<void> {
	try {
		await work;
	} catch (error) {
		expect(error).toBeInstanceOf(PasskyApiError);
		expect((error as PasskyApiError).code).toBe(code);
		return;
	}
	throw new Error(`Expected ${code}`);
}

type VaultResponse = { passwords: StoredEncryptedEntry[]; index?: { data: string; revision: number } | null };

/** Plays a dishonest server: every answer to GET /passwords goes through `change` first. */
function tamper(change: (body: VaultResponse) => VaultResponse): void {
	globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
		const response = await originalFetch(input, init);
		const url = new URL(typeof input === "string" || input instanceof URL ? input : input.url);
		if ((init?.method ?? "GET") !== "GET" || !url.pathname.endsWith("/api/v1/passwords") || !response.ok) return response;

		return Response.json(change((await response.json()) as VaultResponse), { status: response.status });
	}) as typeof fetch;
}

/** Records the raw answers to GET /passwords. */
function recordVault(): VaultResponse[] {
	const seen: VaultResponse[] = [];
	tamper((body) => {
		seen.push(structuredClone(body));
		return body;
	});
	return seen;
}

beforeAll(async () => {
	if (serverMissing) return;
	running = await startServer();
	passky = new Passky(running.url);
});

afterAll(async () => {
	if (serverMissing) return;
	await running?.stop();
});

afterEach(() => {
	globalThis.fetch = originalFetch;
});

describe("vault index format", () => {
	const key: VaultKey = { format: "xchacha20poly1305", key: crypto.getRandomValues(new Uint8Array(32)) };
	const row = (website: string, id = 1): StoredEncryptedEntry => ({
		id,
		website,
		username: "u",
		password: "p",
		message: "m",
		folder: "",
		favorite: "",
		otp: "",
		kind: "",
		data: "",
		createdAt: "2024-01-01T00:00:00.000Z",
		updatedAt: "2024-01-01T00:00:00.000Z",
		passwordChangedAt: "2024-01-01T00:00:00.000Z",
	});

	test("hashes every field and time but not the id", () => {
		const base = itemHash(row("a"));
		expect(itemHash(row("a", 99))).toBe(base);
		expect(itemHash(row("b"))).not.toBe(base);
		expect(itemHash({ ...row("a"), updatedAt: "2024-01-01T00:00:00.001Z" })).not.toBe(base);
		expect(itemHash({ ...row("a"), data: "x" })).not.toBe(base);
		expect(Buffer.from(base, "base64")).toHaveLength(16);
	});

	test("seals and opens an index bound to its account and revision", async () => {
		const items = new Set([itemHash(row("a")), itemHash(row("b"))]);
		const sealed = await sealIndex({ revision: 4, items }, "Alice", key);

		expect(await openIndex(sealed, 4, "alice", key)).toEqual({ revision: 4, items });
		await expect(openIndex(sealed, 3, "alice", key)).rejects.toThrow();
		await expect(openIndex(sealed, 4, "bob", key)).rejects.toThrow();
		await expect(openIndex(sealed, 4, "alice", { ...key, key: crypto.getRandomValues(new Uint8Array(32)) })).rejects.toThrow();
	});

	test("finds missing, changed and duplicated items", () => {
		const index = { revision: 1, items: new Set([itemHash(row("a")), itemHash(row("b"))]) };

		expect(compareVault(index, [row("a", 1), row("b", 2)])).toEqual({ missing: 0, unexpected: [] });
		expect(compareVault(index, [row("a", 1)])).toEqual({ missing: 1, unexpected: [] });
		expect(compareVault(index, [row("a", 1), row("c", 2)])).toEqual({ missing: 1, unexpected: [2] });
		expect(compareVault(index, [row("a", 1), row("a", 3), row("b", 2)])).toEqual({ missing: 0, unexpected: [3] });
	});
});

describe.skipIf(serverMissing)("vault index", () => {
	test("is created the first time a vault is opened and moves forward with every change", async () => {
		const { username, session } = await account();
		const opened = await session.passwords();
		expect(opened.integrity).toEqual({ revision: 1, older: false, missing: 0, unexpected: [], damaged: false });

		const first = await session.addPassword(entry("passky.org"));
		const second = await session.addPassword(entry("rabbit-company.com"));
		await session.updatePassword(first.id, { ...first, password: "Changed-1" });
		await session.movePasswords([first.id, second.id], "Work");
		await session.setFavorite(second.id, true);
		await session.importPasswords([entry("imported.example", { createdAt: "2019-01-01T00:00:00Z" } as Partial<Entry>)]);
		await session.deletePassword(second.id);
		expect(session.vaultRevision).toBe(8);

		const other = await signIn(username);
		const vault = await other.passwords({ knownRevision: session.vaultRevision });
		expect(vault.integrity).toEqual({ revision: 8, older: false, missing: 0, unexpected: [], damaged: false });
		expect(vault.entries.map((item) => item.website).sort()).toEqual(["imported.example", "passky.org"]);
	});

	test("notices an item the server leaves out", async () => {
		const { session } = await account();
		await session.addPassword(entry("passky.org"));
		const hidden = await session.addPassword(entry("hidden.example"));

		tamper((body) => ({ ...body, passwords: body.passwords.filter((row) => row.id !== hidden.id) }));
		const vault = await session.passwords();
		expect(vault.integrity.missing).toBe(1);
		expect(vaultIsIntact(vault.integrity)).toBe(false);
	});

	test("notices an item the server changed or brought back from before", async () => {
		const { session } = await account();
		const saved = await session.addPassword(entry("passky.org"));
		const seen = recordVault();
		await session.passwords();
		const before = seen[0]!.passwords[0]!;
		globalThis.fetch = originalFetch;

		await session.updatePassword(saved.id, { ...saved, password: "Rotated-Password-1" });

		tamper((body) => ({ ...body, passwords: body.passwords.map((row) => (row.id === saved.id ? before : row)) }));
		const vault = await session.passwords();
		expect(vault.integrity).toMatchObject({ missing: 1, unexpected: [saved.id] });
		expect(vault.entries[0]!.password).toBe(`Secret-passky.org`);
	});

	test("notices a vault rolled back to an older state", async () => {
		const { username, session } = await account();
		await session.addPassword(entry("passky.org"));
		const seen = recordVault();
		await session.passwords();
		const old = seen[0]!;
		globalThis.fetch = originalFetch;

		await session.addPassword(entry("newer.example"));
		const known = session.vaultRevision;

		const device = await signIn(username);
		tamper(() => old);
		const vault = await device.passwords({ knownRevision: known });
		expect(vault.integrity).toMatchObject({ older: true, revision: old.index!.revision, missing: 0 });
		expect(device.vaultRevision).toBe(known);
	});

	test("keeps the newest revision it saw in a saved session", async () => {
		const { session } = await account();
		await session.addPassword(entry("passky.org"));
		const seen = recordVault();
		await session.passwords();
		const old = seen[0]!;
		globalThis.fetch = originalFetch;
		await session.addPassword(entry("newer.example"));

		const restored = PasskySession.restore(session.snapshot());
		expect(restored.vaultRevision).toBe(session.vaultRevision);
		tamper(() => old);
		expect((await restored.passwords()).integrity.older).toBe(true);
		await failure(restored.addPassword(entry("another.example")), "VAULT_CHECK_FAILED");
	});

	test("notices a missing or damaged index on a device that saw one", async () => {
		const { username, session } = await account();
		await session.addPassword(entry("passky.org"));
		const known = session.vaultRevision;

		const device = await signIn(username);
		tamper((body) => ({ ...body, index: null }));
		expect((await device.passwords({ knownRevision: known })).integrity.damaged).toBe(true);

		tamper((body) => ({ ...body, index: { ...body.index!, data: body.index!.data.slice(0, -8) + "AAAAAAA=" } }));
		expect((await device.passwords({ knownRevision: known })).integrity.damaged).toBe(true);

		tamper((body) => ({ ...body, index: { ...body.index!, revision: body.index!.revision + 1 } }));
		expect((await device.passwords({ knownRevision: known })).integrity.damaged).toBe(true);
	});

	test("refuses changes until the person accepts the vault, then protects it again", async () => {
		const { session } = await account();
		await session.addPassword(entry("passky.org"));
		const hidden = await session.addPassword(entry("hidden.example"));

		tamper((body) => ({ ...body, passwords: body.passwords.filter((row) => row.id !== hidden.id) }));
		expect(vaultIsIntact((await session.passwords()).integrity)).toBe(false);
		await failure(session.addPassword(entry("another.example")), "VAULT_CHECK_FAILED");

		const accepted = await session.acceptVault();
		globalThis.fetch = originalFetch;
		expect(accepted).toBe(session.vaultRevision);

		const vault = await session.passwords({ knownRevision: accepted });
		expect(vault.integrity).toMatchObject({ missing: 0, older: false, damaged: false, unexpected: [hidden.id] });

		await session.deletePassword(hidden.id);
		expect(vaultIsIntact((await session.passwords()).integrity)).toBe(true);
		await session.addPassword(entry("another.example"));
	});

	test("lets two devices add items at the same time", async () => {
		const { username, session } = await account();
		const other = await signIn(username);
		await session.passwords();
		await other.passwords();

		await session.addPassword(entry("first.example"));
		await other.addPassword(entry("second.example"));
		await Promise.all([session.addPassword(entry("third.example")), other.addPassword(entry("fourth.example"))]);

		const vault = await session.passwords({ knownRevision: Math.max(session.vaultRevision, other.vaultRevision) });
		expect(vaultIsIntact(vault.integrity)).toBe(true);
		expect(vault.entries).toHaveLength(4);
	});

	test("refuses to overwrite an item another device changed meanwhile", async () => {
		const { username, session } = await account();
		const saved = await session.addPassword(entry("passky.org"));
		const other = await signIn(username);
		await other.passwords();

		await session.updatePassword(saved.id, { ...saved, password: "From-the-first-device" });
		await failure(other.updatePassword(saved.id, { ...saved, password: "From-the-second-device" }), "ITEM_CHANGED");

		const vault = await other.passwords();
		expect(vaultIsIntact(vault.integrity)).toBe(true);
		expect(vault.entries[0]!.password).toBe("From-the-first-device");
		await other.updatePassword(saved.id, { ...vault.entries[0]!, password: "From-the-second-device" });
	});

	test("keeps working when this device's clock is behind", async () => {
		const { session } = await account();
		const saved = await session.addPassword(entry("passky.org"));
		const realNow = Date.now;
		Date.now = () => realNow() - 3_600_000;
		try {
			await session.updatePassword(saved.id, { ...saved, password: "Changed-Password-1" });
			await session.movePasswords([saved.id], "Work");
		} finally {
			Date.now = realNow;
		}

		const vault = await session.passwords();
		expect(vaultIsIntact(vault.integrity)).toBe(true);
		expect(vault.entries[0]!.updatedAt! >= vault.entries[0]!.createdAt!).toBe(true);
	});

	test("is sealed again with the new key when the master password changes", async () => {
		const { username, session } = await account();
		await session.addPassword(entry("passky.org"));
		await session.addPassword(entry("rabbit-company.com"));
		const before = session.vaultRevision;

		await session.changeMasterPassword(masterPassword, "a-new-master-password");
		expect(session.vaultRevision).toBe(before + 1);

		const device = await signIn(username, "a-new-master-password");
		const vault = await device.passwords({ knownRevision: session.vaultRevision });
		expect(vault.integrity).toEqual({ revision: before + 1, older: false, missing: 0, unexpected: [], damaged: false });
	});

	test("refuses a master password change while the vault does not match its index", async () => {
		const { session } = await account();
		const hidden = await session.addPassword(entry("hidden.example"));
		tamper((body) => ({ ...body, passwords: body.passwords.filter((row) => row.id !== hidden.id) }));

		await failure(session.changeMasterPassword(masterPassword, "a-new-master-password"), "VAULT_CHECK_FAILED");
	});
});
