import { afterAll, beforeAll, describe, expect, test } from "bun:test";

import { ErrorCode } from "../src/errors.ts";
import { createKdf, deriveKeys } from "../src/kdf.ts";
import { PasskyServer } from "../src/passky-api.ts";
import { Passky, PasskyApiError, PasskySession, sessionRevoked, type SignIn } from "../src/passky.ts";
import { emptyEntry, type Entry } from "../src/vault.ts";
import { SoftwareAuthenticator } from "./support/authenticator.ts";
import { serverMissing, startServer, type RunningServer } from "./support/server.ts";
import { totp } from "./support/totp.ts";

const masterPassword = "4d7f2a9c1e8b";
const fastParameters = { memory: 19_456, iterations: 2, parallelism: 1 };
const fastKdf = () => createKdf(fastParameters);
const entry = (website: string, changes: Partial<Entry> = {}): Entry =>
	emptyEntry({ website, username: "rabbit", password: `Secret-${website}`, message: `Note for ${website}`, ...changes });

let running: RunningServer;
let passky: Passky;
let counter = 0;

function nextUsername(): string {
	counter += 1;
	return `clientuser${counter}`;
}

async function failure(work: Promise<unknown>, code: string): Promise<PasskyApiError> {
	try {
		await work;
	} catch (error) {
		expect(error).toBeInstanceOf(PasskyApiError);
		expect((error as PasskyApiError).code).toBe(code);
		return error as PasskyApiError;
	}

	throw new Error(`Expected ${code}`);
}

function opened(login: SignIn): PasskySession {
	expect(login.secondFactor).toBeNull();
	return login.session!;
}

async function account(kdf = fastKdf()): Promise<{ username: string; session: PasskySession }> {
	const username = nextUsername();
	await passky.register({ username, email: `${username}@example.com`, password: masterPassword, kdf });

	return { username, session: opened(await passky.signIn(username, masterPassword)) };
}

beforeAll(async () => {
	if (serverMissing) return;
	running = await startServer({ WEBAUTHN_RP_ID: "vault.passky.org", WEBAUTHN_ORIGINS: "https://vault.passky.org" });
	passky = new Passky(running.url);
});

afterAll(async () => {
	if (serverMissing) return;
	await running?.stop();
});

describe.skipIf(serverMissing)("server", () => {
	test("reports its details and features", async () => {
		const info = await passky.info();

		expect(info.version).toMatch(/^\d+\.\d+\.\d+$/);
		expect(info.accounts.max).toBe(1000);
		expect(info.features).toEqual({ securityKeys: true, usernameReminder: false });
	});

	test("refuses addresses that are not web servers", () => {
		for (const address of ["ftp://passky.org", "not a url", "https://user:pass@passky.org", "https://passky.org/?x=1"]) {
			expect(() => new Passky(address)).toThrow(PasskyApiError);
		}
	});

	test("keeps a path prefix of the server address", () => {
		expect(new Passky("https://example.com/passky/").base.href).toBe("https://example.com/passky/api/v1/");
		expect(new Passky("https://example.com").base.href).toBe("https://example.com/api/v1/");
	});

	test("reports unreachable servers", async () => {
		await failure(new Passky("http://127.0.0.1:9").info(), "SERVER_UNREACHABLE");
	});

	test("reports when email is turned off", async () => {
		await failure(passky.usernameReminder("someone@example.com"), "MAIL_DISABLED");
	});
});

describe.skipIf(serverMissing)("accounts and sessions", () => {
	test("registers and signs in", async () => {
		const kdf = fastKdf();
		const { username, session } = await account(kdf);

		expect(await passky.kdf(username.toUpperCase())).toBe(kdf);
		expect(session.username).toBe(username);
		expect(session.kdf).toBe(kdf);
		expect(session.account).toMatchObject({
			username,
			email: `${username}@example.com`,
			passwords: { count: 0 },
			secondFactor: { totp: false, securityKeys: 0 },
		});
	});

	test("checks input before sending it", async () => {
		expect((await failure(passky.register({ username: "bad", email: "x@example.com", password: masterPassword }), "VALIDATION_FAILED")).details).toEqual({
			field: "username",
		});
		expect((await failure(passky.register({ username: "gooduser", email: "nope", password: masterPassword }), "VALIDATION_FAILED")).details).toEqual({
			field: "email",
		});
		expect((await failure(passky.register({ username: "gooduser", email: "x@example.com", password: "short" }), "VALIDATION_FAILED")).details).toEqual({
			field: "password",
		});
		expect((await failure(passky.signIn("bad", masterPassword), "VALIDATION_FAILED")).details).toEqual({ field: "username" });
	});

	test("answers the same for wrong passwords and unknown users", async () => {
		const { username } = await account();

		const wrong = await failure(passky.signIn(username, "the wrong master password"), "INVALID_CREDENTIALS");
		const unknown = await failure(passky.signIn("nobodyatall", masterPassword), "INVALID_CREDENTIALS");
		expect(unknown.message).toBe(wrong.message);
		expect(wrong.status).toBe(401);
	});

	test("refuses weaker key derivation than the device remembers", async () => {
		const { username } = await account();
		const stronger = createKdf({ memory: 65_536, iterations: 3, parallelism: 4 });

		await failure(passky.signIn(username, masterPassword, { knownKdf: stronger }), "KDF_DOWNGRADE");
		expect(opened(await passky.signIn(username, masterPassword, { knownKdf: await passky.kdf(username) })).username).toBe(username);
	});

	test("rejects duplicate usernames", async () => {
		const { username } = await account();
		await failure(passky.register({ username, email: "x@example.com", password: masterPassword, kdf: fastKdf() }), "USERNAME_TAKEN");
	});

	test("signs out one session or every session", async () => {
		const { username, session } = await account();
		const other = opened(await passky.signIn(username, masterPassword));
		const third = opened(await passky.signIn(username, masterPassword));

		await session.signOut();
		await failure(session.passwords(), "UNAUTHORIZED");
		expect((await other.passwords()).entries).toEqual([]);

		await other.signOutEverywhere();
		await failure(other.refresh(), "UNAUTHORIZED");
		expect(sessionRevoked(await failure(third.refresh(), "UNAUTHORIZED"))).toBe(true);
	});

	test("sends nothing once signed out", async () => {
		const { session } = await account();
		await session.signOut();

		const original = globalThis.fetch;
		let requests = 0;
		globalThis.fetch = ((...args: Parameters<typeof fetch>) => (requests++, original(...args))) as typeof fetch;
		try {
			await failure(session.passwords(), "UNAUTHORIZED");
			await failure(session.addPassword(entry("passky.org")), "UNAUTHORIZED");
		} finally {
			globalThis.fetch = original;
		}

		expect(requests).toBe(0);
	});

	test("deletes the account after confirming the master password", async () => {
		const { username, session } = await account();

		expect((await failure(session.deleteAccount("not the master password"), "INVALID_PASSWORD")).status).toBe(403);
		await session.deleteAccount(masterPassword);

		await failure(passky.signIn(username, masterPassword), "INVALID_CREDENTIALS");
	});
});

describe.skipIf(serverMissing)("locking and renewing", () => {
	test("forgets the keys until the master password is entered again", async () => {
		const { session } = await account();
		await session.addPassword(entry("passky.org"));

		session.lock();
		expect(session.locked).toBe(true);
		await failure(session.passwords(), "LOCKED");
		await failure(session.addPassword(entry("rabbit-company.com")), "LOCKED");

		expect(await session.unlock("not the master password")).toBe(false);
		expect(session.locked).toBe(true);
		expect(await session.unlock(masterPassword)).toBe(true);
		expect((await session.passwords()).entries.map((stored) => stored.website)).toEqual(["passky.org"]);
	});

	test("checks the master password without contacting the server", async () => {
		const { session } = await account();
		const original = globalThis.fetch;
		let requests = 0;
		globalThis.fetch = ((...args: Parameters<typeof fetch>) => (
			String(args[0] instanceof Request ? args[0].url : args[0]).startsWith(running.url) && requests++,
			original(...args)
		)) as typeof fetch;

		try {
			expect(await session.verifyMasterPassword("not the master password")).toBe(false);
			expect(await session.verifyMasterPassword(masterPassword)).toBe(true);
		} finally {
			globalThis.fetch = original;
		}
		expect(requests).toBe(0);
	});

	test("signs out while locked", async () => {
		const { username, session } = await account();
		const other = opened(await passky.signIn(username, masterPassword));
		session.lock();

		await session.signOut();
		expect((await other.passwords()).entries).toEqual([]);
	});

	test("renews an ended session without asking when there is no second factor", async () => {
		const { session } = await account();
		await PasskySession.restore(JSON.parse(JSON.stringify(session.snapshot()))).signOut();

		expect((await session.passwords()).entries).toEqual([]);
	});

	test("does not renew a session revoked from another device", async () => {
		const { username, session } = await account();
		await opened(await passky.signIn(username, masterPassword)).signOutEverywhere();

		const error = await failure(session.passwords(), "UNAUTHORIZED");
		expect(sessionRevoked(error)).toBe(true);
		expect(sessionRevoked(new PasskyApiError("UNAUTHORIZED", "Sign in to continue.", 401))).toBe(false);
	});

	test("needs a second factor to renew when the account has one", async () => {
		const { session } = await account();
		const setup = await session.startTotp();
		await session.confirmTotp(await totp(setup.secret));

		await PasskySession.restore(JSON.parse(JSON.stringify(session.snapshot()))).signOut();

		await failure(session.passwords(), "UNAUTHORIZED");
		const challenge = await session.renew();
		expect(challenge!.methods).toEqual(["totp", "backup-code"]);

		const renewed = await challenge!.submit({ otp: await totp(setup.secret, Date.now() + 30_000) });
		expect(renewed).toBe(session);
		expect((await session.passwords()).entries).toEqual([]);
	});

	test("returns the encrypted rows and reads backups", async () => {
		const { session } = await account();
		await session.importPasswords([entry("one.example", { folder: "Work" }), entry("two.example")]);

		const vault = await session.passwords();
		expect(vault.encrypted.map((row) => row.id)).toEqual(vault.entries.map((stored) => stored.id));
		expect(vault.encrypted.some((row) => row.website.includes("one.example"))).toBe(false);

		expect(await session.decrypt(vault.encrypted)).toEqual({ entries: vault.entries, damaged: [] });

		const tampered = await session.decrypt([{ ...vault.encrypted[0]!, password: vault.encrypted[0]!.website }]);
		expect(tampered).toEqual({ entries: [], damaged: [vault.encrypted[0]!.id] });
	});
});

describe.skipIf(serverMissing)("device-bound sessions", () => {
	const withoutProof = (session: PasskySession, path: string) =>
		fetch(new URL(path, session.snapshot().base), { headers: { Authorization: `Bearer ${session.snapshot().token}` } });

	test("make the token useless without the key on this device", async () => {
		const { session } = await account();
		expect(session.deviceBound).toBe(true);

		const response = await withoutProof(session, "account");
		expect(response.status).toBe(401);
		expect(((await response.json()) as { error: { details: { reason: string } } }).error.details.reason).toBe("PROOF_REQUIRED");
		expect((await session.refresh()).username).toBe(session.username);
	});

	test("keep signing after a JSON round trip of the snapshot", async () => {
		const { session } = await account();
		const snapshot = JSON.parse(JSON.stringify(session.snapshot()));
		expect(snapshot.device.macKey).toMatch(/^[A-Za-z0-9_-]{86}$/);

		const restored = PasskySession.restore(snapshot);
		expect(restored.deviceBound).toBe(true);
		expect((await restored.passwords()).entries).toEqual([]);
		expect(() => PasskySession.restore({ ...snapshot, device: { macKey: "short" } })).toThrow(PasskyApiError);
	});

	test("correct a wrong clock with the server time", async () => {
		const { session } = await account();
		(session as unknown as { device: { clockOffset: number } }).device.clockOffset = -60 * 60_000;

		expect((await session.refresh()).username).toBe(session.username);
		expect((await session.authorizedFetch("GET", "sessions")).status).toBe(200);
	});

	test("stay on the sign in IP unless the sign in asked to follow the device", async () => {
		const { session } = await account();
		expect(session.ipBound).toBe(true);
		expect(session.snapshot().ipBound).toBeUndefined();
	});

	test("keep a session that follows the device through snapshots and renewals until it is bound again", async () => {
		const { username } = await account();
		const session = opened(await passky.signIn(username, masterPassword, { ipBound: false }));
		expect(session.ipBound).toBe(false);
		expect((await session.authorizedFetch("PATCH", "sessions/current", { client: "linux", version: "10.7.0" })).status).toBe(204);

		const restored = PasskySession.restore(JSON.parse(JSON.stringify(session.snapshot())));
		expect(restored.snapshot().ipBound).toBe(false);
		expect(restored.ipBound).toBe(false);
		expect(await restored.renew()).toBeNull();
		expect(restored.ipBound).toBe(false);
		expect(PasskySession.restore({ ...restored.snapshot(), device: undefined }).ipBound).toBe(true);

		expect((await restored.authorizedFetch("PATCH", "sessions/current", { client: "linux", version: "10.7.0" })).status).toBe(204);
		const listed = async () =>
			((await (await restored.authorizedFetch("GET", "sessions")).json()) as { sessions: { current: boolean; ipBound: boolean }[] }).sessions.find(
				(item) => item.current,
			)?.ipBound;
		expect(await listed()).toBe(false);
		await restored.bindToIp();
		expect(restored.ipBound).toBe(true);
		expect(restored.snapshot().ipBound).toBeUndefined();
		expect(await listed()).toBe(true);
	});

	test("sign requests the library does not wrap", async () => {
		const { session } = await account();
		const response = await session.authorizedFetch("PATCH", "sessions/current", { client: "linux", version: "10.4.0" });
		expect(response.status).toBe(204);

		const listed = (await (await session.authorizedFetch("GET", "sessions")).json()) as { sessions: { client: string; deviceBound: boolean }[] };
		expect(listed.sessions).toEqual([expect.objectContaining({ client: "linux", deviceBound: true })]);
		for (const path of ["https://evil.example/sessions", "//evil.example/sessions", "../../../other", "/sessions"])
			await expect(session.authorizedFetch("GET", path)).rejects.toMatchObject({ code: "VALIDATION_FAILED", details: { field: "path" } });
	});
});

describe.skipIf(serverMissing)("snapshots", () => {
	test("restore an unlocked session after a JSON round trip", async () => {
		const { session } = await account();
		await session.addPassword(entry("passky.org"));

		const restored = PasskySession.restore(JSON.parse(JSON.stringify(session.snapshot())));
		expect(restored.locked).toBe(false);
		expect(restored.username).toBe(session.username);
		expect((await restored.passwords()).entries.map((stored) => stored.website)).toEqual(["passky.org"]);
		await restored.addPassword(entry("rabbit-company.com"));
		expect((await session.passwords()).entries).toHaveLength(2);
	});

	test("restore a locked session that needs the master password", async () => {
		const { session } = await account();
		await session.addPassword(entry("passky.org"));
		session.lock();

		const snapshot = session.snapshot();
		expect(snapshot.keys).toBeNull();

		const restored = PasskySession.restore(snapshot);
		expect(restored.locked).toBe(true);
		await failure(restored.passwords(), "LOCKED");
		expect(await restored.unlock("not the master password")).toBe(false);
		expect(await restored.unlock(masterPassword)).toBe(true);
		expect((await restored.passwords()).entries.map((stored) => stored.website)).toEqual(["passky.org"]);
	});

	test("keep accounts created by older clients restorable", async () => {
		const legacy = new PasskyServer(running.url);
		const username = nextUsername();
		const keys = await deriveKeys(username, masterPassword, null);
		await legacy.createAccount(username, keys.authenticationHash, `${username}@example.com`, null);
		const session = opened(await passky.signIn(username, masterPassword));
		await session.addPassword(entry("legacy.example"));

		const restored = PasskySession.restore(JSON.parse(JSON.stringify(session.snapshot())));
		expect((await restored.passwords()).entries.map((stored) => stored.website)).toEqual(["legacy.example"]);
	});

	test("refuse damaged or tampered snapshots", async () => {
		const { session } = await account();
		const other = await account();
		const snapshot = session.snapshot();
		const otherSnapshot = other.session.snapshot();

		for (const damaged of [
			{ ...snapshot, token: "short" },
			{ ...snapshot, check: "0".repeat(128) },
			{ ...snapshot, keys: otherSnapshot.keys },
			{ ...snapshot, keys: { ...snapshot.keys!, vaultKey: { format: "xchacha20poly1305" as const, key: btoa("too short") } } },
			{ ...snapshot, keys: { ...snapshot.keys!, vaultKey: { format: "other", key: "x" } } },
			{ ...snapshot, base: "not a url" },
			{ ...snapshot, base: "ftp://passky.example/api/v1/" },
			{ ...snapshot, base: "https://passky.example/" },
			{ ...snapshot, account: { ...snapshot.account, kdf: "$argon2id$v=19$m=8,t=1,p=1$c29tZXNhbHRzb21lc2FsdA" } },
		]) {
			expect(() => PasskySession.restore(damaged as never)).toThrow(PasskyApiError);
		}
	});
});

describe.skipIf(serverMissing)("passwords", () => {
	test("are encrypted, stored, changed and deleted", async () => {
		const { session } = await account();

		const first = await session.addPassword(entry("passky.org", { folder: "Work", otp: "otpauth://totp/Passky?secret=JBSWY3DPEHPK3PXP" }));
		const second = await session.addPassword(entry("rabbit-company.com"));
		expect(first.id).toBeGreaterThan(0);

		expect(await session.password(first.id)).toMatchObject(first);

		const updated = await session.updatePassword(second.id, { ...second, password: "Changed-Password-1" });
		expect((await session.password(second.id)).password).toBe("Changed-Password-1");
		expect(updated.id).toBe(second.id);

		await session.movePasswords([first.id, second.id], "Personal");
		await session.setFavorite(second.id, true);

		const vault = await session.passwords();
		expect(vault.damaged).toEqual([]);
		const { createdAt: _a, updatedAt: _b, passwordChangedAt: _c, ...firstFields } = first;
		const { createdAt: _d, updatedAt: _e, passwordChangedAt: _f, ...secondFields } = second;
		expect(vault.entries).toMatchObject([
			{ ...firstFields, folder: "Personal", createdAt: first.createdAt, passwordChangedAt: first.passwordChangedAt },
			{ ...secondFields, password: "Changed-Password-1", folder: "Personal", favorite: true, createdAt: second.createdAt },
		]);
		expect(Date.parse(vault.entries[0]!.updatedAt!)).toBeGreaterThanOrEqual(Date.parse(first.updatedAt!));

		await session.deletePassword(first.id);
		await failure(session.password(first.id), "NOT_FOUND");
	});

	test("are checked before they are encrypted", async () => {
		const { session } = await account();

		expect((await failure(session.addPassword(entry("x")), "VALIDATION_FAILED")).details).toEqual({ field: "website" });
		expect((await failure(session.addPassword(entry("passky.org", { folder: "Line\nbreak" })), "VALIDATION_FAILED")).details).toEqual({ field: "folder" });
		expect((await failure(session.movePasswords([1], "x".repeat(65)), "VALIDATION_FAILED")).details).toEqual({ field: "folder" });
		expect((await failure(session.deletePassword(0), "VALIDATION_FAILED")).details).toEqual({ field: "id" });
	});

	test("are never sent as plain text", async () => {
		const { session } = await account();
		const sent: string[] = [];
		const original = globalThis.fetch;
		globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
			if (typeof init?.body === "string") sent.push(init.body);
			return original(input, init);
		}) as typeof fetch;

		try {
			const saved = await session.addPassword(entry("secret-site.example", { folder: "Hidden folder" }));
			await session.movePasswords([saved.id], "Another hidden folder");
			await session.importPasswords([entry("imported-site.example")]);
		} finally {
			globalThis.fetch = original;
		}

		const traffic = sent.join("\n");
		for (const plain of ["secret-site", "Hidden folder", "Another hidden folder", "imported-site", "Secret-", "Note for"]) expect(traffic).not.toContain(plain);
	});

	test("carry when they were created, updated and last changed", async () => {
		const { session } = await account();
		await session.importPasswords([
			{ ...entry("old.example"), createdAt: "2019-03-01T10:00:00.000Z", passwordChangedAt: "2020-01-01T10:00:00.000Z" },
			entry("new.example"),
		]);

		const { entries } = await session.passwords();
		const old = entries.find((item) => item.website === "old.example")!;
		expect(old).toMatchObject({ createdAt: "2019-03-01T10:00:00.000Z", updatedAt: "2019-03-01T10:00:00.000Z", passwordChangedAt: "2020-01-01T10:00:00.000Z" });
		expect(Date.parse(entries.find((item) => item.website === "new.example")!.createdAt!)).toBeGreaterThan(Date.now() - 60_000);

		await session.changePasswords([{ id: old.id, folder: "Archive" }]);
		const moved = (await session.password(old.id))!;
		expect(moved.passwordChangedAt).toBe("2020-01-01T10:00:00.000Z");
		expect(Date.parse(moved.updatedAt!)).toBeGreaterThan(Date.parse("2020-01-01T10:00:00.000Z"));
	});

	test("count as changed only when the secret changed", async () => {
		const { session } = await account();
		const changedAt = "2020-01-01T10:00:00.000Z";
		const dates = { createdAt: "2019-03-01T10:00:00.000Z", passwordChangedAt: changedAt };
		await session.importPasswords([
			{ ...entry("login.example"), ...dates },
			{ ...entry("card.example", { kind: "card", username: "", password: "", data: "{}" }), ...dates },
		]);
		const { entries } = await session.passwords();
		const id = (website: string) => entries.find((item) => item.website === website)!.id;
		// Read the way another device does, which also checks the dates against the vault index.
		const read = async (website: string) => {
			const vault = await session.passwords();
			expect(vault.integrity).toMatchObject({ missing: 0, unexpected: [], damaged: false });
			return vault.entries.find((item) => item.website === website)!;
		};

		await session.changePasswords([{ id: id("login.example"), data: JSON.stringify({ email: "ana@example.com" }) }]);
		const named = await read("login.example");
		expect(named).toMatchObject({ data: JSON.stringify({ email: "ana@example.com" }), passwordChangedAt: changedAt });
		expect(Date.parse(named.updatedAt!)).toBeGreaterThan(Date.now() - 60_000);

		expect((await session.updatePassword(named.id, { ...named, data: "", message: "Replaced" })).passwordChangedAt).toBe(changedAt);
		expect(await read("login.example")).toMatchObject({ message: "Replaced", passwordChangedAt: changedAt });

		await session.changePasswords([
			{ id: id("login.example"), password: "Changed-Password-1" },
			{ id: id("card.example"), data: JSON.stringify({ number: "4111111111111111" }) },
		]);
		for (const website of ["login.example", "card.example"]) expect(Date.parse((await read(website)).passwordChangedAt!)).toBeGreaterThan(Date.now() - 60_000);
	});

	test("keep the date of a login in a vault without an index", async () => {
		const legacy = new PasskyServer(running.url);
		const username = `dates${Date.now().toString(36)}`;
		const keys = await deriveKeys(username, masterPassword, null);
		await legacy.createAccount(username, keys.authenticationHash, `${username}@example.com`, null);
		const session = (await passky.signIn(username, masterPassword)).session!;
		const changedAt = "2020-01-01T10:00:00.000Z";
		await session.importPasswords([{ ...entry("login.example"), createdAt: changedAt, passwordChangedAt: changedAt }]);
		const read = async () => (await session.passwords()).entries[0]!;
		const { id } = await read();

		await session.changePasswords([{ id, data: JSON.stringify({ name: "Login" }) }]);
		expect((await read()).passwordChangedAt).toBe(changedAt);
		await session.updatePassword(id, { ...(await read()), message: "Replaced" });
		expect(await read()).toMatchObject({ message: "Replaced", passwordChangedAt: changedAt });
		await session.changePasswords([{ id, password: "Changed-Password-1" }]);
		expect(Date.parse((await read()).passwordChangedAt!)).toBeGreaterThan(Date.now() - 60_000);
	});

	test("are imported together and deleted together", async () => {
		const { session } = await account();

		expect(await session.importPasswords([entry("one.example"), entry("two.example"), entry("three.example")])).toBe(3);
		expect((await session.passwords()).entries).toHaveLength(3);

		await failure(session.deleteAllPasswords("not the master password"), "INVALID_PASSWORD");
		await session.deleteAllPasswords(masterPassword);
		expect((await session.passwords()).entries).toEqual([]);
	});
});

describe.skipIf(serverMissing)("SSH and PGP keys", () => {
	const sshKey = emptyEntry({
		website: "Deploy key",
		kind: "ssh-key",
		data: JSON.stringify({
			publicKey: "ssh-ed25519 AAAAC3Nza test",
			privateKey: "-----BEGIN OPENSSH PRIVATE KEY-----\nsecret\n-----END OPENSSH PRIVATE KEY-----",
		}),
	});

	test("are stored as items and stay readable after a master password change", async () => {
		const { username, session } = await account();
		const stored = await session.addPassword(sshKey);
		await session.addPassword(emptyEntry({ website: "PGP", kind: "pgp-key", data: "-----BEGIN PGP PRIVATE KEY BLOCK-----" }));
		await session.addPassword(entry("passky.org"));

		expect(await session.password(stored.id)).toMatchObject(stored);
		await session.changeMasterPassword(masterPassword, "a brand new master password", fastParameters);

		const fresh = opened(await passky.signIn(username, "a brand new master password"));
		const kinds = (await fresh.passwords()).entries.map((item) => item.kind).sort();
		expect(kinds).toEqual(["login", "pgp-key", "ssh-key"]);
		expect((await fresh.passwords()).entries.find((item) => item.kind === "ssh-key")).toMatchObject({ ...sshKey, id: stored.id });
	});

	test("never send the private key to the server in plain text", async () => {
		const { session } = await account();
		const sent: string[] = [];
		const original = globalThis.fetch;
		globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
			if (typeof init?.body === "string") sent.push(init.body);
			return original(input, init);
		}) as typeof fetch;

		try {
			await session.addPassword(sshKey);
		} finally {
			globalThis.fetch = original;
		}

		expect(sent.join("")).not.toContain("OPENSSH");
		expect(sent.join("")).not.toContain("ssh-key");
	});
});

describe.skipIf(serverMissing)("master password", () => {
	test("changes and keeps every password readable", async () => {
		const { username, session } = await account();
		await session.importPasswords([entry("one.example", { folder: "Work", favorite: true }), entry("two.example")]);
		const before = (await session.passwords()).entries;
		const other = opened(await passky.signIn(username, masterPassword));

		await failure(session.changeMasterPassword("wrong master password", "a brand new master password", fastParameters), "INVALID_PASSWORD");
		await session.changeMasterPassword(masterPassword, "a brand new master password", { memory: 32_768, iterations: 2, parallelism: 1 });
		expect(session.deviceBound).toBe(true);

		expect((await session.passwords()).entries).toEqual(before);
		expect(session.kdf).toMatch(/m=32768,t=2,p=1/);
		await failure(other.passwords(), "UNAUTHORIZED");

		await failure(passky.signIn(username, masterPassword), "INVALID_CREDENTIALS");
		const fresh = opened(await passky.signIn(username, "a brand new master password", { knownKdf: session.kdf }));
		expect((await fresh.passwords()).entries).toEqual(before);
	});

	test("refuses weaker settings than the account uses", async () => {
		const { session } = await account(createKdf({ memory: 32_768, iterations: 2, parallelism: 1 }));

		await failure(session.changeMasterPassword(masterPassword, "a brand new master password", fastParameters), "KDF_DOWNGRADE");
		expect((await session.passwords()).entries).toEqual([]);
	});

	test("upgrades accounts created by older clients", async () => {
		const legacy = new PasskyServer(running.url);
		const username = nextUsername();
		const keys = await deriveKeys(username, masterPassword, null);
		await legacy.createAccount(username, keys.authenticationHash, `${username}@example.com`, null);

		const session = opened(await passky.signIn(username, masterPassword));
		expect(session.kdf).toBeNull();
		await session.addPassword(entry("legacy.example"));

		await session.upgradeSecurity(masterPassword, fastParameters);

		expect(await passky.kdf(username)).toBe(session.kdf);
		const fresh = opened(await passky.signIn(username, masterPassword, { knownKdf: session.kdf }));
		expect((await fresh.passwords()).entries.map((stored) => stored.website)).toEqual(["legacy.example"]);
	});
});

describe.skipIf(serverMissing)("two factor authentication", () => {
	test("works with an authenticator app and backup codes", async () => {
		const { username, session } = await account();
		const setup = await session.startTotp();
		expect(setup.uri).toContain(setup.secret);

		await failure(session.confirmTotp("12"), "VALIDATION_FAILED");
		const backupCodes = await session.confirmTotp(await totp(setup.secret));
		expect(backupCodes).toHaveLength(10);
		expect(session.account.secondFactor).toMatchObject({ totp: true, backupCodes: 10 });

		const login = await passky.signIn(username, masterPassword);
		expect(login.session).toBeNull();
		expect(login.secondFactor!.methods).toEqual(["totp", "backup-code"]);

		await failure(login.secondFactor!.submit({ backupCode: "000000" }), "INVALID_SECOND_FACTOR");
		const second = await login.secondFactor!.submit({ backupCode: backupCodes![0]! });
		expect(second.account.secondFactor.backupCodes).toBe(9);

		await failure(session.removeTotp("wrong master password"), "INVALID_PASSWORD");
		await session.removeTotp(masterPassword);
		expect(session.account.secondFactor).toMatchObject({ totp: false, backupCodes: 0 });
		opened(await passky.signIn(username, masterPassword));
	});

	test("replaces backup codes", async () => {
		const { username, session } = await account();
		const setup = await session.startTotp();
		const first = await session.confirmTotp(await totp(setup.secret));
		const replaced = await session.replaceBackupCodes(masterPassword);

		expect(replaced).toHaveLength(10);
		const login = await passky.signIn(username, masterPassword);
		await failure(login.secondFactor!.submit({ backupCode: first![0]! }), "INVALID_SECOND_FACTOR");
		await login.secondFactor!.submit({ backupCode: replaced[0]! });
	});

	test("checks YubiKey codes before sending them", async () => {
		const { session } = await account();
		expect((await failure(session.addYubiKey("not a yubikey"), "VALIDATION_FAILED")).details).toEqual({ field: "otp" });
	});

	test("works with security keys", async () => {
		const { username, session } = await account();
		const authenticator = await SoftwareAuthenticator.create();

		const added = await session.addSecurityKey("  Blue key ", (options) => authenticator.register(options));
		expect(added.securityKey).toMatchObject({ name: "Blue key", transports: ["usb", "nfc"], lastUsed: null });
		expect(added.backupCodes).toHaveLength(10);
		expect(session.account.secondFactor.securityKeys).toBe(1);

		const login = await passky.signIn(username, masterPassword);
		expect(login.secondFactor!.methods).toEqual(["security-key", "backup-code"]);

		await failure(
			login.secondFactor!.useSecurityKey((options) => authenticator.authenticate(options, { origin: "https://evil.example" })),
			"INVALID_SECOND_FACTOR",
		);
		const signedIn = await login.secondFactor!.useSecurityKey((options) => authenticator.authenticate(options));
		expect(signedIn.username).toBe(username);

		const [key] = await signedIn.securityKeys();
		expect(key!.lastUsed).not.toBeNull();
		expect((await signedIn.renameSecurityKey(key!.id, "Office key")).name).toBe("Office key");
		await failure(signedIn.renameSecurityKey(key!.id, " "), "VALIDATION_FAILED");

		await signedIn.removeSecurityKey(key!.id, masterPassword);
		expect(await signedIn.securityKeys()).toEqual([]);
		opened(await passky.signIn(username, masterPassword));
	});

	test("explains when an account has no security key", async () => {
		const { username, session } = await account();
		const setup = await session.startTotp();
		await session.confirmTotp(await totp(setup.secret));

		const login = await passky.signIn(username, masterPassword);
		await failure(
			login.secondFactor!.useSecurityKey(async () => ({}) as never),
			"SECURITY_KEY_UNAVAILABLE",
		);
	});
});

describe.skipIf(serverMissing)("untrusted servers", () => {
	async function fake(routes: Record<string, unknown>, status = 200) {
		const server = Bun.serve({
			port: 0,
			hostname: "127.0.0.1",
			fetch: (request) => {
				const path = new URL(request.url).pathname.replace("/api/v1/", "");
				const body = routes[path];
				if (body === undefined) return new Response("<html>Not found</html>", { status: 404 });
				return new Response(typeof body === "string" ? body : JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
			},
		});

		return { client: new Passky(`http://127.0.0.1:${server.port}`), stop: () => server.stop(true) };
	}

	test("are told apart from Passky 10 servers", async () => {
		const server = await fake({});
		try {
			await failure(server.client.info(), "UNSUPPORTED_SERVER");
		} finally {
			server.stop();
		}
	});

	test("can not push unsafe key derivation parameters", async () => {
		const server = await fake({ "accounts/someuser/kdf": { kdf: "$argon2id$v=19$m=8,t=1,p=1$c29tZXNhbHRzb21lc2FsdA" } });
		try {
			await failure(server.client.kdf("someuser"), "INVALID_RESPONSE");
		} finally {
			server.stop();
		}
	});

	test("can not hand out a session for another account", async () => {
		const kdf = fastKdf();
		const server = await fake({
			"accounts/someuser/kdf": { kdf },
			sessions: {
				token: "a".repeat(43),
				expiresAt: new Date().toISOString(),
				account: {
					username: "otheruser",
					email: "x@example.com",
					kdf,
					created: "2026-01-01",
					passwords: { count: 0, max: null },
					premiumExpires: null,
					secondFactor: { totp: false, yubikeys: [], securityKeys: 0, backupCodes: 0 },
				},
			},
		});
		try {
			await failure(server.client.signIn("someuser", masterPassword), "INVALID_RESPONSE");
		} finally {
			server.stop();
		}
	});

	test("can not ask for more memory than a phone can spare", async () => {
		const server = await fake({ "accounts/someuser/kdf": { kdf: "$argon2id$v=19$m=524288,t=3,p=4$c29tZXNhbHRzb21lc2FsdA" } });
		try {
			await failure(server.client.kdf("someuser"), "INVALID_RESPONSE");
		} finally {
			server.stop();
		}
	});

	test("can not move fields between entries", async () => {
		const { session } = await account();
		await session.addPassword(entry("bank.example"));
		await session.addPassword(entry("shop.example"));

		const { encrypted } = await session.passwords();
		const [bank, shop] = encrypted;
		const swapped = await session.decrypt([
			{ ...shop!, password: bank!.password },
			{ ...bank!, website: shop!.website },
		]);

		expect(swapped.entries).toEqual([]);
		expect(swapped.damaged.sort()).toEqual([bank!.id, shop!.id].sort());
	});

	test("can not turn a key id into another request path", async () => {
		const { session } = await account();
		const parent = [".", "."].join("");
		const ids = [parent, `${parent}/${parent}`, "a/b", "%2e%2e", ""];

		for (const id of ids) {
			await failure(session.removeYubiKey(id, masterPassword), "VALIDATION_FAILED");
			await failure(session.removeSecurityKey(id, masterPassword), "VALIDATION_FAILED");
			await failure(session.renameSecurityKey(id, "Blue key"), "VALIDATION_FAILED");
		}
		expect((await session.refresh()).username).toBe(session.username);
	});

	test("can not send more than 128 MiB", async () => {
		const server = Bun.serve({
			port: 0,
			hostname: "127.0.0.1",
			fetch: () => new Response("{}", { headers: { "Content-Type": "application/json", "Content-Length": String(256 * 1024 * 1024) } }),
		});
		try {
			await failure(new Passky(`http://127.0.0.1:${server.port}`).info(), "INVALID_RESPONSE");
			expect((await new PasskyServer(`http://127.0.0.1:${server.port}`).getInfo()).error).toBe(ErrorCode.INVALID_RESPONSE);
		} finally {
			server.stop(true);
		}
	});

	test("send malformed data that is refused", async () => {
		const server = await fake({ server: { version: 10 }, "accounts/someuser/kdf": "not json" });
		try {
			await failure(server.client.info(), "INVALID_RESPONSE");
			await failure(server.client.kdf("someuser"), "INVALID_RESPONSE");
		} finally {
			server.stop();
		}
	});
});
