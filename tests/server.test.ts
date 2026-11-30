import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import type { Subprocess } from "bun";
import { join } from "node:path";

import { ErrorCode } from "../src/errors.ts";
import { createKdf, deriveKeys, isKdfDowngrade } from "../src/kdf.ts";
import { PasskyServer } from "../src/passky-api.ts";
import type { Session } from "../src/types.ts";
import { decryptEntries, emptyEntry, encryptEntry, reencryptEntries, type Entry } from "../src/vault.ts";
import { serverDirectory, serverMissing } from "./support/server.ts";

const fastKdf = () => createKdf({ memory: 19_456, iterations: 2, parallelism: 1 });
const entry = (website: string, changes: Partial<Entry> = {}): Entry =>
	emptyEntry({ website, username: "testuser", password: `Secret-${website}`, message: `Note for ${website}`, ...changes });

let serverProcess: Subprocess<"ignore", "ignore", "pipe">;
let server: PasskyServer;
let counter = 0;

function freePort(): number {
	const probe = Bun.serve({ port: 0, hostname: "127.0.0.1", fetch: () => new Response() });
	const port = probe.port ?? 0;
	probe.stop(true);

	return port;
}

function nextUsername(): string {
	counter += 1;
	return `apiuser${counter}`;
}

async function expectSuccess<T extends { error: ErrorCode; info: string }>(promise: Promise<T>): Promise<Extract<T, { error: ErrorCode.SUCCESS }>> {
	const result = await promise;
	expect({ error: result.error, info: result.info }).toEqual({ error: ErrorCode.SUCCESS, info: expect.any(String) });

	return result as Extract<T, { error: ErrorCode.SUCCESS }>;
}

async function register(kdf: string | null, password = "4d7f2a9c1e8b") {
	const username = nextUsername();
	const keys = await deriveKeys(username, password, kdf);
	await expectSuccess(server.createAccount(username, keys.authenticationHash, `${username}@example.com`, kdf));
	const login = await expectSuccess(server.getToken(username, keys.authenticationHash));

	return { username, password, keys, session: { username, token: login.token } as Session };
}

beforeAll(async () => {
	if (serverMissing) return;

	const port = freePort();
	server = new PasskyServer(`http://127.0.0.1:${port}`);
	serverProcess = Bun.spawn({
		cmd: [process.execPath, join(serverDirectory, "src", "index.ts")],
		stdin: "ignore",
		cwd: serverDirectory,
		env: {
			PATH: Bun.env.PATH ?? "",
			SERVER_HOST: "127.0.0.1",
			SERVER_PORT: String(port),
			DATABASE_URL: "sqlite://:memory:",
			LIMITER_ENABLED: "false",
			ACCOUNT_MAX: "1000",
			LOG_PRESET: "minimal",
			ADMIN_PASSWORD: "",
		},
		stdout: "ignore",
		stderr: "pipe",
	});

	for (let attempt = 0; attempt < 100; attempt += 1) {
		if ((await server.getInfo()).error === ErrorCode.SUCCESS) return;
		await Bun.sleep(50);
	}

	serverProcess.kill();
	throw new Error(`Passky Server did not start: ${await new Response(serverProcess.stderr).text()}`);
});

afterAll(async () => {
	serverProcess?.kill("SIGTERM");
	await serverProcess?.exited;
});

describe.skipIf(serverMissing)("against Passky Server", () => {
	test("reads server information", async () => {
		const info = await expectSuccess(server.getInfo());

		expect(info.version).toMatch(/^\d+\.\d+\.\d+$/);
		expect(info.maxUsers).toBe(1000);
	});

	test("uses a legacy account the same way old clients do", async () => {
		const account = await register(null);
		expect((await expectSuccess(server.getKdf(account.username))).kdf).toBeNull();

		await expectSuccess(server.savePassword(account.session, await encryptEntry(entry("passky.org"), account.keys.vaultKey)));
		const imported = await expectSuccess(
			server.importPasswords(account.session, [
				await encryptEntry(entry("rabbit-company.com"), account.keys.vaultKey),
				await encryptEntry(entry("example.com"), account.keys.vaultKey),
			]),
		);
		expect(imported).toMatchObject({ imported: 2, failed: 0 });

		const listed = await expectSuccess(server.getPasswords(account.session));
		const vault = await decryptEntries(listed.passwords, account.keys.vaultKey);
		expect(vault.damaged).toEqual([]);
		expect(vault.entries.map((decrypted) => decrypted.website).sort()).toEqual(["example.com", "passky.org", "rabbit-company.com"]);

		const first = vault.entries[0]!;
		await expectSuccess(
			server.editPassword(account.session, { ...(await encryptEntry({ ...first, password: "Changed-Password-1" }, account.keys.vaultKey)), id: first.id }),
		);
		await expectSuccess(server.deletePassword(account.session, vault.entries[1]!.id));

		const after = await decryptEntries((await expectSuccess(server.getPasswords(account.session))).passwords, account.keys.vaultKey);
		expect(after.entries).toHaveLength(2);
		expect(after.entries.find((decrypted) => decrypted.id === first.id)?.password).toBe("Changed-Password-1");
	});

	test("stores the type and content of SSH keys in the new format", async () => {
		const account = await register(fastKdf());
		const key = entry("GitHub deploy key", { kind: "ssh-key", data: JSON.stringify({ privateKey: "4d7f2a9c1e8b", publicKey: "ssh-ed25519 AAAA test" }) });

		await expectSuccess(server.savePassword(account.session, await encryptEntry(key, account.keys.vaultKey)));
		await expectSuccess(server.importPasswords(account.session, [await encryptEntry({ ...key, website: "Backup key" }, account.keys.vaultKey)]));
		const { passwords } = await expectSuccess(server.getPasswords(account.session));
		const vault = await decryptEntries(passwords, account.keys.vaultKey);

		expect(vault.damaged).toEqual([]);
		expect(vault.entries.map(({ website, kind, data }) => ({ website, kind, data }))).toEqual([
			{ website: "GitHub deploy key", kind: "ssh-key", data: key.data },
			{ website: "Backup key", kind: "ssh-key", data: key.data },
		]);
	});

	test("stores folders, favorites and one time password secrets", async () => {
		const account = await register(fastKdf());
		const organised = entry("passky.org", { folder: "Work", favorite: true, otp: "otpauth://totp/Passky?secret=JBSWY3DPEHPK3PXP" });

		expect((await expectSuccess(server.getKdf(account.username))).entryFields).toBe(true);
		await expectSuccess(server.savePassword(account.session, await encryptEntry(organised, account.keys.vaultKey)));
		const [stored] = (await expectSuccess(server.getPasswords(account.session))).passwords;
		expect((await decryptEntries([stored!], account.keys.vaultKey)).entries[0]).toEqual({ ...organised, id: stored!.id });

		const moved = { ...organised, folder: "Personal", favorite: false };
		await expectSuccess(server.editPassword(account.session, { ...(await encryptEntry(moved, account.keys.vaultKey)), id: stored!.id }));
		const [edited] = (await expectSuccess(server.getPasswords(account.session))).passwords;
		expect((await decryptEntries([edited!], account.keys.vaultKey)).entries[0]).toMatchObject({ folder: "Personal", favorite: false, otp: organised.otp });
	});

	test("keeps the new fields when an older client edits the entry", async () => {
		const account = await register(null);
		await expectSuccess(
			server.savePassword(account.session, await encryptEntry(entry("passky.org", { folder: "Work", favorite: true }), account.keys.vaultKey)),
		);
		const [stored] = (await expectSuccess(server.getPasswords(account.session))).passwords;
		const old = await encryptEntry(entry("passky.org", { password: "Changed-1" }), account.keys.vaultKey);

		const form = new URLSearchParams({
			password_id: String(stored!.id),
			website: old.website,
			username: old.username,
			password: old.password,
			message: old.message,
		});
		await fetch(`${server.url}/?action=editPassword`, {
			method: "POST",
			headers: { Authorization: `Basic ${btoa(`${account.username}:${account.session.token}`)}`, "Content-Type": "application/x-www-form-urlencoded" },
			body: form,
		});

		const [edited] = (await expectSuccess(server.getPasswords(account.session))).passwords;
		expect((await decryptEntries([edited!], account.keys.vaultKey)).entries[0]).toMatchObject({ password: "Changed-1", folder: "Work", favorite: true });
	});

	test("returns an empty list instead of an error for an empty vault", async () => {
		const account = await register(null);

		expect((await expectSuccess(server.getPasswords(account.session))).passwords).toEqual([]);
	});

	test("upgrades a legacy account and refuses the old keys afterwards", async () => {
		const account = await register(null);
		for (const website of ["one.example", "two.example", "three.example"]) {
			await expectSuccess(server.savePassword(account.session, await encryptEntry(entry(website), account.keys.vaultKey)));
		}
		const stored = (await expectSuccess(server.getPasswords(account.session))).passwords;

		const kdf = fastKdf();
		const upgraded = await deriveKeys(account.username, account.password, kdf);
		const reencrypted = await reencryptEntries(stored, account.keys.vaultKey, upgraded.vaultKey);
		await expectSuccess(server.changeMasterPassword(account.username, account.keys.authenticationHash, "", upgraded.authenticationHash, kdf, reencrypted));

		expect((await server.getPasswords(account.session)).error).toBe(ErrorCode.INVALID_TOKEN);
		expect((await server.getToken(account.username, account.keys.authenticationHash)).error).toBe(ErrorCode.PASSWORD_INCORRECT);

		const offered = (await expectSuccess(server.getKdf(account.username))).kdf;
		expect(offered).toBe(kdf);
		expect(isKdfDowngrade(kdf, null)).toBe(true);

		const login = await expectSuccess(server.getToken(account.username, (await deriveKeys(account.username, account.password, offered)).authenticationHash));
		expect(login.kdf).toBe(kdf);

		const vault = await decryptEntries(login.passwords, upgraded.vaultKey);
		expect(vault.damaged).toEqual([]);
		expect(vault.entries.map((decrypted) => decrypted.id)).toEqual(stored.map((original) => original.id));
		expect(vault.entries.map((decrypted) => decrypted.website)).toEqual(["one.example", "two.example", "three.example"]);
	});

	test("changes the master password of an upgraded account", async () => {
		const account = await register(fastKdf());
		await expectSuccess(server.savePassword(account.session, await encryptEntry(entry("passky.org"), account.keys.vaultKey)));
		const stored = (await expectSuccess(server.getPasswords(account.session))).passwords;

		const kdf = fastKdf();
		const changed = await deriveKeys(account.username, "a completely different passphrase", kdf);
		await expectSuccess(
			server.changeMasterPassword(
				account.username,
				account.keys.authenticationHash,
				"",
				changed.authenticationHash,
				kdf,
				await reencryptEntries(stored, account.keys.vaultKey, changed.vaultKey),
			),
		);

		const login = await expectSuccess(server.getToken(account.username, changed.authenticationHash));
		expect((await decryptEntries(login.passwords, changed.vaultKey)).entries[0]?.website).toBe("passky.org");
		expect((await decryptEntries(login.passwords, account.keys.vaultKey)).damaged).toEqual([stored[0]!.id]);
	});

	test("refuses to change the master password while another device adds an entry", async () => {
		const account = await register(fastKdf());
		await expectSuccess(server.savePassword(account.session, await encryptEntry(entry("passky.org"), account.keys.vaultKey)));
		const stored = (await expectSuccess(server.getPasswords(account.session))).passwords;

		await expectSuccess(server.savePassword(account.session, await encryptEntry(entry("added.example"), account.keys.vaultKey)));

		const kdf = fastKdf();
		const changed = await deriveKeys(account.username, "a completely different passphrase", kdf);
		const result = await server.changeMasterPassword(
			account.username,
			account.keys.authenticationHash,
			"",
			changed.authenticationHash,
			kdf,
			await reencryptEntries(stored, account.keys.vaultKey, changed.vaultKey),
		);

		expect(result.error).toBe(ErrorCode.VAULT_CHANGED);
		await expectSuccess(server.getToken(account.username, account.keys.authenticationHash));
	});

	test("requires the second factor for login and for changing the master password", async () => {
		const { generateTOTP } = await import(join(serverDirectory, "node_modules", "@rabbit-company", "totp"));
		const account = await register(fastKdf());
		const setup = await expectSuccess(server.enableTwoFactor(account.session));

		expect(setup.uri).toStartWith("otpauth://totp/");
		expect(setup.backupCodes).toHaveLength(10);
		expect((await server.getToken(account.username, account.keys.authenticationHash)).error).toBe(ErrorCode.INVALID_OTP);

		const login = await expectSuccess(server.getToken(account.username, account.keys.authenticationHash, await generateTOTP(setup.secret)));
		expect(login.twoFactor).toBe(true);

		const kdf = fastKdf();
		const changed = await deriveKeys(account.username, account.password, kdf);
		expect((await server.changeMasterPassword(account.username, account.keys.authenticationHash, "", changed.authenticationHash, kdf, [])).error).toBe(
			ErrorCode.INVALID_OTP,
		);
		await expectSuccess(
			server.changeMasterPassword(account.username, account.keys.authenticationHash, await generateTOTP(setup.secret), changed.authenticationHash, kdf, []),
		);
	});

	test("rejects wrong passwords, unknown users and bad tokens", async () => {
		const account = await register(fastKdf());
		const wrong = await deriveKeys(account.username, "not the password", (await expectSuccess(server.getKdf(account.username))).kdf);

		expect((await server.getToken(account.username, wrong.authenticationHash)).error).toBe(ErrorCode.PASSWORD_INCORRECT);
		expect((await server.getToken("nobodyhere", wrong.authenticationHash)).error).toBe(ErrorCode.USER_NOT_FOUND);
		expect((await server.getPasswords({ username: account.username, token: "0".repeat(64) })).error).toBe(ErrorCode.INVALID_TOKEN);
		expect((await expectSuccess(server.getKdf("nobodyhere"))).kdf).toBeNull();
	});

	test("refuses to register a username twice", async () => {
		const account = await register(null);

		expect((await server.createAccount(account.username, account.keys.authenticationHash, "other@example.com", null)).error).toBe(ErrorCode.USERNAME_TAKEN);
	});

	test("deletes all passwords and then the account", async () => {
		const account = await register(fastKdf());
		await expectSuccess(server.savePassword(account.session, await encryptEntry(entry("passky.org"), account.keys.vaultKey)));

		await expectSuccess(server.deletePasswords(account.session));
		expect((await expectSuccess(server.getPasswords(account.session))).passwords).toEqual([]);

		await expectSuccess(server.deleteAccount(account.session));
		expect((await server.getToken(account.username, account.keys.authenticationHash)).error).toBe(ErrorCode.USER_NOT_FOUND);
	});
});

describe("against servers that misbehave", () => {
	function stub(handler: (request: Request) => Response | Promise<Response>) {
		const stubbed = Bun.serve({ port: 0, hostname: "127.0.0.1", fetch: handler });

		return { api: new PasskyServer(`http://127.0.0.1:${stubbed.port}`), stop: () => stubbed.stop(true) };
	}

	const json = (body: unknown) => Response.json(body);
	const hash = "a".repeat(128);
	const token = "b".repeat(64);

	test("treats a server without getKdf as legacy and reports missing master password support", async () => {
		const { api, stop } = stub(() => json({ error: 401, info: "Action is invalid!" }));

		expect(await api.getKdf("someuser1")).toMatchObject({ error: ErrorCode.SUCCESS, kdf: null, entryFields: false });
		expect((await api.changeMasterPassword("someuser1", hash, "", hash, fastKdf(), [])).error).toBe(ErrorCode.UNSUPPORTED_SERVER);
		stop();
	});

	test("reads passwords from a server without the new fields", async () => {
		const { api, stop } = stub(() =>
			json({
				error: 0,
				info: "Successful",
				token,
				auth: false,
				yubico: null,
				max_passwords: 1000,
				premium_expires: null,
				passwords: [{ id: 3, website: "a".repeat(40), username: "b".repeat(40), password: "c".repeat(40), message: "d".repeat(40) }],
			}),
		);

		const login = await api.getToken("someuser1", hash);
		expect(login).toMatchObject({ error: ErrorCode.SUCCESS, passwords: [{ id: 3, folder: "", favorite: "", otp: "" }] });
		stop();
	});

	test("refuses unsafe key derivation parameters", async () => {
		const { api, stop } = stub(() => json({ error: 0, info: "Successful", kdf: "$argon2id$v=19$m=1024,t=1,p=1$c29tZXJhbmRvbXNhbHQxMg" }));

		expect((await api.getKdf("someuser1")).error).toBe(ErrorCode.UNSAFE_KDF);
		stop();
	});

	test.each([
		["text instead of JSON", () => new Response("<html>")],
		["an array", () => json([])],
		["a missing info", () => json({ error: 0 })],
		["a text error code", () => json({ error: "0", info: "Successful" })],
		["a token of the wrong shape", () => json({ error: 0, info: "Successful", token: "short", auth: false, yubico: null, max_passwords: 1000, passwords: [] })],
		["passwords that are not a list", () => json({ error: 0, info: "Successful", token, auth: false, yubico: null, max_passwords: 1000, passwords: "none" })],
		[
			"a password without an id",
			() =>
				json({
					error: 0,
					info: "Successful",
					token,
					auth: false,
					yubico: null,
					max_passwords: 1000,
					passwords: [{ website: "x", username: "x", password: "x", message: "x" }],
				}),
		],
		[
			"a password with markup as id",
			() =>
				json({
					error: 0,
					info: "Successful",
					token,
					auth: false,
					yubico: null,
					max_passwords: 1000,
					passwords: [{ id: "1' onerror='x", website: "x", username: "x", password: "x", message: "x" }],
				}),
		],
	])("reports an invalid response for %s", async (_name, respond) => {
		const { api, stop } = stub(respond);

		expect((await api.getToken("someuser1", hash)).error).toBe(ErrorCode.INVALID_RESPONSE);
		stop();
	});

	test("does not follow redirects", async () => {
		const target = stub(() => json({ error: 0, info: "Successful", kdf: null }));
		const redirecting = stub(() => Response.redirect(`${target.api.url}/`, 302));

		expect((await redirecting.api.getKdf("someuser1")).error).toBe(ErrorCode.SERVER_UNREACHABLE);
		target.stop();
		redirecting.stop();
	});

	test("reports an unreachable server", async () => {
		expect((await new PasskyServer(`http://127.0.0.1:${freePort()}`).getInfo()).error).toBe(ErrorCode.SERVER_UNREACHABLE);
	});

	test("refuses invalid server addresses without sending anything", async () => {
		for (const url of ["javascript:alert(1)", "file:///etc/passwd", "eu.passky.org"]) {
			expect((await new PasskyServer(url).getInfo()).error).toBe(ErrorCode.INVALID_SERVER_URL);
		}
	});

	test("checks input before sending it", async () => {
		let requests = 0;
		const { api, stop } = stub(() => {
			requests += 1;
			return json({ error: 0, info: "Successful" });
		});

		expect((await api.getToken("bad user", hash)).error).toBe(ErrorCode.INVALID_USERNAME);
		expect((await api.getToken("someuser1", "short")).error).toBe(ErrorCode.INVALID_PASSWORD_HASH);
		expect((await api.getToken("someuser1", hash, "12345")).error).toBe(ErrorCode.INVALID_OTP);
		expect((await api.getPasswords({ username: "someuser1", token: "short" })).error).toBe(ErrorCode.INVALID_TOKEN);
		expect((await api.deletePassword({ username: "someuser1", token }, 0)).error).toBe(ErrorCode.PASSWORD_NOT_OWNED);
		expect((await api.createAccount("someuser1", hash, "test@example.com", "$argon2id$v=19$m=8,t=1,p=1$x")).error).toBe(ErrorCode.UNSAFE_KDF);
		expect(requests).toBe(0);
		stop();
	});
});
