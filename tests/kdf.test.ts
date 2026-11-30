import { describe, expect, test } from "bun:test";

import { ErrorCode, PasskyError } from "../src/errors.ts";
import { DEFAULT_KDF, createKdf, deriveKeys, formatKdf, isKdfDowngrade, parseKdf } from "../src/kdf.ts";
import fixture from "./fixtures/passky-desktop-8.1.3.json";

const salt = "c29tZXJhbmRvbXNhbHQxMg";
const kdf = `$argon2id$v=19$m=65536,t=3,p=4$${salt}`;
const fastKdf = `$argon2id$v=19$m=19456,t=2,p=1$${salt}`;

describe("parseKdf", () => {
	test("reads every parameter", () => {
		expect(parseKdf(kdf)).toEqual({ memory: 65536, iterations: 3, parallelism: 4, salt });
		expect(formatKdf(parseKdf(kdf)!)).toBe(kdf);
	});

	test("accepts the limits themselves", () => {
		expect(parseKdf(`$argon2id$v=19$m=19456,t=2,p=1$${salt}`)?.memory).toBe(19_456);
		expect(parseKdf(`$argon2id$v=19$m=262144,t=16,p=16$${salt}`)?.memory).toBe(262_144);
	});

	test.each([
		["another algorithm", `$argon2i$v=19$m=65536,t=3,p=4$${salt}`],
		["another version", `$argon2id$v=16$m=65536,t=3,p=4$${salt}`],
		["too little memory", `$argon2id$v=19$m=19455,t=3,p=4$${salt}`],
		["more than 256 MiB of memory", `$argon2id$v=19$m=262145,t=3,p=4$${salt}`],
		["a single iteration", `$argon2id$v=19$m=65536,t=1,p=4$${salt}`],
		["too many iterations", `$argon2id$v=19$m=65536,t=17,p=4$${salt}`],
		["no parallelism", `$argon2id$v=19$m=65536,t=3,p=0$${salt}`],
		["too much parallelism", `$argon2id$v=19$m=65536,t=3,p=17$${salt}`],
		["a short salt", "$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQ"],
		["a long salt", `$argon2id$v=19$m=65536,t=3,p=4$${salt}Q`],
		["a digest", `$argon2id$v=19$m=65536,t=3,p=4$${salt}$CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc`],
		["a trailing newline", `${kdf}\n`],
		["an empty value", ""],
	])("rejects %s", (_reason, value) => {
		expect(parseKdf(value)).toBeNull();
	});
});

describe("createKdf", () => {
	test("uses the default parameters with a random 16 byte salt", () => {
		const created = parseKdf(createKdf());

		expect(created).toMatchObject(DEFAULT_KDF);
		expect(atob(`${created!.salt}==`)).toHaveLength(16);
	});

	test("never repeats a salt", () => {
		const salts = new Set(Array.from({ length: 500 }, () => parseKdf(createKdf())!.salt));

		expect(salts.size).toBe(500);
	});

	test("refuses parameters outside the limits", () => {
		expect(() => createKdf({ memory: 1024, iterations: 3, parallelism: 4 })).toThrow(PasskyError);
	});
});

describe("isKdfDowngrade", () => {
	test("allows anything for accounts that were never upgraded", () => {
		expect(isKdfDowngrade(null, null)).toBe(false);
		expect(isKdfDowngrade(null, kdf)).toBe(false);
	});

	test("refuses legacy derivation for an upgraded account", () => {
		expect(isKdfDowngrade(kdf, null)).toBe(true);
	});

	test("refuses weaker parameters but allows a new salt and stronger parameters", () => {
		expect(isKdfDowngrade(kdf, `$argon2id$v=19$m=32768,t=3,p=4$${salt}`)).toBe(true);
		expect(isKdfDowngrade(kdf, `$argon2id$v=19$m=65536,t=2,p=4$${salt}`)).toBe(true);
		expect(isKdfDowngrade(kdf, "$argon2id$v=19$m=65536,t=3,p=4$b3RoZXJyYW5kb21zYWx0MQ")).toBe(false);
		expect(isKdfDowngrade(kdf, `$argon2id$v=19$m=131072,t=4,p=2$${salt}`)).toBe(false);
	});

	test("treats unreadable parameters as a downgrade", () => {
		expect(isKdfDowngrade(kdf, "$argon2id$v=19$m=1024,t=1,p=1$short")).toBe(true);
	});
});

describe("deriveKeys", () => {
	test("reproduces the keys of an account created by Passky Desktop 8.1.3", async () => {
		const keys = await deriveKeys(fixture.username, fixture.password, null);

		expect(keys.authenticationHash).toBe(fixture.authenticationHash);
		expect(keys.vaultKey).toEqual({ format: "legacy", key: fixture.encryptionKey });
	});

	test("lowercases legacy usernames like the old clients", async () => {
		const keys = await deriveKeys(fixture.username.toUpperCase(), fixture.password, null);

		expect(keys.authenticationHash).toBe(fixture.authenticationHash);
	});

	test("derives separate authentication and encryption keys", async () => {
		const keys = await deriveKeys("testuser", "4d7f2a9c1e8b", fastKdf);

		expect(keys.authenticationHash).toMatch(/^[a-f0-9]{128}$/);
		expect(keys.vaultKey.format).toBe("xchacha20poly1305");
		expect(keys.vaultKey.key).toHaveLength(32);
		expect(Buffer.from(keys.vaultKey.key as Uint8Array).toString("hex")).not.toBe(keys.authenticationHash.slice(0, 64));
	});

	test("is deterministic for the same password and parameters", async () => {
		const first = await deriveKeys("testuser", "4d7f2a9c1e8b", fastKdf);
		const second = await deriveKeys("otheruser", "4d7f2a9c1e8b", fastKdf);

		expect(second).toEqual(first);
		expect(first.authenticationHash).toBe(
			"92bfe5a47e9ada68bc4a15adc5205ef0f1ccc1193e076bf095f8336fc47012e62b8a85ad4d225abdd04253bb73f85dd9a9af66baef5ab3f141adc941caf8f702",
		);
	});

	test("changes with the password, the salt and the parameters", async () => {
		const base = await deriveKeys("testuser", "4d7f2a9c1e8b", fastKdf);
		const others = await Promise.all([
			deriveKeys("testuser", "4d7f2a9c1e8c", fastKdf),
			deriveKeys("testuser", "4d7f2a9c1e8b", "$argon2id$v=19$m=19456,t=2,p=1$b3RoZXJyYW5kb21zYWx0MQ"),
			deriveKeys("testuser", "4d7f2a9c1e8b", `$argon2id$v=19$m=19456,t=3,p=1$${salt}`),
		]);

		for (const other of others) expect(other.authenticationHash).not.toBe(base.authenticationHash);
	});

	test("treats composed and decomposed characters as the same password", async () => {
		const composed = await deriveKeys("testuser", "ključč", fastKdf);
		const decomposed = await deriveKeys("testuser", "ključč", fastKdf);

		expect(decomposed).toEqual(composed);
	});

	test("refuses unsafe parameters before doing any work", async () => {
		const error = await deriveKeys("testuser", "password", "$argon2id$v=19$m=1024,t=1,p=1$c29tZXJhbmRvbXNhbHQxMg").catch((caught) => caught);

		expect(error).toBeInstanceOf(PasskyError);
		expect(error.code).toBe(ErrorCode.UNSAFE_KDF);
	});
});
