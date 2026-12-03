import { describe, expect, test } from "bun:test";

import Validate from "../src/validate.ts";

describe("serverUrl", () => {
	test.each(["https://eu.passky.org", "https://passky.example.com/api/", "http://127.0.0.1:8080", "http://localhost"])("accepts %s", (url) => {
		expect(Validate.serverUrl(url)).toBeInstanceOf(URL);
	});

	test.each([
		"",
		"eu.passky.org",
		"javascript:alert(1)",
		"file:///etc/passwd",
		"ftp://passky.example.com",
		"data:text/html,hi",
		"https://user:pass@passky.example.com",
		"https://passky.example.com/?action=getInfo",
		"https://passky.example.com/#fragment",
		"https://passky example.com",
	])("rejects %p", (url) => {
		expect(Validate.serverUrl(url)).toBeNull();
	});
});

describe("account values", () => {
	test("usernames", () => {
		expect(Validate.masterUsername("test.user_1")).toBe(true);
		for (const invalid of ["short", "x".repeat(31), "with space", "user@name", "ključ123"]) expect(Validate.masterUsername(invalid)).toBe(false);
	});

	test("hashes", () => {
		expect(Validate.hash("a".repeat(128))).toBe(true);
		for (const invalid of ["a".repeat(127), "a".repeat(129), "g".repeat(128), ""]) expect(Validate.hash(invalid)).toBe(false);
	});

	test("one time passwords", () => {
		for (const valid of ["", "123456", "cccccccccccccccccccccccccccccccccccccccccccc"]) expect(Validate.otp(valid)).toBe(true);
		for (const invalid of ["12345", "1234567", "abcdef", "a".repeat(44)]) expect(Validate.otp(invalid)).toBe(false);
	});

	test("tokens", () => {
		expect(Validate.token("a1".repeat(32))).toBe(true);
		for (const invalid of ["a".repeat(63), "a".repeat(65), "-".repeat(64)]) expect(Validate.token(invalid)).toBe(false);
	});

	test("emails", () => {
		expect(Validate.email("info@passky.org")).toBe(true);
		for (const invalid of ["info", "info@", "info@passky", `${"a".repeat(200)}@passky.org`]) expect(Validate.email(invalid)).toBe(false);
	});

	test("password ids", () => {
		expect(Validate.passwordId(1)).toBe(true);
		for (const invalid of [0, -1, 1.5, "1", null, Number.MAX_SAFE_INTEGER + 1]) expect(Validate.passwordId(invalid)).toBe(false);
	});

	test("encrypted fields", () => {
		expect(Validate.encryptedField("x".repeat(36), 255)).toBe(true);
		for (const invalid of ["x".repeat(35), "x".repeat(256), `${"x".repeat(40)} `]) expect(Validate.encryptedField(invalid, 255)).toBe(false);
	});
});

describe("item fields hold what fits once encrypted", () => {
	test.each([
		["website", Validate.website, "🔑".repeat(37), "🔑".repeat(37) + "a"],
		["username", Validate.username, "ж".repeat(74), "ж".repeat(74) + "a"],
		["password", Validate.password, "日".repeat(49) + "a", "日".repeat(49) + "ab"],
		["message", Validate.message, "ж".repeat(3729) + "a", "ж".repeat(3730)],
		["folder", Validate.folder, "č".repeat(64), "日".repeat(49) + "ab"],
		["otpSecret", Validate.otpSecret, "日".repeat(242) + "a", "日".repeat(243)],
		["entryData", Validate.entryData, "ж".repeat(52_479) + "a", "ж".repeat(52_480)],
	] as const)("%s counts UTF-8 bytes", (_, check, longest, tooLong) => {
		expect(check(longest)).toBe(true);
		expect(check(tooLong)).toBe(false);
	});

	test("plain English text keeps the character limits", () => {
		expect(Validate.password("p".repeat(100))).toBe(true);
		expect(Validate.password("p".repeat(101))).toBe(false);
		expect(Validate.message("m".repeat(5000))).toBe(true);
		expect(Validate.message("m".repeat(5001))).toBe(false);
	});

	test("the byte limits match the limits of each field", () => {
		expect(Validate.byteLimits).toEqual({ website: 148, username: 148, password: 148, message: 7_459, folder: 148, otpSecret: 727, entryData: 104_959 });
	});
});
