import { afterAll, beforeAll, describe, expect, setDefaultTimeout, test } from "bun:test";

import { createKdf } from "../src/kdf.ts";
import {
	Passky,
	PasskyApiError,
	SharingError,
	createIdentity,
	folderVaultKey,
	newItemId,
	openGrant,
	signItem,
	type PasskySession,
	type SharingClient,
} from "../src/passky.ts";
import { emptyEntry, encryptEntry } from "../src/vault.ts";
import { serverMissing, startServer, type RunningServer } from "./support/server.ts";

setDefaultTimeout(60_000);

const masterPassword = "4d7f2a9c1e8b";
const fastKdf = () => createKdf({ memory: 19_456, iterations: 2, parallelism: 1 });

type Tamper = (path: string, method: string, body: any) => any;

let running: RunningServer;
let proxy: ReturnType<typeof Bun.serve>;
let tamper: Tamper | null = null;
let counter = 0;

beforeAll(async () => {
	if (serverMissing) return;
	running = await startServer();
	proxy = Bun.serve({
		port: 0,
		hostname: "127.0.0.1",
		async fetch(request) {
			const url = new URL(request.url);
			const upstream = await fetch(running.url + url.pathname + url.search, {
				method: request.method,
				headers: request.headers,
				body: request.method === "GET" ? undefined : await request.text(),
			});
			const text = await upstream.text();
			const path = url.pathname.replace("/api/v1/", "");
			if (!tamper || !text || !upstream.headers.get("content-type")?.includes("json"))
				return new Response(text, { status: upstream.status, headers: upstream.headers });

			const changed = tamper(path, request.method, JSON.parse(text));
			return Response.json(changed, { status: upstream.status });
		},
	});
});

afterAll(async () => {
	if (serverMissing) return;
	proxy.stop(true);
	await running.stop();
});

interface Person {
	username: string;
	session: PasskySession;
	sharing: SharingClient;
}

async function person(name: string): Promise<Person> {
	counter += 1;
	const username = `${name}share${counter}`;
	const passky = new Passky(`http://127.0.0.1:${proxy.port}`);
	await passky.register({ username, email: `${username}@example.com`, password: masterPassword, kdf: fastKdf() });
	const session = (await passky.signIn(username, masterPassword)).session!;

	return { username, session, sharing: await session.setUpSharing(masterPassword) };
}

async function verifyEachOther(first: Person, second: Person): Promise<void> {
	expect(await first.sharing.verifyContact(second.username, second.sharing.contactCode)).toBe(true);
	expect(await second.sharing.verifyContact(first.username, first.sharing.contactCode)).toBe(true);
}

async function code(promise: Promise<unknown>): Promise<string> {
	const error = await promise.then(
		() => null,
		(caught) => caught,
	);
	expect(error instanceof SharingError || error instanceof PasskyApiError).toBe(true);
	return (error as SharingError).code;
}

const login = (website: string) => emptyEntry({ website, username: "ana.novak", password: "9f3b7c21d6e4" });

describe.skipIf(serverMissing)("sharing between real accounts", () => {
	test("works from invitation to removal", async () => {
		const ana = await person("ana");
		const bob = await person("bob");
		const carol = await person("carol");
		await verifyEachOther(ana, bob);
		await verifyEachOther(ana, carol);

		const folderId = await ana.sharing.create("Family", [
			{ username: bob.username, role: "editor" },
			{ username: carol.username, role: "viewer" },
		]);
		await ana.sharing.addItem(folderId, login("bank.example"));

		const invitation = (await bob.sharing.folders()).find((folder) => folder.folderId === folderId)!;
		expect(invitation).toMatchObject({ name: "Family", owner: ana.username, role: "editor", accepted: false, problem: null });

		expect(await code(bob.sharing.addItem(folderId, login("shop.example")))).toBe("NOT_ALLOWED");
		await bob.sharing.accept(folderId);
		const uid = await bob.sharing.addItem(folderId, login("shop.example"));
		await carol.sharing.accept(folderId);
		expect(await code(carol.sharing.addItem(folderId, login("carol.example")))).toBe("NOT_ALLOWED");

		const seen = await carol.sharing.open(folderId);
		expect(seen.entries.map((item) => item.entry.website).sort()).toEqual(["bank.example", "shop.example"]);
		expect(seen.entries.find((item) => item.uid === uid)?.author).toBe(bob.username);
		expect(seen.damaged).toEqual([]);

		await bob.sharing.updateItem(folderId, uid, login("shop.example.org"));
		expect((await ana.sharing.open(folderId)).entries.find((item) => item.uid === uid)?.entry.website).toBe("shop.example.org");

		expect(await ana.sharing.changeMembers(folderId, [{ username: carol.username, role: "viewer" }])).toBe(true);
		expect(await code(bob.sharing.open(folderId))).toBe("NOT_FOUND");
		const after = await carol.sharing.open(folderId);
		expect(after.entries.map((item) => item.entry.website).sort()).toEqual(["bank.example", "shop.example.org"]);
		expect(after.members.map((member) => member.username)).toEqual([ana.username, carol.username]);
	});

	test("needs verified contacts on both sides", async () => {
		const ana = await person("ana");
		const bob = await person("bob");

		expect(await code(ana.sharing.create("Work", [{ username: bob.username, role: "editor" }]))).toBe("UNVERIFIED_CONTACT");
		expect(await ana.sharing.verifyContact(bob.username, "00000 00000 00000 00000 00000 00000")).toBe(false);
		expect(await ana.sharing.verifyContact(bob.username, bob.sharing.contactQr)).toBe(true);
		const folderId = await ana.sharing.create("Work", [{ username: bob.username, role: "editor" }]);

		const invitation = (await bob.sharing.folders()).find((folder) => folder.folderId === folderId)!;
		expect(invitation).toMatchObject({ problem: "UNVERIFIED_CONTACT", name: null });
		expect(await code(bob.sharing.accept(folderId))).toBe("UNVERIFIED_CONTACT");

		expect(await bob.sharing.verifyContact(ana.username, ana.sharing.contactCode)).toBe(true);
		await bob.sharing.accept(folderId);
		expect((await bob.sharing.folders()).find((folder) => folder.folderId === folderId)).toMatchObject({ problem: null, name: "Work", accepted: true });
	});

	test("keeps working after the master password changes", async () => {
		const ana = await person("ana");
		const bob = await person("bob");
		await verifyEachOther(ana, bob);
		const folderId = await ana.sharing.create("Keys", [{ username: bob.username, role: "viewer" }]);
		await ana.sharing.addItem(folderId, login("server.example"));

		await ana.session.changeMasterPassword(masterPassword, "1a2b3c4d5e6f");
		const reopened = (await ana.session.sharing())!;
		expect(reopened.contactCode).toBe(ana.sharing.contactCode);
		expect(reopened.contacts).toEqual([bob.username]);
		expect((await reopened.open(folderId)).entries.map((item) => item.entry.website)).toEqual(["server.example"]);
	});
});

describe.skipIf(serverMissing)("sharing through a malicious server", () => {
	test("catches a server that hands out its own keys under someone's name", async () => {
		const ana = await person("ana");
		const bob = await person("bob");
		const forged = await createIdentity(bob.username, { format: "xchacha20poly1305", key: crypto.getRandomValues(new Uint8Array(32)) });
		const serveForged: Tamper = (path, method, body) =>
			method === "GET" && path === `sharing/identities/${bob.username}` ? { bundle: forged.record.bundle, signature: forged.record.signature } : body;

		tamper = serveForged;
		try {
			expect(await ana.sharing.verifyContact(bob.username, bob.sharing.contactCode)).toBe(false);
			expect(await ana.sharing.verifyContact(bob.username, bob.sharing.contactQr)).toBe(false);
		} finally {
			tamper = null;
		}

		await verifyEachOther(ana, bob);
		tamper = serveForged;
		try {
			expect(await code(ana.sharing.create("Leak", [{ username: bob.username, role: "viewer" }]))).toBe("KEY_CHANGED");
		} finally {
			tamper = null;
		}

		tamper = (path, method, body) =>
			method === "GET" && path === `sharing/identities/${bob.username}`
				? { ...body, bundle: { ...body.bundle, encryptionKey: forged.record.bundle.encryptionKey } }
				: body;
		try {
			expect(await code(ana.sharing.create("Leak", [{ username: bob.username, role: "viewer" }]))).toBe("INVALID_IDENTITY");
		} finally {
			tamper = null;
		}
	});

	test("refuses a member the server added and a rolled back member list", async () => {
		const ana = await person("ana");
		const bob = await person("bob");
		const eve = await person("eve");
		await verifyEachOther(ana, bob);
		const folderId = await ana.sharing.create("Family", [{ username: bob.username, role: "viewer" }]);
		await bob.sharing.accept(folderId);
		const eveKey = (await bob.sharing.lookUp(eve.username)).signingKey;

		tamper = (path, method, body) =>
			method === "GET" && path === `sharing/folders/${folderId}`
				? {
						...body,
						manifest: {
							...body.manifest,
							manifest: {
								...body.manifest.manifest,
								members: [...body.manifest.manifest.members, { username: eve.username, signingKey: btoa(String.fromCharCode(...eveKey)), role: "editor" }],
							},
						},
					}
				: body;
		try {
			expect(await code(bob.sharing.open(folderId))).toBe("INVALID_MANIFEST");
		} finally {
			tamper = null;
		}

		let old: any = null;
		tamper = (path, method, body) => {
			if (method === "GET" && path === `sharing/folders/${folderId}`) old ??= body;
			return body;
		};
		await bob.sharing.open(folderId);
		tamper = null;

		const carol = await person("carol");
		await verifyEachOther(ana, carol);
		await ana.sharing.changeMembers(folderId, [
			{ username: bob.username, role: "viewer" },
			{ username: carol.username, role: "viewer" },
		]);
		await bob.sharing.open(folderId);

		tamper = (path, method, body) => (method === "GET" && path === `sharing/folders/${folderId}` ? old : body);
		try {
			expect(await code(bob.sharing.open(folderId))).toBe("ROLLBACK");
		} finally {
			tamper = null;
		}
	});

	test("marks items moved between folders or written by viewers as damaged", async () => {
		const ana = await person("ana");
		const bob = await person("bob");
		await verifyEachOther(ana, bob);
		const family = await ana.sharing.create("Family", [{ username: bob.username, role: "viewer" }]);
		const work = await ana.sharing.create("Work", [{ username: bob.username, role: "viewer" }]);
		await ana.sharing.addItem(family, login("bank.example"));
		await ana.sharing.addItem(work, login("work.example"));

		let workItem: any = null;
		tamper = (path, method, body) => {
			if (method === "GET" && path === `sharing/folders/${work}`) workItem = body.items[0];
			return body;
		};
		await ana.sharing.open(work);

		tamper = (path, method, body) =>
			method === "GET" && path === `sharing/folders/${family}` ? { ...body, items: [...body.items, { ...workItem, folderId: family }] } : body;
		try {
			const opened = await bob.sharing.open(family);
			expect(opened.entries.map((item) => item.entry.website)).toEqual(["bank.example"]);
			expect(opened.damaged).toEqual([{ uid: workItem.uid, problem: "INVALID_ITEM" }]);
		} finally {
			tamper = null;
		}
	});

	test("hides an item a viewer forged and the server slipped in", async () => {
		const ana = await person("ana");
		const bob = await person("bob");
		const carol = await person("carol");
		await verifyEachOther(ana, bob);
		await verifyEachOther(ana, carol);
		const folderId = await ana.sharing.create("Family", [
			{ username: bob.username, role: "viewer" },
			{ username: carol.username, role: "viewer" },
		]);
		await ana.sharing.addItem(folderId, login("bank.example"));

		let bobsView: any = null;
		tamper = (path, method, body) => {
			if (method === "GET" && path === `sharing/folders/${folderId}`) bobsView = body;
			return body;
		};
		await bob.sharing.open(folderId);
		tamper = null;

		const key = await openGrant(bobsView.grant, bob.sharing.me, await bob.sharing.contact(ana.username), { folderId, epoch: 1 });
		const forged = await signItem(bob.sharing.me, {
			uid: newItemId(),
			folderId,
			epoch: 1,
			revision: 1,
			entry: await encryptEntry(login("phishing.example"), folderVaultKey(key)),
		});
		const asAna = { ...forged, author: ana.username };

		tamper = (path, method, body) => (method === "GET" && path === `sharing/folders/${folderId}` ? { ...body, items: [...body.items, forged, asAna] } : body);
		try {
			const opened = await carol.sharing.open(folderId);
			expect(opened.entries.map((item) => item.entry.website)).toEqual(["bank.example"]);
			expect(opened.damaged.map((item) => item.problem)).toEqual(["INVALID_ITEM", "INVALID_ITEM"]);
		} finally {
			tamper = null;
		}
	});

	test("refuses an older sharing state", async () => {
		const ana = await person("ana");
		const bob = await person("bob");
		await verifyEachOther(ana, bob);
		const revision = ana.sharing.revision;

		let stale: any = null;
		tamper = (path, method, body) => {
			if (method === "GET" && path === "sharing/identity") stale ??= body;
			return body;
		};
		await ana.session.sharing();
		await ana.sharing.forgetContact(bob.username);

		tamper = (path, method, body) => (method === "GET" && path === "sharing/identity" ? stale : body);
		try {
			expect(await code(ana.session.sharing({ knownRevision: revision + 1 }))).toBe("ROLLBACK");
			expect(await code(ana.session.sharing({ knownRevision: revision + 1, knownIdentity: ana.sharing.identityId }))).toBe("ROLLBACK");
		} finally {
			tamper = null;
		}
	});

	test("accepts a lower revision after sharing was set up again, but not under the same identity", async () => {
		const ana = await person("ana");
		const bob = await person("bob");
		await verifyEachOther(ana, bob);
		const before = { knownRevision: ana.sharing.revision, knownIdentity: ana.sharing.identityId };
		expect(before.knownRevision).toBeGreaterThan(0);

		await ana.session.stopSharing(masterPassword);
		const again = await ana.session.setUpSharing(masterPassword);
		expect(again.identityId).not.toBe(before.knownIdentity);
		expect(again.revision).toBeLessThan(before.knownRevision);

		const opened = await ana.session.sharing(before);
		expect(opened?.identityId).toBe(again.identityId);
		expect(await code(ana.session.sharing({ knownRevision: before.knownRevision, knownIdentity: again.identityId }))).toBe("ROLLBACK");
	});
});
