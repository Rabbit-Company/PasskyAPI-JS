import { authenticate, isSupported, register } from "@rabbit-company/webauthn/browser";

import {
	Passky,
	PasskySession,
	emptyEntry,
	entryKinds,
	type Entry,
	type EntryKind,
	type SecondFactorChallenge,
	type SessionSnapshot,
	type StoredEntry,
} from "../passky.ts";
import { badge, button, card, h, input, nodes, row, select, textarea, type Child } from "./dom.ts";
import type { Log } from "./log.ts";

interface State {
	session: PasskySession | null;
	challenge: SecondFactorChallenge | null;
	entries: StoredEntry[];
	damaged: number[];
	editing: StoredEntry | null;
	totp: { secret: string; uri: string } | null;
	backupCodes: string[] | null;
	snapshot: SessionSnapshot | null;
	knownKdf: string | null;
}

export function restConsole(server: () => string, log: Log): HTMLElement {
	const root = h("div", { class: "stack" });
	const state: State = {
		session: null,
		challenge: null,
		entries: [],
		damaged: [],
		editing: null,
		totp: null,
		backupCodes: null,
		snapshot: null,
		knownKdf: null,
	};

	const client = () => new Passky(server());
	const render = () => root.replaceChildren(...nodes(state.session ? signedIn(state.session) : signedOut()));

	async function opened(session: PasskySession | undefined): Promise<void> {
		if (!session) return;
		state.session = session;
		state.challenge = null;
		state.knownKdf = session.kdf;
		await loadVault();
	}

	async function loadVault(): Promise<void> {
		const session = state.session;
		if (!session || session.locked) return render();

		const vault = await log.run("session.passwords()", () => session.passwords());
		if (vault) {
			state.entries = vault.entries;
			state.damaged = vault.damaged;
		}
		render();
	}

	function signedOut(): Child[] {
		const username = input("Username", { placeholder: "6 to 30 letters, numbers, dots or underscores", autocomplete: "username" });
		const email = input("Email", { type: "email", placeholder: "Only needed to register", autocomplete: "email" });
		const password = input("Master password", { type: "password", placeholder: "At least 8 characters", autocomplete: "current-password" });

		const account = card(
			"Account",
			"Keys are derived in this browser with Argon2id. Only the authentication hash reaches the server.",
			h("div", { class: "grid" }, username.root, email.root),
			password.root,
			row(
				button("Sign in", () => signIn(username.value(), password.value()), "primary"),
				button("Register", async () => {
					const done = await log.run("passky.register()", () =>
						client()
							.register({ username: username.value(), email: email.value(), password: password.value() })
							.then(() => "Account created"),
					);
					if (done) await signIn(username.value(), password.value());
				}),
				button("Email my usernames", () => log.run("passky.usernameReminder()", () => client().usernameReminder(email.value()))),
			),
			state.knownKdf
				? h("p", { class: "muted small" }, "Sign in checks the server against the key derivation settings remembered from the last sign in.")
				: null,
		);

		const snapshot = state.snapshot
			? card(
					"Saved session",
					`A snapshot of ${state.snapshot.account.username} is kept in memory. Restoring it signs in without the master password.`,
					row(
						button("Restore snapshot", () => opened(PasskySession.restore(state.snapshot!)), "primary"),
						button("Forget it", () => ((state.snapshot = null), render()), "ghost"),
					),
				)
			: null;

		return [state.challenge ? secondFactor(state.challenge) : account, snapshot];
	}

	async function signIn(username: string, password: string): Promise<void> {
		const result = await log.run("passky.signIn()", () => client().signIn(username, password, { knownKdf: state.knownKdf }));
		if (!result) return;
		if (result.session) return opened(result.session);

		state.challenge = result.secondFactor;
		render();
	}

	function secondFactor(challenge: SecondFactorChallenge): HTMLElement {
		const code = input("Code", { placeholder: "6 digits, a YubiKey touch or a backup code", autocomplete: "one-time-code" });
		const canUseKey = challenge.methods.includes("security-key");

		return card(
			"Second factor",
			`This account asks for one of: ${challenge.methods.join(", ")}.`,
			code.root,
			row(
				button(
					"Submit code",
					() => log.run("challenge.submit({ otp })", () => challenge.submit({ otp: code.value().replace(/\s/g, "") })).then(opened),
					"primary",
				),
				challenge.methods.includes("backup-code")
					? button("Use as backup code", () =>
							log.run("challenge.submit({ backupCode })", () => challenge.submit({ backupCode: code.value().trim() })).then(opened),
						)
					: null,
				canUseKey ? button("Use security key", () => log.run("challenge.useSecurityKey()", () => challenge.useSecurityKey(authenticate)).then(opened)) : null,
				button("Cancel", () => ((state.challenge = null), render()), "ghost"),
			),
		);
	}

	function signedIn(session: PasskySession): Child[] {
		const confirm = input("Master password", { type: "password", placeholder: "Asked again for sensitive actions", autocomplete: "current-password" });
		const password = () => confirm.value();

		return [
			summary(session, confirm.root, password),
			session.locked ? null : vault(session),
			session.locked ? null : security(session, password),
			session.locked ? null : danger(session, password),
		];
	}

	function summary(session: PasskySession, confirmField: HTMLElement, password: () => string): HTMLElement {
		const account = session.account;
		const factors = [
			account.secondFactor.totp ? "authenticator app" : null,
			account.secondFactor.yubikeys.length ? `${account.secondFactor.yubikeys.length} YubiKey` : null,
			account.secondFactor.securityKeys ? `${account.secondFactor.securityKeys} security key` : null,
		].filter(Boolean);

		return card(
			`Signed in as ${session.username}`,
			null,
			h(
				"div",
				{ class: "chips" },
				session.locked ? badge("Locked", "amber") : badge("Unlocked", "green"),
				session.kdf ? badge("Argon2id", "green") : badge("Legacy encryption", "amber"),
				session.locked ? null : badge(`${state.entries.length} of ${account.passwords.max ?? "unlimited"} items`),
				badge(factors.length ? factors.join(", ") : "No second factor", factors.length ? "green" : "gray"),
				account.premiumExpires ? badge(`Premium until ${account.premiumExpires.slice(0, 10)}`, "green") : null,
			),
			confirmField,
			row(
				session.locked
					? button(
							"Unlock",
							async () => {
								const unlocked = await log.run("session.unlock()", () => session.unlock(password()));
								if (unlocked) await loadVault();
							},
							"primary",
						)
					: button("Lock", () => lock(session)),
				button("Refresh", () => log.run("session.refresh()", () => session.refresh()).then(loadVault)),
				button("Take snapshot", () => log.run("session.snapshot()", async () => (state.snapshot = session.snapshot())).then(render)),
				button("Sign out", () => log.run("session.signOut()", () => session.signOut()).then(signedOutNow), "ghost"),
				button("Sign out everywhere", () => log.run("session.signOutEverywhere()", () => session.signOutEverywhere()).then(signedOutNow), "ghost"),
			),
		);
	}

	async function lock(session: PasskySession): Promise<void> {
		await log.run("session.lock()", async () => {
			session.lock();
			return "Keys wiped from memory";
		});
		state.entries = [];
		state.editing = null;
		render();
	}

	function signedOutNow(): void {
		state.session = null;
		state.entries = [];
		state.damaged = [];
		state.editing = null;
		state.totp = null;
		state.backupCodes = null;
		render();
	}

	function vault(session: PasskySession): HTMLElement {
		const editing = state.editing;
		const start = editing ?? emptyEntry();
		const kind = select("Type", entryKinds, start.kind);
		const website = input("Website or title", { value: start.website });
		const username = input("Username", { value: start.username });
		const password = input("Password", { value: start.password });
		const folder = input("Folder", { value: start.folder, placeholder: "None" });
		const message = textarea("Note", { value: start.message });
		const data = textarea("Content", { value: start.data, placeholder: "Text for notes, or JSON for keys and cards" });

		const fitKind = () => {
			const login = kind.value() === "login";
			username.root.hidden = !login;
			data.root.hidden = login;
		};
		kind.input.addEventListener("change", fitKind);
		fitKind();

		const entry = (): Entry => {
			const login = kind.value() === "login";
			return {
				...start,
				kind: kind.value() as EntryKind,
				website: website.value(),
				username: login ? username.value() : "",
				password: password.value(),
				folder: folder.value(),
				message: message.value(),
				data: login ? "" : data.value(),
			};
		};

		async function save(): Promise<void> {
			const next = entry();
			const changed = editing ? changes(editing, next) : {};
			if (editing && Object.keys(changed).length === 0) {
				state.editing = null;
				return render();
			}

			const done = editing
				? await log.run("session.changePasswords()", () => session.changePasswords([{ id: editing.id, ...changed }]).then(() => "Changed"))
				: await log.run("session.addPassword()", () => session.addPassword(next));
			if (!done) return;
			state.editing = null;
			await loadVault();
		}

		const form = h(
			"div",
			{ class: "editor" },
			h("h4", {}, editing ? `Edit ${editing.website}` : "Add an item"),
			h("div", { class: "grid" }, kind.root, website.root, username.root, password.root, folder.root),
			data.root,
			message.root,
			row(button(editing ? "Save changes" : "Add item", save, "primary"), editing ? button("Cancel", () => ((state.editing = null), render()), "ghost") : null),
		);

		const items = state.entries.length
			? h("ul", { class: "items" }, ...state.entries.map((stored) => item(session, stored)))
			: h("p", { class: "muted" }, "The vault is empty. Add an item below.");
		const damaged = state.damaged.length
			? h(
					"p",
					{ class: "warning" },
					`${state.damaged.length} items could not be decrypted: ${state.damaged.join(", ")}. They were changed on the server or belong to another key.`,
				)
			: null;

		return card(
			"Vault",
			"Every field is padded, encrypted with XChaCha20-Poly1305 and bound to its item before it is sent.",
			h("div", { class: "items-header" }, h("h4", {}, `Items (${state.entries.length})`), button("Reload", loadVault, "ghost")),
			damaged,
			items,
			form,
		);
	}

	function item(session: PasskySession, stored: StoredEntry): HTMLElement {
		const login = stored.kind === "login";
		const hiddenValue = login ? stored.password : stored.data;
		const secret = h("code", { class: "secret" }, "••••••••");
		let shown = false;

		return h(
			"li",
			{ class: "item" },
			h(
				"div",
				{ class: "item-main" },
				h(
					"div",
					{ class: "item-title" },
					stored.favorite ? h("span", { class: "star", title: "Favorite" }, "★") : null,
					h("strong", {}, stored.website),
					badge(stored.kind),
					stored.folder ? badge(stored.folder) : null,
				),
				h("div", { class: "muted small" }, login ? `${stored.username || "No username"} ` : "Content ", secret),
			),
			row(
				button(
					"Show",
					() => {
						shown = !shown;
						secret.textContent = shown ? hiddenValue || "(empty)" : "••••••••";
					},
					"ghost",
				),
				button(
					stored.favorite ? "Unfavorite" : "Favorite",
					() => log.run("session.setFavorite()", () => session.setFavorite(stored.id, !stored.favorite)).then(loadVault),
					"ghost",
				),
				button("Edit", () => ((state.editing = stored), render()), "ghost"),
				button("Delete", () => log.run("session.deletePassword()", () => session.deletePassword(stored.id)).then(loadVault), "ghost"),
			),
		);
	}

	function security(session: PasskySession, password: () => string): HTMLElement {
		const account = session.account;
		const code = input("Code from the app", { placeholder: "6 digits", inputmode: "numeric" });
		const yubiKey = input("YubiKey", { placeholder: "Touch the key" });
		const keyName = input("Security key name", { placeholder: "Blue key" });
		const nextPassword = input("New master password", { type: "password", autocomplete: "new-password" });
		const keyList = h("ul", { class: "items" });

		const afterCodes = (codes: string[] | null | undefined) => {
			if (codes) state.backupCodes = codes;
			return loadVault();
		};

		const totp = state.totp
			? h(
					"div",
					{ class: "setup" },
					h("p", { class: "small" }, "Add this secret to an authenticator app, then enter its code."),
					h("code", { class: "block" }, state.totp.secret),
					h("code", { class: "block small" }, state.totp.uri),
					code.root,
					row(
						button(
							"Confirm",
							() => log.run("session.confirmTotp()", () => session.confirmTotp(code.value())).then((codes) => ((state.totp = null), afterCodes(codes))),
							"primary",
						),
					),
				)
			: row(
					account.secondFactor.totp
						? button("Remove authenticator app", () => log.run("session.removeTotp()", () => session.removeTotp(password())).then(loadVault))
						: button("Set up authenticator app", () =>
								log.run("session.startTotp()", () => session.startTotp()).then((setup) => ((state.totp = setup ?? null), render())),
							),
				);

		async function listKeys(): Promise<void> {
			const keys = await log.run("session.securityKeys()", () => session.securityKeys());
			keyList.replaceChildren(
				...(keys ?? []).map((key) =>
					h(
						"li",
						{ class: "item" },
						h(
							"div",
							{ class: "item-main" },
							h("strong", {}, key.name),
							h(
								"div",
								{ class: "muted small" },
								`Added ${key.created.slice(0, 10)}, ${key.lastUsed ? `last used ${key.lastUsed.slice(0, 10)}` : "never used"}`,
							),
						),
						button("Remove", () => log.run("session.removeSecurityKey()", () => session.removeSecurityKey(key.id, password())).then(loadVault), "ghost"),
					),
				),
			);
		}

		return card(
			"Security",
			"Removing a second factor, replacing backup codes and changing the master password ask for the master password above.",
			h("h4", {}, "Authenticator app"),
			totp,
			h("h4", {}, "YubiKey"),
			yubiKey.root,
			row(
				button("Add YubiKey", () => log.run("session.addYubiKey()", () => session.addYubiKey(yubiKey.value())).then(afterCodes)),
				...account.secondFactor.yubikeys.map((id) =>
					button(`Remove ${id}`, () => log.run("session.removeYubiKey()", () => session.removeYubiKey(id, password())).then(loadVault), "ghost"),
				),
			),
			h("h4", {}, "Security keys"),
			isSupported() ? null : h("p", { class: "muted small" }, "This browser does not support security keys."),
			keyName.root,
			row(
				button("Add security key", () =>
					log.run("session.addSecurityKey()", () => session.addSecurityKey(keyName.value(), register)).then((added) => afterCodes(added?.backupCodes)),
				),
				button("List security keys", listKeys, "ghost"),
			),
			keyList,
			h("h4", {}, "Backup codes"),
			state.backupCodes ? h("div", { class: "codes" }, ...state.backupCodes.map((backup) => h("code", {}, backup))) : null,
			row(button("Replace backup codes", () => log.run("session.replaceBackupCodes()", () => session.replaceBackupCodes(password())).then(afterCodes))),
			h("h4", {}, "Master password"),
			nextPassword.root,
			row(
				button("Change master password", () =>
					log.run("session.changeMasterPassword()", () => session.changeMasterPassword(password(), nextPassword.value())).then(loadVault),
				),
				session.kdf
					? null
					: button("Upgrade to Argon2id", () => log.run("session.upgradeSecurity()", () => session.upgradeSecurity(password())).then(loadVault), "primary"),
			),
		);
	}

	function danger(session: PasskySession, password: () => string): HTMLElement {
		return card(
			"Danger zone",
			"Both actions ask for the master password above and can not be undone.",
			row(
				button("Delete every item", () => log.run("session.deleteAllPasswords()", () => session.deleteAllPasswords(password())).then(loadVault), "danger"),
				button(
					"Delete account",
					() =>
						log.run("session.deleteAccount()", () => session.deleteAccount(password()).then(() => "Account deleted")).then((done) => done && signedOutNow()),
					"danger",
				),
			),
		);
	}

	render();
	return root;
}

function changes(before: Entry, after: Entry): Partial<Entry> {
	const changed: Partial<Entry> = {};
	for (const field of Object.keys(after) as (keyof Entry)[]) if (after[field] !== before[field]) Object.assign(changed, { [field]: after[field] });
	return changed;
}
