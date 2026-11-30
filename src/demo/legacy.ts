import {
	ErrorCode,
	PasskyServer,
	createKdf,
	decryptEntries,
	deriveKeys,
	emptyEntry,
	encryptEntry,
	type Entry,
	type Session,
	type StoredEncryptedEntry,
	type StoredEntry,
	type VaultKey,
} from "../passky.ts";
import { badge, button, card, h, input, nodes, row, textarea, type Child } from "./dom.ts";
import type { Log } from "./log.ts";

interface SignedIn {
	api: PasskyServer;
	session: Session;
	vaultKey: VaultKey;
	kdf: string | null;
}

export function legacyConsole(server: () => string, log: Log): HTMLElement {
	const root = h("div", { class: "stack" });
	let account: SignedIn | null = null;
	let entries: StoredEntry[] = [];
	let damaged: number[] = [];
	let editing: StoredEntry | null = null;

	const render = () => root.replaceChildren(...nodes(account ? signedIn(account) : signedOut()));

	async function show(encrypted: StoredEncryptedEntry[]): Promise<void> {
		const vault = await decryptEntries(encrypted, account!.vaultKey);
		entries = vault.entries;
		damaged = vault.damaged;
		render();
	}

	async function reload(): Promise<void> {
		const result = await log.run("server.getPasswords()", () => account!.api.getPasswords(account!.session));
		if (result?.error === ErrorCode.SUCCESS) await show(result.passwords);
	}

	function signedOut(): Child[] {
		const username = input("Username", { autocomplete: "username" });
		const email = input("Email", { type: "email", placeholder: "Only needed to register" });
		const password = input("Master password", { type: "password", autocomplete: "current-password" });
		const otp = input("Two factor code", { placeholder: "Only when the account uses one", autocomplete: "one-time-code" });

		async function create(): Promise<void> {
			const api = new PasskyServer(server());
			const kdf = createKdf();
			const keys = await deriveKeys(username.value(), password.value(), kdf);
			await log.run("server.createAccount()", () => api.createAccount(username.value(), keys.authenticationHash, email.value(), kdf));
		}

		async function signIn(): Promise<void> {
			const api = new PasskyServer(server());
			const found = await log.run("server.getKdf()", () => api.getKdf(username.value()));
			if (found?.error !== ErrorCode.SUCCESS) return;

			const keys = await deriveKeys(username.value(), password.value(), found.kdf);
			const login = await log.run("server.getToken()", () => api.getToken(username.value(), keys.authenticationHash, otp.value().replace(/\s/g, "")));
			if (login?.error !== ErrorCode.SUCCESS) return;

			account = { api, session: { username: username.value().toLowerCase(), token: login.token }, vaultKey: keys.vaultKey, kdf: found.kdf };
			await show(login.passwords);
		}

		return [
			card(
				"Account",
				"The legacy ?action= API works with every Passky Server. Use the REST API for Passky Server 10 and newer.",
				h("div", { class: "grid" }, username.root, email.root, password.root, otp.root),
				row(button("Sign in", signIn, "primary"), button("Create account", create)),
			),
		];
	}

	function signedIn(current: SignedIn): Child[] {
		const start = editing ?? emptyEntry();
		const website = input("Website", { value: start.website });
		const username = input("Username", { value: start.username });
		const password = input("Password", { value: start.password });
		const folder = input("Folder", { value: start.folder, placeholder: "None" });
		const message = textarea("Note", { value: start.message });
		const entry = (): Entry => ({
			...start,
			website: website.value(),
			username: username.value(),
			password: password.value(),
			folder: folder.value(),
			message: message.value(),
		});

		async function save(): Promise<void> {
			const sealed = await log.run("encryptEntry()", () => encryptEntry(entry(), current.vaultKey));
			if (!sealed) return;

			const result = editing
				? await log.run("server.editPassword()", () => current.api.editPassword(current.session, { ...sealed, id: editing!.id }))
				: await log.run("server.savePassword()", () => current.api.savePassword(current.session, sealed));
			if (result?.error !== ErrorCode.SUCCESS) return;

			editing = null;
			await reload();
		}

		function signOut(): void {
			account = null;
			entries = [];
			editing = null;
			render();
		}

		return [
			card(
				`Signed in as ${current.session.username}`,
				null,
				h("div", { class: "chips" }, current.kdf ? badge("Argon2id", "green") : badge("Legacy encryption", "amber"), badge(`${entries.length} items`)),
				row(
					button("Reload", reload),
					button("Delete every item", () => log.run("server.deletePasswords()", () => current.api.deletePasswords(current.session)).then(reload), "danger"),
					button(
						"Delete account",
						async () => {
							const result = await log.run("server.deleteAccount()", () => current.api.deleteAccount(current.session));
							if (result?.error === ErrorCode.SUCCESS) signOut();
						},
						"danger",
					),
					button("Sign out", signOut, "ghost"),
				),
			),
			card(
				"Vault",
				null,
				h(
					"div",
					{ class: "editor" },
					h("div", { class: "grid" }, website.root, username.root, password.root, folder.root),
					message.root,
					row(button(editing ? "Save changes" : "Add item", save, "primary"), editing ? button("Cancel", () => ((editing = null), render()), "ghost") : null),
				),
				damaged.length ? h("p", { class: "warning" }, `${damaged.length} items could not be decrypted: ${damaged.join(", ")}.`) : null,
				entries.length
					? h(
							"ul",
							{ class: "items" },
							...entries.map((stored) =>
								h(
									"li",
									{ class: "item" },
									h(
										"div",
										{ class: "item-main" },
										h("div", { class: "item-title" }, h("strong", {}, stored.website), stored.folder ? badge(stored.folder) : null),
										h("div", { class: "muted small" }, stored.username),
									),
									row(
										button("Edit", () => ((editing = stored), render()), "ghost"),
										button(
											"Delete",
											() => log.run("server.deletePassword()", () => current.api.deletePassword(current.session, stored.id)).then(reload),
											"ghost",
										),
									),
								),
							),
						)
					: h("p", { class: "muted" }, "The vault is empty."),
			),
		];
	}

	render();
	return root;
}
