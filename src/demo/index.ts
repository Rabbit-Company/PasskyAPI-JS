import { Passky, PasskyServer, type ServerDetails } from "../passky.ts";
import { badge, button, h, input } from "./dom.ts";
import { legacyConsole } from "./legacy.ts";
import { requestLog } from "./log.ts";
import { restConsole } from "./rest.ts";

const log = requestLog();
const address = input("Server", {
	value: new URLSearchParams(location.search).get("server") ?? "http://localhost:8080",
	placeholder: "https://passky.example.com",
	spellcheck: "false",
});
const server = () => address.value().trim();
const details = h("div", { class: "chips" });

function describe(info: ServerDetails): void {
	details.replaceChildren(
		badge(`Passky Server ${info.version}`, "green"),
		badge(info.location),
		badge(`${info.accounts.count} of ${info.accounts.max ?? "unlimited"} accounts`),
		info.features.securityKeys ? badge("Security keys", "green") : badge("No security keys"),
	);
}

async function check(): Promise<void> {
	details.replaceChildren();
	const info = await log.run("passky.info()", () => new Passky(server()).info());
	if (info) return describe(info);

	const legacy = await log.run("server.getInfo()", () => new PasskyServer(server()).getInfo());
	if (legacy && "version" in legacy) details.replaceChildren(badge(`Passky Server ${legacy.version}`, "amber"), badge("Legacy API only", "amber"));
}

const panels = { rest: restConsole(server, log), legacy: legacyConsole(server, log) };
const tabs = Object.entries({ rest: "REST API", legacy: "Legacy API" }).map(([name, label]) =>
	h("button", { type: "button", role: "tab", class: "tab", "data-tab": name, onclick: () => choose(name as keyof typeof panels) }, label),
);

function choose(name: keyof typeof panels): void {
	for (const tab of tabs) tab.setAttribute("aria-selected", String(tab.dataset.tab === name));
	for (const [panel, element] of Object.entries(panels)) element.hidden = panel !== name;
}

document.body.replaceChildren(
	h(
		"div",
		{ class: "layout" },
		h(
			"main",
			{ class: "main" },
			h(
				"header",
				{ class: "hero" },
				h(
					"div",
					{ class: "brand" },
					h("h1", {}, "PasskyAPI-JS"),
					h(
						"p",
						{ class: "muted" },
						"Try every call of @rabbit-company/passky-api against your own Passky Server. Nothing leaves this page except the requests to that server.",
					),
				),
				h(
					"nav",
					{ class: "links" },
					h("a", { href: "https://github.com/Rabbit-Company/PasskyAPI-JS", target: "_blank", rel: "noopener" }, "GitHub"),
					h("a", { href: "https://www.npmjs.com/package/@rabbit-company/passky-api", target: "_blank", rel: "noopener" }, "npm"),
					h("a", { href: "https://jsr.io/@rabbit-company/passky-api", target: "_blank", rel: "noopener" }, "JSR"),
				),
			),
			h("section", { class: "card server" }, h("div", { class: "server-row" }, address.root, button("Check server", check, "primary")), details),
			h("div", { class: "tabs", role: "tablist" }, ...tabs),
			panels.rest,
			panels.legacy,
		),
		log.root,
	),
);

choose("rest");
