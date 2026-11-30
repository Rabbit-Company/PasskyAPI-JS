import { ErrorCode, PasskyApiError, PasskyError, PasskySession, SecondFactorChallenge } from "../passky.ts";
import { button, h } from "./dom.ts";

const hidden = new Set(["token", "authenticationHash", "check", "key", "secret", "uri"]);

function shorten(value: unknown): unknown {
	if (value instanceof Uint8Array) return `${value.length} bytes`;
	if (typeof value === "string" && value.length > 12) return `${value.slice(0, 8)}…`;
	return value === null || value === undefined ? value : "…";
}

function summary(name: string, value: unknown): unknown {
	if (hidden.has(name)) return shorten(value);
	if (value instanceof Uint8Array) return `${value.length} bytes`;
	if (value instanceof PasskySession) return { session: value.username, locked: value.locked };
	if (value instanceof SecondFactorChallenge) return { secondFactor: value.methods };
	if (name === "encrypted" && Array.isArray(value)) return `${value.length} encrypted items`;
	return value;
}

function readable(value: unknown): string {
	return JSON.stringify(value, summary, 2) ?? "undefined";
}

function failure(error: unknown): Record<string, unknown> {
	if (error instanceof PasskyApiError) return { code: error.code, message: error.message, status: error.status, details: error.details };
	if (error instanceof PasskyError) return { code: ErrorCode[error.code], message: error.message };
	return { message: error instanceof Error ? error.message : String(error) };
}

function isLegacyFailure(value: unknown): boolean {
	return typeof value === "object" && value !== null && "error" in value && typeof value.error === "number" && value.error !== ErrorCode.SUCCESS;
}

export interface Log {
	root: HTMLElement;
	run<T>(title: string, work: () => Promise<T>): Promise<T | undefined>;
}

export function requestLog(): Log {
	const list = h("ol", { class: "log-list" });
	const empty = h("p", { class: "muted log-empty" }, "Every call shows up here with its result. Tokens, hashes and keys are shortened.");
	let count = 0;

	const root = h(
		"aside",
		{ class: "log" },
		h(
			"header",
			{ class: "log-header" },
			h("h2", {}, "Requests"),
			button("Clear", () => (list.replaceChildren(), (empty.hidden = false)), "ghost"),
		),
		empty,
		list,
	);

	function add(title: string, ok: boolean, milliseconds: number, body: unknown): void {
		count += 1;
		empty.hidden = true;
		const entry = h(
			"li",
			{ class: `log-entry ${ok ? "ok" : "failed"}` },
			h("div", { class: "log-title" }, h("span", { class: "log-dot" }), h("strong", {}, title), h("span", { class: "muted" }, `#${count} ${milliseconds} ms`)),
			h("pre", {}, readable(body)),
		);
		list.prepend(entry);
	}

	return {
		root,
		async run(title, work) {
			const started = performance.now();
			try {
				const result = await work();
				add(title, !isLegacyFailure(result), Math.round(performance.now() - started), result ?? "done");
				return result;
			} catch (error) {
				add(title, false, Math.round(performance.now() - started), failure(error));
				return undefined;
			}
		},
	};
}
