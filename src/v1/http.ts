import { REQUEST_TIMEOUT, readText } from "../http.ts";
import Validate from "../validate.ts";
import type { ProofSigner } from "./device.ts";
import { PasskyApiError, invalidInput, invalidResponse } from "./errors.ts";

export type Method = "GET" | "POST" | "PUT" | "PATCH" | "DELETE";

export interface CallOptions {
	body?: unknown;
	token?: string;
	/** Signs the request for a session bound to a device key. */
	proof?: ProofSigner;
}

export function apiBase(server: string): URL {
	const url = Validate.serverUrl(server);
	if (!url) throw new PasskyApiError("INVALID_SERVER_URL", "Server address is invalid.");

	url.pathname = `${url.pathname.replace(/\/+$/, "")}/api/v1/`;
	return url;
}

function readError(body: unknown): { code: string; message: string; details: Record<string, unknown> } | null {
	const error = (body as { error?: unknown } | null)?.error as Record<string, unknown> | undefined;
	if (!error || typeof error.code !== "string" || typeof error.message !== "string") return null;

	const details = error.details && typeof error.details === "object" && !Array.isArray(error.details) ? (error.details as Record<string, unknown>) : {};
	return { code: error.code, message: error.message, details };
}

/** Sends a request and returns the response as it came. Throws only when the server can not be reached. */
export async function send(base: URL, method: Method, path: string, options: CallOptions = {}): Promise<Response> {
	const url = new URL(path, base);
	// The token and the proof only ever go to the server's API, whatever path a caller passes.
	if (url.origin !== base.origin || !url.pathname.startsWith(base.pathname)) throw invalidInput("path", "The request path is outside the Passky API.");
	const body = options.body === undefined ? undefined : JSON.stringify(options.body);
	const headers = new Headers({ Accept: "application/json" });
	if (options.token) headers.set("Authorization", `Bearer ${options.token}`);
	if (body !== undefined) headers.set("Content-Type", "application/json");
	// The proof covers the path after /api/v1/, so a proxy that serves Passky under another path does not break it.
	if (options.proof) headers.set("Passky-Proof", await options.proof(method, url.pathname.slice(base.pathname.length) + url.search, body ?? ""));

	try {
		return await fetch(url, {
			method,
			headers,
			...(body === undefined ? {} : { body }),
			credentials: "omit",
			redirect: "error",
			signal: AbortSignal.timeout(REQUEST_TIMEOUT),
		});
	} catch {
		throw new PasskyApiError("SERVER_UNREACHABLE", "Server is unreachable.");
	}
}

export async function call(base: URL, method: Method, path: string, options: CallOptions = {}): Promise<any> {
	const response = await send(base, method, path, options);

	const text = await readText(response);
	if (text === null) throw invalidResponse();

	let body: unknown = null;
	if (text !== "") {
		try {
			body = JSON.parse(text);
		} catch {
			if (response.status === 404) throw new PasskyApiError("UNSUPPORTED_SERVER", "This server does not support Passky 10 yet.", 404);
			throw invalidResponse();
		}
	}

	if (response.ok) return body;

	const error = readError(body);
	if (!error) throw response.status === 404 ? new PasskyApiError("UNSUPPORTED_SERVER", "This server does not support Passky 10 yet.", 404) : invalidResponse();

	throw new PasskyApiError(error.code, error.message, response.status, error.details);
}
