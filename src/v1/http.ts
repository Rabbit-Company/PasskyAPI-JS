import { REQUEST_TIMEOUT, readText } from "../http.ts";
import Validate from "../validate.ts";
import { PasskyApiError, invalidResponse } from "./errors.ts";

export type Method = "GET" | "POST" | "PUT" | "PATCH" | "DELETE";

export interface CallOptions {
	body?: unknown;
	token?: string;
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

export async function call(base: URL, method: Method, path: string, options: CallOptions = {}): Promise<any> {
	const headers = new Headers({ Accept: "application/json" });
	if (options.token) headers.set("Authorization", `Bearer ${options.token}`);
	if (options.body !== undefined) headers.set("Content-Type", "application/json");

	let response: Response;
	try {
		response = await fetch(new URL(path, base), {
			method,
			headers,
			...(options.body === undefined ? {} : { body: JSON.stringify(options.body) }),
			credentials: "omit",
			redirect: "error",
			signal: AbortSignal.timeout(REQUEST_TIMEOUT),
		});
	} catch {
		throw new PasskyApiError("SERVER_UNREACHABLE", "Server is unreachable.");
	}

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
