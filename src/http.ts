import { ErrorCode, errorMessage } from "./errors.ts";
import Validate from "./validate.ts";

/** The result of a legacy API call that failed. */
export interface Failure {
	/** Why the call failed. Never {@link ErrorCode.SUCCESS}. */
	error: Exclude<ErrorCode, ErrorCode.SUCCESS>;
	/** A readable description of the error. */
	info: string;
}

/**
 * The result of a legacy API call: either success with the extra fields `T`, or a {@link Failure}.
 *
 * @example
 * ```ts
 * import { ErrorCode, PasskyServer } from "@rabbit-company/passky-api";
 *
 * const result = await new PasskyServer("https://eu.passky.org").getInfo();
 * if (result.error === ErrorCode.SUCCESS) console.log(result.version);
 * ```
 */
export type Result<T extends object = object> = ({ error: ErrorCode.SUCCESS; info: string } & T) | Failure;

export type RawResponse = Record<string, unknown> & { error: number; info: string };

export interface RequestOptions {
	credentials?: { username: string; password: string };
	fields?: Record<string, string>;
	json?: unknown;
}

export const REQUEST_TIMEOUT = 30_000;

export const MAX_RESPONSE_SIZE = 128 * 1024 * 1024;

export async function readText(response: Response): Promise<string | null> {
	if (Number(response.headers.get("Content-Length")) > MAX_RESPONSE_SIZE) {
		await response.body?.cancel().catch(() => undefined);
		return null;
	}
	if (!response.body) return "";

	const reader = response.body.getReader();
	const chunks: Uint8Array[] = [];
	let size = 0;

	try {
		for (let part = await reader.read(); !part.done; part = await reader.read()) {
			size += part.value.length;
			if (size > MAX_RESPONSE_SIZE) {
				await reader.cancel().catch(() => undefined);
				return null;
			}
			chunks.push(part.value);
		}
	} catch {
		return null;
	}

	const body = new Uint8Array(size);
	let offset = 0;
	for (const chunk of chunks) {
		body.set(chunk, offset);
		offset += chunk.length;
	}

	return new TextDecoder().decode(body);
}

export function failure(error: Failure["error"], info = errorMessage(error)): Failure {
	return { error, info };
}

export function isFailure(response: RawResponse | Failure, ...accepted: ErrorCode[]): response is Failure {
	return response.error !== ErrorCode.SUCCESS && !accepted.includes(response.error);
}

export async function request(server: string, action: string, options: RequestOptions = {}): Promise<RawResponse | Failure> {
	const url = Validate.serverUrl(server);
	if (!url) return failure(ErrorCode.INVALID_SERVER_URL);

	url.searchParams.set("action", action);

	const headers = new Headers();
	let body: string | undefined;

	if (options.credentials) {
		headers.set("Authorization", `Basic ${btoa(`${options.credentials.username}:${options.credentials.password}`)}`);
	}

	if (options.json !== undefined) {
		headers.set("Content-Type", "application/json");
		body = JSON.stringify(options.json);
	} else if (options.fields) {
		headers.set("Content-Type", "application/x-www-form-urlencoded");
		body = new URLSearchParams(options.fields).toString();
	}

	let response: Response;

	try {
		response = await fetch(url, {
			method: body === undefined && !options.credentials ? "GET" : "POST",
			headers,
			body,
			credentials: "omit",
			redirect: "error",
			signal: AbortSignal.timeout(REQUEST_TIMEOUT),
		});
	} catch {
		return failure(ErrorCode.SERVER_UNREACHABLE);
	}

	const text = await readText(response);
	if (text === null) return failure(ErrorCode.INVALID_RESPONSE);

	let parsed: unknown;

	try {
		parsed = JSON.parse(text);
	} catch {
		return failure(ErrorCode.INVALID_RESPONSE);
	}

	if (!isRawResponse(parsed)) return failure(ErrorCode.INVALID_RESPONSE);

	return parsed;
}

function isRawResponse(value: unknown): value is RawResponse {
	if (!value || typeof value !== "object") return false;

	const candidate = value as Record<string, unknown>;

	return Number.isInteger(candidate.error) && typeof candidate.info === "string";
}
