import Blake2b from "@rabbit-company/blake2b";

import { fromHex, toBase64 } from "../encoding.ts";

const encoder = new TextEncoder();

export type Part = string | number | Uint8Array;

export function fromBase64(text: string): Uint8Array {
	if (typeof text !== "string" || !/^[A-Za-z0-9+/]*={0,2}$/.test(text) || text.length % 4 !== 0) throw new Error("invalid base64");

	return Uint8Array.from(atob(text), (character) => character.charCodeAt(0));
}

export function toBase64Url(bytes: Uint8Array): string {
	return toBase64(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function fromBase64Url(text: string): Uint8Array {
	if (typeof text !== "string" || !/^[A-Za-z0-9_-]*$/.test(text)) throw new Error("invalid base64url");
	const padded = text.replace(/-/g, "+").replace(/_/g, "/");

	return fromBase64(padded + "=".repeat((4 - (padded.length % 4)) % 4));
}

export function transcript(label: string, ...parts: Part[]): Uint8Array {
	const encoded = [label, ...parts].map((part) =>
		typeof part === "string" ? encoder.encode(part) : typeof part === "number" ? encoder.encode(String(part)) : part,
	);
	const result = new Uint8Array(encoded.reduce((size, part) => size + 4 + part.length, 0));
	let offset = 0;

	for (const part of encoded) {
		new DataView(result.buffer).setUint32(offset, part.length);
		result.set(part, offset + 4);
		offset += 4 + part.length;
	}

	return result;
}

export function digest(data: Uint8Array, key?: Uint8Array): Uint8Array {
	return fromHex(Blake2b.hash(data, key, 32));
}

export function equalBytes(left: Uint8Array, right: Uint8Array): boolean {
	let difference = left.length ^ right.length;
	for (let index = 0; index < Math.max(left.length, right.length); index += 1) difference |= (left[index] ?? 0) ^ (right[index] ?? 0);

	return difference === 0;
}

export function randomId(): string {
	return toBase64Url(crypto.getRandomValues(new Uint8Array(16)));
}

export { toBase64 };
