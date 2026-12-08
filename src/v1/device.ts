import { X448 } from "@rabbit-company/curve448";
import MlKem from "@rabbit-company/ml-kem";

import { PasskyApiError } from "./errors.ts";

/**
 * The key a device-bound session makes its proofs with, as {@link PasskySession.snapshot} saves it. Store the snapshot
 * only where the platform keeps secrets safe.
 */
export interface StoredDeviceKey {
	/** The 64 byte HMAC-SHA-512 key, base64url. */
	macKey: string;
}

/** Signs a request: gets the method, the path after `/api/v1/` with its query, and the body as sent. */
export type ProofSigner = (method: string, path: string, body: string) => Promise<string>;

const KEM = MlKem.ML_KEM_1024;
const MAC_KEY_LENGTH = 64;
const encoder = new TextEncoder();

function toBase64Url(bytes: Uint8Array): string {
	let binary = "";
	for (const byte of bytes) binary += String.fromCharCode(byte);
	return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function fromBase64Url(text: string): Uint8Array<ArrayBuffer> {
	const padded = text
		.replace(/-/g, "+")
		.replace(/_/g, "/")
		.padEnd(Math.ceil(text.length / 4) * 4, "=");
	return Uint8Array.from(atob(padded), (character) => character.charCodeAt(0));
}

function concat(...parts: Uint8Array[]): Uint8Array<ArrayBuffer> {
	const joined = new Uint8Array(parts.reduce((total, part) => total + part.length, 0));
	let offset = 0;
	for (const part of parts) {
		joined.set(part, offset);
		offset += part.length;
	}
	return joined;
}

async function sha512(data: Uint8Array): Promise<Uint8Array<ArrayBuffer>> {
	return new Uint8Array(await crypto.subtle.digest("SHA-512", new Uint8Array(data)));
}

const hex = (bytes: Uint8Array) => [...bytes].map((byte) => byte.toString(16).padStart(2, "0")).join("");

function invalidResponse(): PasskyApiError {
	return new PasskyApiError("INVALID_RESPONSE", "Server sent an invalid response.");
}

/**
 * The first half of binding a session to this device: a hybrid X448 and ML-KEM-1024 key pair. Its public key goes
 * with the sign in, and {@link DeviceKeyExchange.complete} turns the server's answer into the session's MAC key. The
 * MAC key never crosses the network, and stays secret while either X448 or ML-KEM-1024 holds.
 */
export class DeviceKeyExchange {
	private constructor(
		private readonly x448: { publicKey: Uint8Array; secretKey: Uint8Array },
		private readonly kem: { publicKey: Uint8Array; secretKey: Uint8Array },
	) {}

	/** Whether this runtime can bind sessions. Browsers offer WebCrypto only on HTTPS pages and localhost. */
	static get supported(): boolean {
		return typeof crypto !== "undefined" && typeof crypto.subtle?.deriveBits === "function";
	}

	/** Creates the key pairs. */
	static async start(): Promise<DeviceKeyExchange> {
		return new DeviceKeyExchange(await X448.generateKeyPair(), await KEM.generateKeyPair());
	}

	/** The public key to send as `deviceKey`: X448 followed by ML-KEM-1024, base64url. */
	get publicKey(): string {
		return toBase64Url(concat(this.x448.publicKey, this.kem.publicKey));
	}

	/**
	 * Derives the MAC key from the server's `deviceCiphertext` and wipes the private keys.
	 *
	 * @throws {PasskyApiError} With `INVALID_RESPONSE` when the ciphertext is damaged.
	 */
	async complete(ciphertext: unknown): Promise<DeviceKey> {
		if (typeof ciphertext !== "string" || !/^[A-Za-z0-9_-]+$/.test(ciphertext)) throw invalidResponse();
		const bytes = fromBase64Url(ciphertext);
		if (bytes.length !== X448.PUBLIC_KEY_LENGTH + KEM.CIPHERTEXT_LENGTH) throw invalidResponse();
		const serverX448 = bytes.slice(0, X448.PUBLIC_KEY_LENGTH);
		const kemCiphertext = bytes.slice(X448.PUBLIC_KEY_LENGTH);

		let x448Secret: Uint8Array | null = null;
		let kemSecret: Uint8Array | null = null;
		let ikm: Uint8Array<ArrayBuffer> | null = null;
		try {
			x448Secret = await X448.sharedSecret(this.x448.secretKey, serverX448);
			// An all-zero secret means a low-order key, which would let an attacker fix that half of the secret.
			if (x448Secret.every((byte) => byte === 0)) throw invalidResponse();
			kemSecret = await KEM.decapsulate(kemCiphertext, this.kem.secretKey);
			ikm = concat(kemSecret, x448Secret);
			const info = concat(this.x448.publicKey, serverX448, await sha512(this.kem.publicKey), await sha512(kemCiphertext));
			const key = await crypto.subtle.importKey("raw", ikm, "HKDF", false, ["deriveBits"]);
			const bits = await crypto.subtle.deriveBits(
				{ name: "HKDF", hash: "SHA-512", salt: encoder.encode("passky-device-binding-v1"), info },
				key,
				MAC_KEY_LENGTH * 8,
			);
			const macKey = new Uint8Array(bits);
			const device = new DeviceKey({ macKey: toBase64Url(macKey) });
			macKey.fill(0);
			return device;
		} catch (error) {
			throw error instanceof PasskyApiError ? error : invalidResponse();
		} finally {
			x448Secret?.fill(0);
			kemSecret?.fill(0);
			ikm?.fill(0);
			this.wipe();
		}
	}

	/** Wipes the private keys. */
	wipe(): void {
		this.x448.secretKey.fill(0);
		this.kem.secretKey.fill(0);
	}
}

/**
 * The MAC key of a session bound to this device. The server keeps the same key, encrypted, and asks every request of
 * the session for a one-time HMAC-SHA-512 proof, so a token that leaks without the key can not be used.
 */
export class DeviceKey {
	#key: Promise<CryptoKey> | null = null;
	/** How far the server's clock is ahead of this device's, in milliseconds. */
	clockOffset = 0;

	constructor(readonly stored: StoredDeviceKey) {}

	/**
	 * Restores a key saved in a snapshot.
	 *
	 * @throws {PasskyApiError} With `INVALID_SNAPSHOT` when the key is damaged.
	 */
	static restore(value: unknown): DeviceKey {
		const macKey = (value as StoredDeviceKey | null)?.macKey;
		if (typeof macKey !== "string" || !/^[A-Za-z0-9_-]{86}$/.test(macKey)) throw new PasskyApiError("INVALID_SNAPSHOT", "The saved session is damaged.");
		return new DeviceKey({ macKey });
	}

	#hmac(): Promise<CryptoKey> {
		// Imported once and not extractable from then on.
		this.#key ??= crypto.subtle.importKey("raw", fromBase64Url(this.stored.macKey), { name: "HMAC", hash: "SHA-512" }, false, ["sign"]);
		return this.#key;
	}

	/**
	 * Makes the proof for one request of the session that `token` belongs to.
	 *
	 * @returns The value of the `Passky-Proof` header.
	 */
	async proof(token: string, method: string, path: string, body: string): Promise<string> {
		const time = String(Math.floor((Date.now() + this.clockOffset) / 1000));
		const nonce = toBase64Url(crypto.getRandomValues(new Uint8Array(16)));
		const message = ["passky-proof-v1", method, path, time, nonce, hex(await sha512(encoder.encode(token))), hex(await sha512(encoder.encode(body)))].join(
			"\n",
		);
		const mac = new Uint8Array(await crypto.subtle.sign("HMAC", await this.#hmac(), encoder.encode(message)));

		return `v1.${time}.${nonce}.${toBase64Url(mac)}`;
	}

	/**
	 * Takes the server time from an error about a proof, so the next proof uses the server's clock.
	 *
	 * @returns `true` when the error was about a proof and the request may be sent again.
	 */
	correct(error: unknown): boolean {
		if (!(error instanceof PasskyApiError) || error.status !== 401) return false;
		const { reason, serverTime } = error.details;
		if (typeof reason !== "string" || !reason.startsWith("PROOF_") || typeof serverTime !== "number" || !Number.isFinite(serverTime)) return false;

		this.clockOffset = serverTime - Date.now();
		return true;
	}

	/** Takes the server time a sign in answered with. */
	synchronize(serverTime: unknown): void {
		if (typeof serverTime === "number" && Number.isFinite(serverTime)) this.clockOffset = serverTime - Date.now();
	}
}
