const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

function base32(secret: string): Uint8Array<ArrayBuffer> {
	let bits = "";
	for (const character of secret.replace(/=+$/, "").toUpperCase()) bits += alphabet.indexOf(character).toString(2).padStart(5, "0");

	return Uint8Array.from(bits.match(/.{8}/g) ?? [], (byte) => parseInt(byte, 2));
}

export async function totp(secret: string, time = Date.now()): Promise<string> {
	const counter = new DataView(new ArrayBuffer(8));
	counter.setBigUint64(0, BigInt(Math.floor(time / 30_000)));

	const key = await crypto.subtle.importKey("raw", base32(secret), { name: "HMAC", hash: "SHA-1" }, false, ["sign"]);
	const hash = new Uint8Array(await crypto.subtle.sign("HMAC", key, counter.buffer));
	const offset = hash[hash.length - 1]! & 0x0f;
	const code = (((hash[offset]! & 0x7f) << 24) | (hash[offset + 1]! << 16) | (hash[offset + 2]! << 8) | hash[offset + 3]!) % 1_000_000;

	return String(code).padStart(6, "0");
}
