export function fromHex(hex: string): Uint8Array {
	if (!/^(?:[a-f0-9]{2})*$/i.test(hex)) throw new Error("invalid hex");

	return Uint8Array.from(hex.match(/../g) ?? [], (byte) => parseInt(byte, 16));
}

export function toBase64(bytes: Uint8Array): string {
	let binary = "";
	for (const byte of bytes) binary += String.fromCharCode(byte);

	return btoa(binary);
}
