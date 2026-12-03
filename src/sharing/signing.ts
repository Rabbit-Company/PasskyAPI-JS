import Ed25519 from "@rabbit-company/ed25519";
import MlDsa from "@rabbit-company/ml-dsa";

import { transcript } from "./bytes.ts";

/**
 * Hybrid signatures for sharing: Ed25519 and ML-DSA-87 (FIPS 204) sign the same message, and a signature is valid only
 * when both parts verify. Forging one needs both algorithms broken, so signatures made today stay trustworthy even if
 * 256-bit elliptic curves fall to a classical attack or a quantum computer.
 *
 * - Public key: the Ed25519 public key followed by the ML-DSA-87 public key.
 * - Secret key: the Ed25519 secret key followed by the ML-DSA-87 seed.
 * - Signature: the Ed25519 signature followed by the ML-DSA-87 signature.
 */

/** Length of a hybrid public key in bytes. */
export const SIGNING_KEY_LENGTH = Ed25519.PUBLIC_KEY_LENGTH + MlDsa.ML_DSA_87.PUBLIC_KEY_LENGTH;
/** Length of a hybrid secret key in bytes. */
export const SIGNING_SECRET_LENGTH = Ed25519.SECRET_KEY_LENGTH + MlDsa.SECRET_KEY_LENGTH;
/** Length of a hybrid signature in bytes. */
export const SIGNATURE_LENGTH = Ed25519.SIGNATURE_LENGTH + MlDsa.ML_DSA_87.SIGNATURE_LENGTH;

const LABEL = "passky-hybrid-signature-v2";
const CONTEXT = "passky-sharing-v2";

function concat(left: Uint8Array, right: Uint8Array): Uint8Array {
	const result = new Uint8Array(left.length + right.length);
	result.set(left);
	result.set(right, left.length);
	return result;
}

/** Both algorithms sign this, so a part can not be cut out and reused under another label or scheme. */
function signed(message: Uint8Array): Uint8Array {
	return transcript(LABEL, message);
}

/**
 * Creates a hybrid signing key pair.
 *
 * @returns The public key to share and the secret key to keep private.
 */
export async function generateSigningKeys(): Promise<{ publicKey: Uint8Array; secretKey: Uint8Array }> {
	const classic = await Ed25519.generateKeyPair();
	const quantum = await MlDsa.ML_DSA_87.generateKeyPair();

	return { publicKey: concat(classic.publicKey, quantum.publicKey), secretKey: concat(classic.secretKey, quantum.secretKey) };
}

/**
 * Computes the hybrid public key of a hybrid secret key.
 *
 * @param secretKey - The hybrid secret key.
 * @returns The hybrid public key.
 */
export async function signingPublicKey(secretKey: Uint8Array): Promise<Uint8Array> {
	if (secretKey.length !== SIGNING_SECRET_LENGTH) throw new Error(`secret key must be ${SIGNING_SECRET_LENGTH} bytes`);

	return concat(
		await Ed25519.publicKey(secretKey.subarray(0, Ed25519.SECRET_KEY_LENGTH)),
		await MlDsa.ML_DSA_87.publicKey(secretKey.subarray(Ed25519.SECRET_KEY_LENGTH)),
	);
}

/**
 * Signs a message with both algorithms.
 *
 * @param message - The message.
 * @param secretKey - The hybrid secret key.
 * @returns The hybrid signature.
 */
export async function hybridSign(message: Uint8Array, secretKey: Uint8Array): Promise<Uint8Array> {
	if (secretKey.length !== SIGNING_SECRET_LENGTH) throw new Error(`secret key must be ${SIGNING_SECRET_LENGTH} bytes`);
	const data = signed(message);

	return concat(
		await Ed25519.sign(data, secretKey.subarray(0, Ed25519.SECRET_KEY_LENGTH)),
		await MlDsa.ML_DSA_87.sign(data, secretKey.subarray(Ed25519.SECRET_KEY_LENGTH), { context: CONTEXT }),
	);
}

/**
 * Checks a hybrid signature. Both parts must verify.
 *
 * @param signature - The hybrid signature.
 * @param message - The signed message.
 * @param publicKey - The signer's hybrid public key.
 * @returns `true` only when both signatures are valid.
 */
export async function hybridVerify(signature: Uint8Array, message: Uint8Array, publicKey: Uint8Array): Promise<boolean> {
	if (signature.length !== SIGNATURE_LENGTH || publicKey.length !== SIGNING_KEY_LENGTH) return false;
	const data = signed(message);
	const [classic, quantum] = await Promise.all([
		Ed25519.verify(signature.subarray(0, Ed25519.SIGNATURE_LENGTH), data, publicKey.subarray(0, Ed25519.PUBLIC_KEY_LENGTH)),
		MlDsa.ML_DSA_87.verify(signature.subarray(Ed25519.SIGNATURE_LENGTH), data, publicKey.subarray(Ed25519.PUBLIC_KEY_LENGTH), { context: CONTEXT }),
	]);

	return classic && quantum;
}
