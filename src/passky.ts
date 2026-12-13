/**
 * A client for Passky servers. Keys are derived from the master password on the device with Argon2id, and every
 * vault item is encrypted with XChaCha20-Poly1305 before it is sent, so the server never sees a password.
 *
 * Use {@link Passky} for the `/api/v1` REST API of Passky Server 10 and newer, and {@link PasskyServer} for the
 * legacy API of older servers.
 *
 * @example Sign in and read the vault
 * ```ts
 * import { Passky } from "@rabbit-company/passky-api";
 *
 * const passky = new Passky("https://eu.passky.org");
 * const result = await passky.signIn("ana.novak", "4d7f2a9c1e8b");
 * const session = result.session ?? (await result.secondFactor.submit({ otp: "492039" }));
 *
 * const { entries, damaged } = await session.passwords();
 * ```
 *
 * @example Add an item
 * ```ts
 * import { emptyEntry, Passky } from "@rabbit-company/passky-api";
 *
 * const { session } = await new Passky("https://eu.passky.org").signIn("ana.novak", "4d7f2a9c1e8b");
 * await session?.addPassword(emptyEntry({ website: "github.com", username: "ana.novak", password: "9f3b7c21d6e4" }));
 * ```
 *
 * @example Handle errors
 * ```ts
 * import { Passky, PasskyApiError } from "@rabbit-company/passky-api";
 *
 * try {
 * 	await new Passky("https://eu.passky.org").signIn("ana.novak", "4d7f2a9c1e8c");
 * } catch (error) {
 * 	if (error instanceof PasskyApiError) console.log(error.code, error.message);
 * }
 * ```
 *
 * @module
 */
export { ErrorCode, PasskyError, errorMessage } from "./errors.ts";
export type { Failure, Result } from "./http.ts";
export { DEFAULT_KDF, KDF_LIMITS, createKdf, deriveKeys, formatKdf, isKdfDowngrade, parseKdf, type AccountKeys, type KdfParameters } from "./kdf.ts";
export { PasskyServer } from "./passky-api.ts";
export type { ImportSummary, Login, Premium, ServerInfo, ServerReport, ServerStats, Session, TwoFactorSetup } from "./types.ts";
export { Validate } from "./validate.ts";
export {
	decryptEntries,
	decryptEntry,
	emptyEntry,
	encryptChanges,
	encryptEntry,
	entryFields,
	entryKinds,
	knownEntryKind,
	entryTimes,
	MAX_ENTRY_DATA,
	reencryptEntries,
	validateEntry,
	type DecryptedVault,
	type EncryptedEntry,
	type EntryKind,
	type Entry,
	type EntryTimes,
	type StoredEncryptedEntry,
	type StoredEntry,
	type VaultKey,
} from "./vault.ts";
export { Passky, type Registration, type SignIn, type SignInOptions } from "./v1/client.ts";
export { PasskyApiError, sessionRevoked } from "./v1/errors.ts";
export type { StoredDeviceKey } from "./v1/device.ts";
export {
	PasskySession,
	SecondFactorChallenge,
	vaultIsIntact,
	type EntryChange,
	type SessionSnapshot,
	type StoredVaultKey,
	type Vault,
	type VaultIntegrity,
} from "./v1/session.ts";
export { compareVault, itemHash, openIndex, sealIndex, type VaultCheck, type VaultIndex } from "./vault-index.ts";
export type {
	AccountDetails,
	SecondFactor,
	SecondFactorMethod,
	SecurityKey,
	SecurityKeyAuthenticator,
	SecurityKeyCreator,
	ServerDetails,
	TotpSetup,
} from "./v1/types.ts";
export {
	SharingError,
	contactCode,
	contactQr,
	contactQrUsername,
	createIdentity,
	fingerprint,
	matchesContactCode,
	matchesContactQr,
	openIdentity,
	readContact,
	type Contact,
	type Identity,
	type IdentityBundle,
	type IdentityRecord,
	type SharingErrorCode,
} from "./sharing/identity.ts";
export {
	changeMembers,
	createFolder,
	decryptFolderName,
	encryptFolderName,
	folderVaultKey,
	grantKey,
	manifestHash,
	newItemId,
	openGrant,
	signItem,
	verifyItem,
	verifyManifest,
	type FolderChange,
	type Grant,
	type Invitee,
	type Manifest,
	type Member,
	type Role,
	type SignedItem,
	type SignedManifest,
} from "./sharing/folder.ts";
export {
	SharingClient,
	contactCodeOf,
	type FolderState,
	type FolderSummary,
	type SharedEntry,
	type SharedFolder,
	type SharingRequest,
	type SharingState,
} from "./v1/sharing.ts";
