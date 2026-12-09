import { NativeModules, Platform } from 'react-native';

/**
 * Error codes returned by the iOS module.
 */
type CryptoErrorCodesIOS =
  | 'KEY_ALREADY_EXISTS'
  | 'UNSUPPORTED_DEVICE'
  | 'WRONG_KEY_CONFIGURATION'
  | 'PUBLIC_KEY_NOT_FOUND'
  | 'PUBLIC_KEY_DELETION_ERROR'
  | 'KEYCHAIN_LOAD_FAILED'
  | 'INVALID_UTF8_ENCODING'
  | 'UNABLE_TO_SIGN'
  | 'CERTIFICATE_CHAIN_VALIDATION_ERROR'
  | 'THREADING_ERROR';

/**
 * Error codes returned by the Android side.
 */
type CryptoErrorCodesAndroid =
  | 'KEY_ALREADY_EXISTS'
  | 'UNSUPPORTED_DEVICE'
  | 'WRONG_KEY_CONFIGURATION'
  | 'PUBLIC_KEY_NOT_FOUND'
  | 'PUBLIC_KEY_DELETION_ERROR'
  | 'API_LEVEL_NOT_SUPPORTED'
  | 'KEYSTORE_LOAD_FAILED'
  | 'UNABLE_TO_SIGN'
  | 'INVALID_UTF8_ENCODING'
  | 'INVALID_SIGN_ALGORITHM'
  | 'CERTIFICATE_CHAIN_VALIDATION_ERROR'
  | 'UNKNOWN_EXCEPTION';

/**
 * All error codes that the module could return.
 */
export type CryptoErrorCodes = CryptoErrorCodesAndroid | CryptoErrorCodesIOS;

/**
 * Error type returned by a rejected promise.
 *
 * If additional error information are available,
 * they are stored in the {@link CryptoError["userInfo"]} field.
 */
export type CryptoError = {
  message: CryptoErrorCodes;
  userInfo: Record<string, string>;
};

/**
 * This is the JWK JSON type for the EC keys.
 */
export type ECKey = {
  kty: 'EC';
  crv: string;
  x: string;
  y: string;
};

/**
 * This is the JWK JSON type for the RSA keys.
 */
export type RSAKey = {
  kty: 'RSA';
  alg: string;
  e: string;
  n: string;
};

/**
 * The Public Key type. It could be either an ECKey or an RSAKey.
 */
export type PublicKey = ECKey | RSAKey;

/**
 * Represents the status of certificate validation
 */
export enum CertificateValidationStatus {
  VALID = 'VALID',
  INVALID_CHAIN_PATH = 'INVALID_CHAIN_PATH', // Basic chain path validation failed (e.g., signature, structure)
  INVALID_TRUST_ANCHOR = 'INVALID_TRUST_ANCHOR', // Provided trust anchor is invalid or does not match the chain
  EXPIRED = 'CERTIFICATE_EXPIRED', // A certificate in the chain has expired
  NOT_YET_VALID = 'CERTIFICATE_NOT_YET_VALID', // A certificate in the chain is not yet valid
  REVOKED = 'CERTIFICATE_REVOKED', // Certificate explicitly marked as revoked in CRL
  CRL_FETCH_FAILED = 'CRL_FETCH_FAILED', // Failed to download/access/validate a CRL (when CDPs were present)
  CRL_PARSE_FAILED = 'CRL_PARSE_FAILED', // Failed to parse CRL content
  CRL_EXPIRED = 'CRL_EXPIRED', // CRL used is expired
  CRL_SIGNATURE_INVALID = 'CRL_SIGNATURE_INVALID', // Signature on CRL is invalid
  CRL_REQUIRED_BUT_MISSING_CDP = 'CRL_REQUIRED_BUT_MISSING_CDP', // CRLs required but no CDP present
  VALIDATION_ERROR = 'VALIDATION_ERROR', // General/unexpected error during validation
}

/**
 * Options for X.509 certificate validation
 */
export interface X509CertificateOptions {
  connectTimeout: number;
  readTimeout: number;
  requireCrl: boolean;
}

/**
 * Represents the result of certificate validation
 */
export interface CertificateValidationResult {
  /** Whether the certificate chain is valid */
  isValid: boolean;
  /** The specific validation status */
  validationStatus: CertificateValidationStatus;
  /** Error message in case validation failed */
  errorMessage: string;
}

const LINKING_ERROR =
  `The package '@pagopa/io-react-native-crypto' doesn't seem to be linked. Make sure: \n\n` +
  Platform.select({ ios: "- You have run 'pod install'\n", default: '' }) +
  '- You rebuilt the app after installing the package\n' +
  '- You are not using Expo Go\n';

const IoReactNativeCrypto = NativeModules.IoReactNativeCrypto
  ? NativeModules.IoReactNativeCrypto
  : new Proxy(
      {},
      {
        get() {
          throw new Error(LINKING_ERROR);
        },
      }
    );

/**
 * Returns the public key in its JWK format using legacy encoding.
 *
 * - Uses standard Base64 encoding (includes padding and non-URL-safe characters)
 * - May include a leading zero byte in some fields (e.g., x, y, n, e)
 *
 * This method is kept for backward compatibility with older consumers that
 * expect this specific encoding. For a strict, interoperable format (RFC 7515),
 * use {@link getPublicKeyFixed} instead.
 *
 * If the key cannot be retrieved, the promise is rejected with an instance of {@link CryptoError}.
 *
 * @param keyTag - The key tag used to reference the key in secure storage.
 * @returns A promise that resolves to the JWK representation of the public key.
 */
export function getPublicKey(keyTag: string): Promise<PublicKey> {
  return IoReactNativeCrypto.getPublicKey(keyTag);
}

/**
 * This function returns the public key in its strict JWK-compliant format if it exists.
 *
 * Compared to {@link getPublicKey}, this version:
 * - Encodes coordinates (`x`, `y`) using Base64URL (RFC 7515), with no padding
 *
 * If it is not possible to retrieve the key, the promise is rejected providing an
 * instance of {@link CryptoError}.
 *
 * @param keyTag - The key tag used to reference the key in secure storage.
 * @returns a promise that resolves to the strict JWK representation of the public key.
 */
export function getPublicKeyFixed(keyTag: string): Promise<PublicKey> {
  return IoReactNativeCrypto.getPublicKeyFixed(keyTag);
}


/**
 * This function generates a key pair and returns the public key
 * in its JWK format if succesfull.
 *
 * The key generation provides only keys that can be secured by hardware.
 *
 * - On iOS only Elliptic Curves (NIST P-256) are generated
 * - On Android there is a fallback mechanism where firstly
 *   an Elliptic Curve (NIST P-256) key is tried.
 *   If this key generation fails, an RSA 2048 key is tried.
 *
 * If there is already an associated key for the given `keyTag`,
 * the promise if rejected.
 *
 * If it is not possible to generate the key, the promise is rejected providing an
 * instance of {@link CryptoError}.
 *
 * @param keyTag - the string key tag used to save the key in the key store.
 * @returns a promise that resolves to the JWK representation of the public key.
 */
export function generate(keyTag: string): Promise<PublicKey> {
  return IoReactNativeCrypto.generate(keyTag);
}

/**
 * This function deletes the key pair associated with the provided `keyTag`.
 *
 * If there is not any key associated with the provided `keyTag` the promise
 * is successfully resolved.
 *
 * If it is not possible to delete the key pair, the promise is rejected providing an
 * instance of {@link CryptoError}.
 *
 * @param keyTag - the string key tag used to reference the key to delete from the key store.
 * @returns a promise that resolves when the key is successfully deleted.
 */
export function deleteKey(keyTag: string): Promise<void> {
  return IoReactNativeCrypto.deletePublicKey(keyTag);
}

/**
 * This function signs the provided `message`
 * with the private key associated with the provided `keyTag`.
 *
 * If it is not possible to sign, the promise is rejected providing an
 * instance of {@link CryptoError}.
 *
 * @param message - the string message to sign.
 * @param keyTag - the string key tag used to reference the key in the key store.
 * @returns a promise that resolves to the Base64 string representation of the signature.
 */
export function sign(message: string, keyTag: string): Promise<string> {
  return IoReactNativeCrypto.signUTF8Text(message, keyTag);
}

/**
 * This function checks whether or not a key is backed by Strongbox on Android.
 *
 * If it is not possible to retrive the key, the promise is rejected providing an
 * instance of {@link CryptoError}.
 *
 * @param keyTag - the string key tag used to reference the key in the key store.
 * @returns a promise that resolves to true if the key is backed by Strongbox, false otherwise.
 */
export function isKeyStrongboxBacked(keyTag: string): Promise<boolean> {
  return IoReactNativeCrypto.isKeyStrongboxBacked(keyTag);
}

/**
 * Verifies a certificate chain against a trust anchor.
 *
 * @param certChainBase64 - Array of X.509 certificates in Base64 format, ordered from end-entity to issuer
 * @param trustAnchorBase64 - Trust anchor certificate in Base64 format
 * @param options - Options for certificate validation, including timeouts
 * @returns Promise resolving to validation result with detailed status
 */
export function verifyCertificateChain(
  certChainBase64: string[],
  trustAnchorBase64: string,
  options: X509CertificateOptions
): Promise<CertificateValidationResult> {
  return IoReactNativeCrypto.verifyCertificateChain(
    certChainBase64,
    trustAnchorBase64,
    options
  );
}

/**
 * Extracts the first DNS Subject Alternative Name from a DER-encoded certificate.
 *
 * @param certBase64 - The X.509 certificate in Base64 (standard, not base64url) format
 * @returns Promise resolving to the DNS SAN string, or null if not present
 */
export function extractSanDns(certBase64: string): Promise<string | null> {
  return IoReactNativeCrypto.extractSanDns(certBase64);
}

/**
 * Computes the SHA-256 thumbprint of a DER-encoded certificate.
 * The thumbprint is returned as a base64url-encoded string (no padding), per RFC 7517.
 *
 * @param certBase64 - The X.509 certificate in Base64 format
 * @returns Promise resolving to the base64url-encoded SHA-256 thumbprint
 */
export function computeCertThumbprint(certBase64: string): Promise<string> {
  return IoReactNativeCrypto.computeCertThumbprint(certBase64);
}

/**
 * Extracts the SubjectPublicKeyInfo (SPKI) from a DER-encoded certificate.
 * The SPKI is returned as a standard Base64-encoded string (with padding).
 *
 * @param certBase64 - The X.509 certificate in Base64 format
 * @returns Promise resolving to the base64-encoded SPKI DER bytes
 */
export function extractPublicKeySpki(certBase64: string): Promise<string> {
  return IoReactNativeCrypto.extractPublicKeySpki(certBase64);
}

/**
 * Extracts the first CRL Distribution Point URL from a DER-encoded certificate.
 *
 * @param certBase64 - The X.509 certificate in Base64 format
 * @returns Promise resolving to the CDP URL string, or null if not present
 */
export function extractCdpUrl(certBase64: string): Promise<string | null> {
  return IoReactNativeCrypto.extractCdpUrl(certBase64);
}

/**
 * Checks whether a certificate's serial number appears in a given CRL.
 * Does NOT verify the CRL signature — the caller is responsible for ensuring
 * the CRL is trustworthy before calling this function.
 * Validates the CRL validity period (notBefore/notAfter) before checking.
 *
 * @param certBase64 - The X.509 certificate to check, in Base64 format
 * @param crlBase64 - The DER-encoded CRL to check against, in Base64 format
 * @returns Promise resolving to true if the certificate is NOT revoked, false if it IS revoked
 */
export function checkCrl(certBase64: string, crlBase64: string): Promise<boolean> {
  return IoReactNativeCrypto.checkCrl(certBase64, crlBase64);
}

// ─────────────────────────────────────────────────────────────────────────────
// Holder keys (post-quantum wallet update — realtime/docs/post-quantum-wallet-update.md)
//
// Hardware-bound holder (device) keys for every supported algorithm. Unlike the legacy
// generate / sign / getPublicKey API above, these methods:
//   - take the algorithm explicitly (ML-DSA-65, ML-DSA-87, ES512, ES384, ES256)
//   - never fall back to RSA or to software keys
//   - sign raw bytes and return raw JOSE/COSE signatures (r||s for ECDSA, not DER)
//   - return strict JWKs (base64url, fixed-length coordinates)
// ES256 keys created by the legacy `generate` (same keyTag) work with these methods.
// ─────────────────────────────────────────────────────────────────────────────

/** Holder key signature algorithms (JOSE `alg`). Mirrors `HolderKeyAlg` in @aq/oid4vc-types. */
export type HolderKeyAlg = 'ML-DSA-65' | 'ML-DSA-87' | 'ES512' | 'ES384' | 'ES256';

/** Where a holder key lives: iOS Secure Enclave, Android StrongBox, or Android TEE. */
export type HolderKeyHardware = 'secure-enclave' | 'strongbox' | 'tee';

/** An algorithm this device can create in hardware, and the hardware it is expected to use. */
export interface HolderKeyCapability {
  alg: HolderKeyAlg;
  hardware: HolderKeyHardware;
}

/** Public JWK of a holder key: EC (ES256/384/512) or AKP (ML-DSA, draft-ietf-cose-dilithium). */
export type HolderPublicKey =
  | { kty: 'EC'; crv: 'P-256' | 'P-384' | 'P-521'; x: string; y: string }
  | { kty: 'AKP'; alg: 'ML-DSA-65' | 'ML-DSA-87'; pub: string };

export interface GeneratedHolderKey {
  publicKey: HolderPublicKey;
  /** Hardware the key was actually created in (verified on Android via KeyInfo). */
  hardware: HolderKeyHardware;
}

/**
 * Error codes specific to the holder-key API, in addition to {@link CryptoErrorCodes}:
 * - UNSUPPORTED_ALGORITHM — the algorithm is unknown or this device cannot create it in hardware
 * - INVALID_ARGUMENT — malformed input (e.g. data is not base64)
 */
export type HolderKeyErrorCodes = CryptoErrorCodes | 'UNSUPPORTED_ALGORITHM' | 'INVALID_ARGUMENT';

/**
 * Algorithms this device should be able to create as hardware-bound holder keys.
 *
 * - iOS: ES256 (Secure Enclave), plus ML-DSA-65/87 on iOS 26+ with a Secure Enclave.
 * - Android: ES256, ES384, ES512 (TEE; ES256 also StrongBox when present), plus ML-DSA-65/87
 *   when the device's KeyMint is v5+ (`android.hardware.hardware_keystore` >= 500).
 *
 * This is derived from platform/feature checks without creating keys, so
 * {@link generateHolderKey} can still fail for a listed algorithm.
 */
export function getHolderKeyCapabilities(): Promise<HolderKeyCapability[]> {
  return IoReactNativeCrypto.getHolderKeyCapabilities();
}

/**
 * Generate a hardware-bound holder key with the given algorithm under `keyTag`.
 * Tries StrongBox before the TEE on Android; software-only keys are refused.
 * Rejects with KEY_ALREADY_EXISTS if a key exists for `keyTag`, or UNSUPPORTED_ALGORITHM.
 */
export function generateHolderKey(keyTag: string, alg: HolderKeyAlg): Promise<GeneratedHolderKey> {
  return IoReactNativeCrypto.generateHolderKey(keyTag, alg);
}

/** Return the public JWK of the holder key `keyTag` (created with `alg`). */
export function getHolderPublicKey(keyTag: string, alg: HolderKeyAlg): Promise<HolderPublicKey> {
  return IoReactNativeCrypto.getHolderPublicKey(keyTag, alg);
}

/**
 * Sign `data` with the holder key `keyTag`.
 *
 * `data` is the message itself, not a hash: ECDSA keys hash it with SHA-256 / SHA-384 / SHA-512
 * (ES256 / ES384 / ES512); ML-DSA keys sign it directly (pure mode, empty context).
 * Returns the raw signature: r||s for ECDSA (64 / 96 / 132 bytes), the ML-DSA signature as-is.
 */
export async function signWithHolderKey(keyTag: string, alg: HolderKeyAlg, data: Uint8Array): Promise<Uint8Array> {
  const signatureB64url: string = await IoReactNativeCrypto.signWithHolderKey(keyTag, alg, bytesToBase64(data));
  return base64UrlToBytes(signatureB64url);
}

/** Delete the holder key `keyTag` (created with `alg`). Resolves if no such key exists. */
export function deleteHolderKey(keyTag: string, alg: HolderKeyAlg): Promise<void> {
  return IoReactNativeCrypto.deleteHolderKey(keyTag, alg);
}

/** Uint8Array → standard base64 (loop-based: no spread, safe for large inputs on Hermes). */
function bytesToBase64(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]!);
  return btoa(binary);
}

/** base64url (unpadded) → Uint8Array. */
function base64UrlToBytes(value: string): Uint8Array {
  const b64 = value.replace(/-/g, '+').replace(/_/g, '/');
  const binary = atob(b64.padEnd(b64.length + ((4 - (b64.length % 4)) % 4), '='));
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
  return out;
}
