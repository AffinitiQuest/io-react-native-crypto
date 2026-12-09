import CryptoKit
import Foundation
import Security

// MARK: - Holder keys (post-quantum wallet update)
//
// Hardware-bound holder (device) keys for every supported algorithm, with one API:
//   getHolderKeyCapabilities / generateHolderKey / getHolderPublicKey / signWithHolderKey / deleteHolderKey
// See realtime/docs/post-quantum-wallet-update.md (Phase 3).
//
// iOS support:
//   ML-DSA-65 / ML-DSA-87 — CryptoKit SecureEnclave (iOS 26+). CryptoKit Secure Enclave keys are
//     not stored by the OS: the key's `dataRepresentation` (wrapped by this device's Secure Enclave,
//     unusable anywhere else) is kept in a generic-password keychain item, one service per algorithm.
//   ES256 / ES384 / ES512 — Secure Enclave SecKey. Today the Secure Enclave only accepts P-256;
//     P-384 / P-521 are probed at runtime, so they become available automatically if a future
//     Secure Enclave supports them. ES256 uses exactly the same keychain attributes and query as
//     the legacy `generate` / `signUTF8Text` methods, so keys created by `generate` are usable here.
//   Keys are only ever created in the Secure Enclave — there is no software fallback. On a device
//   without one (e.g. the iOS Simulator) no algorithm is reported and generation fails.
//
// Signatures are returned in raw JOSE/COSE form (r||s for ECDSA, not DER) as base64url.
// Messages are signed as-is: ECDSA hashes with SHA-256/384/512; ML-DSA signs the message (pure mode).

private enum HolderKeyAlg: String, CaseIterable {
  case mlDsa65 = "ML-DSA-65"
  case mlDsa87 = "ML-DSA-87"
  case es256 = "ES256"
  case es384 = "ES384"
  case es512 = "ES512"

  var isMlDsa: Bool { self == .mlDsa65 || self == .mlDsa87 }
}

/// Error raised by holder-key operations; `code` is the promise rejection code seen by JS.
private struct HolderKeyError: Error {
  let code: String
  let message: String

  static func unsupportedAlgorithm(_ alg: String) -> HolderKeyError {
    HolderKeyError(code: "UNSUPPORTED_ALGORITHM", message: "Holder key algorithm '\(alg)' is not supported on this device")
  }
  static let keyAlreadyExists = HolderKeyError(code: "KEY_ALREADY_EXISTS", message: "A key already exists for this keyTag")
  static let keyNotFound = HolderKeyError(code: "PUBLIC_KEY_NOT_FOUND", message: "No key exists for this keyTag")
  static func failed(_ code: String, _ error: Error) -> HolderKeyError {
    if let e = error as? HolderKeyError { return e }
    return HolderKeyError(code: code, message: error.localizedDescription)
  }
}

extension IoReactNativeCrypto {

  @objc(getHolderKeyCapabilities:withRejecter:)
  func getHolderKeyCapabilities(
    resolve: @escaping RCTPromiseResolveBlock,
    reject: @escaping RCTPromiseRejectBlock
  ) {
    DispatchQueue.global(qos: .userInitiated).async {
      var capabilities: [[String: String]] = []
      if MlDsaSecureEnclave.isAvailable {
        capabilities.append(["alg": HolderKeyAlg.mlDsa65.rawValue, "hardware": "secure-enclave"])
        capabilities.append(["alg": HolderKeyAlg.mlDsa87.rawValue, "hardware": "secure-enclave"])
      }
      MlDsaSecureEnclave.logAvailabilityOnce()
      for alg in [HolderKeyAlg.es512, .es384, .es256] where EcSecureEnclave.isSupported(alg) {
        capabilities.append(["alg": alg.rawValue, "hardware": "secure-enclave"])
      }
      resolve(capabilities)
    }
  }

  @objc(generateHolderKey:withAlg:withResolver:withRejecter:)
  func generateHolderKey(
    keyTag: String,
    alg algName: String,
    resolve: @escaping RCTPromiseResolveBlock,
    reject: @escaping RCTPromiseRejectBlock
  ) {
    DispatchQueue.global(qos: .userInitiated).async {
      do {
        let alg = try Self.parseHolderAlg(algName)
        let publicKey = alg.isMlDsa
          ? try MlDsaSecureEnclave.generate(keyTag: keyTag, alg: alg)
          : try EcSecureEnclave.generate(keyTag: keyTag, alg: alg)
        resolve(["publicKey": publicKey, "hardware": "secure-enclave"])
      } catch {
        let e = HolderKeyError.failed("WRONG_KEY_CONFIGURATION", error)
        reject(e.code, e.message, error)
      }
    }
  }

  @objc(getHolderPublicKey:withAlg:withResolver:withRejecter:)
  func getHolderPublicKey(
    keyTag: String,
    alg algName: String,
    resolve: @escaping RCTPromiseResolveBlock,
    reject: @escaping RCTPromiseRejectBlock
  ) {
    DispatchQueue.global(qos: .userInitiated).async {
      do {
        let alg = try Self.parseHolderAlg(algName)
        resolve(alg.isMlDsa
          ? try MlDsaSecureEnclave.publicJwk(keyTag: keyTag, alg: alg)
          : try EcSecureEnclave.publicJwk(keyTag: keyTag, alg: alg))
      } catch {
        let e = HolderKeyError.failed("PUBLIC_KEY_NOT_FOUND", error)
        reject(e.code, e.message, error)
      }
    }
  }

  @objc(signWithHolderKey:withAlg:withDataBase64:withResolver:withRejecter:)
  func signWithHolderKey(
    keyTag: String,
    alg algName: String,
    dataBase64: String,
    resolve: @escaping RCTPromiseResolveBlock,
    reject: @escaping RCTPromiseRejectBlock
  ) {
    DispatchQueue.global(qos: .userInitiated).async {
      do {
        let alg = try Self.parseHolderAlg(algName)
        guard let data = Data(base64Encoded: dataBase64) else {
          throw HolderKeyError(code: "INVALID_ARGUMENT", message: "dataBase64 is not valid base64")
        }
        let signature = alg.isMlDsa
          ? try MlDsaSecureEnclave.sign(keyTag: keyTag, alg: alg, data: data)
          : try EcSecureEnclave.sign(keyTag: keyTag, alg: alg, data: data)
        resolve(signature.base64UrlEncodedString())
      } catch {
        let e = HolderKeyError.failed("UNABLE_TO_SIGN", error)
        reject(e.code, e.message, error)
      }
    }
  }

  @objc(deleteHolderKey:withAlg:withResolver:withRejecter:)
  func deleteHolderKey(
    keyTag: String,
    alg algName: String,
    resolve: @escaping RCTPromiseResolveBlock,
    reject: @escaping RCTPromiseRejectBlock
  ) {
    do {
      let alg = try Self.parseHolderAlg(algName)
      if alg.isMlDsa {
        try MlDsaBlobStore.delete(keyTag: keyTag, alg: alg)
      } else {
        try EcSecureEnclave.delete(keyTag: keyTag)
      }
      resolve(true)
    } catch {
      let e = HolderKeyError.failed("PUBLIC_KEY_DELETION_ERROR", error)
      reject(e.code, e.message, error)
    }
  }

  private static func parseHolderAlg(_ name: String) throws -> HolderKeyAlg {
    guard let alg = HolderKeyAlg(rawValue: name) else { throw HolderKeyError.unsupportedAlgorithm(name) }
    return alg
  }
}

// MARK: - ES256 / ES384 / ES512: Secure Enclave SecKey

private enum EcSecureEnclave {
  struct Curve {
    let bits: Int
    let jwkCurve: String
    let coordinateLength: Int
    let signAlgorithm: SecKeyAlgorithm
  }

  static func curve(_ alg: HolderKeyAlg) throws -> Curve {
    switch alg {
    case .es256: return Curve(bits: 256, jwkCurve: "P-256", coordinateLength: 32, signAlgorithm: .ecdsaSignatureMessageX962SHA256)
    case .es384: return Curve(bits: 384, jwkCurve: "P-384", coordinateLength: 48, signAlgorithm: .ecdsaSignatureMessageX962SHA384)
    case .es512: return Curve(bits: 521, jwkCurve: "P-521", coordinateLength: 66, signAlgorithm: .ecdsaSignatureMessageX962SHA512)
    default: throw HolderKeyError.unsupportedAlgorithm(alg.rawValue)
    }
  }

  /// Whether this device's Secure Enclave accepts an EC key of this size — probed once per curve
  /// with a temporary, non-persistent key (nothing is written to the keychain), then cached.
  /// Today only P-256 passes; the iOS Simulator passes nothing.
  static func isSupported(_ alg: HolderKeyAlg) -> Bool {
    probeLock.lock()
    defer { probeLock.unlock() }
    if let cached = probeCache[alg] { return cached }
    let supported: Bool
    let curveName = (try? curve(alg))?.jwkCurve ?? alg.rawValue
    if let c = try? curve(alg), let access = accessControl() {
      let attributes: [String: Any] = [
        kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
        kSecAttrKeySizeInBits as String: c.bits,
        kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
        kSecPrivateKeyAttrs as String: [
          kSecAttrIsPermanent as String: false,
          kSecAttrAccessControl as String: access
        ]
      ]
      var error: Unmanaged<CFError>?
      supported = SecKeyCreateRandomKey(attributes as CFDictionary, &error) != nil
      if supported {
        NSLog("[HolderKeys] Secure Enclave %@ (%@): supported", curveName, alg.rawValue)
      } else {
        let reason = error?.takeRetainedValue().localizedDescription ?? "unknown error"
        NSLog("[HolderKeys] Secure Enclave %@ (%@): not supported — %@", curveName, alg.rawValue, reason)
      }
    } else {
      supported = false
      NSLog("[HolderKeys] Secure Enclave %@ (%@): not supported — could not create key access control", curveName, alg.rawValue)
    }
    probeCache[alg] = supported
    return supported
  }
  private static var probeCache: [HolderKeyAlg: Bool] = [:]
  private static let probeLock = NSLock()

  static func accessControl() -> SecAccessControl? {
    SecAccessControlCreateWithFlags(kCFAllocatorDefault, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, .privateKeyUsage, nil)
  }

  /// Identical to IoReactNativeCrypto.privateKeyKeychainQuery so legacy (ES256) keys are found.
  static func query(keyTag: String) -> [String: Any] {
    [
      kSecClass as String: kSecClassKey,
      kSecAttrApplicationTag as String: keyTag,
      kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
      kSecReturnRef as String: true
    ]
  }

  static func find(keyTag: String) -> SecKey? {
    var item: CFTypeRef?
    let status = SecItemCopyMatching(query(keyTag: keyTag) as CFDictionary, &item)
    guard status == errSecSuccess, let item else { return nil }
    return (item as! SecKey)
  }

  /// For ES256 these are the same attributes as the legacy IoReactNativeCrypto.generatePrivateKey.
  static func generate(keyTag: String, alg: HolderKeyAlg) throws -> [String: String] {
    let c = try curve(alg)
    if find(keyTag: keyTag) != nil { throw HolderKeyError.keyAlreadyExists }
    guard let access = accessControl() else {
      throw HolderKeyError(code: "WRONG_KEY_CONFIGURATION", message: "Could not create key access control")
    }
    let attributes: [String: Any] = [
      kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
      kSecAttrKeySizeInBits as String: c.bits,
      kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
      kSecPrivateKeyAttrs as String: [
        kSecAttrIsPermanent as String: true,
        kSecAttrApplicationTag as String: keyTag.data(using: .utf8)!,
        kSecAttrAccessControl as String: access
      ]
    ]
    var error: Unmanaged<CFError>?
    guard let key = SecKeyCreateRandomKey(attributes as CFDictionary, &error) else {
      // E.g. P-384 / P-521 on today's Secure Enclave, or no Secure Enclave at all.
      throw HolderKeyError(
        code: "UNSUPPORTED_ALGORITHM",
        message: "Secure Enclave could not create a \(c.jwkCurve) key: \(error?.takeRetainedValue().localizedDescription ?? "unknown error")"
      )
    }
    return try jwk(privateKey: key, curve: c)
  }

  static func publicJwk(keyTag: String, alg: HolderKeyAlg) throws -> [String: String] {
    let c = try curve(alg)
    guard let key = find(keyTag: keyTag) else { throw HolderKeyError.keyNotFound }
    return try jwk(privateKey: key, curve: c)
  }

  static func jwk(privateKey: SecKey, curve c: Curve) throws -> [String: String] {
    let length = 1 + 2 * c.coordinateLength
    guard let publicKey = SecKeyCopyPublicKey(privateKey),
          let raw = SecKeyCopyExternalRepresentation(publicKey, nil) as Data?,
          raw.count == length, raw.first == 0x04 else {
      throw HolderKeyError(code: "WRONG_KEY_CONFIGURATION", message: "Key does not match \(c.jwkCurve)")
    }
    return [
      "kty": "EC",
      "crv": c.jwkCurve,
      "x": raw.subdata(in: 1..<(1 + c.coordinateLength)).base64UrlEncodedString(),
      "y": raw.subdata(in: (1 + c.coordinateLength)..<length).base64UrlEncodedString()
    ]
  }

  /// ECDSA over `data` with the curve's hash (SHA-256/384/512), returned as raw r||s.
  static func sign(keyTag: String, alg: HolderKeyAlg, data: Data) throws -> Data {
    let c = try curve(alg)
    guard let key = find(keyTag: keyTag) else { throw HolderKeyError.keyNotFound }
    var error: Unmanaged<CFError>?
    guard let der = SecKeyCreateSignature(key, c.signAlgorithm, data as CFData, &error) as Data? else {
      throw error!.takeRetainedValue() as Error
    }
    return try EcdsaSignature.derToRaw(der, coordinateLength: c.coordinateLength)
  }

  static func delete(keyTag: String) throws {
    let status = SecItemDelete(query(keyTag: keyTag) as CFDictionary)
    guard status == errSecSuccess || status == errSecItemNotFound else {
      throw HolderKeyError(code: "PUBLIC_KEY_DELETION_ERROR", message: "SecItemDelete failed (\(status))")
    }
  }
}

// MARK: - ML-DSA: CryptoKit Secure Enclave keys (iOS 26+)

private enum MlDsaSecureEnclave {
  static var isAvailable: Bool {
#if compiler(>=6.2)
    if #available(iOS 26.0, *) { return SecureEnclave.isAvailable }
#endif
    return false
  }

  private static var availabilityLogged = false
  private static let logLock = NSLock()

  /// Log once per launch whether ML-DSA Secure Enclave keys are available, and why not.
  static func logAvailabilityOnce() {
    logLock.lock()
    defer { logLock.unlock() }
    guard !availabilityLogged else { return }
    availabilityLogged = true
    var reason = "requires iOS 26+"
#if compiler(>=6.2)
    if #available(iOS 26.0, *) {
      reason = SecureEnclave.isAvailable ? "" : "no Secure Enclave on this device"
    }
#else
    reason = "app built with an SDK older than iOS 26 (Swift < 6.2)"
#endif
    if isAvailable {
      NSLog("[HolderKeys] Secure Enclave ML-DSA-65 / ML-DSA-87: supported")
    } else {
      NSLog("[HolderKeys] Secure Enclave ML-DSA-65 / ML-DSA-87: not supported — %@", reason)
    }
  }

  static func generate(keyTag: String, alg: HolderKeyAlg) throws -> [String: String] {
#if compiler(>=6.2)
    if #available(iOS 26.0, *), SecureEnclave.isAvailable {
      if try MlDsaBlobStore.load(keyTag: keyTag, alg: alg) != nil { throw HolderKeyError.keyAlreadyExists }
      guard let access = EcSecureEnclave.accessControl() else {
        throw HolderKeyError(code: "WRONG_KEY_CONFIGURATION", message: "Could not create key access control")
      }
      let (publicKey, blob): (Data, Data)
      switch alg {
      case .mlDsa65:
        let key = try SecureEnclave.MLDSA65.PrivateKey(accessControl: access)
        (publicKey, blob) = (key.publicKey.rawRepresentation, key.dataRepresentation)
      case .mlDsa87:
        let key = try SecureEnclave.MLDSA87.PrivateKey(accessControl: access)
        (publicKey, blob) = (key.publicKey.rawRepresentation, key.dataRepresentation)
      default:
        throw HolderKeyError.unsupportedAlgorithm(alg.rawValue)
      }
      try MlDsaBlobStore.save(keyTag: keyTag, alg: alg, blob: blob)
      return jwk(alg: alg, publicKey: publicKey)
    }
#endif
    throw HolderKeyError.unsupportedAlgorithm(alg.rawValue)
  }

  static func publicJwk(keyTag: String, alg: HolderKeyAlg) throws -> [String: String] {
#if compiler(>=6.2)
    if #available(iOS 26.0, *) {
      guard let blob = try MlDsaBlobStore.load(keyTag: keyTag, alg: alg) else { throw HolderKeyError.keyNotFound }
      switch alg {
      case .mlDsa65:
        return jwk(alg: alg, publicKey: try SecureEnclave.MLDSA65.PrivateKey(dataRepresentation: blob).publicKey.rawRepresentation)
      case .mlDsa87:
        return jwk(alg: alg, publicKey: try SecureEnclave.MLDSA87.PrivateKey(dataRepresentation: blob).publicKey.rawRepresentation)
      default:
        break
      }
    }
#endif
    throw HolderKeyError.unsupportedAlgorithm(alg.rawValue)
  }

  /// Pure ML-DSA (empty context) over `data`; the signature is produced inside the Secure Enclave.
  static func sign(keyTag: String, alg: HolderKeyAlg, data: Data) throws -> Data {
#if compiler(>=6.2)
    if #available(iOS 26.0, *) {
      guard let blob = try MlDsaBlobStore.load(keyTag: keyTag, alg: alg) else { throw HolderKeyError.keyNotFound }
      switch alg {
      case .mlDsa65:
        return try SecureEnclave.MLDSA65.PrivateKey(dataRepresentation: blob).signature(for: data)
      case .mlDsa87:
        return try SecureEnclave.MLDSA87.PrivateKey(dataRepresentation: blob).signature(for: data)
      default:
        break
      }
    }
#endif
    throw HolderKeyError.unsupportedAlgorithm(alg.rawValue)
  }

  static func jwk(alg: HolderKeyAlg, publicKey: Data) -> [String: String] {
    ["kty": "AKP", "alg": alg.rawValue, "pub": publicKey.base64UrlEncodedString()]
  }
}

/// Keychain storage for CryptoKit Secure Enclave key blobs (`dataRepresentation`).
/// The blob is the private key wrapped by this device's Secure Enclave: it never contains the key
/// in the clear and cannot be used on any other device. Stored device-only, only while unlocked.
private enum MlDsaBlobStore {
  static func service(_ alg: HolderKeyAlg) -> String {
    "io-react-native-crypto.holder-key.\(alg.rawValue.lowercased())"
  }

  static func baseQuery(keyTag: String, alg: HolderKeyAlg) -> [String: Any] {
    [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: service(alg),
      kSecAttrAccount as String: keyTag
    ]
  }

  static func save(keyTag: String, alg: HolderKeyAlg, blob: Data) throws {
    var query = baseQuery(keyTag: keyTag, alg: alg)
    query[kSecValueData as String] = blob
    query[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
    let status = SecItemAdd(query as CFDictionary, nil)
    guard status == errSecSuccess else {
      throw HolderKeyError(code: "WRONG_KEY_CONFIGURATION", message: "Keychain save failed (\(status))")
    }
  }

  static func load(keyTag: String, alg: HolderKeyAlg) throws -> Data? {
    var query = baseQuery(keyTag: keyTag, alg: alg)
    query[kSecReturnData as String] = true
    query[kSecMatchLimit as String] = kSecMatchLimitOne
    var item: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &item)
    if status == errSecItemNotFound { return nil }
    guard status == errSecSuccess, let data = item as? Data else {
      throw HolderKeyError(code: "KEYCHAIN_LOAD_FAILED", message: "Keychain load failed (\(status))")
    }
    return data
  }

  static func delete(keyTag: String, alg: HolderKeyAlg) throws {
    let status = SecItemDelete(baseQuery(keyTag: keyTag, alg: alg) as CFDictionary)
    guard status == errSecSuccess || status == errSecItemNotFound else {
      throw HolderKeyError(code: "PUBLIC_KEY_DELETION_ERROR", message: "Keychain delete failed (\(status))")
    }
  }
}

// MARK: - ECDSA DER → raw (JOSE/COSE) conversion

private enum EcdsaSignature {
  /// DER `SEQUENCE { INTEGER r, INTEGER s }` → r||s, each left-padded to `coordinateLength` bytes.
  static func derToRaw(_ der: Data, coordinateLength: Int) throws -> Data {
    let bytes = [UInt8](der)
    var i = 0
    func fail() -> HolderKeyError { HolderKeyError(code: "UNABLE_TO_SIGN", message: "Malformed DER ECDSA signature") }
    guard bytes.count > 8, bytes[i] == 0x30 else { throw fail() }
    i += 1
    if bytes[i] & 0x80 != 0 { i += 1 + Int(bytes[i] & 0x7f) } else { i += 1 }
    func readInteger() throws -> [UInt8] {
      guard i + 2 <= bytes.count, bytes[i] == 0x02 else { throw fail() }
      let length = Int(bytes[i + 1])
      i += 2
      guard i + length <= bytes.count else { throw fail() }
      var value = Array(bytes[i..<(i + length)])
      i += length
      while value.count > coordinateLength, value.first == 0x00 { value.removeFirst() }
      guard value.count <= coordinateLength else { throw fail() }
      return [UInt8](repeating: 0, count: coordinateLength - value.count) + value
    }
    let r = try readInteger()
    let s = try readInteger()
    return Data(r + s)
  }
}
