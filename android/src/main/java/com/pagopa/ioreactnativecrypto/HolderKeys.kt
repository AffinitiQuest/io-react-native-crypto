package com.pagopa.ioreactnativecrypto

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import android.util.Base64
import com.facebook.react.bridge.Arguments
import com.facebook.react.bridge.Promise
import com.facebook.react.bridge.WritableArray
import com.facebook.react.bridge.WritableMap
import java.math.BigInteger
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.PublicKey
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import org.bouncycastle.util.BigIntegers

/**
 * Hardware-bound holder (device) keys for the post-quantum wallet update
 * (realtime/docs/post-quantum-wallet-update.md, Phase 3).
 *
 * One API for every holder key algorithm:
 *   ML-DSA-65 / ML-DSA-87 — Android Keystore, needs KeyMint v5+ (feature version >= 500).
 *     Android 17 alone is not enough: e.g. Pixel 7 (KeyMint 400/300) and Galaxy S23 (200/4) fail.
 *   ES512 (P-521) / ES384 (P-384) — Keystore TEE (StrongBox generally supports P-256 only).
 *   ES256 (P-256) — Keystore; keys created by the legacy `generate` (same alias) are usable here.
 *
 * Every generation tries StrongBox first, then the TEE, and checks the resulting key's actual
 * security level — software-only keys are deleted and refused. There is no RSA fallback.
 *
 * Signatures are returned in raw JOSE/COSE form (r||s for ECDSA, not DER). Messages are signed
 * as-is: ECDSA hashes with SHA-256/384/512; ML-DSA signs the message directly.
 */
internal enum class HolderKeyAlg(
  val jose: String,
  /** KeyPairGenerator algorithm name. */
  val generatorAlgorithm: String,
  /** EC named curve, or null for ML-DSA. */
  val ecCurve: String?,
  val jwkCurve: String?,
  /** EC coordinate length in bytes (0 for ML-DSA). */
  val coordinateLength: Int,
  /** Keystore digest for EC keys (null for ML-DSA, which signs the message directly). */
  val digest: String?,
  /** Signature algorithm names to try, in order. */
  val signatureNames: List<String>,
  /** Raw ML-DSA public key length (0 for EC). */
  val mlDsaPublicKeyLength: Int
) {
  ES256("ES256", KeyProperties.KEY_ALGORITHM_EC, "secp256r1", "P-256", 32, KeyProperties.DIGEST_SHA256, listOf("SHA256withECDSA"), 0),
  ES384("ES384", KeyProperties.KEY_ALGORITHM_EC, "secp384r1", "P-384", 48, KeyProperties.DIGEST_SHA384, listOf("SHA384withECDSA"), 0),
  ES512("ES512", KeyProperties.KEY_ALGORITHM_EC, "secp521r1", "P-521", 66, KeyProperties.DIGEST_SHA512, listOf("SHA512withECDSA"), 0),
  ML_DSA_65("ML-DSA-65", "ML-DSA-65", null, null, 0, null, listOf("ML-DSA-65", "ML-DSA"), 1952),
  ML_DSA_87("ML-DSA-87", "ML-DSA-87", null, null, 0, null, listOf("ML-DSA-87", "ML-DSA"), 2592);

  val isMlDsa: Boolean get() = ecCurve == null

  companion object {
    fun fromJose(name: String): HolderKeyAlg =
      values().firstOrNull { it.jose == name } ?: throw HolderKeyException.unsupportedAlgorithm(name)
  }
}

/** Error raised by holder-key operations; `code` is the promise rejection code seen by JS. */
internal class HolderKeyException(val code: String, message: String) : Exception(message) {
  companion object {
    fun unsupportedAlgorithm(alg: String) =
      HolderKeyException("UNSUPPORTED_ALGORITHM", "Holder key algorithm '$alg' is not supported on this device")
    fun keyAlreadyExists() = HolderKeyException("KEY_ALREADY_EXISTS", "A key already exists for this keyTag")
    fun keyNotFound() = HolderKeyException("PUBLIC_KEY_NOT_FOUND", "No key exists for this keyTag")
  }
}

internal object HolderKeys {
  private const val PROVIDER = "AndroidKeyStore"
  private const val FEATURE_HARDWARE_KEYSTORE = "android.hardware.hardware_keystore"
  private const val FEATURE_STRONGBOX_KEYSTORE = "android.hardware.strongbox_keystore"

  /**
   * ML-DSA needs KeyMint v5 (feature version 500), as far as we can tell (Android 17 builds a
   * correct ML_DSA request, older KeyMint HALs fail it with TRANSACTION_FAILED). Below this
   * version ML-DSA is not reported or attempted.
   */
  private const val MIN_KEYMINT_FOR_ML_DSA = 500

  private fun keyStore(): KeyStore = KeyStore.getInstance(PROVIDER).apply { load(null) }

  /** Feature version (KeyMint version × 100), or -1 if the feature is absent. */
  private fun featureVersion(context: Context, name: String): Int =
    context.packageManager.systemAvailableFeatures.firstOrNull { it.name == name }?.version ?: -1

  // ── Capabilities ─────────────────────────────────────────────────────────────

  /**
   * Algorithms this device should be able to create in hardware, with the expected hardware
   * level. Derived from KeyMint feature versions — cheap, no trial key generation. The actual
   * level is verified (and returned) at generation time, which can still fail.
   *
   * The `hardware` value is only a hint (used for logging). Generation always tries StrongBox
   * first and falls back to the TEE for EVERY algorithm — so when future StrongBox chips support
   * P-384 / P-521 / ML-DSA, keys land in StrongBox with no code change.
   */
  fun capabilities(context: Context): WritableArray {
    val tee = featureVersion(context, FEATURE_HARDWARE_KEYSTORE)
    val strongBox = featureVersion(context, FEATURE_STRONGBOX_KEYSTORE)
    val out = Arguments.createArray()
    fun add(alg: HolderKeyAlg, hardware: String) {
      out.pushMap(Arguments.createMap().apply {
        putString("alg", alg.jose)
        putString("hardware", hardware)
      })
    }
    if (tee >= MIN_KEYMINT_FOR_ML_DSA || strongBox >= MIN_KEYMINT_FOR_ML_DSA) {
      val hw = if (strongBox >= MIN_KEYMINT_FOR_ML_DSA) "strongbox" else "tee"
      add(HolderKeyAlg.ML_DSA_65, hw)
      add(HolderKeyAlg.ML_DSA_87, hw)
    }
    // KeyMint TEEs are required to support the NIST curves P-224/256/384/521.
    add(HolderKeyAlg.ES512, "tee")
    add(HolderKeyAlg.ES384, "tee")
    add(HolderKeyAlg.ES256, if (strongBox >= 0) "strongbox" else "tee")
    return out
  }

  // ── Generation ───────────────────────────────────────────────────────────────

  /** Generate a hardware-bound key; returns { publicKey: JWK, hardware: "strongbox" | "tee" }. */
  fun generate(context: Context, keyTag: String, alg: HolderKeyAlg): WritableMap {
    val ks = keyStore()
    if (ks.containsAlias(keyTag)) throw HolderKeyException.keyAlreadyExists()

    if (alg.isMlDsa &&
      featureVersion(context, FEATURE_HARDWARE_KEYSTORE) < MIN_KEYMINT_FOR_ML_DSA &&
      featureVersion(context, FEATURE_STRONGBOX_KEYSTORE) < MIN_KEYMINT_FOR_ML_DSA
    ) {
      throw HolderKeyException.unsupportedAlgorithm(alg.jose)
    }

    val failures = mutableListOf<String>()
    val attempts = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) listOf(true, false) else listOf(false)
    for (strongBox in attempts) {
      try {
        val keyPair = generateOnce(keyTag, alg, strongBox)
        val level = securityLevel(keyPair.private)
        if (level == null) {
          ks.deleteEntry(keyTag)
          failures.add("strongBox=$strongBox -> key is not hardware-backed")
          continue
        }
        return Arguments.createMap().apply {
          putMap("publicKey", publicJwk(keyPair.public, alg))
          putString("hardware", level)
        }
      } catch (e: Exception) {
        runCatching { ks.deleteEntry(keyTag) }
        failures.add("strongBox=$strongBox -> ${describe(e)}")
      }
    }
    throw HolderKeyException(
      "WRONG_KEY_CONFIGURATION",
      "${alg.jose} key generation failed: ${failures.joinToString("; ")}"
    )
  }

  private fun generateOnce(keyTag: String, alg: HolderKeyAlg, strongBox: Boolean): KeyPair {
    val builder = KeyGenParameterSpec.Builder(keyTag, KeyProperties.PURPOSE_SIGN)
    if (alg.ecCurve != null) {
      builder.setAlgorithmParameterSpec(ECGenParameterSpec(alg.ecCurve))
      builder.setDigests(alg.digest!!)
    }
    if (strongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) builder.setIsStrongBoxBacked(true)
    val generator = KeyPairGenerator.getInstance(alg.generatorAlgorithm, PROVIDER)
    generator.initialize(builder.build())
    return generator.generateKeyPair()
  }

  /** "strongbox" / "tee" for hardware-backed keys, null for software keys. */
  private fun securityLevel(privateKey: PrivateKey): String? {
    val info = KeyFactory.getInstance(privateKey.algorithm, PROVIDER).getKeySpec(privateKey, KeyInfo::class.java)
    return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
      when (info.securityLevel) {
        KeyProperties.SECURITY_LEVEL_STRONGBOX -> "strongbox"
        KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT, KeyProperties.SECURITY_LEVEL_UNKNOWN_SECURE -> "tee"
        else -> null
      }
    } else {
      @Suppress("DEPRECATION")
      if (info.isInsideSecureHardware) "tee" else null
    }
  }

  // ── Public key ───────────────────────────────────────────────────────────────

  fun publicKey(keyTag: String, alg: HolderKeyAlg): WritableMap {
    val cert = keyStore().getCertificate(keyTag) ?: throw HolderKeyException.keyNotFound()
    return publicJwk(cert.publicKey, alg)
  }

  private fun publicJwk(key: PublicKey, alg: HolderKeyAlg): WritableMap {
    val jwk = Arguments.createMap()
    if (alg.isMlDsa) {
      // getEncoded() is a SubjectPublicKeyInfo; the raw ML-DSA key is the end of its BIT STRING.
      val encoded = key.encoded
      if (encoded.size <= alg.mlDsaPublicKeyLength) {
        throw HolderKeyException("WRONG_KEY_CONFIGURATION", "Unexpected ${alg.jose} public key encoding (${encoded.size} bytes)")
      }
      jwk.putString("kty", "AKP")
      jwk.putString("alg", alg.jose)
      jwk.putString("pub", encoded.copyOfRange(encoded.size - alg.mlDsaPublicKeyLength, encoded.size).toBase64Url())
      return jwk
    }
    val ec = key as? ECPublicKey
      ?: throw HolderKeyException("WRONG_KEY_CONFIGURATION", "Key is not an EC key (expected ${alg.jose})")
    val fieldBytes = (ec.params.curve.field.fieldSize + 7) / 8
    if (fieldBytes != alg.coordinateLength) {
      throw HolderKeyException("WRONG_KEY_CONFIGURATION", "Key curve does not match ${alg.jose}")
    }
    jwk.putString("kty", "EC")
    jwk.putString("crv", alg.jwkCurve)
    jwk.putString("x", BigIntegers.asUnsignedByteArray(alg.coordinateLength, ec.w.affineX).toBase64Url())
    jwk.putString("y", BigIntegers.asUnsignedByteArray(alg.coordinateLength, ec.w.affineY).toBase64Url())
    return jwk
  }

  // ── Signing ──────────────────────────────────────────────────────────────────

  /** Sign `data` with the key; returns the raw JOSE/COSE signature as base64url. */
  fun sign(keyTag: String, alg: HolderKeyAlg, data: ByteArray): String {
    val privateKey = keyStore().getKey(keyTag, null) as? PrivateKey ?: throw HolderKeyException.keyNotFound()
    val failures = mutableListOf<String>()
    for (name in alg.signatureNames) {
      try {
        val engine = Signature.getInstance(name)
        engine.initSign(privateKey)
        engine.update(data)
        val signature = engine.sign()
        val raw = if (alg.isMlDsa) signature else derToRaw(signature, alg.coordinateLength)
        return raw.toBase64Url()
      } catch (e: Exception) {
        failures.add("$name -> ${describe(e)}")
      }
    }
    throw HolderKeyException("UNABLE_TO_SIGN", "${alg.jose} signing failed: ${failures.joinToString("; ")}")
  }

  /** DER `SEQUENCE { INTEGER r, INTEGER s }` → r||s, each left-padded to `coordinateLength` bytes. */
  private fun derToRaw(der: ByteArray, coordinateLength: Int): ByteArray {
    var i = 0
    fun fail(): Nothing = throw HolderKeyException("UNABLE_TO_SIGN", "Malformed DER ECDSA signature")
    if (der.size < 8 || der[i++] != 0x30.toByte()) fail()
    val lengthByte = der[i++].toInt() and 0xff
    if (lengthByte and 0x80 != 0) i += lengthByte and 0x7f
    fun readInteger(): ByteArray {
      if (i + 2 > der.size || der[i++] != 0x02.toByte()) fail()
      val length = der[i++].toInt() and 0xff
      if (i + length > der.size) fail()
      val value = BigInteger(1, der.copyOfRange(i, i + length))
      i += length
      return BigIntegers.asUnsignedByteArray(coordinateLength, value)
    }
    val r = readInteger()
    val s = readInteger()
    return r + s
  }

  // ── Deletion ─────────────────────────────────────────────────────────────────

  fun delete(keyTag: String) {
    val ks = keyStore()
    if (ks.containsAlias(keyTag)) ks.deleteEntry(keyTag)
  }

  // ── Helpers ──────────────────────────────────────────────────────────────────

  /** Exception plus cause chain, including the Keystore numeric error code when available. */
  private fun describe(e: Throwable): String {
    val parts = mutableListOf<String>()
    var t: Throwable? = e
    var depth = 0
    while (t != null && depth < 4) {
      val code = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU && t is android.security.KeyStoreException) {
        " [keystore code ${t.numericErrorCode}]"
      } else ""
      parts.add("${t.javaClass.simpleName}: ${t.message}$code")
      t = t.cause
      depth++
    }
    return parts.joinToString(" <- ")
  }

  fun reject(promise: Promise, e: Throwable, defaultCode: String) {
    when (e) {
      is HolderKeyException -> promise.reject(e.code, e.message, e)
      is StrongBoxUnavailableException -> promise.reject("UNSUPPORTED_DEVICE", e.message, e)
      else -> promise.reject(defaultCode, describe(e), e)
    }
  }

  fun decodeBase64(data: String): ByteArray = Base64.decode(data, Base64.DEFAULT)
}
