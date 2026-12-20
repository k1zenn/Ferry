package dev.ferry.app.protocol

import android.util.Base64
import java.math.BigInteger
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

object FerryCrypto {
    private val rng = SecureRandom()

    fun randomBytes(count: Int): ByteArray {
        val buf = ByteArray(count)
        rng.nextBytes(buf)
        return buf
    }

    fun b64Encode(bytes: ByteArray): String =
        Base64.encodeToString(bytes, Base64.NO_WRAP)

    fun b64Decode(s: String): ByteArray =
        Base64.decode(s, Base64.DEFAULT)

    class EphemeralKeyPair {
        private val pair: KeyPair
        val publicSec1: ByteArray
        private val params: ECParameterSpec

        init {
            val kpg = KeyPairGenerator.getInstance("EC")
            kpg.initialize(ECGenParameterSpec("secp256r1"))
            pair = kpg.generateKeyPair()
            val ecPub = pair.public as ECPublicKey
            params = ecPub.params
            publicSec1 = encodeSec1(ecPub)
        }

        fun publicB64(): String = b64Encode(publicSec1)

        fun diffieHellman(peerSec1: ByteArray): ByteArray {
            require(peerSec1.size == 65 && peerSec1[0] == 0x04.toByte()) {
                "Invalid peer P-256 uncompressed SEC1 public key"
            }
            val x = BigInteger(1, peerSec1.copyOfRange(1, 33))
            val y = BigInteger(1, peerSec1.copyOfRange(33, 65))
            val peerSpec = ECPublicKeySpec(ECPoint(x, y), params)
            val peerKey = KeyFactory.getInstance("EC").generatePublic(peerSpec)
            val ka = KeyAgreement.getInstance("ECDH")
            ka.init(pair.private)
            ka.doPhase(peerKey, true)
            return ka.generateSecret()
        }

        private fun encodeSec1(pub: ECPublicKey): ByteArray {
            val x = toFixed32(pub.w.affineX)
            val y = toFixed32(pub.w.affineY)
            return byteArrayOf(0x04) + x + y
        }

        private fun toFixed32(bi: BigInteger): ByteArray {
            val raw = bi.toByteArray()
            return when {
                raw.size == 32 -> raw
                raw.size > 32 -> raw.copyOfRange(raw.size - 32, raw.size)
                else -> ByteArray(32 - raw.size) + raw
            }
        }
    }

    fun hmacSha256(key: ByteArray, vararg parts: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(key, "HmacSHA256"))
        for (p in parts) {
            mac.update(p)
        }
        return mac.doFinal()
    }

    fun hkdfSha25632(salt: ByteArray, ikm: ByteArray, info: ByteArray): ByteArray {
        val prk = hmacSha256(salt, ikm)
        return hmacSha256(prk, info, byteArrayOf(0x01))
    }

    fun derivePinKey(pin: String, salt: ByteArray): ByteArray =
        hkdfSha25632(salt, pin.trim().toByteArray(Charsets.UTF_8), "ferry-pair-v1".toByteArray())

    fun computePairTag(
        pinKey: ByteArray,
        label: String,
        clientEph: ByteArray,
        serverEph: ByteArray,
        clientNonce: ByteArray,
        serverNonce: ByteArray
    ): ByteArray = hmacSha256(
        pinKey,
        label.toByteArray(),
        clientEph,
        serverEph,
        clientNonce,
        serverNonce
    )

    fun deriveMasterKey(
        ecdhSecret: ByteArray,
        pinKey: ByteArray,
        clientNonce: ByteArray,
        serverNonce: ByteArray
    ): ByteArray = hkdfSha25632(
        clientNonce + serverNonce,
        ecdhSecret + pinKey,
        "ferry-master-v1".toByteArray()
    )

    fun computeSessionAuthTag(
        masterKey: ByteArray,
        label: String,
        clientEph: ByteArray,
        serverEph: ByteArray,
        clientNonce: ByteArray,
        serverNonce: ByteArray
    ): ByteArray = hmacSha256(
        masterKey,
        label.toByteArray(),
        clientEph,
        serverEph,
        clientNonce,
        serverNonce
    )

    fun verifyTagEq(a: ByteArray, b: ByteArray): Boolean =
        MessageDigest.isEqual(a, b)

    class SessionCipher(
        ecdhSecret: ByteArray,
        masterKey: ByteArray,
        clientNonce: ByteArray,
        serverNonce: ByteArray
    ) {
        private val txKeySpec: SecretKeySpec
        private val rxKeySpec: SecretKeySpec
        private var txCounter: Long = 0L
        private var rxCounter: Long = 0L

        init {
            val salt = clientNonce + serverNonce
            val ikm = ecdhSecret + masterKey
            val c2s = hkdfSha25632(salt, ikm, "ferry-session-c2s-v1".toByteArray())
            val s2c = hkdfSha25632(salt, ikm, "ferry-session-s2c-v1".toByteArray())
            txKeySpec = SecretKeySpec(c2s, "AES")
            rxKeySpec = SecretKeySpec(s2c, "AES")
        }

        private fun makeNonce(dir: Byte, counter: Long): ByteArray {
            val n = ByteArray(12)
            n[0] = dir
            for (i in 0 until 8) {
                n[4 + i] = ((counter ushr ((7 - i) * 8)) and 0xFF).toByte()
            }
            return n
        }

        @Synchronized
        fun encrypt(plain: ByteArray): ByteArray {
            val nonce = makeNonce(0x01, txCounter++)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, txKeySpec, GCMParameterSpec(128, nonce))
            return cipher.doFinal(plain)
        }

        @Synchronized
        fun decrypt(ciphertext: ByteArray): ByteArray {
            val nonce = makeNonce(0x02, rxCounter++)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, rxKeySpec, GCMParameterSpec(128, nonce))
            return cipher.doFinal(ciphertext)
        }
    }
}
