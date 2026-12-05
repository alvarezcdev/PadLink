package com.tuapp.padlink.net

import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import kotlin.math.ceil

object Hkdf {
    private const val ALGORITHM = "HmacSHA256"

    fun hmacSha256(key: ByteArray, data: ByteArray): ByteArray {
        val mac = Mac.getInstance(ALGORITHM)
        mac.init(SecretKeySpec(key, ALGORITHM))
        return mac.doFinal(data)
    }

    fun tag64(key: ByteArray, vararg parts: ByteArray): ByteArray {
        val mac = Mac.getInstance(ALGORITHM)
        mac.init(SecretKeySpec(key, ALGORITHM))
        for (part in parts) {
            mac.update(part)
        }
        return mac.doFinal().copyOf(8)
    }

    fun extract(salt: ByteArray?, ikm: ByteArray): ByteArray {
        val effectiveSalt = if (salt == null || salt.isEmpty()) {
            ByteArray(32)
        } else {
            salt
        }
        return hmacSha256(effectiveSalt, ikm)
    }

    fun expand(prk: ByteArray, info: ByteArray, length: Int): ByteArray {
        require(length > 0) { "La longitud de salida HKDF debe ser positiva" }
        val hashLen = 32
        val n = ceil(length.toDouble() / hashLen).toInt()
        require(n <= 255) { "HKDF expand excede el máximo de 255 bloques" }

        val okm = ByteArray(n * hashLen)
        var previousBlock = ByteArray(0)

        for (i in 1..n) {
            val mac = Mac.getInstance(ALGORITHM)
            mac.init(SecretKeySpec(prk, ALGORITHM))
            if (previousBlock.isNotEmpty()) {
                mac.update(previousBlock)
            }
            if (info.isNotEmpty()) {
                mac.update(info)
            }
            mac.update(i.toByte())
            previousBlock = mac.doFinal()
            System.arraycopy(previousBlock, 0, okm, (i - 1) * hashLen, hashLen)
        }

        return okm.copyOf(length)
    }

    fun deriveKey(salt: ByteArray, ikm: ByteArray, info: ByteArray, length: Int = 32): ByteArray {
        val prk = extract(salt, ikm)
        return expand(prk, info, length)
    }
}
