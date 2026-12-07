package com.tuapp.padlink.net

import java.io.ByteArrayOutputStream
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/** HKDF-SHA256 (RFC 5869). Mismo resultado que el crate `hkdf` del servidor. */
object Hkdf {
    private const val ALG = "HmacSHA256"
    private const val HASH_LEN = 32

    /** PRK = HMAC(salt, ikm). Con sal vacía el RFC usa HashLen ceros. */
    fun extract(salt: ByteArray, ikm: ByteArray): ByteArray {
        val key = if (salt.isEmpty()) ByteArray(HASH_LEN) else salt
        val mac = Mac.getInstance(ALG)
        mac.init(SecretKeySpec(key, ALG))
        return mac.doFinal(ikm)
    }

    /** OKM = T(1) || T(2) || … recortado a `length` bytes (máx. 255 * 32). */
    fun expand(prk: ByteArray, info: ByteArray, length: Int): ByteArray {
        require(length in 1..(255 * HASH_LEN)) { "longitud HKDF inválida" }
        val mac = Mac.getInstance(ALG)
        mac.init(SecretKeySpec(prk, ALG))
        val out = ByteArrayOutputStream()
        var t = ByteArray(0)
        var counter = 1
        while (out.size() < length) {
            mac.update(t)
            mac.update(info)
            mac.update(counter.toByte())
            t = mac.doFinal() // doFinal() deja el Mac listo con la misma clave
            out.write(t)
            counter++
        }
        return out.toByteArray().copyOf(length)
    }

    fun derive(salt: ByteArray, ikm: ByteArray, info: ByteArray, length: Int): ByteArray =
        expand(extract(salt, ikm), info, length)
}
