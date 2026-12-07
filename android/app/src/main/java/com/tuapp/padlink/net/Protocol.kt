package com.tuapp.padlink.net

import java.security.MessageDigest
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * Protocolo Padlink v1 (ver docs/protocol.md). Todo es little-endian.
 * Debe coincidir byte a byte con `src/protocol.rs` del servidor.
 */
object Protocol {
    const val VERSION = 1
    const val HEADER_LEN = 12
    const val TAG_LEN = 8
    const val INPUT_LEN = 40
    const val INPUT_BODY_LEN = INPUT_LEN - TAG_LEN
    const val WELCOME_LEN = HEADER_LEN + 28 + TAG_LEN
    const val MAX_NAME_LEN = 32
    const val FLAG_EVENT = 1

    private val MAGIC = byteArrayOf(0x47, 0x50) // "GP"

    object Msg {
        const val HELLO = 0x10
        const val WELCOME = 0x11
        const val READY = 0x12
        const val REJECT = 0x13
        const val INPUT = 0x20
        const val BYE = 0x4F
    }

    object Reject {
        const val VERSION = 1
        const val SERVER_FULL = 2
        const val SLOT_BUSY = 3
        const val SESSION_UNKNOWN = 4
        const val PAD_FAILED = 5
    }

    /** Bitmask `buttons`. */
    object Btn {
        const val CROSS = 1 shl 0
        const val CIRCLE = 1 shl 1
        const val SQUARE = 1 shl 2
        const val TRIANGLE = 1 shl 3
        const val L1 = 1 shl 4
        const val R1 = 1 shl 5
        const val L2 = 1 shl 6
        const val R2 = 1 shl 7
        const val SELECT = 1 shl 8
        const val START = 1 shl 9
        const val L3 = 1 shl 10
        const val R3 = 1 shl 11
        const val UP = 1 shl 12
        const val DOWN = 1 shl 13
        const val LEFT = 1 shl 14
        const val RIGHT = 1 shl 15
        const val GUIDE = 1 shl 16
        const val MISC = 1 shl 17
    }

    // ---- little-endian ----------------------------------------------------------------------

    private fun putU16(b: ByteArray, off: Int, v: Int) {
        b[off] = v.toByte()
        b[off + 1] = (v ushr 8).toByte()
    }

    private fun putU32(b: ByteArray, off: Int, v: Int) {
        b[off] = v.toByte()
        b[off + 1] = (v ushr 8).toByte()
        b[off + 2] = (v ushr 16).toByte()
        b[off + 3] = (v ushr 24).toByte()
    }

    private fun u16(b: ByteArray, off: Int): Int =
        (b[off].toInt() and 0xFF) or ((b[off + 1].toInt() and 0xFF) shl 8)

    private fun u32(b: ByteArray, off: Int): Int =
        (b[off].toInt() and 0xFF) or
            ((b[off + 1].toInt() and 0xFF) shl 8) or
            ((b[off + 2].toInt() and 0xFF) shl 16) or
            ((b[off + 3].toInt() and 0xFF) shl 24)

    private fun writeHeader(out: ByteArray, kind: Int, sessionId: Int, seq: Int) {
        out[0] = MAGIC[0]
        out[1] = MAGIC[1]
        out[2] = VERSION.toByte()
        out[3] = kind.toByte()
        putU32(out, 4, sessionId)
        putU32(out, 8, seq)
    }

    private fun hasMagic(b: ByteArray, len: Int) =
        len >= HEADER_LEN && b[0] == MAGIC[0] && b[1] == MAGIC[1]

    private fun kindOf(b: ByteArray) = b[3].toInt() and 0xFF

    // ---- HMAC-SHA256 truncado a 64 bits ------------------------------------------------------

    /** No es thread-safe: una instancia por hilo (el emisor usa la suya). */
    class HmacSigner(key: ByteArray) {
        private val mac: Mac = Mac.getInstance("HmacSHA256").apply {
            init(SecretKeySpec(key, "HmacSHA256"))
        }

        fun tag(vararg parts: ByteArray): ByteArray {
            for (p in parts) mac.update(p)
            return mac.doFinal().copyOf(TAG_LEN)
        }

        fun tagOfPrefix(data: ByteArray, len: Int): ByteArray {
            mac.update(data, 0, len)
            return mac.doFinal().copyOf(TAG_LEN)
        }
    }

    // ---- claves de sesión -------------------------------------------------------------------

    class SessionKeys(val c2s: ByteArray, val s2c: ByteArray)

    fun deriveKeys(token: ByteArray, nonceC: ByteArray, nonceS: ByteArray): SessionKeys {
        val prk = Hkdf.extract(nonceC + nonceS, token)
        return SessionKeys(
            c2s = Hkdf.expand(prk, "padlink c2s v1".toByteArray(), 32),
            s2c = Hkdf.expand(prk, "padlink s2c v1".toByteArray(), 32),
        )
    }

    // ---- HELLO / WELCOME ---------------------------------------------------------------------

    class HelloPacket(val bytes: ByteArray, val tag: ByteArray)

    fun buildHello(token: ByteArray, nonce: ByteArray, clientId: ByteArray, name: String): HelloPacket {
        require(nonce.size == 16 && clientId.size == 16)
        var shortName = name
        while (shortName.toByteArray(Charsets.UTF_8).size > MAX_NAME_LEN) shortName = shortName.dropLast(1)
        val nameBytes = shortName.toByteArray(Charsets.UTF_8)

        val len = HEADER_LEN + 16 + 16 + 1 + 1 + 2 + 1 + 1 + nameBytes.size + TAG_LEN
        val out = ByteArray(len)
        writeHeader(out, Msg.HELLO, sessionId = 0, seq = 0)
        System.arraycopy(nonce, 0, out, 12, 16)
        System.arraycopy(clientId, 0, out, 28, 16)
        out[44] = VERSION.toByte() // ver_min
        out[45] = VERSION.toByte() // ver_max
        putU16(out, 46, 0)         // caps
        out[48] = 0                // transporte: UDP
        out[49] = nameBytes.size.toByte()
        System.arraycopy(nameBytes, 0, out, 50, nameBytes.size)

        val bodyLen = len - TAG_LEN
        val tag = HmacSigner(token).tag("hello".toByteArray(), out.copyOf(bodyLen))
        System.arraycopy(tag, 0, out, bodyLen, TAG_LEN)
        return HelloPacket(out, tag)
    }

    class Welcome(
        val sessionId: Int,
        val serverNonce: ByteArray,
        val chosenVer: Int,
        val padSlot: Int,
        val caps: Int,
        val tickHz: Int,
        val keepaliveMs: Int,
        val bootId: Int,
    )

    /** `null` si no es un WELCOME válido para este HELLO (tipo, longitud o tag incorrectos). */
    fun parseWelcome(buf: ByteArray, len: Int, token: ByteArray, helloTag: ByteArray): Welcome? {
        if (len != WELCOME_LEN || !hasMagic(buf, len) || kindOf(buf) != Msg.WELCOME) return null
        val body = buf.copyOf(WELCOME_LEN - TAG_LEN)
        val expected = HmacSigner(token).tag("welcome".toByteArray(), helloTag, body)
        val got = buf.copyOfRange(WELCOME_LEN - TAG_LEN, WELCOME_LEN)
        if (!MessageDigest.isEqual(expected, got)) return null
        return Welcome(
            sessionId = u32(buf, 4),
            serverNonce = buf.copyOfRange(12, 28),
            chosenVer = buf[28].toInt() and 0xFF,
            padSlot = buf[29].toInt() and 0xFF,
            caps = u16(buf, 30),
            tickHz = u16(buf, 32),
            keepaliveMs = u16(buf, 34),
            bootId = u32(buf, 36),
        )
    }

    /** Motivo de un REJECT (sin tag: solo orientativo), o `null` si el paquete no lo es. */
    fun rejectReason(buf: ByteArray, len: Int): Int? =
        if (len > HEADER_LEN && hasMagic(buf, len) && kindOf(buf) == Msg.REJECT) {
            buf[HEADER_LEN].toInt() and 0xFF
        } else {
            null
        }

    // ---- READY / BYE -------------------------------------------------------------------------

    private fun signedHeader(kind: Int, c2sKey: ByteArray, sessionId: Int, seq: Int): ByteArray {
        val out = ByteArray(HEADER_LEN + TAG_LEN)
        writeHeader(out, kind, sessionId, seq)
        val tag = HmacSigner(c2sKey).tagOfPrefix(out, HEADER_LEN)
        System.arraycopy(tag, 0, out, HEADER_LEN, TAG_LEN)
        return out
    }

    fun buildReady(c2sKey: ByteArray, sessionId: Int, seq: Int) = signedHeader(Msg.READY, c2sKey, sessionId, seq)

    fun buildBye(c2sKey: ByteArray, sessionId: Int, seq: Int) = signedHeader(Msg.BYE, c2sKey, sessionId, seq)

    // ---- INPUT -------------------------------------------------------------------------------

    /** Estado del mando. Ejes −32767…32767 (arriba = positivo), gatillos 0…255. */
    data class InputFrame(
        val buttons: Int = 0,
        val lx: Short = 0,
        val ly: Short = 0,
        val rx: Short = 0,
        val ry: Short = 0,
        val lt: Int = 0,
        val rt: Int = 0,
    )

    /** Escribe un INPUT de 40 bytes en `out` (reutilizable: no asigna memoria salvo el tag). */
    fun writeInput(
        out: ByteArray,
        signer: HmacSigner,
        sessionId: Int,
        seq: Int,
        tsUs: Int,
        flags: Int,
        f: InputFrame,
    ) {
        require(out.size >= INPUT_LEN)
        writeHeader(out, Msg.INPUT, sessionId, seq)
        putU32(out, 12, tsUs)
        putU32(out, 16, f.buttons)
        putU16(out, 20, f.lx.toInt())
        putU16(out, 22, f.ly.toInt())
        putU16(out, 24, f.rx.toInt())
        putU16(out, 26, f.ry.toInt())
        out[28] = f.lt.toByte()
        out[29] = f.rt.toByte()
        out[30] = flags.toByte()
        out[31] = 0
        val tag = signer.tagOfPrefix(out, INPUT_BODY_LEN)
        System.arraycopy(tag, 0, out, INPUT_BODY_LEN, TAG_LEN)
    }
}

object Hex {
    fun encode(bytes: ByteArray): String = bytes.joinToString("") { "%02x".format(it) }

    /** `null` si no es hex válido. */
    fun decode(s: String): ByteArray? {
        if (s.length % 2 != 0 || !s.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }) return null
        return try {
            ByteArray(s.length / 2) { i -> s.substring(2 * i, 2 * i + 2).toInt(16).toByte() }
        } catch (_: NumberFormatException) {
            null
        }
    }
}
