
package com.tuapp.padlink.net

import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.SecureRandom

object Protocol {
    const val KIND_DISCOVER: Byte = 0x01
    const val KIND_ANNOUNCE: Byte = 0x02
    const val KIND_HELLO: Byte = 0x10
    const val KIND_WELCOME: Byte = 0x11
    const val KIND_READY: Byte = 0x12
    const val KIND_REJECT: Byte = 0x13
    const val KIND_INPUT: Byte = 0x20
    const val KIND_BYE: Byte = 0x4F

    // Máscara de bits estándar en `buttons` (D-pad en bits 12..15)
    const val BTN_CROSS = 1 shl 0
    const val BTN_CIRCLE = 1 shl 1
    const val BTN_SQUARE = 1 shl 2
    const val BTN_TRIANGLE = 1 shl 3
    const val BTN_L1 = 1 shl 4
    const val BTN_R1 = 1 shl 5
    const val BTN_L2 = 1 shl 6
    const val BTN_R2 = 1 shl 7
    const val BTN_SELECT = 1 shl 8
    const val BTN_START = 1 shl 9

    const val DPAD_UP = 1 shl 12
    const val DPAD_DOWN = 1 shl 13
    const val DPAD_LEFT = 1 shl 14
    const val DPAD_RIGHT = 1 shl 15

    data class SessionKeys(
        val c2sKey: ByteArray,
        val s2cKey: ByteArray,
        val serverId: ByteArray
    )

    data class InputFrame(
        val seq: Int,
        val buttons: Int,
        val lx: Short,
        val ly: Short,
        val rx: Short,
        val ry: Short,
        val lt: Int, // 0..255
        val rt: Int  // 0..255
    )

    fun parseHexToken(hex: String): ByteArray? {
        val clean = hex.trim()
        if (clean.length != 32 || !clean.matches(Regex("^[0-9a-fA-F]{32}$"))) {
            return null
        }
        return ByteArray(16) { idx ->
            clean.substring(idx * 2, idx * 2 + 2).toInt(16).toByte()
        }
    }

    fun randomNonce16(): ByteArray {
        val out = ByteArray(16)
        SecureRandom().nextBytes(out)
        return out
    }

    fun deriveSessionKeys(token: ByteArray, nonceC: ByteArray, nonceS: ByteArray): SessionKeys {
        require(nonceC.size == 16 && nonceS.size == 16)
        val salt = nonceC + nonceS
        val c2s = Hkdf.deriveKey(salt, token, "padlink c2s v1".toByteArray(Charsets.UTF_8), 32)
        val s2c = Hkdf.deriveKey(salt, token, "padlink s2c v1".toByteArray(Charsets.UTF_8), 32)
        val serverId = Hkdf.tag64(token, "padlink server id".toByteArray(Charsets.UTF_8))
        return SessionKeys(c2s, s2c, serverId)
    }

    fun sanitizeAxis(value: Float): Short {
        val clamped = value.coerceIn(-1f, 1f)
        val scaled = (clamped * 32767f).toInt().coerceIn(-32767, 32767)
        return scaled.toShort()
    }

    fun sanitizeButtons(rawButtons: Int): Int {
        var b = rawButtons
        // SOCD: si UP+DOWN o LEFT+RIGHT están activos a la vez, se anulan
        if ((b and DPAD_UP) != 0 && (b and DPAD_DOWN) != 0) {
            b = b and (DPAD_UP or DPAD_DOWN).inv()
        }
        if ((b and DPAD_LEFT) != 0 && (b and DPAD_RIGHT) != 0) {
            b = b and (DPAD_LEFT or DPAD_RIGHT).inv()
        }
        return b
    }

    fun buildHelloPacket(token: ByteArray, nonceC: ByteArray, deviceName: String = "android"): Pair<ByteArray, ByteArray> {
        val nameBytes = deviceName.toByteArray(Charsets.UTF_8).take(24).toByteArray()
        // Cabecera base (12B) + nonce_c (16B) + len(1B) + name + tag(8B)
        val unsignedLen = 12 + 16 + 1 + nameBytes.size
        val buf = ByteBuffer.allocate(unsignedLen + 8).order(ByteOrder.LITTLE_ENDIAN)
        buf.put(KIND_HELLO)
        buf.put(1.toByte()) // versión v1
        buf.putShort(0)
        buf.putInt(0)
        buf.putInt(0)
        buf.put(nonceC)
        buf.put(nameBytes.size.toByte())
        buf.put(nameBytes)

        val unsignedBytes = buf.array().copyOfRange(0, unsignedLen)
        val helloTag = Hkdf.tag64(token, "hello".toByteArray(Charsets.UTF_8), unsignedBytes)
        buf.put(helloTag)
        return buf.array() to helloTag
    }

    fun buildReadyPacket(sessionId: Int, c2sKey: ByteArray): ByteArray {
        val buf = ByteBuffer.allocate(20).order(ByteOrder.LITTLE_ENDIAN)
        buf.put(KIND_READY)
        buf.put(1.toByte())
        buf.putShort(0)
        buf.putInt(sessionId)
        buf.putInt(0)
        val unsigned = buf.array().copyOfRange(0, 12)
        val tag = Hkdf.tag64(c2sKey, unsigned)
        buf.put(tag)
        return buf.array()
    }

    fun buildByePacket(sessionId: Int, c2sKey: ByteArray): ByteArray {
        val buf = ByteBuffer.allocate(20).order(ByteOrder.LITTLE_ENDIAN)
        buf.put(KIND_BYE)
        buf.put(1.toByte())
        buf.putShort(0)
        buf.putInt(sessionId)
        buf.putInt(0)
        val unsigned = buf.array().copyOfRange(0, 12)
        val tag = Hkdf.tag64(c2sKey, unsigned)
        buf.put(tag)
        return buf.array()
    }

    /**
     * Paquete INPUT de 40 bytes en little-endian.
     * Ajusta los offsets exactos si tu `protocol.rs` coloca `seq` o `buttons` en otro desplazamiento.
     */
    fun buildInputPacket(sessionId: Int, frame: InputFrame, c2sKey: ByteArray): ByteArray {
        val cleanButtons = sanitizeButtons(frame.buttons)
        val ltByte = frame.lt.coerceIn(0, 255).toByte()
        val rtByte = frame.rt.coerceIn(0, 255).toByte()

        val buf = ByteBuffer.allocate(40).order(ByteOrder.LITTLE_ENDIAN)
        buf.put(KIND_INPUT)
        buf.put(1.toByte()) // versión v1
        buf.putShort(0) // flags / reservado
        buf.putInt(sessionId)
        buf.putInt(frame.seq)
        buf.putInt(cleanButtons)
        buf.putShort(frame.lx)
        buf.putShort(frame.ly)
        buf.putShort(frame.rx)
        buf.putShort(frame.ry)
        buf.put(ltByte)
        buf.put(rtByte)
        buf.putShort(0) // padding alineación

        val unsigned = buf.array().copyOfRange(0, 32)
        val tag = Hkdf.tag64(c2sKey, unsigned)
        buf.put(tag)
        return buf.array()
    }

    data class WelcomeInfo(
        val sessionId: Int,
        val nonceS: ByteArray,
        val slot: Int
    )

    fun parseWelcomePacket(data: ByteArray, token: ByteArray, helloTag: ByteArray): WelcomeInfo? {
        if (data.size < 48) return null
        if (data[0] != KIND_WELCOME) return null

        val unsigned = data.copyOfRange(0, data.size - 8)
        val receivedTag = data.copyOfRange(data.size - 8, data.size)
        val expectedTag = Hkdf.tag64(token, "welcome".toByteArray(Charsets.UTF_8), helloTag, unsigned)
        if (!receivedTag.contentEquals(expectedTag)) return null

        val buf = ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN)
        buf.position(4)
        val sessionId = buf.int
        val slot = buf.int
        val nonceS = ByteArray(16)
        buf.get(nonceS)
        return WelcomeInfo(sessionId = sessionId, nonceS = nonceS, slot = slot)
    }
}
