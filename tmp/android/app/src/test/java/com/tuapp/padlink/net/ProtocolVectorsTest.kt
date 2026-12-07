// Generado por native/tests/gen_vectors.py (implementación independiente en Python): no editar a mano.
package com.tuapp.padlink.net

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test

class ProtocolVectorsTest {
    private fun h(s: String): ByteArray = Hex.decode(s)!!

    private val token = h("07070707070707070707070707070707")
    private val clientNonce = h("01010101010101010101010101010101")
    private val clientId = h("02020202020202020202020202020202")
    private val helloTag = "3be59218bb529745"
    private val sessionId = 0xDEADBEEF.toInt()

    @Test
    fun helloMatchesVector() {
        val p = Protocol.buildHello(token, clientNonce, clientId, "móvil de prueba")
        assertEquals("47500110000000000000000001010101010101010101010101010101020202020202020202020202020202020101000000106dc3b376696c206465207072756562613be59218bb529745", Hex.encode(p.bytes))
        assertEquals(helloTag, Hex.encode(p.tag))
    }

    @Test
    fun welcomeVerifiesAndKeysMatch() {
        val wb = h("47500111efbeadde0000000003030303030303030303030303030303010200007d00e8036300000041d53294df179f32")
        val w = Protocol.parseWelcome(wb, wb.size, token, h(helloTag))
        assertNotNull(w)
        assertEquals(sessionId, w!!.sessionId)
        assertEquals(2, w.padSlot)
        assertEquals(125, w.tickHz)

        // Un WELCOME alterado no debe validar
        val bad = wb.copyOf()
        bad[20] = (bad[20].toInt() xor 1).toByte()
        assertNull(Protocol.parseWelcome(bad, bad.size, token, h(helloTag)))

        val keys = Protocol.deriveKeys(token, clientNonce, w.serverNonce)
        assertEquals("43a2f6355df2b083179e6a47bf5c6b2013283e94dca4e5d87c4ae765356a72eb", Hex.encode(keys.c2s))
        assertEquals("d4ca695e1e957049fca17c9a19eeb82276b4f1ea803629cc871bbd4c948c5e43", Hex.encode(keys.s2c))
    }

    @Test
    fun signedPacketsMatch() {
        val c2s = h("43a2f6355df2b083179e6a47bf5c6b2013283e94dca4e5d87c4ae765356a72eb")
        assertEquals("47500112efbeadde01000000df0947da02682195", Hex.encode(Protocol.buildReady(c2s, sessionId, 1)))
        assertEquals("4750014fefbeadde64000000da4893b2edff4108", Hex.encode(Protocol.buildBye(c2s, sessionId, 100)))

        val out = ByteArray(Protocol.INPUT_LEN)
        val frame = Protocol.InputFrame(buttons = Protocol.Btn.CROSS, lx = 16384, ly = -5, rt = 255)
        Protocol.writeInput(out, Protocol.HmacSigner(c2s), sessionId, 42, 200000, 1, frame)
        assertEquals("47500120efbeadde2a000000400d0300010000000040fbff0000000000ff010063fd91ead7cc8f90", Hex.encode(out))
    }
}
