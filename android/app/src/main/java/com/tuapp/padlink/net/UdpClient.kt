package com.tuapp.padlink.net

import android.os.Process
import java.io.IOException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.PortUnreachableException
import java.net.SocketTimeoutException
import java.security.SecureRandom
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference
import java.util.concurrent.locks.LockSupport
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch

sealed interface ConnectionStatus {
    data object Disconnected : ConnectionStatus
    data object Connecting : ConnectionStatus
    data class Connected(val slot: Int) : ConnectionStatus
    data class Reconnecting(val reason: String) : ConnectionStatus
    data class Failed(val message: String) : ConnectionStatus
}

class ConnectionConfig(
    val host: String,
    val port: Int,
    val token: ByteArray,
    val clientId: ByteArray,
    val name: String,
)

/** Error sin remedio por reintento (versión incompatible, servidor sin ViGEm/uinput…). */
private class FatalError(message: String) : Exception(message)

/** Sesión perdida: el supervisor reintenta con backoff. */
private class SessionLost(message: String) : Exception(message)

/**
 * Cliente UDP: handshake, envío del estado a 125 Hz y reconexión automática.
 *
 * - `update()` se llama desde la UI con el último estado (instantánea inmutable, sin colas).
 * - El hilo emisor manda un INPUT cada 8 ms con deadline absoluto, y además al instante cuando el
 *   estado cambia (modo por eventos, máx. 250 paquetes/s) para quitarle al tick la espera media de 4 ms.
 * - El servidor solo responde REJECT; `SESSION_UNKNOWN` (reinicio del servidor) dispara un nuevo handshake.
 */
class UdpClient(private val scope: CoroutineScope) {

    private val _status = MutableStateFlow<ConnectionStatus>(ConnectionStatus.Disconnected)
    val status: StateFlow<ConnectionStatus> = _status.asStateFlow()

    @Volatile private var frame = Protocol.InputFrame()
    private val dirty = AtomicBoolean(false)
    @Volatile private var sender: Sender? = null
    @Volatile private var nativeSender: NativeSender? = null
    private var job: Job? = null

    fun start(cfg: ConnectionConfig) {
        job?.cancel()
        _status.value = ConnectionStatus.Connecting
        job = scope.launch(Dispatchers.IO) { supervise(cfg) }
    }

    fun stop() {
        job?.cancel()
        job = null
        _status.value = ConnectionStatus.Disconnected
    }

    fun reportError(message: String) {
        _status.value = ConnectionStatus.Failed(message)
    }

    fun update(f: Protocol.InputFrame) {
        frame = f
        dirty.set(true)
        sender?.wake()
        nativeSender?.update(f)
    }

    // ---- supervisor -----------------------------------------------------------------------

    private suspend fun setStatus(s: ConnectionStatus) {
        currentCoroutineContext().ensureActive() // un job cancelado no pisa el estado del nuevo
        _status.value = s
    }

    private suspend fun supervise(cfg: ConnectionConfig) {
        var backoffMs = 100L
        while (true) {
            try {
                runSession(cfg) { backoffMs = 100L }
            } catch (e: CancellationException) {
                throw e
            } catch (e: FatalError) {
                setStatus(ConnectionStatus.Failed(e.message ?: "error"))
                return
            } catch (e: Exception) {
                setStatus(ConnectionStatus.Reconnecting(describe(e)))
            }
            delay(backoffMs)
            backoffMs = minOf(backoffMs * 2, 2000L)
        }
    }

    private fun describe(e: Exception): String = when (e) {
        is PortUnreachableException -> "servidor no disponible"
        else -> e.message ?: e.javaClass.simpleName
    }

    // ---- una sesión ------------------------------------------------------------------------

    private suspend fun runSession(cfg: ConnectionConfig, onConnected: () -> Unit) {
        val addr = InetAddress.getByName(cfg.host)
        DatagramSocket().use { socket ->
            // Socket "conectado": los ICMP de puerto inaccesible llegan como PortUnreachableException.
            socket.connect(InetSocketAddress(addr, cfg.port))
            try {
                socket.trafficClass = 0xB8 // DSCP EF: prioridad WMM si el dispositivo lo respeta
            } catch (_: Exception) {
            }

            val (welcome, keys) = handshake(socket, cfg)
            val sessionId = welcome.sessionId
            socket.send(packet(Protocol.buildReady(keys.c2s, sessionId, 1)))
            onConnected()
            setStatus(ConnectionStatus.Connected(welcome.padSlot))

            val failed = AtomicReference<String?>(null)
            // Emisor nativo (C++) si la librería está en el APK; si no, el hilo de Kotlin.
            val nat = NativeSender.create(socket, sessionId, keys.c2s, firstSeq = 2)
            val s: Sender? =
                if (nat == null) Sender(socket, sessionId, keys.c2s, firstSeq = 2, failed = failed) else null
            sender = s
            nativeSender = nat
            if (nat != null) nat.update(frame) else s?.start()
            try {
                val buf = ByteArray(256)
                val rx = DatagramPacket(buf, buf.size)
                socket.soTimeout = 250
                while (true) {
                    currentCoroutineContext().ensureActive()
                    failed.get()?.let { throw SessionLost(it) }
                    nat?.failure()?.let { throw SessionLost(it) }
                    rx.length = buf.size
                    try {
                        socket.receive(rx)
                    } catch (_: SocketTimeoutException) {
                        continue
                    }
                    Protocol.rejectReason(buf, rx.length)?.let { reason ->
                        if (reason == Protocol.Reject.SESSION_UNKNOWN) {
                            throw SessionLost("el servidor no reconoce la sesión")
                        }
                        handleReject(reason)
                    }
                }
            } finally {
                if (sender === s) sender = null
                if (nativeSender === nat) nativeSender = null
                s?.stop()
                val lastSeq = nat?.close() ?: s?.nextSeq ?: 2
                runCatching { socket.send(packet(Protocol.buildBye(keys.c2s, sessionId, lastSeq))) }
            }
        }
    }

    private fun packet(bytes: ByteArray) = DatagramPacket(bytes, bytes.size)

    /** Lanza la excepción adecuada; vuelve solo para motivos que se pueden ignorar. */
    private fun handleReject(reason: Int) {
        when (reason) {
            Protocol.Reject.VERSION -> throw FatalError("versión de protocolo incompatible")
            Protocol.Reject.PAD_FAILED ->
                throw FatalError("el servidor no pudo crear el mando virtual (¿ViGEmBus / uinput?)")
            Protocol.Reject.SERVER_FULL -> throw SessionLost("servidor lleno")
            Protocol.Reject.SLOT_BUSY -> throw SessionLost("mando ya ocupado por otro teléfono")
            Protocol.Reject.SESSION_UNKNOWN -> Unit
            else -> throw SessionLost("rechazado por el servidor ($reason)")
        }
    }

    private suspend fun handshake(
        socket: DatagramSocket,
        cfg: ConnectionConfig,
    ): Pair<Protocol.Welcome, Protocol.SessionKeys> {
        val nonce = ByteArray(16).also { SecureRandom().nextBytes(it) }
        val hello = Protocol.buildHello(cfg.token, nonce, cfg.clientId, cfg.name)
        val buf = ByteArray(256)
        val rx = DatagramPacket(buf, buf.size)

        // 5 intentos de 400 ms. Un token incorrecto no recibe respuesta (el servidor descarta en silencio).
        for (attempt in 0 until 5) {
            currentCoroutineContext().ensureActive()
            socket.send(packet(hello.bytes))
            val deadline = System.nanoTime() + 400_000_000L
            while (true) {
                val remainingMs = (deadline - System.nanoTime()) / 1_000_000L
                if (remainingMs <= 0) break
                socket.soTimeout = remainingMs.toInt()
                rx.length = buf.size
                try {
                    socket.receive(rx)
                } catch (_: SocketTimeoutException) {
                    break
                }
                Protocol.rejectReason(buf, rx.length)?.let { handleReject(it) }
                val welcome = Protocol.parseWelcome(buf, rx.length, cfg.token, hello.tag) ?: continue
                return welcome to Protocol.deriveKeys(cfg.token, nonce, welcome.serverNonce)
            }
        }
        throw SessionLost("sin respuesta del servidor (¿IP, puerto, token o firewall?)")
    }

    // ---- hilo emisor -----------------------------------------------------------------------

    private inner class Sender(
        private val socket: DatagramSocket,
        private val sessionId: Int,
        c2sKey: ByteArray,
        firstSeq: Int,
        private val failed: AtomicReference<String?>,
    ) {
        private val signer = Protocol.HmacSigner(c2sKey)
        private val thread = Thread({ loop() }, "padlink-sender")
        @Volatile private var running = true

        /** Siguiente `seq`; solo es fiable después de `stop()` (el hilo ya terminó). */
        var nextSeq: Int = firstSeq
            private set

        fun start() = thread.start()

        fun wake() = LockSupport.unpark(thread)

        fun stop() {
            running = false
            LockSupport.unpark(thread)
            thread.join(200)
        }

        private fun loop() {
            Process.setThreadPriority(Process.THREAD_PRIORITY_URGENT_AUDIO)
            val t0 = System.nanoTime()
            var nextTick = t0 + TICK_NS
            var lastSend = 0L
            val out = ByteArray(Protocol.INPUT_LEN)
            val pkt = DatagramPacket(out, out.size)
            try {
                while (running) {
                    val now = System.nanoTime()
                    val tickDue = now >= nextTick
                    val isDirty = dirty.get()
                    val eventDue = isDirty && now - lastSend >= MIN_EVENT_GAP_NS
                    if (tickDue || eventDue) {
                        dirty.set(false) // antes de leer: un cambio concurrente vuelve a marcarlo
                        val f = frame
                        val flags = if (tickDue) 0 else Protocol.FLAG_EVENT
                        val tsUs = ((now - t0) / 1000L).toInt()
                        Protocol.writeInput(out, signer, sessionId, nextSeq++, tsUs, flags, f)
                        socket.send(pkt)
                        lastSend = now
                        if (tickDue) {
                            nextTick += TICK_NS
                            if (nextTick <= now) nextTick = now + TICK_NS // sin ráfagas tras una pausa
                        }
                    } else {
                        val wake = if (isDirty) minOf(nextTick, lastSend + MIN_EVENT_GAP_NS) else nextTick
                        LockSupport.parkNanos(maxOf(wake - now, 20_000L))
                    }
                }
            } catch (e: IOException) {
                failed.set(if (e is PortUnreachableException) "servidor no disponible" else e.message ?: "error de red")
            }
        }
    }

    private companion object {
        const val TICK_NS = 8_000_000L          // 125 Hz
        const val MIN_EVENT_GAP_NS = 4_000_000L // tope de 250 paquetes/s en modo por eventos
    }
}
