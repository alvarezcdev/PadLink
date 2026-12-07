package com.tuapp.padlink.net

import android.os.ParcelFileDescriptor
import java.net.DatagramSocket

/** Funciones JNI de `libpadlink_native.so` (ver android/app/src/main/cpp/jni_bridge.cpp). */
object NativeBridge {
    @JvmStatic external fun nCreate(fd: Int, sessionId: Int, key: ByteArray, firstSeq: Int): Long

    @JvmStatic external fun nUpdate(
        handle: Long,
        buttons: Int,
        lx: Int,
        ly: Int,
        rx: Int,
        ry: Int,
        lt: Int,
        rt: Int,
    )

    @JvmStatic external fun nFailure(handle: Long): String?

    @JvmStatic external fun nDestroy(handle: Long): Int
}

/**
 * Emisor de INPUT en C++: hilo propio a 125 Hz con deadline absoluto, sin pausas del recolector de basura.
 * Usa el mismo socket que `UdpClient` (misma IP:puerto de origen), así que la recepción de REJECT sigue en Kotlin.
 */
class NativeSender private constructor(private var handle: Long) {
    private val lock = Any()

    fun update(f: Protocol.InputFrame) = synchronized(lock) {
        if (handle != 0L) {
            NativeBridge.nUpdate(handle, f.buttons, f.lx.toInt(), f.ly.toInt(), f.rx.toInt(), f.ry.toInt(), f.lt, f.rt)
        }
    }

    /** Motivo del fallo de red, o `null` si todo va bien. */
    fun failure(): String? = synchronized(lock) { if (handle != 0L) NativeBridge.nFailure(handle) else null }

    /** Detiene el hilo y devuelve el siguiente `seq` libre (para el BYE). */
    fun close(): Int = synchronized(lock) {
        val h = handle
        handle = 0L
        if (h != 0L) NativeBridge.nDestroy(h) else 0
    }

    companion object {
        /** `false` si la librería nativa no está en el APK (p. ej. ABI sin compilar): se usa el emisor Kotlin. */
        val isAvailable: Boolean by lazy {
            try {
                System.loadLibrary("padlink_native")
                true
            } catch (_: UnsatisfiedLinkError) {
                false
            }
        }

        /** `socket` debe estar conectado (`connect()`). Devuelve `null` si no hay librería o falla la creación. */
        fun create(socket: DatagramSocket, sessionId: Int, c2sKey: ByteArray, firstSeq: Int): NativeSender? {
            if (!isAvailable) return null
            return try {
                ParcelFileDescriptor.fromDatagramSocket(socket).use { pfd ->
                    // El código nativo hace dup() del descriptor; el de `pfd` se cierra al salir de `use`.
                    val h = NativeBridge.nCreate(pfd.fd, sessionId, c2sKey, firstSeq)
                    if (h != 0L) NativeSender(h) else null
                }
            } catch (_: Exception) {
                null
            }
        }
    }
}
