package com.tuapp.padlink.ui

import android.app.Application
import android.content.Context
import android.net.wifi.WifiManager
import android.os.Build
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.tuapp.padlink.net.ConnectionConfig
import com.tuapp.padlink.net.ConnectionStatus
import com.tuapp.padlink.net.Hex
import com.tuapp.padlink.net.Protocol
import com.tuapp.padlink.net.UdpClient
import com.tuapp.padlink.settings.Settings
import com.tuapp.padlink.settings.SettingsStore
import kotlinx.coroutines.flow.StateFlow
import kotlin.math.roundToInt

/**
 * Estado del mando + conexión. La UI llama a `setButton` / `setLeftStick`… desde el hilo principal;
 * cada llamada genera una instantánea inmutable que `UdpClient` envía a su ritmo.
 */
class GamepadViewModel(app: Application) : AndroidViewModel(app) {

    private val store = SettingsStore(app)
    private val client = UdpClient(viewModelScope)
    private var wifiLock: WifiManager.WifiLock? = null
    private var frame = Protocol.InputFrame()

    val status: StateFlow<ConnectionStatus> = client.status

    var settings by mutableStateOf(store.load())
        private set

    fun saveSettings(s: Settings) {
        store.save(s)
        settings = s
    }

    // ---- conexión ---------------------------------------------------------------------------

    fun connect() {
        val s = settings
        val token = Hex.decode(s.tokenHex)
        if (s.host.isBlank() || token == null || token.size != 16) {
            client.reportError("configura la IP y el token en ajustes")
            return
        }
        acquireWifiLock()
        client.start(
            ConnectionConfig(
                host = s.host.trim(),
                port = s.port,
                token = token,
                clientId = store.clientId(),
                name = Build.MODEL ?: "Android",
            ),
        )
    }

    fun disconnect() {
        client.stop()
        releaseWifiLock()
    }

    // ---- entrada ----------------------------------------------------------------------------

    private fun push(f: Protocol.InputFrame) {
        frame = f
        client.update(f)
    }

    fun setButton(mask: Int, pressed: Boolean) {
        var f = frame
        f = f.copy(buttons = if (pressed) f.buttons or mask else f.buttons and mask.inv())
        // L2/R2 son botones digitales: el gatillo analógico va a fondo mientras estén pulsados.
        if (mask == Protocol.Btn.L2) f = f.copy(lt = if (pressed) 255 else 0)
        if (mask == Protocol.Btn.R2) f = f.copy(rt = if (pressed) 255 else 0)
        push(f)
    }

    /** `x`, `y` en −1…1 con **arriba = positivo**. */
    fun setLeftStick(x: Float, y: Float) = push(frame.copy(lx = axis(x), ly = axis(y)))

    fun setRightStick(x: Float, y: Float) = push(frame.copy(rx = axis(x), ry = axis(y)))

    private fun axis(v: Float): Short = (v.coerceIn(-1f, 1f) * 32767f).roundToInt().toShort()

    // ---- Wi-Fi de baja latencia -------------------------------------------------------------

    @Suppress("DEPRECATION")
    private fun acquireWifiLock() {
        if (wifiLock?.isHeld == true) return
        val wm = getApplication<Application>().applicationContext
            .getSystemService(Context.WIFI_SERVICE) as WifiManager
        val mode = if (Build.VERSION.SDK_INT >= 29) {
            WifiManager.WIFI_MODE_FULL_LOW_LATENCY
        } else {
            WifiManager.WIFI_MODE_FULL_HIGH_PERF
        }
        wifiLock = wm.createWifiLock(mode, "padlink").apply {
            setReferenceCounted(false)
            acquire()
        }
    }

    private fun releaseWifiLock() {
        wifiLock?.takeIf { it.isHeld }?.release()
        wifiLock = null
    }

    override fun onCleared() {
        client.stop()
        releaseWifiLock()
    }
}
