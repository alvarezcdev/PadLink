package com.tuapp.padlink.settings

import android.content.Context
import android.content.SharedPreferences
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
import com.tuapp.padlink.net.Hex
import java.security.SecureRandom

data class Settings(
    val host: String = "",
    val port: Int = 38400,
    /** Token de emparejamiento: 32 caracteres hex (16 bytes), el contenido de `padlink.token` del servidor. */
    val tokenHex: String = "",
    val haptics: Boolean = true,
)

/**
 * Ajustes en SharedPreferences cifradas con una clave del Android Keystore (el token es un secreto).
 * El nombre del archivo (`padlink_secure`) está excluido del backup en `res/xml/backup_rules.xml`.
 *
 * Nota: `androidx.security:security-crypto` está marcada como obsoleta por Google; sigue funcionando.
 * Si algún día la quitas, cambia solo esta clase.
 */
class SettingsStore(context: Context) {

    private val prefs: SharedPreferences = run {
        val master = MasterKey.Builder(context)
            .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
            .build()
        EncryptedSharedPreferences.create(
            context,
            FILE,
            master,
            EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
            EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM,
        )
    }

    fun load(): Settings = Settings(
        host = prefs.getString(KEY_HOST, "") ?: "",
        port = prefs.getInt(KEY_PORT, 38400),
        tokenHex = prefs.getString(KEY_TOKEN, "") ?: "",
        haptics = prefs.getBoolean(KEY_HAPTICS, true),
    )

    fun save(s: Settings) {
        prefs.edit()
            .putString(KEY_HOST, s.host)
            .putInt(KEY_PORT, s.port)
            .putString(KEY_TOKEN, s.tokenHex)
            .putBoolean(KEY_HAPTICS, s.haptics)
            .apply()
    }

    /** Identificador estable de este teléfono (16 bytes); permite que el servidor reconozca reconexiones. */
    fun clientId(): ByteArray {
        prefs.getString(KEY_CLIENT_ID, null)?.let { Hex.decode(it) }?.takeIf { it.size == 16 }?.let { return it }
        val id = ByteArray(16).also { SecureRandom().nextBytes(it) }
        prefs.edit().putString(KEY_CLIENT_ID, Hex.encode(id)).apply()
        return id
    }

    private companion object {
        const val FILE = "padlink_secure"
        const val KEY_HOST = "host"
        const val KEY_PORT = "port"
        const val KEY_TOKEN = "token"
        const val KEY_HAPTICS = "haptics"
        const val KEY_CLIENT_ID = "client_id"
    }
}
