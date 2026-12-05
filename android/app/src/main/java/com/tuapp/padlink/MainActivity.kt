package com.tuapp.padlink

import android.content.pm.ActivityInfo
import android.os.Bundle
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import com.tuapp.padlink.settings.SettingsStore
import com.tuapp.padlink.ui.GamepadScreen
import com.tuapp.padlink.settings.SettingsScreen

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        requestedOrientation = ActivityInfo.SCREEN_ORIENTATION_SENSOR_LANDSCAPE
        window.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)

        val store = SettingsStore(applicationContext)

        setContent {
            MaterialTheme {
                Surface {
                    var showSettings by remember { mutableStateOf(false) }

                    if (showSettings) {
                        SettingsScreen(
                            store = store,
                            onBack = { showSettings = false }
                        )
                    } else {
                        GamepadScreen(
                            store = store,
                            onOpenSettings = { showSettings = true }
                        )
                    }
                }
            }
        }
    }
}
