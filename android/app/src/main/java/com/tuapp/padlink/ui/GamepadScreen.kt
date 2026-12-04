package com.tuapp.padlink.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.tuapp.padlink.net.ConnectionStatus
import com.tuapp.padlink.net.Protocol.Btn

/**
 * Pantalla del mando (horizontal). Todo se dimensiona a partir de `u` = alto/9 para que el
 * diseño escale en cualquier teléfono.
 */
@Composable
fun GamepadScreen(vm: GamepadViewModel, onOpenSettings: () -> Unit) {
    val status by vm.status.collectAsStateWithLifecycle()
    val haptics = vm.settings.haptics
    val active = status is ConnectionStatus.Connected ||
        status is ConnectionStatus.Connecting ||
        status is ConnectionStatus.Reconnecting

    BoxWithConstraints(
        Modifier
            .fillMaxSize()
            .background(Color(0xFF0E0F13))
            .padding(horizontal = 16.dp, vertical = 8.dp),
    ) {
        val u = maxHeight / 9

        Row(Modifier.fillMaxSize(), horizontalArrangement = Arrangement.SpaceBetween) {

            // ---- izquierda: L2/L1, D-pad, stick izquierdo
            Column(Modifier.fillMaxHeight(), verticalArrangement = Arrangement.SpaceBetween) {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Shoulder("L2", Btn.L2, u, vm, haptics)
                    Shoulder("L1", Btn.L1, u, vm, haptics)
                }
                Box(Modifier.size(u * 3)) {
                    val shape = RoundedCornerShape(8.dp)
                    Key("▲", Btn.UP, u, vm, haptics, shape, Modifier.align(Alignment.TopCenter))
                    Key("▼", Btn.DOWN, u, vm, haptics, shape, Modifier.align(Alignment.BottomCenter))
                    Key("◀", Btn.LEFT, u, vm, haptics, shape, Modifier.align(Alignment.CenterStart))
                    Key("▶", Btn.RIGHT, u, vm, haptics, shape, Modifier.align(Alignment.CenterEnd))
                }
                AnalogStick(Modifier.size(u * 3)) { x, y -> vm.setLeftStick(x, y) }
            }

            // ---- centro: estado, L3/R3, Select/Start
            Column(
                Modifier
                    .width(u * 5)
                    .fillMaxHeight(),
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.SpaceBetween,
            ) {
                Column(horizontalAlignment = Alignment.CenterHorizontally) {
                    Text(
                        statusText(status),
                        color = Color.White,
                        fontSize = 12.sp,
                        textAlign = TextAlign.Center,
                    )
                    Row {
                        TextButton(onClick = { if (active) vm.disconnect() else vm.connect() }) {
                            Text(if (active) "Desconectar" else "Conectar")
                        }
                        TextButton(onClick = onOpenSettings) { Text("Ajustes") }
                    }
                }
                Row(horizontalArrangement = Arrangement.spacedBy(16.dp)) {
                    Key("L3", Btn.L3, u, vm, haptics, CircleShape)
                    Key("R3", Btn.R3, u, vm, haptics, CircleShape)
                }
                Row(horizontalArrangement = Arrangement.spacedBy(16.dp)) {
                    Wide("SELECT", Btn.SELECT, u, vm, haptics)
                    Wide("START", Btn.START, u, vm, haptics)
                }
            }

            // ---- derecha: R1/R2, botones de cara, stick derecho
            Column(
                Modifier.fillMaxHeight(),
                horizontalAlignment = Alignment.End,
                verticalArrangement = Arrangement.SpaceBetween,
            ) {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Shoulder("R1", Btn.R1, u, vm, haptics)
                    Shoulder("R2", Btn.R2, u, vm, haptics)
                }
                Box(Modifier.size(u * 3)) {
                    Key("△", Btn.TRIANGLE, u, vm, haptics, CircleShape, Modifier.align(Alignment.TopCenter))
                    Key("✕", Btn.CROSS, u, vm, haptics, CircleShape, Modifier.align(Alignment.BottomCenter))
                    Key("□", Btn.SQUARE, u, vm, haptics, CircleShape, Modifier.align(Alignment.CenterStart))
                    Key("○", Btn.CIRCLE, u, vm, haptics, CircleShape, Modifier.align(Alignment.CenterEnd))
                }
                AnalogStick(Modifier.size(u * 3)) { x, y -> vm.setRightStick(x, y) }
            }
        }
    }
}

@Composable
private fun Key(
    label: String,
    mask: Int,
    size: Dp,
    vm: GamepadViewModel,
    haptics: Boolean,
    shape: androidx.compose.ui.graphics.Shape,
    modifier: Modifier = Modifier,
) {
    GamepadButton(
        label = label,
        modifier = modifier.size(size),
        shape = shape,
        haptics = haptics,
    ) { vm.setButton(mask, it) }
}

@Composable
private fun Shoulder(label: String, mask: Int, u: Dp, vm: GamepadViewModel, haptics: Boolean) {
    GamepadButton(
        label = label,
        modifier = Modifier.size(width = u * 2, height = u),
        shape = RoundedCornerShape(10.dp),
        haptics = haptics,
    ) { vm.setButton(mask, it) }
}

@Composable
private fun Wide(label: String, mask: Int, u: Dp, vm: GamepadViewModel, haptics: Boolean) {
    GamepadButton(
        label = label,
        modifier = Modifier.size(width = u * 2, height = u * 0.7f),
        shape = RoundedCornerShape(50),
        haptics = haptics,
    ) { vm.setButton(mask, it) }
}

private fun statusText(s: ConnectionStatus): String = when (s) {
    ConnectionStatus.Disconnected -> "Sin conexión"
    ConnectionStatus.Connecting -> "Conectando…"
    is ConnectionStatus.Connected -> "Conectado · mando ${s.slot + 1}"
    is ConnectionStatus.Reconnecting -> "Reconectando… (${s.reason})"
    is ConnectionStatus.Failed -> "Error: ${s.message}"
}
