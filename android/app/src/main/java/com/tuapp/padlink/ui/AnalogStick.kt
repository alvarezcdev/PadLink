package com.tuapp.padlink.ui

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.gestures.awaitEachGesture
import androidx.compose.foundation.gestures.awaitFirstDown
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.input.pointer.pointerInput

/**
 * Stick analógico fijo. Emite `(x, y)` en −1…1 con **arriba = positivo** y `(0, 0)` al soltar.
 * La posición del pomo solo se lee en la fase de dibujo, así que mover el dedo no recompone.
 */
@Composable
fun AnalogStick(
    modifier: Modifier = Modifier,
    onChange: (x: Float, y: Float) -> Unit,
) {
    var knob by remember { mutableStateOf(Offset.Zero) } // −1…1, eje Y hacia abajo (pantalla)
    val currentOnChange by rememberUpdatedState(onChange)

    Canvas(
        modifier = modifier.pointerInput(Unit) {
            awaitEachGesture {
                val down = awaitFirstDown(requireUnconsumed = false)
                val radius = minOf(size.width, size.height) / 2f
                val center = Offset(size.width / 2f, size.height / 2f)

                fun emit(pos: Offset) {
                    var d = (pos - center) / radius
                    val len = d.getDistance()
                    if (len > 1f) d /= len
                    knob = d
                    currentOnChange(d.x, -d.y)
                }

                emit(down.position)
                down.consume()
                while (true) {
                    val event = awaitPointerEvent()
                    val change = event.changes.firstOrNull { it.id == down.id } ?: break
                    if (!change.pressed) {
                        change.consume()
                        break
                    }
                    emit(change.position)
                    change.consume()
                }
                knob = Offset.Zero
                currentOnChange(0f, 0f)
            }
        },
    ) {
        val r = size.minDimension / 2f
        drawCircle(Color(0x33FFFFFF), radius = r)
        drawCircle(Color(0x66FFFFFF), radius = r, style = Stroke(width = 3f))
        drawCircle(Color(0xCCFFFFFF), radius = r * 0.38f, center = center + knob * (r * 0.62f))
    }
}
