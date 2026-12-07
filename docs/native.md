# Módulo nativo (C++17)

Código en `native/`, sin dependencias externas. Se prueba en el PC y la misma fuente se compila para Android (NDK).

| Ruta | Qué es |
|---|---|
| `native/core/padlink_core.{hpp,cpp}` | SHA-256, HMAC-SHA256, HKDF y codec de paquetes (HELLO, WELCOME, READY, BYE, INPUT, DISCOVER/ANNOUNCE, REJECT) |
| `native/sender/pad_sender.{hpp,cpp}` | Emisor de INPUT: hilo propio a 125 Hz con deadline absoluto + envío inmediato al cambiar el estado (máx. 250 pps), seqlock para el estado compartido |
| `native/tools/padlink_probe.cpp` | CLI de diagnóstico: `selftest`, `discover`, `run` |
| `native/tests/gen_vectors.py` | Genera los vectores de prueba con una implementación independiente (Python) |
| `native/tests/sender_loopback_test.cpp` | Prueba del emisor en loopback: cadencia, orden, tags, latencia del modo por eventos |
| `android/app/src/main/cpp/` | `CMakeLists.txt` + `jni_bridge.cpp` para empaquetar el emisor en la app |
| `android/.../net/NativeSender.kt` | Envoltorio Kotlin; `UdpClient` lo usa si `libpadlink_native.so` está en el APK y, si no, cae al emisor de Kotlin |

## Compilar y probar en el PC

```sh
cmake -S native -B native/build && cmake --build native/build
ctest --test-dir native/build --output-on-failure

# sin CMake:
g++ -std=c++17 -O2 -Inative native/core/padlink_core.cpp native/tools/padlink_probe.cpp -o padlink_probe        # Linux/macOS
g++ -std=c++17 -O2 -pthread -Inative native/core/padlink_core.cpp native/sender/pad_sender.cpp \
    native/tests/sender_loopback_test.cpp -o sender_test                                                        # solo Linux
```

## padlink_probe

```sh
padlink_probe selftest                              # primitivas + paquetes contra los vectores
padlink_probe discover [puerto]                     # busca servidores por broadcast UDP
padlink_probe run 192.168.1.20:38400 <token-hex> 10 # handshake + 10 s de input de prueba
```

Sirve para probar el servidor sin el teléfono y para comprobar que un cliente nuevo habla el mismo protocolo.

## Vectores de prueba

`python3 native/tests/gen_vectors.py` regenera, desde una implementación independiente en Python:

* `docs/test-vectors.json`: los vectores en JSON.
* `native/tests/vectors.inc`: los usa `padlink_probe selftest` (C++).
* `tests/vectors.rs`: `cargo test` comprueba que Rust produce los mismos bytes.
* `android/app/src/test/.../ProtocolVectorsTest.kt`: lo mismo para Kotlin (`./gradlew testDebugUnitTest`).

Si cambias el protocolo, cambia el generador y regenera: las tres implementaciones fallarán hasta que coincidan.

## Android: qué hace el emisor nativo

* `UdpClient` hace el handshake y recibe REJECT (Kotlin). Tras el READY, `NativeSender.create()` duplica el
  descriptor del `DatagramSocket` y entrega el envío a C++, con la misma IP:puerto de origen.
* ABIs compiladas: `arm64-v8a`, `armeabi-v7a`, `x86_64` (ver `app/build.gradle.kts`). Hace falta el CMake 3.22.1 del SDK Manager.
* Si cambias el paquete `com.tuapp.padlink`, renombra las funciones `Java_com_tuapp_padlink_net_NativeBridge_*` de `jni_bridge.cpp`.
