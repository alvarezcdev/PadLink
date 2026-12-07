# Cómo aplicar esta actualización

Este zip tiene la misma estructura que el repo: copia su contenido **encima** de tu clon de `padlink` (sobrescribe).

## 1. Quita la carpeta `padlink` que quedó registrada como submódulo

En el repo de GitHub hay una entrada `padlink` (0 bytes, apunta al primer commit): se coló un clon dentro del clon.

```sh
cd padlink                 # raíz de tu clon
git rm --cached padlink    # la quita del índice (si te dice que no existe, ignóralo)
rm -rf padlink             # y bórrala del disco, si existe
```

## 2. Copia los archivos

```sh
unzip -o ../padlink-update.zip -d /tmp/padlink-update
cp -r /tmp/padlink-update/. .
rm LEEME.md
```

## 3. Comprueba (opcional pero recomendado)

```sh
cmake -S native -B native/build && cmake --build native/build && ctest --test-dir native/build --output-on-failure
cargo test            # incluye tests/vectors.rs
```

## 4. Commit

```sh
git add -A
git commit -m "Arregla Android (Protocol/Hkdf/MainActivity), añade módulo C++ y vectores de prueba"
git push
```

## Qué cambia

**Corrige (el módulo Android no compilaba ni hablaba el mismo protocolo que el servidor)**
* `android/.../net/Protocol.kt`, `net/Hkdf.kt`, `MainActivity.kt`: se restauran las versiones que encajan con el resto de la app.

**Añade**
* `native/`: núcleo C++ del protocolo, emisor nativo, herramienta `padlink_probe` y pruebas.
* `android/app/src/main/cpp/` + `net/NativeSender.kt`: emisor nativo en la app (con respaldo en Kotlin).
* `docs/test-vectors.json`, `tests/vectors.rs`, `ProtocolVectorsTest.kt`: vectores comunes para C++, Rust y Kotlin.
* `docs/native.md`.

**Modifica**
* `android/app/src/main/java/.../net/UdpClient.kt` y `android/app/build.gradle.kts`: integran el módulo nativo.
* `README.md` y `.gitignore`.
