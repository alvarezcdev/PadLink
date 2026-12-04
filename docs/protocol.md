# Protocolo Padlink v1

Versión condensada y normativa del formato en el cable. El documento de diseño completo (latencia,
anti-jitter, descubrimiento, USB/ADB, riesgos) se exporta desde el Claude Doc a Markdown y puede
reemplazar este archivo.

## Convenciones

* **Little-endian** en todos los campos multibyte. Un solo puerto UDP (por defecto `38400`).
* Tamaño máximo de paquete: 256 B. Sin fragmentación.
* `seq` y `ts_us` son `u32` con aritmética modular (`(a - b) as i32 > 0` ⇒ `a` es más nuevo).
* El **tag** son los primeros 8 bytes de HMAC-SHA256. Hace de checksum y de autenticación.

## Cabecera (12 bytes, todos los mensajes)

| Off | Tam | Campo | Notas |
|---|---|---|---|
| 0 | 2 | `magic` | `47 50` («GP») |
| 2 | 1 | `version` | `1` |
| 3 | 1 | `type` | ver tabla |
| 4 | 4 | `session_id` | `0` antes del handshake |
| 8 | 4 | `seq` | contador por emisor |

## Tipos de mensaje

| Tipo | Cód. | Dir. | Tag | Clave del tag |
|---|---|---|---|---|
| DISCOVER | 0x01 | C→S (broadcast, ≥ 64 B) | no | – |
| ANNOUNCE | 0x02 | S→C | no | – |
| HELLO | 0x10 | C→S | sí | `K` (token) |
| WELCOME | 0x11 | S→C | sí | `K` |
| READY | 0x12 | C→S | sí | `c2s_key` |
| REJECT | 0x13 | S→C | no | – |
| INPUT | 0x20 | C→S | sí | `c2s_key` |
| BYE | 0x4F | C→S | sí | `c2s_key` |

Reservados para versiones futuras: RUMBLE `0x30`, PING/PONG/STATS `0x40–0x42`.

## INPUT (0x20) — 40 bytes

| Off | Tam | Campo | Tipo | Notas |
|---|---|---|---|---|
| 0 | 12 | cabecera | | `type = 0x20` |
| 12 | 4 | `ts_us` | u32 | µs monótonos del cliente desde el inicio de sesión |
| 16 | 4 | `buttons` | u32 | bitmask (abajo) |
| 20 | 2 | `lx` | i16 | −32767…32767, centro 0 |
| 22 | 2 | `ly` | i16 | **arriba = positivo** |
| 24 | 2 | `rx` | i16 | |
| 26 | 2 | `ry` | i16 | |
| 28 | 1 | `lt` | u8 | 0–255 |
| 29 | 1 | `rt` | u8 | 0–255 |
| 30 | 1 | `flags` | u8 | bit0 = `EVENT` (enviado por cambio, no por tick) |
| 31 | 1 | reservado | u8 | 0 |
| 32 | 8 | `tag` | | `HMAC(c2s_key, bytes[0..32])[0..8]` |

Cada INPUT es el **estado completo** del mando (idempotente): no se retransmite.

Ejemplo (sesión `0x12345678`, seq 42, ts 200000 µs, botón ✕, `lx = +16384`):

```
47 50 01 20 | 78 56 34 12 | 2A 00 00 00 | 40 0D 03 00 | 01 00 00 00 |
00 40 | 00 00 | 00 00 | 00 00 | 00 | 00 | 01 | 00 | <tag 8 B>
```

### Bits de `buttons`

| Bit | Botón | Bit | Botón |
|---|---|---|---|
| 0 | Cruz | 9 | Start |
| 1 | Círculo | 10 | L3 |
| 2 | Cuadrado | 11 | R3 |
| 3 | Triángulo | 12 | D-pad ↑ |
| 4 | L1 | 13 | D-pad ↓ |
| 5 | R1 | 14 | D-pad ← |
| 6 | L2 (digital) | 15 | D-pad → |
| 7 | R2 (digital) | 16 | Guide/Home |
| 8 | Select | 17 | Misc |

Los bits 18–31 están reservados. El servidor anula direcciones opuestas del D-pad (SOCD).

## Handshake

```
Cliente                                         Servidor
  | -- HELLO  [tag = HMAC(K, "hello" || msg)] ->|
  |<- WELCOME [tag = HMAC(K, "welcome" ||       |
  |             tag_hello || msg)] -------------|
  | -- READY  [tag c2s_key] ------------------->|
  | ======== INPUT @125 Hz [tag c2s_key] =====>|
  | -- BYE ------------------------------------>|
```

**HELLO** (50 B + nombre + 8 B de tag): `nonce_c`[16], `client_id`[16], `ver_min` u8, `ver_max` u8,
`caps` u16, `transport` u8 (0 = UDP, 1 = TCP/ADB), `name_len` u8, `name` (UTF-8, ≤ 32 B).

**WELCOME** (48 B): `nonce_s`[16], `chosen_ver` u8, `pad_slot` u8, `caps` u16, `tick_hz` u16,
`keepalive_ms` u16, `boot_id` u32, tag. El `session_id` va en la cabecera.

**Claves de sesión** (HKDF-SHA256, RFC 5869):

```
PRK     = HKDF-Extract(salt = nonce_c || nonce_s, IKM = K)
c2s_key = HKDF-Expand(PRK, "padlink c2s v1", 32)
s2c_key = HKDF-Expand(PRK, "padlink s2c v1", 32)
```

`K` es el token de 128 bits y **nunca viaja** por la red tras el emparejamiento.

**REJECT** (13 B, sin tag, solo orientativo): byte 12 = motivo
`1` versión, `2` servidor lleno, `3` slot ocupado, `4` sesión desconocida, `5` mando virtual no disponible.
Con `4` el cliente debe repetir el handshake.

## Comportamiento del servidor

* Un token incorrecto se descarta **en silencio**.
* Ventana anti-replay de 64 paquetes: solo se inyecta el `seq` más nuevo; desordenados y
  duplicados se cuentan y se descartan. El `ts_us` tampoco puede retroceder.
* Sin paquetes válidos durante **200 ms** el mando pasa a neutro; la sesión se conserva 30 s.
* La sesión se identifica por `session_id` + tag válido, no por IP:puerto (roaming, DHCP).
* El mando virtual se crea con la primera sesión y se mantiene vivo (evita hotplug en el emulador).
* El primer INPUT válido de una sesión pendiente equivale a un READY.

## Descubrimiento (broadcast UDP)

DISCOVER = cabecera de tipo `0x01` rellena con ceros hasta ≥ 64 B (anti-amplificación). El servidor
responde ANNOUNCE (siempre < 64 B) por unicast: `server_id`[8], `boot_id` u32, `ver_min`, `ver_max`,
`flags` (bit0 = token requerido; bits 2–3 = SO: 0 Windows, 1 Linux, 2 otro), `port` u16,
`name_len` u8, `name`.
