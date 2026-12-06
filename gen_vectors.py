#!/usr/bin/env python3
"""Genera los vectores de prueba del protocolo con una implementación independiente (Python estándar).

Salida:
  docs/test-vectors.json        vectores en JSON (para cualquier lenguaje)
  native/tests/vectors.inc      constantes que usa `padlink_probe selftest` (C++)
  tests/vectors.rs              test de integración de Rust (cargo test)
  android/app/src/test/java/com/tuapp/padlink/net/ProtocolVectorsTest.kt   test JVM de Kotlin

Uso (desde la raíz del repo):  python3 native/tests/gen_vectors.py
"""
import hashlib, hmac, json, os, struct

def tag(key, *parts):
    return hmac.new(key, b"".join(parts), hashlib.sha256).digest()[:8]

def header(kind, sid, seq):
    return b"GP" + bytes([1, kind]) + struct.pack("<II", sid, seq)

def hkdf(salt, ikm, info, length):
    prk = hmac.new(salt or b"\0" * 32, ikm, hashlib.sha256).digest()
    okm, t, i = b"", b"", 1
    while len(okm) < length:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        okm += t
        i += 1
    return prk, okm[:length]

def hello(token, nonce, cid, name):
    nb = name.encode()
    body = header(0x10, 0, 0) + nonce + cid + bytes([1, 1]) + struct.pack("<H", 0) + bytes([0, len(nb)]) + nb
    t = tag(token, b"hello", body)
    return body + t, t

def welcome(token, hello_tag, sid, snonce, slot, tick, keep, boot):
    body = header(0x11, sid, 0) + snonce + bytes([1, slot]) + struct.pack("<HHHI", 0, tick, keep, boot)
    return body + tag(token, b"welcome", hello_tag, body)

def signed_header(kind, key, sid, seq):
    body = header(kind, sid, seq)
    return body + tag(key, body)

def input_packet(key, sid, seq, ts, buttons, lx, ly, rx, ry, lt, rt, flags):
    body = header(0x20, sid, seq) + struct.pack("<II4h", ts, buttons, lx, ly, rx, ry) + bytes([lt, rt, flags, 0])
    return body + tag(key, body)

# --- vectores públicos (RFC 4231 caso 1, RFC 5869 caso 1, FIPS 180-4) ---
rfc_hmac = hmac.new(b"\x0b" * 20, b"Hi There", hashlib.sha256).hexdigest()
assert rfc_hmac == "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
prk, okm = hkdf(bytes(range(13)), b"\x0b" * 22, bytes(range(0xf0, 0xfa)), 42)
assert prk.hex() == "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"
assert okm.hex() == "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
assert hashlib.sha256(b"abc").hexdigest() == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"

# --- vectores Padlink ---
token = b"\x07" * 16
nonce_c, client_id, nonce_s = b"\x01" * 16, b"\x02" * 16, b"\x03" * 16
name = "móvil de prueba"
session_id, slot, tick, keep, boot = 0xDEADBEEF, 2, 125, 1000, 99

hello_pkt, hello_tag = hello(token, nonce_c, client_id, name)
welcome_pkt = welcome(token, hello_tag, session_id, nonce_s, slot, tick, keep, boot)
_, c2s = hkdf(nonce_c + nonce_s, token, b"padlink c2s v1", 32)
_, s2c = hkdf(nonce_c + nonce_s, token, b"padlink s2c v1", 32)
ready_pkt = signed_header(0x12, c2s, session_id, 1)
bye_pkt = signed_header(0x4F, c2s, session_id, 100)
input_pkt = input_packet(c2s, session_id, 42, 200_000, 1 << 0, 16384, -5, 0, 0, 0, 255, 1)
server_id = tag(token, b"padlink server id")

V = {
    "description": "Vectores de prueba del protocolo Padlink v1 (generados por native/tests/gen_vectors.py)",
    "token": token.hex(), "client_nonce": nonce_c.hex(), "client_id": client_id.hex(),
    "client_name": name, "server_nonce": nonce_s.hex(),
    "session_id": session_id, "pad_slot": slot, "tick_hz": tick, "keepalive_ms": keep, "boot_id": boot,
    "hello_packet": hello_pkt.hex(), "hello_tag": hello_tag.hex(),
    "welcome_packet": welcome_pkt.hex(),
    "c2s_key": c2s.hex(), "s2c_key": s2c.hex(),
    "ready_packet_seq1": ready_pkt.hex(), "bye_packet_seq100": bye_pkt.hex(),
    "input": {"seq": 42, "ts_us": 200000, "buttons": 1, "lx": 16384, "ly": -5, "rx": 0, "ry": 0,
              "lt": 0, "rt": 255, "flags": 1, "packet": input_pkt.hex()},
    "server_id": server_id.hex(),
}

root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
with open(os.path.join(root, "docs", "test-vectors.json"), "w", encoding="utf-8") as f:
    json.dump(V, f, indent=2, ensure_ascii=False)
    f.write("\n")

def inc(k, v):
    return f'static const char* const kVec_{k} = "{v}";\n'

with open(os.path.join(root, "native", "tests", "vectors.inc"), "w") as f:
    f.write("// Generado por gen_vectors.py: no editar a mano.\n")
    for k in ("token", "client_nonce", "client_id", "server_nonce", "hello_packet", "hello_tag",
              "welcome_packet", "c2s_key", "s2c_key", "server_id"):
        f.write(inc(k, V[k]))
    f.write(inc("ready_packet", V["ready_packet_seq1"]))
    f.write(inc("bye_packet", V["bye_packet_seq100"]))
    f.write(inc("input_packet", V["input"]["packet"]))
    f.write(f'static const char* const kVec_client_name = "{name}";\n')

I = V["input"]
rust = f'''// Generado por native/tests/gen_vectors.py (implementación independiente en Python): no editar a mano.
// Comprueba que el codec de Rust produce exactamente los mismos bytes que el resto de implementaciones.
use padlink_server::{{
    config::decode_hex,
    protocol::{{self, btn, Hello, InputFrame}},
}};

const TOKEN: &str = "{V['token']}";
const CLIENT_NONCE: &str = "{V['client_nonce']}";
const CLIENT_ID: &str = "{V['client_id']}";
const SERVER_NONCE: &str = "{V['server_nonce']}";
const NAME: &str = "{name}";
const SESSION_ID: u32 = 0x{session_id:08X};
const HELLO_PACKET: &str = "{V['hello_packet']}";
const HELLO_TAG: &str = "{V['hello_tag']}";
const WELCOME_PACKET: &str = "{V['welcome_packet']}";
const C2S_KEY: &str = "{V['c2s_key']}";
const S2C_KEY: &str = "{V['s2c_key']}";
const READY_PACKET: &str = "{V['ready_packet_seq1']}";
const BYE_PACKET: &str = "{V['bye_packet_seq100']}";
const INPUT_PACKET: &str = "{I['packet']}";
const SERVER_ID: &str = "{V['server_id']}";

fn h(s: &str) -> Vec<u8> {{
    decode_hex(s).expect("hex válido")
}}

fn arr16(s: &str) -> [u8; 16] {{
    h(s).try_into().expect("16 bytes")
}}

#[test]
fn hello_matches_the_independent_implementation() {{
    let hello = Hello {{
        client_nonce: arr16(CLIENT_NONCE),
        client_id: arr16(CLIENT_ID),
        ver_min: 1,
        ver_max: 1,
        caps: 0,
        transport: 0,
        name: NAME.into(),
    }};
    let (pkt, tag) = protocol::build_hello(&h(TOKEN), &hello);
    assert_eq!(pkt, h(HELLO_PACKET));
    assert_eq!(tag.to_vec(), h(HELLO_TAG));
}}

#[test]
fn welcome_verifies_and_keys_match() {{
    let token = h(TOKEN);
    let (hdr, w) = protocol::parse_welcome(&h(WELCOME_PACKET), &token, &h(HELLO_TAG)).expect("WELCOME válido");
    assert_eq!(hdr.session_id, SESSION_ID);
    assert_eq!((w.pad_slot, w.tick_hz, w.keepalive_ms, w.boot_id), ({slot}, {tick}, {keep}, {boot}));
    assert_eq!(w.server_nonce, arr16(SERVER_NONCE));

    let keys = protocol::derive_keys(&token, &arr16(CLIENT_NONCE), &w.server_nonce).unwrap();
    assert_eq!(keys.c2s.to_vec(), h(C2S_KEY));
    assert_eq!(keys.s2c.to_vec(), h(S2C_KEY));
    assert_eq!(protocol::server_id(&token).to_vec(), h(SERVER_ID));
}}

#[test]
fn signed_packets_match() {{
    let c2s = h(C2S_KEY);
    assert_eq!(protocol::build_ready(&c2s, SESSION_ID, 1), h(READY_PACKET));
    assert_eq!(protocol::build_bye(&c2s, SESSION_ID, 100), h(BYE_PACKET));

    let f = InputFrame {{
        ts_us: {I['ts_us']},
        buttons: btn::CROSS,
        lx: {I['lx']},
        ly: {I['ly']},
        rx: 0,
        ry: 0,
        lt: {I['lt']},
        rt: {I['rt']},
        flags: {I['flags']},
    }};
    assert_eq!(protocol::build_input(&c2s, SESSION_ID, {I['seq']}, &f), h(INPUT_PACKET));
}}
'''
os.makedirs(os.path.join(root, "tests"), exist_ok=True)
with open(os.path.join(root, "tests", "vectors.rs"), "w") as f:
    f.write(rust)

kt_dir = os.path.join(root, "android", "app", "src", "test", "java", "com", "tuapp", "padlink", "net")
os.makedirs(kt_dir, exist_ok=True)
kt = f'''// Generado por native/tests/gen_vectors.py (implementación independiente en Python): no editar a mano.
package com.tuapp.padlink.net

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test

class ProtocolVectorsTest {{
    private fun h(s: String): ByteArray = Hex.decode(s)!!

    private val token = h("{V['token']}")
    private val clientNonce = h("{V['client_nonce']}")
    private val clientId = h("{V['client_id']}")
    private val helloTag = "{V['hello_tag']}"
    private val sessionId = 0x{session_id:08X}.toInt()

    @Test
    fun helloMatchesVector() {{
        val p = Protocol.buildHello(token, clientNonce, clientId, "{name}")
        assertEquals("{V['hello_packet']}", Hex.encode(p.bytes))
        assertEquals(helloTag, Hex.encode(p.tag))
    }}

    @Test
    fun welcomeVerifiesAndKeysMatch() {{
        val wb = h("{V['welcome_packet']}")
        val w = Protocol.parseWelcome(wb, wb.size, token, h(helloTag))
        assertNotNull(w)
        assertEquals(sessionId, w!!.sessionId)
        assertEquals({slot}, w.padSlot)
        assertEquals({tick}, w.tickHz)

        // Un WELCOME alterado no debe validar
        val bad = wb.copyOf()
        bad[20] = (bad[20].toInt() xor 1).toByte()
        assertNull(Protocol.parseWelcome(bad, bad.size, token, h(helloTag)))

        val keys = Protocol.deriveKeys(token, clientNonce, w.serverNonce)
        assertEquals("{V['c2s_key']}", Hex.encode(keys.c2s))
        assertEquals("{V['s2c_key']}", Hex.encode(keys.s2c))
    }}

    @Test
    fun signedPacketsMatch() {{
        val c2s = h("{V['c2s_key']}")
        assertEquals("{V['ready_packet_seq1']}", Hex.encode(Protocol.buildReady(c2s, sessionId, 1)))
        assertEquals("{V['bye_packet_seq100']}", Hex.encode(Protocol.buildBye(c2s, sessionId, 100)))

        val out = ByteArray(Protocol.INPUT_LEN)
        val frame = Protocol.InputFrame(buttons = Protocol.Btn.CROSS, lx = {I['lx']}, ly = {I['ly']}, rt = {I['rt']})
        Protocol.writeInput(out, Protocol.HmacSigner(c2s), sessionId, {I['seq']}, {I['ts_us']}, {I['flags']}, frame)
        assertEquals("{I['packet']}", Hex.encode(out))
    }}
}}
'''
with open(os.path.join(kt_dir, "ProtocolVectorsTest.kt"), "w") as f:
    f.write(kt)

print("OK: vectores generados")
print("input_packet =", V["input"]["packet"])
