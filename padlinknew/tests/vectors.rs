// Generado por native/tests/gen_vectors.py (implementación independiente en Python): no editar a mano.
// Comprueba que el codec de Rust produce exactamente los mismos bytes que el resto de implementaciones.
use padlink_server::{
    config::decode_hex,
    protocol::{self, btn, Hello, InputFrame},
};

const TOKEN: &str = "07070707070707070707070707070707";
const CLIENT_NONCE: &str = "01010101010101010101010101010101";
const CLIENT_ID: &str = "02020202020202020202020202020202";
const SERVER_NONCE: &str = "03030303030303030303030303030303";
const NAME: &str = "móvil de prueba";
const SESSION_ID: u32 = 0xDEADBEEF;
const HELLO_PACKET: &str = "47500110000000000000000001010101010101010101010101010101020202020202020202020202020202020101000000106dc3b376696c206465207072756562613be59218bb529745";
const HELLO_TAG: &str = "3be59218bb529745";
const WELCOME_PACKET: &str = "47500111efbeadde0000000003030303030303030303030303030303010200007d00e8036300000041d53294df179f32";
const C2S_KEY: &str = "43a2f6355df2b083179e6a47bf5c6b2013283e94dca4e5d87c4ae765356a72eb";
const S2C_KEY: &str = "d4ca695e1e957049fca17c9a19eeb82276b4f1ea803629cc871bbd4c948c5e43";
const READY_PACKET: &str = "47500112efbeadde01000000df0947da02682195";
const BYE_PACKET: &str = "4750014fefbeadde64000000da4893b2edff4108";
const INPUT_PACKET: &str = "47500120efbeadde2a000000400d0300010000000040fbff0000000000ff010063fd91ead7cc8f90";
const SERVER_ID: &str = "2a579308adda4895";

fn h(s: &str) -> Vec<u8> {
    decode_hex(s).expect("hex válido")
}

fn arr16(s: &str) -> [u8; 16] {
    h(s).try_into().expect("16 bytes")
}

#[test]
fn hello_matches_the_independent_implementation() {
    let hello = Hello {
        client_nonce: arr16(CLIENT_NONCE),
        client_id: arr16(CLIENT_ID),
        ver_min: 1,
        ver_max: 1,
        caps: 0,
        transport: 0,
        name: NAME.into(),
    };
    let (pkt, tag) = protocol::build_hello(&h(TOKEN), &hello);
    assert_eq!(pkt, h(HELLO_PACKET));
    assert_eq!(tag.to_vec(), h(HELLO_TAG));
}

#[test]
fn welcome_verifies_and_keys_match() {
    let token = h(TOKEN);
    let (hdr, w) = protocol::parse_welcome(&h(WELCOME_PACKET), &token, &h(HELLO_TAG)).expect("WELCOME válido");
    assert_eq!(hdr.session_id, SESSION_ID);
    assert_eq!((w.pad_slot, w.tick_hz, w.keepalive_ms, w.boot_id), (2, 125, 1000, 99));
    assert_eq!(w.server_nonce, arr16(SERVER_NONCE));

    let keys = protocol::derive_keys(&token, &arr16(CLIENT_NONCE), &w.server_nonce).unwrap();
    assert_eq!(keys.c2s.to_vec(), h(C2S_KEY));
    assert_eq!(keys.s2c.to_vec(), h(S2C_KEY));
    assert_eq!(protocol::server_id(&token).to_vec(), h(SERVER_ID));
}

#[test]
fn signed_packets_match() {
    let c2s = h(C2S_KEY);
    assert_eq!(protocol::build_ready(&c2s, SESSION_ID, 1), h(READY_PACKET));
    assert_eq!(protocol::build_bye(&c2s, SESSION_ID, 100), h(BYE_PACKET));

    let f = InputFrame {
        ts_us: 200000,
        buttons: btn::CROSS,
        lx: 16384,
        ly: -5,
        rx: 0,
        ry: 0,
        lt: 0,
        rt: 255,
        flags: 1,
    };
    assert_eq!(protocol::build_input(&c2s, SESSION_ID, 42, &f), h(INPUT_PACKET));
}
