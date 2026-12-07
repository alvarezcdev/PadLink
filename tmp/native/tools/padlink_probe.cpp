// padlink_probe: herramienta de diagnóstico del protocolo Padlink (Windows, Linux y macOS).
//
//   padlink_probe selftest                         verifica SHA-256/HMAC/HKDF y los paquetes contra vectores independientes
//   padlink_probe discover [puerto]                busca servidores por broadcast UDP (DISCOVER -> ANNOUNCE)
//   padlink_probe run <ip:puerto> <token-hex> [s]  handshake completo + input de prueba a 125 Hz (stick en círculo y botón A)
//
// Sirve para probar el servidor sin el celular, y para comprobar que cualquier cliente nuevo habla el mismo protocolo.

#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <thread>
#include <vector>

#include "core/padlink_core.hpp"

#ifdef _WIN32
#define _CRT_RAND_S
#include <stdlib.h>
#include <winsock2.h>
#include <ws2tcpip.h>
using sock_t = SOCKET;
static const sock_t kBadSock = INVALID_SOCKET;
static void sock_close(sock_t s) { closesocket(s); }
static void sock_set_timeout(sock_t s, int ms) {
  DWORD t = static_cast<DWORD>(ms);
  setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&t), sizeof(t));
}
static bool sock_init() {
  WSADATA d;
  return WSAStartup(MAKEWORD(2, 2), &d) == 0;
}
static bool fill_random(uint8_t* p, size_t n) {
  for (size_t i = 0; i < n; i += 4) {
    unsigned int v;
    if (rand_s(&v) != 0) return false;
    for (size_t j = 0; j < 4 && i + j < n; j++) p[i + j] = static_cast<uint8_t>(v >> (8 * j));
  }
  return true;
}
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
using sock_t = int;
static const sock_t kBadSock = -1;
static void sock_close(sock_t s) { close(s); }
static void sock_set_timeout(sock_t s, int ms) {
  timeval tv;
  tv.tv_sec = ms / 1000;
  tv.tv_usec = (ms % 1000) * 1000;
  setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
}
static bool sock_init() { return true; }
static bool fill_random(uint8_t* p, size_t n) {
  FILE* f = std::fopen("/dev/urandom", "rb");
  if (!f) return false;
  size_t got = std::fread(p, 1, n, f);
  std::fclose(f);
  return got == n;
}
#endif

using namespace padlink;
using Clock = std::chrono::steady_clock;

// ---------------------------------------------------------------------------------------------
// selftest
// ---------------------------------------------------------------------------------------------
#include "tests/vectors.inc"

static int g_fail = 0;
static void check(bool ok, const char* what) {
  std::printf("  [%s] %s\n", ok ? " ok " : "FALLO", what);
  if (!ok) g_fail++;
}
static std::vector<uint8_t> unhex(const char* s) {
  std::string str(s);
  std::vector<uint8_t> v(str.size() / 2);
  if (!from_hex(str, v.data(), v.size())) v.clear();
  return v;
}
static bool eq_hex(const uint8_t* got, size_t n, const char* want) { return to_hex(got, n) == want; }

static int selftest() {
  std::printf("Primitivas (vectores públicos)\n");
  {
    Sha256 h;
    h.update(reinterpret_cast<const uint8_t*>("abc"), 3);
    auto d = h.finish();
    check(eq_hex(d.data(), 32, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"), "SHA-256(\"abc\")");

    // Mensaje de dos bloques (frontera de relleno): 1 000 000 de 'a' en trozos
    Sha256 m;
    std::vector<uint8_t> chunk(1000, 'a');
    for (int i = 0; i < 1000; i++) m.update(chunk.data(), chunk.size());
    auto dm = m.finish();
    check(eq_hex(dm.data(), 32, "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"),
          "SHA-256(1 000 000 x 'a')");

    uint8_t key[20];
    std::memset(key, 0x0b, sizeof(key));
    HmacSha256 hm(key, sizeof(key));
    auto t = hm.mac({"Hi There"});
    check(eq_hex(t.data(), 32, "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"),
          "HMAC-SHA256 (RFC 4231, caso 1)");
    auto t2 = hm.mac({"Hi ", "There"});  // varias partes = concatenación
    check(t2 == t, "HMAC con el mensaje en dos partes");

    uint8_t ikm[22], salt[13], info[10];
    std::memset(ikm, 0x0b, sizeof(ikm));
    for (int i = 0; i < 13; i++) salt[i] = static_cast<uint8_t>(i);
    for (int i = 0; i < 10; i++) info[i] = static_cast<uint8_t>(0xf0 + i);
    auto prk = hkdf_extract(ByteSpan(salt, 13), ByteSpan(ikm, 22));
    check(eq_hex(prk.data(), 32, "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"),
          "HKDF-Extract (RFC 5869, caso 1)");
    uint8_t okm[42];
    hkdf_expand(prk, ByteSpan(info, 10), okm, sizeof(okm));
    check(eq_hex(okm, 42, "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"),
          "HKDF-Expand (RFC 5869, caso 1)");
  }

  std::printf("Paquetes Padlink (vectores de docs/test-vectors.json)\n");
  {
    auto token = unhex(kVec_token), nc = unhex(kVec_client_nonce), cid = unhex(kVec_client_id),
         ns = unhex(kVec_server_nonce);

    uint8_t hello[kMaxPacket], hello_tag[kTagLen];
    size_t n = build_hello(hello, sizeof(hello), token.data(), nc.data(), cid.data(), kVec_client_name, hello_tag);
    check(n > 0 && eq_hex(hello, n, kVec_hello_packet), "HELLO idéntico al vector");
    check(eq_hex(hello_tag, kTagLen, kVec_hello_tag), "tag del HELLO");

    auto w = unhex(kVec_welcome_packet);
    Welcome wel;
    check(parse_welcome(w.data(), w.size(), token.data(), hello_tag, wel), "WELCOME del vector: tag válido");
    check(wel.session_id == 0xDEADBEEF && wel.pad_slot == 2 && wel.tick_hz == 125 && wel.keepalive_ms == 1000 &&
              wel.boot_id == 99,
          "campos del WELCOME");
    auto bad = w;
    bad[20] ^= 1;
    check(!parse_welcome(bad.data(), bad.size(), token.data(), hello_tag, wel), "WELCOME alterado: rechazado");
    uint8_t other_tag[kTagLen] = {0};
    check(!parse_welcome(w.data(), w.size(), token.data(), other_tag, wel), "WELCOME atado a otro HELLO: rechazado");

    auto keys = derive_keys(token.data(), nc.data(), ns.data());
    check(eq_hex(keys.c2s.data(), 32, kVec_c2s_key), "clave c2s");
    check(eq_hex(keys.s2c.data(), 32, kVec_s2c_key), "clave s2c");
    auto sid = server_id(token.data());
    check(eq_hex(sid.data(), kTagLen, kVec_server_id), "server_id");

    uint8_t pkt[kSignedHeaderLen];
    build_ready(pkt, keys.c2s.data(), 0xDEADBEEF, 1);
    check(eq_hex(pkt, sizeof(pkt), kVec_ready_packet), "READY");
    build_bye(pkt, keys.c2s.data(), 0xDEADBEEF, 100);
    check(eq_hex(pkt, sizeof(pkt), kVec_bye_packet), "BYE");

    HmacSha256 signer(keys.c2s.data(), 32);
    InputFrame f;
    f.buttons = btn::kCross;
    f.lx = 16384;
    f.ly = -5;
    f.rt = 255;
    uint8_t in[kInputLen];
    write_input(in, signer, 0xDEADBEEF, 42, 200000, kFlagEvent, f);
    check(eq_hex(in, kInputLen, kVec_input_packet), "INPUT (40 bytes)");
    Header hd;
    check(parse_header(in, sizeof(in), hd) && hd.kind == msg::kInput && hd.seq == 42, "cabecera del INPUT");

    uint8_t rej[13];
    write_header(rej, msg::kReject, 7, 0);
    rej[12] = reject::kSessionUnknown;
    check(reject_reason(rej, sizeof(rej)) == reject::kSessionUnknown && reject_reason(in, sizeof(in)) == -1,
          "REJECT");

    uint8_t disc[kDiscoverMinLen];
    check(build_discover(disc) == kDiscoverMinLen && disc[3] == msg::kDiscover, "DISCOVER de 64 bytes");

    // Nombre largo: se recorta sin partir un carácter UTF-8
    std::string longname;
    for (int i = 0; i < 20; i++) longname += "ñ";  // 2 bytes cada uno: 40 bytes
    uint8_t h2[kMaxPacket];
    size_t n2 = build_hello(h2, sizeof(h2), token.data(), nc.data(), cid.data(), longname, nullptr);
    check(n2 > 0 && h2[49] == 32, "nombre de 40 bytes recortado a 32 en frontera UTF-8");
  }

  std::printf(g_fail == 0 ? "\nTODO OK\n" : "\n%d FALLOS\n", g_fail);
  return g_fail == 0 ? 0 : 1;
}

// ---------------------------------------------------------------------------------------------
// utilidades de red
// ---------------------------------------------------------------------------------------------
static bool parse_endpoint(const std::string& s, sockaddr_in& out) {
  size_t colon = s.rfind(':');
  if (colon == std::string::npos) return false;
  std::string ip = s.substr(0, colon);
  int port = std::atoi(s.c_str() + colon + 1);
  if (port < 1 || port > 65535) return false;
  std::memset(&out, 0, sizeof(out));
  out.sin_family = AF_INET;
  out.sin_port = htons(static_cast<uint16_t>(port));
  return inet_pton(AF_INET, ip.c_str(), &out.sin_addr) == 1;
}

// ---------------------------------------------------------------------------------------------
// discover
// ---------------------------------------------------------------------------------------------
static int discover(int port) {
  sock_t s = socket(AF_INET, SOCK_DGRAM, 0);
  if (s == kBadSock) return std::perror("socket"), 1;
  int yes = 1;
  setsockopt(s, SOL_SOCKET, SO_BROADCAST, reinterpret_cast<const char*>(&yes), sizeof(yes));
  sock_set_timeout(s, 250);

  sockaddr_in dst;
  std::memset(&dst, 0, sizeof(dst));
  dst.sin_family = AF_INET;
  dst.sin_port = htons(static_cast<uint16_t>(port));
  dst.sin_addr.s_addr = htonl(INADDR_BROADCAST);

  uint8_t pkt[kDiscoverMinLen];
  build_discover(pkt);
  std::printf("Buscando servidores Padlink (broadcast UDP al puerto %d)…\n", port);
  int found = 0;
  const auto start = Clock::now();
  const int probes_ms[] = {0, 250, 750};  // 3 sondeos, como en el diseño
  size_t next_probe = 0;
  while (Clock::now() - start < std::chrono::milliseconds(1500)) {
    auto el = std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - start).count();
    if (next_probe < 3 && el >= probes_ms[next_probe]) {
      sendto(s, reinterpret_cast<const char*>(pkt), sizeof(pkt), 0, reinterpret_cast<sockaddr*>(&dst), sizeof(dst));
      next_probe++;
    }
    uint8_t buf[kMaxPacket];
    sockaddr_in from;
    socklen_t fl = sizeof(from);
    int n = static_cast<int>(recvfrom(s, reinterpret_cast<char*>(buf), sizeof(buf), 0,
                                      reinterpret_cast<sockaddr*>(&from), &fl));
    if (n <= 0) continue;
    Announce a;
    if (!parse_announce(buf, static_cast<size_t>(n), a)) continue;
    char ip[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &from.sin_addr, ip, sizeof(ip));
    std::printf("  %s:%u  «%s»  %s  id=%s  token=%s\n", ip, a.port, a.name.c_str(), a.os(),
                to_hex(a.server_id.data(), 8).c_str(), a.auth_required() ? "requerido" : "no");
    found++;
  }
  sock_close(s);
  if (!found) std::printf("Ningún servidor respondió (¿firewall, otra subred o AP con aislamiento de clientes?).\n");
  return found ? 0 : 2;
}

// ---------------------------------------------------------------------------------------------
// run
// ---------------------------------------------------------------------------------------------
static int run(const std::string& endpoint, const std::string& token_hex, int seconds) {
  sockaddr_in dst;
  uint8_t token[16];
  if (!parse_endpoint(endpoint, dst)) return std::fprintf(stderr, "endpoint inválido (usa a.b.c.d:puerto)\n"), 1;
  if (!from_hex(token_hex, token, 16)) return std::fprintf(stderr, "el token debe tener 32 caracteres hex\n"), 1;

  sock_t s = socket(AF_INET, SOCK_DGRAM, 0);
  if (s == kBadSock) return std::perror("socket"), 1;
  if (connect(s, reinterpret_cast<sockaddr*>(&dst), sizeof(dst)) != 0) return std::perror("connect"), 1;

  uint8_t nonce_c[16], client_id[16];
  if (!fill_random(nonce_c, 16) || !fill_random(client_id, 16)) return std::fprintf(stderr, "sin aleatoriedad\n"), 1;

  uint8_t hello[kMaxPacket], hello_tag[kTagLen];
  size_t hello_len = build_hello(hello, sizeof(hello), token, nonce_c, client_id, "padlink_probe", hello_tag);

  Welcome wel;
  bool got = false;
  for (int attempt = 0; attempt < 5 && !got; attempt++) {
    const auto t0 = Clock::now();
    send(s, reinterpret_cast<const char*>(hello), static_cast<int>(hello_len), 0);
    while (!got && Clock::now() - t0 < std::chrono::milliseconds(400)) {
      sock_set_timeout(s, 100);
      uint8_t buf[kMaxPacket];
      int n = static_cast<int>(recv(s, reinterpret_cast<char*>(buf), sizeof(buf), 0));
      if (n <= 0) continue;
      int why = reject_reason(buf, static_cast<size_t>(n));
      if (why >= 0 && why != reject::kSessionUnknown) {
        std::fprintf(stderr, "el servidor rechazó la conexión (motivo %d)\n", why);
        return 3;
      }
      if (parse_welcome(buf, static_cast<size_t>(n), token, hello_tag, wel)) {
        got = true;
        auto rtt = std::chrono::duration_cast<std::chrono::microseconds>(Clock::now() - t0).count();
        std::printf("WELCOME en %.2f ms (intento %d): sesión %08x, mando %d, tick %u Hz\n", rtt / 1000.0, attempt + 1,
                    wel.session_id, wel.pad_slot + 1, wel.tick_hz);
      }
    }
  }
  if (!got) {
    std::fprintf(stderr, "sin respuesta: ¿IP, puerto, token o firewall?\n");
    return 2;
  }

  auto keys = derive_keys(token, nonce_c, wel.server_nonce.data());
  HmacSha256 signer(keys.c2s.data(), 32);
  uint8_t ready[kSignedHeaderLen];
  build_ready(ready, keys.c2s.data(), wel.session_id, 1);
  send(s, reinterpret_cast<const char*>(ready), sizeof(ready), 0);

  uint32_t seq = 2;
  const auto t_start = Clock::now();
  auto next = t_start;
  uint8_t pkt[kInputLen];
  unsigned sent = 0;
  while (Clock::now() - t_start < std::chrono::seconds(seconds)) {
    const double t = std::chrono::duration<double>(Clock::now() - t_start).count();
    const double ang = t * 3.14159265358979 * 2.0 / 2.0;  // una vuelta cada 2 s
    InputFrame f;
    f.buttons = (static_cast<long>(t) % 2 == 0) ? btn::kCross : 0;
    f.lx = static_cast<int16_t>(std::cos(ang) * 20000.0);
    f.ly = static_cast<int16_t>(std::sin(ang) * 20000.0);
    const uint32_t ts_us = static_cast<uint32_t>(
        std::chrono::duration_cast<std::chrono::microseconds>(Clock::now() - t_start).count());
    write_input(pkt, signer, wel.session_id, seq++, ts_us, 0, f);
    send(s, reinterpret_cast<const char*>(pkt), sizeof(pkt), 0);
    sent++;
    next += std::chrono::milliseconds(8);  // 125 Hz con deadline absoluto
    std::this_thread::sleep_until(next);

    // ¿REJECT del servidor? (p. ej. sesión desconocida tras un reinicio)
    sock_set_timeout(s, 1);
    uint8_t buf[kMaxPacket];
    int n = static_cast<int>(recv(s, reinterpret_cast<char*>(buf), sizeof(buf), 0));
    if (n > 0) {
      int why = reject_reason(buf, static_cast<size_t>(n));
      if (why >= 0) {
        std::fprintf(stderr, "REJECT del servidor (motivo %d): abortando\n", why);
        break;
      }
    }
  }
  uint8_t bye[kSignedHeaderLen];
  build_bye(bye, keys.c2s.data(), wel.session_id, seq);
  send(s, reinterpret_cast<const char*>(bye), sizeof(bye), 0);
  std::printf("Listo: %u paquetes INPUT enviados.\n", sent);
  sock_close(s);
  return 0;
}

int main(int argc, char** argv) {
  if (!sock_init()) return std::fprintf(stderr, "no se pudo iniciar la red\n"), 1;
  const std::string cmd = argc > 1 ? argv[1] : "";
  if (cmd == "selftest") return selftest();
  if (cmd == "discover") return discover(argc > 2 ? std::atoi(argv[2]) : 38400);
  if (cmd == "run" && argc >= 4) return run(argv[2], argv[3], argc > 4 ? std::atoi(argv[4]) : 10);
  std::fprintf(stderr,
               "uso:\n  %s selftest\n  %s discover [puerto]\n  %s run <ip:puerto> <token-hex> [segundos]\n", argv[0],
               argv[0], argv[0]);
  return 1;
}
