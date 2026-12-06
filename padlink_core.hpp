// Padlink v1: núcleo del protocolo en C++17, sin dependencias (SHA-256, HMAC, HKDF y codec de paquetes).
// Debe coincidir byte a byte con src/protocol.rs (servidor) y con docs/protocol.md.
// Todo es little-endian. Pensado para usarse tanto en el emisor nativo de Android como en herramientas de PC.
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <initializer_list>
#include <string>

namespace padlink {

constexpr uint8_t kVersion = 1;
constexpr size_t kHeaderLen = 12;
constexpr size_t kTagLen = 8;
constexpr size_t kInputLen = 40;
constexpr size_t kInputBodyLen = kInputLen - kTagLen;
constexpr size_t kWelcomeLen = kHeaderLen + 28 + kTagLen;
constexpr size_t kSignedHeaderLen = kHeaderLen + kTagLen;  // READY / BYE
constexpr size_t kDiscoverMinLen = 64;                      // relleno anti-amplificación
constexpr size_t kMaxNameLen = 32;
constexpr size_t kMaxPacket = 256;
constexpr uint8_t kFlagEvent = 1;

namespace msg {
constexpr uint8_t kDiscover = 0x01, kAnnounce = 0x02, kHello = 0x10, kWelcome = 0x11, kReady = 0x12,
                  kReject = 0x13, kInput = 0x20, kBye = 0x4F;
}

namespace reject {
constexpr uint8_t kVersion = 1, kServerFull = 2, kSlotBusy = 3, kSessionUnknown = 4, kPadFailed = 5;
}

namespace btn {
constexpr uint32_t kCross = 1u << 0, kCircle = 1u << 1, kSquare = 1u << 2, kTriangle = 1u << 3, kL1 = 1u << 4,
                   kR1 = 1u << 5, kL2 = 1u << 6, kR2 = 1u << 7, kSelect = 1u << 8, kStart = 1u << 9,
                   kL3 = 1u << 10, kR3 = 1u << 11, kUp = 1u << 12, kDown = 1u << 13, kLeft = 1u << 14,
                   kRight = 1u << 15, kGuide = 1u << 16, kMisc = 1u << 17;
}

// ---------------------------------------------------------------------------------------------
// Vista de bytes
// ---------------------------------------------------------------------------------------------
struct ByteSpan {
  const uint8_t* data = nullptr;
  size_t len = 0;
  ByteSpan() = default;
  ByteSpan(const void* p, size_t n) : data(static_cast<const uint8_t*>(p)), len(n) {}
  ByteSpan(const char* s) : data(reinterpret_cast<const uint8_t*>(s)), len(std::strlen(s)) {}
  template <size_t N>
  ByteSpan(const std::array<uint8_t, N>& a) : data(a.data()), len(N) {}
};

// ---------------------------------------------------------------------------------------------
// SHA-256 / HMAC-SHA256 / HKDF
// ---------------------------------------------------------------------------------------------
class Sha256 {
 public:
  Sha256() { reset(); }
  void reset();
  void update(const uint8_t* data, size_t len);
  std::array<uint8_t, 32> finish();  // deja el objeto inutilizable hasta reset()

 private:
  void block(const uint8_t* p);
  uint32_t h_[8];
  uint8_t buf_[64];
  size_t buf_len_;
  uint64_t total_;
};

// El estado interno (clave ya mezclada) se calcula una vez: cada tag solo cuesta dos pasadas cortas
// y no asigna memoria. `mac()` y `tag()` son const, así que son seguros desde varios hilos.
class HmacSha256 {
 public:
  HmacSha256() = default;
  HmacSha256(const uint8_t* key, size_t key_len) { init(key, key_len); }
  void init(const uint8_t* key, size_t key_len);
  std::array<uint8_t, 32> mac(std::initializer_list<ByteSpan> parts) const;
  std::array<uint8_t, kTagLen> tag(std::initializer_list<ByteSpan> parts) const;

 private:
  Sha256 inner_, outer_;
};

std::array<uint8_t, 32> hkdf_extract(ByteSpan salt, ByteSpan ikm);
// `out_len` <= 255 * 32. Devuelve false si se pide demasiado.
bool hkdf_expand(const std::array<uint8_t, 32>& prk, ByteSpan info, uint8_t* out, size_t out_len);

struct SessionKeys {
  std::array<uint8_t, 32> c2s, s2c;
};
// token: 16 bytes; nonce_c y nonce_s: 16 bytes cada uno.
SessionKeys derive_keys(const uint8_t* token, const uint8_t* nonce_c, const uint8_t* nonce_s);
// Identificador estable del servidor, derivado del token.
std::array<uint8_t, kTagLen> server_id(const uint8_t* token);

// ---------------------------------------------------------------------------------------------
// Paquetes
// ---------------------------------------------------------------------------------------------
struct Header {
  uint8_t version = 0, kind = 0;
  uint32_t session_id = 0, seq = 0;
};
void write_header(uint8_t* out, uint8_t kind, uint32_t session_id, uint32_t seq);
bool parse_header(const uint8_t* buf, size_t len, Header& h);

// HELLO. Devuelve la longitud escrita (0 si `cap` no alcanza) y su tag en `tag_out` (8 bytes).
size_t build_hello(uint8_t* out, size_t cap, const uint8_t* token, const uint8_t* nonce_c, const uint8_t* client_id,
                   const std::string& name, uint8_t* tag_out);

struct Welcome {
  uint32_t session_id = 0;
  std::array<uint8_t, 16> server_nonce{};
  uint8_t chosen_ver = 0, pad_slot = 0;
  uint16_t caps = 0, tick_hz = 0, keepalive_ms = 0;
  uint32_t boot_id = 0;
};
// Valida longitud, tipo y tag (atado al `hello_tag` de 8 bytes).
bool parse_welcome(const uint8_t* buf, size_t len, const uint8_t* token, const uint8_t* hello_tag, Welcome& out);

// READY / BYE: 20 bytes. `key` = c2s_key (32 bytes).
void build_ready(uint8_t* out20, const uint8_t* c2s_key, uint32_t session_id, uint32_t seq);
void build_bye(uint8_t* out20, const uint8_t* c2s_key, uint32_t session_id, uint32_t seq);

struct InputFrame {
  uint32_t buttons = 0;
  int16_t lx = 0, ly = 0, rx = 0, ry = 0;  // -32767..32767, arriba = positivo
  uint8_t lt = 0, rt = 0;
};
// Escribe un INPUT de 40 bytes. No reserva memoria.
void write_input(uint8_t* out40, const HmacSha256& signer, uint32_t session_id, uint32_t seq, uint32_t ts_us,
                 uint8_t flags, const InputFrame& f);

// Motivo de un REJECT (sin tag, solo orientativo) o -1 si el paquete no es un REJECT.
int reject_reason(const uint8_t* buf, size_t len);

// Descubrimiento
size_t build_discover(uint8_t* out64);  // 64 bytes (relleno anti-amplificación)
struct Announce {
  std::array<uint8_t, 8> server_id{};
  uint32_t boot_id = 0;
  uint8_t ver_min = 0, ver_max = 0, flags = 0;
  uint16_t port = 0;
  std::string name;
  const char* os() const { return ((flags >> 2) & 3) == 0 ? "Windows" : (((flags >> 2) & 3) == 1 ? "Linux" : "otro"); }
  bool auth_required() const { return (flags & 1) != 0; }
};
bool parse_announce(const uint8_t* buf, size_t len, Announce& out);

// ---------------------------------------------------------------------------------------------
// Utilidades
// ---------------------------------------------------------------------------------------------
std::string to_hex(const uint8_t* data, size_t len);
inline std::string to_hex(ByteSpan s) { return to_hex(s.data, s.len); }
// Decodifica exactamente `n` bytes; false si la cadena no es hex válido o no mide 2*n.
bool from_hex(const std::string& s, uint8_t* out, size_t n);

}  // namespace padlink
