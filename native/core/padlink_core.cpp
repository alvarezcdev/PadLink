#include "core/padlink_core.hpp"

#include <algorithm>

namespace padlink {

// ---------------------------------------------------------------------------------------------
// little-endian
// ---------------------------------------------------------------------------------------------
namespace {

inline void put16(uint8_t* p, uint16_t v) {
  p[0] = static_cast<uint8_t>(v);
  p[1] = static_cast<uint8_t>(v >> 8);
}
inline void put32(uint8_t* p, uint32_t v) {
  p[0] = static_cast<uint8_t>(v);
  p[1] = static_cast<uint8_t>(v >> 8);
  p[2] = static_cast<uint8_t>(v >> 16);
  p[3] = static_cast<uint8_t>(v >> 24);
}
inline uint16_t get16(const uint8_t* p) { return static_cast<uint16_t>(p[0] | (p[1] << 8)); }
inline uint32_t get32(const uint8_t* p) {
  return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) | (static_cast<uint32_t>(p[2]) << 16) |
         (static_cast<uint32_t>(p[3]) << 24);
}

// Comparación en tiempo constante.
bool ct_equal(const uint8_t* a, const uint8_t* b, size_t n) {
  uint8_t diff = 0;
  for (size_t i = 0; i < n; i++) diff |= static_cast<uint8_t>(a[i] ^ b[i]);
  return diff == 0;
}

const uint32_t K[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};

inline uint32_t rotr(uint32_t x, unsigned n) { return (x >> n) | (x << (32 - n)); }

}  // namespace

// ---------------------------------------------------------------------------------------------
// SHA-256 (FIPS 180-4)
// ---------------------------------------------------------------------------------------------
void Sha256::reset() {
  static const uint32_t init[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                                   0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
  std::memcpy(h_, init, sizeof(h_));
  buf_len_ = 0;
  total_ = 0;
}

void Sha256::block(const uint8_t* p) {
  uint32_t w[64];
  for (int i = 0; i < 16; i++) {
    w[i] = (static_cast<uint32_t>(p[4 * i]) << 24) | (static_cast<uint32_t>(p[4 * i + 1]) << 16) |
           (static_cast<uint32_t>(p[4 * i + 2]) << 8) | static_cast<uint32_t>(p[4 * i + 3]);
  }
  for (int i = 16; i < 64; i++) {
    uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
    uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
    w[i] = w[i - 16] + s0 + w[i - 7] + s1;
  }
  uint32_t a = h_[0], b = h_[1], c = h_[2], d = h_[3], e = h_[4], f = h_[5], g = h_[6], h = h_[7];
  for (int i = 0; i < 64; i++) {
    uint32_t S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
    uint32_t ch = (e & f) ^ (~e & g);
    uint32_t t1 = h + S1 + ch + K[i] + w[i];
    uint32_t S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
    uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
    uint32_t t2 = S0 + maj;
    h = g;
    g = f;
    f = e;
    e = d + t1;
    d = c;
    c = b;
    b = a;
    a = t1 + t2;
  }
  h_[0] += a;
  h_[1] += b;
  h_[2] += c;
  h_[3] += d;
  h_[4] += e;
  h_[5] += f;
  h_[6] += g;
  h_[7] += h;
}

void Sha256::update(const uint8_t* data, size_t len) {
  total_ += len;
  while (len > 0) {
    size_t take = std::min(len, sizeof(buf_) - buf_len_);
    std::memcpy(buf_ + buf_len_, data, take);
    buf_len_ += take;
    data += take;
    len -= take;
    if (buf_len_ == 64) {
      block(buf_);
      buf_len_ = 0;
    }
  }
}

std::array<uint8_t, 32> Sha256::finish() {
  const uint64_t bits = total_ * 8;
  const uint8_t one = 0x80;
  update(&one, 1);
  const uint8_t zero = 0;
  while (buf_len_ != 56) update(&zero, 1);
  uint8_t len_be[8];
  for (int i = 0; i < 8; i++) len_be[i] = static_cast<uint8_t>(bits >> (56 - 8 * i));
  update(len_be, 8);  // completa el bloque y lo procesa
  std::array<uint8_t, 32> out{};
  for (int i = 0; i < 8; i++) {
    out[4 * i] = static_cast<uint8_t>(h_[i] >> 24);
    out[4 * i + 1] = static_cast<uint8_t>(h_[i] >> 16);
    out[4 * i + 2] = static_cast<uint8_t>(h_[i] >> 8);
    out[4 * i + 3] = static_cast<uint8_t>(h_[i]);
  }
  return out;
}

// ---------------------------------------------------------------------------------------------
// HMAC-SHA256 (RFC 2104) y HKDF (RFC 5869)
// ---------------------------------------------------------------------------------------------
void HmacSha256::init(const uint8_t* key, size_t key_len) {
  uint8_t k[64] = {0};
  if (key_len > 64) {
    Sha256 h;
    h.update(key, key_len);
    auto d = h.finish();
    std::memcpy(k, d.data(), d.size());
  } else if (key_len > 0) {
    std::memcpy(k, key, key_len);
  }
  uint8_t ipad[64], opad[64];
  for (int i = 0; i < 64; i++) {
    ipad[i] = k[i] ^ 0x36;
    opad[i] = k[i] ^ 0x5c;
  }
  inner_.reset();
  inner_.update(ipad, 64);
  outer_.reset();
  outer_.update(opad, 64);
}

std::array<uint8_t, 32> HmacSha256::mac(std::initializer_list<ByteSpan> parts) const {
  Sha256 in = inner_;  // copia del estado ya mezclado con la clave
  for (const ByteSpan& p : parts) in.update(p.data, p.len);
  auto inner_digest = in.finish();
  Sha256 out = outer_;
  out.update(inner_digest.data(), inner_digest.size());
  return out.finish();
}

std::array<uint8_t, kTagLen> HmacSha256::tag(std::initializer_list<ByteSpan> parts) const {
  auto full = mac(parts);
  std::array<uint8_t, kTagLen> t{};
  std::memcpy(t.data(), full.data(), kTagLen);
  return t;
}

std::array<uint8_t, 32> hkdf_extract(ByteSpan salt, ByteSpan ikm) {
  static const uint8_t zeros[32] = {0};
  HmacSha256 h;
  if (salt.len == 0) {
    h.init(zeros, sizeof(zeros));  // RFC 5869: sin sal se usa HashLen ceros
  } else {
    h.init(salt.data, salt.len);
  }
  return h.mac({ikm});
}

bool hkdf_expand(const std::array<uint8_t, 32>& prk, ByteSpan info, uint8_t* out, size_t out_len) {
  if (out_len > 255 * 32) return false;
  HmacSha256 h(prk.data(), prk.size());
  std::array<uint8_t, 32> t{};
  size_t t_len = 0, done = 0;
  for (uint8_t counter = 1; done < out_len; counter++) {
    t = h.mac({ByteSpan(t.data(), t_len), info, ByteSpan(&counter, 1)});
    t_len = t.size();
    size_t take = std::min(out_len - done, t.size());
    std::memcpy(out + done, t.data(), take);
    done += take;
  }
  return true;
}

SessionKeys derive_keys(const uint8_t* token, const uint8_t* nonce_c, const uint8_t* nonce_s) {
  uint8_t salt[32];
  std::memcpy(salt, nonce_c, 16);
  std::memcpy(salt + 16, nonce_s, 16);
  auto prk = hkdf_extract(ByteSpan(salt, 32), ByteSpan(token, 16));
  SessionKeys k;
  hkdf_expand(prk, "padlink c2s v1", k.c2s.data(), 32);
  hkdf_expand(prk, "padlink s2c v1", k.s2c.data(), 32);
  return k;
}

std::array<uint8_t, kTagLen> server_id(const uint8_t* token) {
  HmacSha256 h(token, 16);
  return h.tag({"padlink server id"});
}

// ---------------------------------------------------------------------------------------------
// Paquetes
// ---------------------------------------------------------------------------------------------
void write_header(uint8_t* out, uint8_t kind, uint32_t session_id, uint32_t seq) {
  out[0] = 0x47;  // 'G'
  out[1] = 0x50;  // 'P'
  out[2] = kVersion;
  out[3] = kind;
  put32(out + 4, session_id);
  put32(out + 8, seq);
}

bool parse_header(const uint8_t* buf, size_t len, Header& h) {
  if (len < kHeaderLen || buf[0] != 0x47 || buf[1] != 0x50) return false;
  h.version = buf[2];
  h.kind = buf[3];
  h.session_id = get32(buf + 4);
  h.seq = get32(buf + 8);
  return true;
}

size_t build_hello(uint8_t* out, size_t cap, const uint8_t* token, const uint8_t* nonce_c, const uint8_t* client_id,
                   const std::string& name, uint8_t* tag_out) {
  std::string n = name.substr(0, kMaxNameLen);
  // Recorta sin partir un carácter UTF-8 (los bytes de continuación son 10xxxxxx).
  if (name.size() > kMaxNameLen) {
    while (!n.empty() && (static_cast<uint8_t>(name[n.size()]) & 0xC0) == 0x80) n.pop_back();
  }
  const size_t body = kHeaderLen + 16 + 16 + 1 + 1 + 2 + 1 + 1 + n.size();
  if (cap < body + kTagLen) return 0;
  write_header(out, msg::kHello, 0, 0);
  std::memcpy(out + 12, nonce_c, 16);
  std::memcpy(out + 28, client_id, 16);
  out[44] = kVersion;  // ver_min
  out[45] = kVersion;  // ver_max
  put16(out + 46, 0);  // caps
  out[48] = 0;         // transporte: UDP
  out[49] = static_cast<uint8_t>(n.size());
  std::memcpy(out + 50, n.data(), n.size());
  HmacSha256 h(token, 16);
  auto t = h.tag({"hello", ByteSpan(out, body)});
  std::memcpy(out + body, t.data(), kTagLen);
  if (tag_out) std::memcpy(tag_out, t.data(), kTagLen);
  return body + kTagLen;
}

bool parse_welcome(const uint8_t* buf, size_t len, const uint8_t* token, const uint8_t* hello_tag, Welcome& out) {
  Header h;
  if (len != kWelcomeLen || !parse_header(buf, len, h) || h.kind != msg::kWelcome) return false;
  HmacSha256 mac(token, 16);
  auto expected = mac.tag({"welcome", ByteSpan(hello_tag, kTagLen), ByteSpan(buf, len - kTagLen)});
  if (!ct_equal(expected.data(), buf + len - kTagLen, kTagLen)) return false;
  out.session_id = h.session_id;
  std::memcpy(out.server_nonce.data(), buf + 12, 16);
  out.chosen_ver = buf[28];
  out.pad_slot = buf[29];
  out.caps = get16(buf + 30);
  out.tick_hz = get16(buf + 32);
  out.keepalive_ms = get16(buf + 34);
  out.boot_id = get32(buf + 36);
  return true;
}

static void build_signed_header(uint8_t* out, uint8_t kind, const uint8_t* key, uint32_t session_id, uint32_t seq) {
  write_header(out, kind, session_id, seq);
  HmacSha256 h(key, 32);
  auto t = h.tag({ByteSpan(out, kHeaderLen)});
  std::memcpy(out + kHeaderLen, t.data(), kTagLen);
}

void build_ready(uint8_t* out20, const uint8_t* c2s_key, uint32_t session_id, uint32_t seq) {
  build_signed_header(out20, msg::kReady, c2s_key, session_id, seq);
}

void build_bye(uint8_t* out20, const uint8_t* c2s_key, uint32_t session_id, uint32_t seq) {
  build_signed_header(out20, msg::kBye, c2s_key, session_id, seq);
}

void write_input(uint8_t* out, const HmacSha256& signer, uint32_t session_id, uint32_t seq, uint32_t ts_us,
                 uint8_t flags, const InputFrame& f) {
  write_header(out, msg::kInput, session_id, seq);
  put32(out + 12, ts_us);
  put32(out + 16, f.buttons);
  put16(out + 20, static_cast<uint16_t>(f.lx));
  put16(out + 22, static_cast<uint16_t>(f.ly));
  put16(out + 24, static_cast<uint16_t>(f.rx));
  put16(out + 26, static_cast<uint16_t>(f.ry));
  out[28] = f.lt;
  out[29] = f.rt;
  out[30] = flags;
  out[31] = 0;  // reservado
  auto t = signer.tag({ByteSpan(out, kInputBodyLen)});
  std::memcpy(out + kInputBodyLen, t.data(), kTagLen);
}

int reject_reason(const uint8_t* buf, size_t len) {
  Header h;
  if (len > kHeaderLen && parse_header(buf, len, h) && h.kind == msg::kReject) return buf[kHeaderLen];
  return -1;
}

size_t build_discover(uint8_t* out64) {
  std::memset(out64, 0, kDiscoverMinLen);
  write_header(out64, msg::kDiscover, 0, 0);
  return kDiscoverMinLen;
}

bool parse_announce(const uint8_t* buf, size_t len, Announce& out) {
  Header h;
  if (len < 30 || !parse_header(buf, len, h) || h.kind != msg::kAnnounce) return false;
  const size_t name_len = buf[29];
  if (len != 30 + name_len) return false;
  std::memcpy(out.server_id.data(), buf + 12, 8);
  out.boot_id = get32(buf + 20);
  out.ver_min = buf[24];
  out.ver_max = buf[25];
  out.flags = buf[26];
  out.port = get16(buf + 27);
  out.name.assign(reinterpret_cast<const char*>(buf + 30), name_len);
  return true;
}

// ---------------------------------------------------------------------------------------------
// Utilidades
// ---------------------------------------------------------------------------------------------
std::string to_hex(const uint8_t* data, size_t len) {
  static const char* digits = "0123456789abcdef";
  std::string s;
  s.reserve(len * 2);
  for (size_t i = 0; i < len; i++) {
    s.push_back(digits[data[i] >> 4]);
    s.push_back(digits[data[i] & 0xF]);
  }
  return s;
}

bool from_hex(const std::string& s, uint8_t* out, size_t n) {
  if (s.size() != 2 * n) return false;
  auto nibble = [](char c) -> int {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
  };
  for (size_t i = 0; i < n; i++) {
    int hi = nibble(s[2 * i]), lo = nibble(s[2 * i + 1]);
    if (hi < 0 || lo < 0) return false;
    out[i] = static_cast<uint8_t>((hi << 4) | lo);
  }
  return true;
}

}  // namespace padlink
