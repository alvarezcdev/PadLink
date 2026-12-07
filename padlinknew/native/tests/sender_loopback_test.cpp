// Prueba del emisor nativo en loopback (Linux): comprueba cadencia, orden, tags y latencia del modo por eventos.
#include <algorithm>
#include <arpa/inet.h>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <netinet/in.h>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>
#include <vector>

#include "core/padlink_core.hpp"
#include "sender/pad_sender.hpp"

using namespace padlink;
using Clock = std::chrono::steady_clock;

static int fails = 0;
static void check(bool ok, const char* what) {
  std::printf("  [%s] %s\n", ok ? " ok " : "FALLO", what);
  if (!ok) fails++;
}

int main() {
  // Receptor UDP en loopback
  int rx = socket(AF_INET, SOCK_DGRAM, 0);
  sockaddr_in a{};
  a.sin_family = AF_INET;
  a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  a.sin_port = 0;
  bind(rx, reinterpret_cast<sockaddr*>(&a), sizeof(a));
  socklen_t al = sizeof(a);
  getsockname(rx, reinterpret_cast<sockaddr*>(&a), &al);
  timeval tv{0, 20000};
  setsockopt(rx, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

  // Emisor: socket UDP conectado al receptor
  int tx = socket(AF_INET, SOCK_DGRAM, 0);
  connect(tx, reinterpret_cast<sockaddr*>(&a), sizeof(a));

  uint8_t key[32];
  for (int i = 0; i < 32; i++) key[i] = static_cast<uint8_t>(i * 7 + 1);
  const uint32_t sid = 0xCAFEBABE;
  auto sender = PadSender::create(tx, sid, key, 2);
  if (!sender) return std::printf("no se pudo crear el emisor\n"), 1;
  HmacSha256 verifier(key, 32);

  struct Rx {
    uint32_t seq, ts_us;
    uint8_t flags;
    InputFrame f;
    int64_t at_ns;
  };
  std::vector<Rx> got;
  int bad_tags = 0;

  auto pump = [&](std::chrono::milliseconds dur) {
    const auto end = Clock::now() + dur;
    uint8_t buf[kMaxPacket];
    while (Clock::now() < end) {
      ssize_t n = recv(rx, buf, sizeof(buf), 0);
      if (n != static_cast<ssize_t>(kInputLen)) continue;
      auto t = verifier.tag({ByteSpan(buf, kInputBodyLen)});
      if (std::memcmp(t.data(), buf + kInputBodyLen, kTagLen) != 0) {
        bad_tags++;
        continue;
      }
      Header h;
      parse_header(buf, n, h);
      Rx r;
      r.seq = h.seq;
      r.ts_us = static_cast<uint32_t>(buf[12] | buf[13] << 8 | buf[14] << 16 | static_cast<uint32_t>(buf[15]) << 24);
      r.flags = buf[30];
      r.f.buttons = static_cast<uint32_t>(buf[16] | buf[17] << 8 | buf[18] << 16 | static_cast<uint32_t>(buf[19]) << 24);
      r.f.lx = static_cast<int16_t>(buf[20] | buf[21] << 8);
      r.f.ly = static_cast<int16_t>(buf[22] | buf[23] << 8);
      r.f.rt = buf[29];
      r.at_ns = std::chrono::duration_cast<std::chrono::nanoseconds>(Clock::now().time_since_epoch()).count();
      got.push_back(r);
    }
  };

  std::printf("Fase 1: 2 s sin cambios (solo ticks de 125 Hz)\n");
  pump(std::chrono::milliseconds(2000));
  const size_t idle_count = got.size();
  std::printf("  paquetes: %zu (esperados ~250)\n", idle_count);
  check(idle_count >= 235 && idle_count <= 262, "cadencia ~125 Hz");
  check(bad_tags == 0, "todos los tags válidos");
  bool seq_ok = !got.empty() && got[0].seq == 2;
  for (size_t i = 1; i < got.size(); i++) seq_ok = seq_ok && got[i].seq == got[i - 1].seq + 1;
  check(seq_ok, "seq consecutivo desde 2");
  bool ev_free = true;
  for (auto& r : got) ev_free = ev_free && (r.flags & kFlagEvent) == 0;
  check(ev_free, "sin cambios: ningún paquete marcado EVENT");

  // jitter: desviación del intervalo entre paquetes respecto a 8 ms
  std::vector<double> dev;
  for (size_t i = 1; i < got.size(); i++) dev.push_back(std::abs((got[i].at_ns - got[i - 1].at_ns) / 1e6 - 8.0));
  std::sort(dev.begin(), dev.end());
  const double p50 = dev[dev.size() / 2], p99 = dev[dev.size() * 99 / 100], mx = dev.back();
  std::printf("  desviación del intervalo: p50=%.3f ms  p99=%.3f ms  máx=%.3f ms\n", p50, p99, mx);
  check(p99 < 2.0, "jitter p99 < 2 ms (loopback)");

  std::printf("Fase 2: latencia del envío por eventos (50 cambios de botón)\n");
  std::vector<double> lat;
  int events_flagged = 0;
  for (int i = 0; i < 50; i++) {
    InputFrame f;
    f.buttons = (i % 2) ? 0 : btn::kCross;
    f.lx = static_cast<int16_t>(1000 + i);
    got.clear();
    const int64_t t_before =
        std::chrono::duration_cast<std::chrono::nanoseconds>(Clock::now().time_since_epoch()).count();
    sender->update(f);
    // espera el primer paquete que ya refleje el cambio
    const auto end = Clock::now() + std::chrono::milliseconds(60);
    bool seen = false;
    while (!seen && Clock::now() < end) {
      pump(std::chrono::milliseconds(1));
      for (auto& r : got) {
        if (r.f.lx == static_cast<int16_t>(1000 + i) && r.f.buttons == f.buttons) {
          lat.push_back((r.at_ns - t_before) / 1e6);
          if (r.flags & kFlagEvent) events_flagged++;
          seen = true;
          break;
        }
      }
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(17));  // deja reposar para no mezclar cambios
  }
  std::sort(lat.begin(), lat.end());
  check(lat.size() == 50, "los 50 cambios llegaron");
  if (!lat.empty()) {
    std::printf("  cambio -> paquete recibido: p50=%.2f ms  p95=%.2f ms  máx=%.2f ms (sin esperar al tick de 8 ms)\n",
                lat[lat.size() / 2], lat[lat.size() * 95 / 100], lat.back());
    check(lat[lat.size() / 2] < 4.0, "mediana < 4 ms");
    check(events_flagged >= 25, "la mayoría de los cambios salen marcados EVENT");
  }

  std::printf("Fase 3: rafaga de 2000 updates (el emisor no debe superar 250 pps)\n");
  got.clear();
  const auto burst_start = Clock::now();
  std::thread writer([&] {
    for (int i = 0; i < 2000; i++) {
      InputFrame f;
      f.lx = static_cast<int16_t>(i);
      sender->update(f);
      std::this_thread::sleep_for(std::chrono::microseconds(500));
    }
  });
  pump(std::chrono::milliseconds(1100));
  writer.join();
  const double secs = std::chrono::duration<double>(Clock::now() - burst_start).count();
  const double rate = got.size() / secs;
  std::printf("  %zu paquetes en %.2f s = %.0f pps\n", got.size(), secs, rate);
  check(rate <= 270, "tope de ~250 pps respetado");
  check(bad_tags == 0, "tags válidos con escritores concurrentes (seqlock)");

  const uint32_t next = sender->stop();
  std::string why;
  check(!sender->failed(&why), "sin errores de red");
  check(next > 2, "stop() devuelve el siguiente seq");
  std::printf(fails == 0 ? "\nTODO OK\n" : "\n%d FALLOS\n", fails);
  close(rx);
  return fails == 0 ? 0 : 1;
}
