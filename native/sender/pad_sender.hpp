// Emisor de INPUT en C++ para Linux/Android: un hilo dedicado manda el estado del mando a 125 Hz con
// deadline absoluto (CLOCK_MONOTONIC) y, además, al instante cuando el estado cambia (máx. 250 paquetes/s).
//
// Frente al emisor en Kotlin evita las pausas del recolector de basura de la JVM y no asigna memoria en el
// camino caliente. Reutiliza el socket UDP ya conectado (misma IP:puerto de origen), así que el servidor y
// la recepción de REJECT en Kotlin siguen funcionando igual.
#pragma once

#include <atomic>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <thread>

#include "core/padlink_core.hpp"

namespace padlink {

class PadSender {
 public:
  // Toma posesión de `socket_fd` (UDP, ya `connect()`ado): lo cierra al destruirse y también si create() falla.
  static std::unique_ptr<PadSender> create(int socket_fd, uint32_t session_id, const uint8_t* c2s_key32,
                                           uint32_t first_seq);
  ~PadSender();
  PadSender(const PadSender&) = delete;
  PadSender& operator=(const PadSender&) = delete;

  // Seguro desde varios hilos. Nunca bloquea al emisor (lectura con seqlock).
  void update(const InputFrame& f);

  // true si el hilo terminó por un error de red; `why` recibe el motivo.
  bool failed(std::string* why = nullptr) const;

  // Detiene el hilo (idempotente) y devuelve el siguiente `seq` libre, para el BYE.
  uint32_t stop();

  // Estadísticas (para pruebas y diagnóstico).
  uint64_t packets_sent() const { return sent_.load(std::memory_order_relaxed); }

 private:
  PadSender(int fd, uint32_t session_id, const uint8_t* key, uint32_t first_seq);
  void loop();
  void wake();
  InputFrame load() const;
  void fail(const std::string& why);

  int fd_;
  int efd_;  // eventfd: despierta al hilo cuando hay un cambio de estado
  uint32_t session_id_;
  HmacSha256 signer_;
  std::atomic<uint32_t> next_seq_;

  // Estado compartido: seqlock con cuatro palabras atómicas.
  std::atomic<uint32_t> lock_{0};
  std::atomic<uint32_t> w_[4];
  std::mutex writer_mu_;
  std::atomic<bool> dirty_{false};
  std::atomic<bool> wake_pending_{false};

  std::atomic<bool> running_{true};
  std::atomic<bool> failed_{false};
  std::atomic<uint64_t> sent_{0};
  mutable std::mutex why_mu_;
  std::string why_;
  std::thread thread_;
  bool stopped_ = false;
};

}  // namespace padlink
