#include "sender/pad_sender.hpp"

#include <cerrno>
#include <ctime>

#include <poll.h>
#include <sys/eventfd.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>

namespace padlink {

namespace {
constexpr int64_t kTickNs = 8'000'000;          // 125 Hz
constexpr int64_t kMinEventGapNs = 4'000'000;   // tope de 250 paquetes/s en modo por eventos
constexpr int64_t kMinWaitNs = 20'000;

int64_t now_ns() {
  timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return static_cast<int64_t>(ts.tv_sec) * 1'000'000'000 + ts.tv_nsec;
}

// Mejor esfuerzo: en Android las apps pueden bajar el `nice` hasta -19 (equivale a URGENT_AUDIO).
void raise_thread_priority() {
  const pid_t tid = static_cast<pid_t>(syscall(SYS_gettid));
  setpriority(PRIO_PROCESS, static_cast<id_t>(tid), -19);
}
}  // namespace

std::unique_ptr<PadSender> PadSender::create(int socket_fd, uint32_t session_id, const uint8_t* c2s_key32,
                                             uint32_t first_seq) {
  if (socket_fd < 0) return nullptr;
  if (!c2s_key32) {
    close(socket_fd);
    return nullptr;
  }
  auto s = std::unique_ptr<PadSender>(new PadSender(socket_fd, session_id, c2s_key32, first_seq));
  if (s->efd_ < 0) return nullptr;  // el destructor cierra socket_fd
  s->thread_ = std::thread([p = s.get()] { p->loop(); });
  return s;
}

PadSender::PadSender(int fd, uint32_t session_id, const uint8_t* key, uint32_t first_seq)
    : fd_(fd),
      efd_(eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC)),
      session_id_(session_id),
      signer_(key, 32),
      next_seq_(first_seq) {
  for (auto& w : w_) w.store(0, std::memory_order_relaxed);
}

PadSender::~PadSender() {
  stop();
  if (efd_ >= 0) close(efd_);
  if (fd_ >= 0) close(fd_);
}

uint32_t PadSender::stop() {
  if (!stopped_) {
    stopped_ = true;
    running_.store(false, std::memory_order_release);
    wake();
    if (thread_.joinable()) thread_.join();
  }
  return next_seq_.load(std::memory_order_acquire);
}

void PadSender::wake() {
  if (efd_ < 0) return;
  // Un solo write pendiente a la vez: evita una llamada al sistema por cada update.
  if (!wake_pending_.exchange(true, std::memory_order_acq_rel)) {
    const uint64_t one = 1;
    ssize_t r = write(efd_, &one, sizeof(one));
    (void)r;
  }
}

void PadSender::update(const InputFrame& f) {
  const uint32_t a = f.buttons;
  const uint32_t b = static_cast<uint16_t>(f.lx) | (static_cast<uint32_t>(static_cast<uint16_t>(f.ly)) << 16);
  const uint32_t c = static_cast<uint16_t>(f.rx) | (static_cast<uint32_t>(static_cast<uint16_t>(f.ry)) << 16);
  const uint32_t d = f.lt | (static_cast<uint32_t>(f.rt) << 8);
  {
    std::lock_guard<std::mutex> g(writer_mu_);  // varios escritores: se serializan entre sí, nunca al lector
    const uint32_t s = lock_.load(std::memory_order_relaxed);
    lock_.store(s + 1, std::memory_order_relaxed);  // impar = escribiendo
    std::atomic_thread_fence(std::memory_order_release);
    w_[0].store(a, std::memory_order_relaxed);
    w_[1].store(b, std::memory_order_relaxed);
    w_[2].store(c, std::memory_order_relaxed);
    w_[3].store(d, std::memory_order_relaxed);
    lock_.store(s + 2, std::memory_order_release);
  }
  dirty_.store(true, std::memory_order_release);
  wake();
}

InputFrame PadSender::load() const {
  for (;;) {
    const uint32_t s1 = lock_.load(std::memory_order_acquire);
    if (s1 & 1u) continue;  // escritura en curso: reintenta
    const uint32_t a = w_[0].load(std::memory_order_relaxed);
    const uint32_t b = w_[1].load(std::memory_order_relaxed);
    const uint32_t c = w_[2].load(std::memory_order_relaxed);
    const uint32_t d = w_[3].load(std::memory_order_relaxed);
    std::atomic_thread_fence(std::memory_order_acquire);
    if (lock_.load(std::memory_order_relaxed) != s1) continue;
    InputFrame f;
    f.buttons = a;
    f.lx = static_cast<int16_t>(b & 0xFFFF);
    f.ly = static_cast<int16_t>(b >> 16);
    f.rx = static_cast<int16_t>(c & 0xFFFF);
    f.ry = static_cast<int16_t>(c >> 16);
    f.lt = static_cast<uint8_t>(d & 0xFF);
    f.rt = static_cast<uint8_t>((d >> 8) & 0xFF);
    return f;
  }
}

bool PadSender::failed(std::string* why) const {
  if (!failed_.load(std::memory_order_acquire)) return false;
  if (why) {
    std::lock_guard<std::mutex> g(why_mu_);
    *why = why_;
  }
  return true;
}

void PadSender::fail(const std::string& why) {
  {
    std::lock_guard<std::mutex> g(why_mu_);
    why_ = why;
  }
  failed_.store(true, std::memory_order_release);
}

void PadSender::loop() {
  raise_thread_priority();
  const int64_t t0 = now_ns();
  int64_t next_tick = t0 + kTickNs;
  int64_t last_send = t0 - 1'000'000'000;
  uint8_t out[kInputLen];

  while (running_.load(std::memory_order_acquire)) {
    const int64_t now = now_ns();
    const bool tick_due = now >= next_tick;
    const bool is_dirty = dirty_.load(std::memory_order_acquire);
    const bool event_due = is_dirty && (now - last_send >= kMinEventGapNs);

    if (tick_due || event_due) {
      dirty_.store(false, std::memory_order_seq_cst);  // antes de leer: un cambio concurrente lo vuelve a marcar
      const InputFrame f = load();
      const uint32_t seq = next_seq_.fetch_add(1, std::memory_order_acq_rel);
      write_input(out, signer_, session_id_, seq, static_cast<uint32_t>((now - t0) / 1000),
                  tick_due ? 0 : kFlagEvent, f);
      const ssize_t n = ::send(fd_, out, kInputLen, MSG_NOSIGNAL);
      if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR && errno != ENOBUFS) {
        fail(errno == ECONNREFUSED ? "servidor no disponible" : std::string("send: ") + std::strerror(errno));
        break;
      }
      sent_.fetch_add(1, std::memory_order_relaxed);
      last_send = now;
      if (tick_due) {
        next_tick += kTickNs;
        if (next_tick <= now) next_tick = now + kTickNs;  // sin ráfagas tras una pausa larga
      }
    } else {
      const int64_t wake_at = is_dirty ? std::min(next_tick, last_send + kMinEventGapNs) : next_tick;
      int64_t wait = wake_at - now;
      if (wait < kMinWaitNs) wait = kMinWaitNs;
      timespec ts;
      ts.tv_sec = static_cast<time_t>(wait / 1'000'000'000);
      ts.tv_nsec = static_cast<long>(wait % 1'000'000'000);
      pollfd p;
      p.fd = efd_;
      p.events = POLLIN;
      p.revents = 0;
      if (ppoll(&p, 1, &ts, nullptr) > 0 && (p.revents & POLLIN)) {
        uint64_t v;
        ssize_t r = read(efd_, &v, sizeof(v));
        (void)r;
        wake_pending_.store(false, std::memory_order_release);  // el dirty se vuelve a comprobar arriba
      }
    }
  }
}

}  // namespace padlink
