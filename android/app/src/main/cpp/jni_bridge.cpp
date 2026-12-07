// Puente JNI hacia padlink::PadSender. Los nombres Java_com_tuapp_padlink_net_NativeBridge_* dependen del
// paquete y de la clase `NativeBridge` (NativeSender.kt): si cambias el paquete, renómbralos.
#include <jni.h>
#include <unistd.h>

#include <string>

#include "core/padlink_core.hpp"
#include "sender/pad_sender.hpp"

using padlink::InputFrame;
using padlink::PadSender;

extern "C" {

JNIEXPORT jlong JNICALL Java_com_tuapp_padlink_net_NativeBridge_nCreate(JNIEnv* env, jclass, jint fd,
                                                                         jint session_id, jbyteArray key,
                                                                         jint first_seq) {
  if (key == nullptr || env->GetArrayLength(key) != 32) return 0;
  jbyte k[32];
  env->GetByteArrayRegion(key, 0, 32, k);
  const int own_fd = ::dup(fd);  // copia propia: el DatagramSocket de Java conserva el suyo (misma IP:puerto)
  if (own_fd < 0) return 0;
  auto sender = PadSender::create(own_fd, static_cast<uint32_t>(session_id), reinterpret_cast<const uint8_t*>(k),
                                  static_cast<uint32_t>(first_seq));
  return reinterpret_cast<jlong>(sender.release());  // create() ya cerró own_fd si falló
}

JNIEXPORT void JNICALL Java_com_tuapp_padlink_net_NativeBridge_nUpdate(JNIEnv*, jclass, jlong handle, jint buttons,
                                                                        jint lx, jint ly, jint rx, jint ry, jint lt,
                                                                        jint rt) {
  auto* s = reinterpret_cast<PadSender*>(handle);
  if (!s) return;
  InputFrame f;
  f.buttons = static_cast<uint32_t>(buttons);
  f.lx = static_cast<int16_t>(lx);
  f.ly = static_cast<int16_t>(ly);
  f.rx = static_cast<int16_t>(rx);
  f.ry = static_cast<int16_t>(ry);
  f.lt = static_cast<uint8_t>(lt);
  f.rt = static_cast<uint8_t>(rt);
  s->update(f);
}

JNIEXPORT jstring JNICALL Java_com_tuapp_padlink_net_NativeBridge_nFailure(JNIEnv* env, jclass, jlong handle) {
  auto* s = reinterpret_cast<PadSender*>(handle);
  std::string why;
  if (!s || !s->failed(&why)) return nullptr;
  return env->NewStringUTF(why.c_str());
}

JNIEXPORT jint JNICALL Java_com_tuapp_padlink_net_NativeBridge_nDestroy(JNIEnv*, jclass, jlong handle) {
  auto* s = reinterpret_cast<PadSender*>(handle);
  if (!s) return 0;
  const uint32_t next = s->stop();
  delete s;
  return static_cast<jint>(next);
}

}  // extern "C"
