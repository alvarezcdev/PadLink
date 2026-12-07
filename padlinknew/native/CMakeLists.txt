# Herramientas C++ de Padlink (PC). Compilar:   cmake -S native -B native/build && cmake --build native/build
# Probar:                                        ctest --test-dir native/build --output-on-failure
cmake_minimum_required(VERSION 3.16)
project(padlink_native CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release)
endif()

add_library(padlink_core STATIC core/padlink_core.cpp)
target_include_directories(padlink_core PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
if(NOT MSVC)
  target_compile_options(padlink_core PRIVATE -Wall -Wextra)
endif()

add_executable(padlink_probe tools/padlink_probe.cpp)
target_link_libraries(padlink_probe PRIVATE padlink_core)
if(WIN32)
  target_link_libraries(padlink_probe PRIVATE ws2_32)
endif()

enable_testing()
add_test(NAME core_selftest COMMAND padlink_probe selftest)

# El emisor nativo usa eventfd/ppoll: Linux y Android (en Android lo compila Gradle, ver android/app/src/main/cpp).
if(UNIX AND NOT APPLE)
  find_package(Threads REQUIRED)
  add_library(padlink_sender STATIC sender/pad_sender.cpp)
  target_link_libraries(padlink_sender PUBLIC padlink_core Threads::Threads)
  add_executable(sender_loopback_test tests/sender_loopback_test.cpp)
  target_link_libraries(sender_loopback_test PRIVATE padlink_sender)
  add_test(NAME sender_loopback COMMAND sender_loopback_test)
endif()
