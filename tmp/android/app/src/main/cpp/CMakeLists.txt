cmake_minimum_required(VERSION 3.18)
project(padlink_native CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# Raíz del repo = cinco niveles arriba de este archivo (android/app/src/main/cpp).
get_filename_component(PADLINK_NATIVE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../../../../../native" ABSOLUTE)

add_library(padlink_native SHARED
    jni_bridge.cpp
    ${PADLINK_NATIVE_DIR}/core/padlink_core.cpp
    ${PADLINK_NATIVE_DIR}/sender/pad_sender.cpp)

target_include_directories(padlink_native PRIVATE ${PADLINK_NATIVE_DIR})
target_compile_options(padlink_native PRIVATE -Wall -Wextra -O2 -fvisibility=hidden)
