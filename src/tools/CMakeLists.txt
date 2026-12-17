# Userspace tools for tosya (uidbench + tosya-sync), cross-compiled for arm64
# or built on host for unit tests.
cmake_minimum_required(VERSION 3.22)
project(tosya_tools C CXX)

set(CMAKE_C_STANDARD 11)
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_executable(uidbench uidbench.c)

add_library(tosya_sync_core STATIC
  tosya-sync/json.cpp
  tosya-sync/log.cpp
  tosya-sync/netlink.cpp
  tosya-sync/packages.cpp
  tosya-sync/paths.cpp
  tosya-sync/rules.cpp
  tosya-sync/syncer.cpp
  tosya-sync/watcher.cpp
  tosya-sync/xml_abx.cpp)
target_include_directories(tosya_sync_core PUBLIC
  "${CMAKE_CURRENT_SOURCE_DIR}/tosya-sync"
  "${CMAKE_CURRENT_SOURCE_DIR}/../include")
target_compile_options(tosya_sync_core PRIVATE
  -Wall -Wextra -fno-exceptions -fno-rtti)

add_executable(tosya-sync tosya-sync/main.cpp)
target_link_libraries(tosya-sync PRIVATE tosya_sync_core)
target_compile_options(tosya-sync PRIVATE
  -Wall -Wextra -fno-exceptions -fno-rtti)
