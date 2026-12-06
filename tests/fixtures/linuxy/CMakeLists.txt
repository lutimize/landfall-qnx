cmake_minimum_required(VERSION 3.16)
project(linuxy C)
find_package(ZLIB REQUIRED)
find_package(PkgConfig REQUIRED)
pkg_check_modules(UV REQUIRED libuv>=1.40)
add_compile_options(-fsplit-stack)
add_executable(linuxy src/loop.c src/shim.c)
find_path(HAVE_SYS_EPOLL_H sys/epoll.h)
if (HAVE_SYS_EPOLL_H AND NOT QNX)
  add_definitions("-DWITH_EPOLL")
endif()




check_include_file(sys/eventfd.h HAVE_SYS_EVENTFD_H)
