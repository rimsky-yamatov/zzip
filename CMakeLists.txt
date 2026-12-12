cmake_minimum_required(VERSION 3.16)
project(zzip VERSION 1.0.0 LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
  set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()

find_package(Threads REQUIRED)
find_package(OpenSSL REQUIRED)

# libargon2: try the CMake/pkg-config packages first, then a plain search.
find_package(argon2 CONFIG QUIET)
set(ZZ_ARGON2_LIBS "")
if(TARGET argon2::argon2)
  set(ZZ_ARGON2_LIBS argon2::argon2)
elseif(TARGET unofficial-argon2::libargon2)
  set(ZZ_ARGON2_LIBS unofficial-argon2::libargon2)
else()
  find_package(PkgConfig QUIET)
  if(PkgConfig_FOUND)
    pkg_check_modules(LIBARGON2 QUIET IMPORTED_TARGET libargon2)
  endif()
  if(TARGET PkgConfig::LIBARGON2)
    set(ZZ_ARGON2_LIBS PkgConfig::LIBARGON2)
  else()
    find_library(ARGON2_LIBRARY NAMES argon2 libargon2)
    find_path(ARGON2_INCLUDE_DIR argon2.h)
    if(NOT ARGON2_LIBRARY OR NOT ARGON2_INCLUDE_DIR)
      message(FATAL_ERROR "libargon2 was not found (install libargon2-dev / argon2)")
    endif()
    set(ZZ_ARGON2_LIBS ${ARGON2_LIBRARY})
    set(ZZ_ARGON2_INCLUDES ${ARGON2_INCLUDE_DIR})
  endif()
endif()

add_library(zzip_core STATIC
  src/util.c
  src/platform.c
  src/checksum.c
  src/compress.c
  src/format.c
  src/metadata.c
  src/crypto.c
  src/archive.c
  src/extract.c
  src/cli.c)
target_include_directories(zzip_core PUBLIC include PRIVATE src)
if(ZZ_ARGON2_INCLUDES)
  target_include_directories(zzip_core PRIVATE ${ZZ_ARGON2_INCLUDES})
endif()
target_link_libraries(zzip_core PUBLIC OpenSSL::Crypto Threads::Threads ${ZZ_ARGON2_LIBS})
target_compile_definitions(zzip_core PUBLIC _FILE_OFFSET_BITS=64)
if(MSVC)
  target_compile_options(zzip_core PRIVATE /W3)
  target_compile_definitions(zzip_core PUBLIC _CRT_SECURE_NO_WARNINGS)
else()
  target_compile_options(zzip_core PRIVATE -Wall -Wextra)
endif()

add_executable(zzip src/main.c)
target_link_libraries(zzip PRIVATE zzip_core)
if(WIN32)
  target_link_libraries(zzip PRIVATE shell32)
endif()

include(CTest)
if(BUILD_TESTING)
  foreach(t compress format crypto extract)
    add_executable(test_${t} tests/test_${t}.c)
    target_include_directories(test_${t} PRIVATE src)
    target_link_libraries(test_${t} PRIVATE zzip_core)
    add_test(NAME ${t} COMMAND test_${t})
  endforeach()
endif()

install(TARGETS zzip RUNTIME DESTINATION bin)
