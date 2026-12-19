cmake_minimum_required(VERSION 3.22)
project(aegis_fbl VERSION 1.0.0 DESCRIPTION "Secure A/B UDS flash bootloader"
        LANGUAGES C CXX)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
  set(CMAKE_BUILD_TYPE RelWithDebInfo)
endif()

option(AEGIS_BUILD_TESTS "Build the GoogleTest unit tests" ON)
option(AEGIS_WERROR "Treat compiler warnings as errors" ON)
option(AEGIS_SANITIZE "AddressSanitizer and UndefinedBehaviorSanitizer" OFF)
option(AEGIS_COVERAGE "Clang source-based coverage including MC/DC" OFF)
option(AEGIS_FUZZ "Build the libFuzzer targets (Clang only)" OFF)

if(AEGIS_SANITIZE)
  add_compile_options(-fsanitize=address,undefined -fno-sanitize-recover=all
                      -fno-omit-frame-pointer)
  add_link_options(-fsanitize=address,undefined)
endif()
if(AEGIS_COVERAGE)
  add_compile_options(-fprofile-instr-generate -fcoverage-mapping -fcoverage-mcdc)
  add_link_options(-fprofile-instr-generate)
endif()
if(AEGIS_FUZZ)
  add_compile_options(-fsanitize=fuzzer-no-link,address,undefined -fno-sanitize-recover=all)
  add_link_options(-fsanitize=address,undefined)
endif()

find_library(MBEDCRYPTO_LIBRARY mbedcrypto REQUIRED)
find_path(MBEDTLS_INCLUDE_DIR mbedtls/sha256.h REQUIRED)

add_library(aegis_warnings INTERFACE)
target_compile_options(aegis_warnings INTERFACE
  -Wall -Wextra -Wpedantic -Wshadow -Wconversion -Wsign-conversion -Wundef -Wcast-align
  -Wformat=2
  "$<$<COMPILE_LANGUAGE:C>:-Wstrict-prototypes;-Wmissing-prototypes;-Wcast-qual;-Wswitch-default>"
  "$<$<BOOL:${AEGIS_WERROR}>:-Werror>")

# Portable ECU software: no OS calls, no dynamic allocation of its own.
add_library(aegis_core STATIC
  src/core/boot.c
  src/core/crc32.c
  src/core/diag.c
  src/core/ecu.c
  src/core/image.c
  src/core/isotp.c
  src/core/nvm.c
  src/core/provisioning.c
  src/core/secacc.c
  src/core/uds.c
  src/core/update.c
  src/crypto/crypto_mbedtls.c)
target_include_directories(aegis_core
  PUBLIC include
  PRIVATE src/core ${MBEDTLS_INCLUDE_DIR})
target_link_libraries(aegis_core
  PUBLIC ${MBEDCRYPTO_LIBRARY}
  PRIVATE aegis_warnings)

# Linux adaptation: flash model and CAN transports.
add_library(aegis_host STATIC
  src/host/can_wire.c
  src/host/flash_sim.c
  src/host/vbus.c)
target_include_directories(aegis_host PUBLIC src/host)
target_compile_definitions(aegis_host PUBLIC _DEFAULT_SOURCE)
target_link_libraries(aegis_host
  PUBLIC aegis_core
  PRIVATE aegis_warnings)

add_executable(vecu src/host/main.c)
target_link_libraries(vecu PRIVATE aegis_host aegis_warnings)

if(AEGIS_BUILD_TESTS)
  enable_testing()
  find_package(GTest REQUIRED)
  include(GoogleTest)
  add_executable(unit_tests
    tests/support/bench.cpp
    tests/unit/test_boot_update.cpp
    tests/unit/test_isotp.cpp
    tests/unit/test_nvm.cpp
    tests/unit/test_platform.cpp
    tests/unit/test_powerfail.cpp
    tests/unit/test_robustness.cpp
    tests/unit/test_uds.cpp)
  target_include_directories(unit_tests PRIVATE tests/support ${MBEDTLS_INCLUDE_DIR})
  target_compile_options(unit_tests PRIVATE -Wall -Wextra -Wshadow
                         "$<$<BOOL:${AEGIS_WERROR}>:-Werror>")
  target_link_libraries(unit_tests PRIVATE aegis_host GTest::gtest GTest::gtest_main)
  gtest_discover_tests(unit_tests DISCOVERY_TIMEOUT 30)
endif()

if(AEGIS_FUZZ)
  foreach(target fuzz_isotp fuzz_uds)
    add_executable(${target} tests/fuzz/${target}.cpp tests/support/bench.cpp)
    target_include_directories(${target} PRIVATE tests/support ${MBEDTLS_INCLUDE_DIR})
    target_link_libraries(${target} PRIVATE aegis_host)
    target_link_options(${target} PRIVATE -fsanitize=fuzzer)
  endforeach()
endif()
