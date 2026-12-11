cmake_minimum_required(VERSION 3.16)
project(integrity_guard VERSION 1.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release)
endif()

option(IG_SANITIZE "Build with AddressSanitizer and UBSan" OFF)

add_compile_options(-Wall -Wextra -Wpedantic -Wshadow -Wconversion -Wno-sign-conversion)
# hardening for the tool itself: it often runs as root
add_compile_options(-fstack-protector-strong -D_FORTIFY_SOURCE=2)
if(NOT APPLE)
  add_link_options(-Wl,-z,relro,-z,now)
endif()
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

if(IG_SANITIZE)
  add_compile_options(-fsanitize=address,undefined -fno-omit-frame-pointer -O1)
  add_link_options(-fsanitize=address,undefined)
endif()

find_package(Threads REQUIRED)

add_library(igcore src/sha256.cpp src/baseline.cpp)
target_include_directories(igcore PUBLIC include)
target_link_libraries(igcore PUBLIC Threads::Threads)

add_executable(ig src/main.cpp)
target_link_libraries(ig PRIVATE igcore)

enable_testing()
add_executable(ig_tests tests/test_main.cpp)
target_link_libraries(ig_tests PRIVATE igcore)
add_test(NAME unit COMMAND ig_tests)

install(TARGETS ig RUNTIME DESTINATION bin)
