cmake_minimum_required(VERSION 3.20)
project(win-stack-verify LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

if(NOT MSVC)
    message(FATAL_ERROR "MSVC is required: the unwind decoder targets the Windows x64 ABI")
endif()

add_library(stackcore STATIC
    src/pe_image.cpp
    src/unwind.cpp
    src/walk.cpp
    src/detect.cpp
    src/modules.cpp
)

target_include_directories(stackcore PUBLIC src)
target_compile_options(stackcore PRIVATE /W4 /utf-8)

add_executable(stackverify src/main.cpp)
target_link_libraries(stackverify PRIVATE stackcore)
target_compile_options(stackverify PRIVATE /W4 /utf-8)

add_executable(stackverify_tests tests/test_main.cpp)
target_link_libraries(stackverify_tests PRIVATE stackcore)
target_compile_options(stackverify_tests PRIVATE /W4 /utf-8)

enable_testing()
add_test(NAME core COMMAND stackverify_tests)
