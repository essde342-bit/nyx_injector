cmake_minimum_required(VERSION 3.20)
project(nyx_injector LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_executable(nyx_injector src/main.cpp)

target_link_libraries(nyx_injector PRIVATE ntdll)

if(MSVC)
    # /EHa - SEH support
    # /Od  - disable optimizations (critical for shellcode)
    target_compile_options(nyx_injector PRIVATE /EHa /Od)
    target_link_options(nyx_injector PRIVATE /SUBSYSTEM:CONSOLE)
    set_target_properties(nyx_injector PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/bin
        RUNTIME_OUTPUT_DIRECTORY_RELEASE ${CMAKE_BINARY_DIR}/bin/Release
    )
endif()
