cmake_minimum_required(VERSION 3.18)
project(remote_sdf VERSION 0.1.0 LANGUAGES CXX)

find_package(OpenSSL 3 REQUIRED COMPONENTS Crypto)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_CXX_VISIBILITY_PRESET hidden)
set(CMAKE_VISIBILITY_INLINES_HIDDEN ON)

add_library(rsdf SHARED src/client.cpp)
target_include_directories(rsdf PUBLIC include)

add_executable(rsdf-server src/server.cpp src/crypto.cpp)
target_include_directories(rsdf-server PRIVATE include)
target_link_libraries(rsdf-server PRIVATE OpenSSL::Crypto)

foreach(target rsdf rsdf-server)
    target_compile_features(${target} PRIVATE cxx_std_17)
    if(WIN32)
        target_link_libraries(${target} PRIVATE ws2_32)
    endif()
    if(MSVC)
        target_compile_options(${target} PRIVATE /W4 /permissive-)
    else()
        target_compile_options(${target} PRIVATE -Wall -Wextra -Wpedantic)
    endif()
endforeach()

option(RSDF_BUILD_EXAMPLE "Build the C99 command-line example" ON)
if(RSDF_BUILD_EXAMPLE)
    enable_language(C)
    add_executable(rsdf-digest examples/digest.c)
    target_compile_features(rsdf-digest PRIVATE c_std_99)
    target_link_libraries(rsdf-digest PRIVATE rsdf)
endif()

include(CTest)
if(BUILD_TESTING)
    find_package(Python3 3.9 REQUIRED COMPONENTS Interpreter)
    add_test(NAME integration COMMAND "${Python3_EXECUTABLE}"
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/integration.py"
        $<TARGET_FILE:rsdf-server> $<TARGET_FILE:rsdf> -v)
    set_tests_properties(integration PROPERTIES TIMEOUT 40)
endif()
