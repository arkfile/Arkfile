cmake_minimum_required(VERSION 3.16)
project(arkfile_fido C)

if(NOT FIDO_PREFIX)
    message(FATAL_ERROR "FIDO_PREFIX is required")
endif()
if(NOT JAVA_HOME)
    message(FATAL_ERROR "JAVA_HOME is required")
endif()
if(NOT ARKFILE_FIDO_WRAPPER)
    message(FATAL_ERROR "ARKFILE_FIDO_WRAPPER is required")
endif()

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

add_library(arkfile_fido SHARED
    ${CMAKE_CURRENT_LIST_DIR}/fido_jni.c
    ${ARKFILE_FIDO_WRAPPER}
    ${CMAKE_CURRENT_LIST_DIR}/../../../../clictap/glibc_compat.c
)

get_filename_component(ARKFILE_FIDO_WRAPPER_DIR "${ARKFILE_FIDO_WRAPPER}" DIRECTORY)

target_include_directories(arkfile_fido PRIVATE
    ${JAVA_HOME}/include
    ${JAVA_HOME}/include/linux
    ${FIDO_PREFIX}/include
    ${ARKFILE_FIDO_WRAPPER_DIR}
)

target_compile_options(arkfile_fido PRIVATE
    -O2
    -fPIC
    -Wall
    -Wextra
    -Werror=implicit-function-declaration
    -Werror=format-security
    -fstack-protector-strong
)

target_link_libraries(arkfile_fido PRIVATE
    ${FIDO_PREFIX}/lib/libfido2.a
    ${FIDO_PREFIX}/lib/libcbor.a
    ${FIDO_PREFIX}/lib/libcrypto.a
    ${FIDO_PREFIX}/lib/libz.a
    udev
    pthread
    dl
)

target_link_options(arkfile_fido PRIVATE
    -Wl,-z,relro,-z,now
    -Wl,--no-undefined
)

set_target_properties(arkfile_fido PROPERTIES
    OUTPUT_NAME arkfile_fido
)
