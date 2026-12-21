cmake_minimum_required(VERSION 3.16)
project(arkfile_native C)

if(NOT SODIUM_INCLUDE OR NOT SODIUM_LIBRARY)
    message(FATAL_ERROR "SODIUM_INCLUDE and SODIUM_LIBRARY are required")
endif()
if(NOT ARKFILE_STAGED)
    message(FATAL_ERROR "ARKFILE_STAGED is required")
endif()
if(ARKFILE_ANDROID)
    if(NOT JNI_INCLUDE)
        message(FATAL_ERROR "JNI_INCLUDE is required for the Android build")
    endif()
elseif(NOT JAVA_HOME)
    message(FATAL_ERROR "JAVA_HOME is required")
endif()

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_VISIBILITY_PRESET hidden)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

set(ARKFILE_C_FLAGS
    -O2
    -fPIC
    -fvisibility=hidden
    -Wall
    -Wextra
    -Werror=implicit-function-declaration
    -Werror=format-security
    -fstack-protector-strong
    -U_FORTIFY_SOURCE
    -D_FORTIFY_SOURCE=2
    -DHAVE_SODIUM_HKDF=1
)
if(ARKFILE_SANITIZE)
    list(APPEND ARKFILE_C_FLAGS
        -O1
        -g
        -fno-omit-frame-pointer
        -fsanitize=address,undefined
        -fno-sanitize-recover=all
        -mno-direct-extern-access
    )
endif()

set(ARGON2_SOURCES
    ${ARKFILE_STAGED}/argon2/src/argon2.c
    ${ARKFILE_STAGED}/argon2/src/core.c
    ${ARKFILE_STAGED}/argon2/src/encoding.c
    ${ARKFILE_STAGED}/argon2/src/thread.c
    ${ARKFILE_STAGED}/argon2/src/blake2/blake2b.c
    ${ARKFILE_STAGED}/argon2/src/ref.c
)

add_library(arkfile_native SHARED
    ${CMAKE_CURRENT_LIST_DIR}/arkfile_jni.c
    ${ARKFILE_STAGED}/liboprf/oprf.c
    ${ARKFILE_STAGED}/liboprf/toprf.c
    ${ARKFILE_STAGED}/liboprf/utils.c
    ${ARKFILE_STAGED}/libopaque/opaque.c
    ${ARKFILE_STAGED}/libopaque/common.c
    ${ARGON2_SOURCES}
)

# Argon2 ships its own blake2b. Rename those symbols so they do not collide
# with the blake2b objects inside the static libsodium archive.
set_source_files_properties(${ARGON2_SOURCES} PROPERTIES
    COMPILE_OPTIONS "-include;${CMAKE_CURRENT_LIST_DIR}/argon2_blake2_prefix.h"
)

if(ARKFILE_ANDROID)
    target_include_directories(arkfile_native PRIVATE ${JNI_INCLUDE})
else()
    target_include_directories(arkfile_native PRIVATE
        ${JAVA_HOME}/include
        ${JAVA_HOME}/include/linux
    )
endif()
target_include_directories(arkfile_native PRIVATE
    ${SODIUM_INCLUDE}
    ${ARKFILE_STAGED}/liboprf
    ${ARKFILE_STAGED}/libopaque
    ${ARKFILE_STAGED}/include
    ${ARKFILE_STAGED}/argon2/include
    ${ARKFILE_STAGED}/argon2/src
)

target_compile_options(arkfile_native PRIVATE ${ARKFILE_C_FLAGS})
target_link_libraries(arkfile_native PRIVATE ${SODIUM_LIBRARY})
if(NOT ARKFILE_ANDROID)
    target_link_libraries(arkfile_native PRIVATE pthread)
endif()
target_link_options(arkfile_native PRIVATE
    -Wl,-z,relro,-z,now
    -Wl,--exclude-libs,ALL
    -Wl,--no-undefined
)
if(ARKFILE_ANDROID)
    target_link_options(arkfile_native PRIVATE -Wl,-z,max-page-size=16384)
endif()
if(ARKFILE_SANITIZE)
    target_link_options(arkfile_native PRIVATE
        -fsanitize=address,undefined
        -fno-sanitize-recover=all
    )
endif()

set_target_properties(arkfile_native PROPERTIES
    OUTPUT_NAME arkfile_native
    C_VISIBILITY_PRESET hidden
)
