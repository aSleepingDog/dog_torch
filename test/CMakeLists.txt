include(../dog_torch/autoLink.cmake)

#feature test
add_executable(test_cmd test_cmd.cpp)
link_dog_torch(test_cmd STATIC)

#win default VCPKG_ROOT
set(VCPKG_ROOT "%VCPKG_ROOT%" CACHE STRING "")
message("vcpkg root is ${VCPKG_ROOT}")
set(CMAKE_TOOLCHAIN_FILE "${VCPKG_ROOT}/scripts/buildsystems/vcpkg.cmake")

set(GMP_NAME "")
set(GMPXX_NAME "")
if(CMAKE_CXX_COMPILER_ID STREQUAL "MSVC")
    set(GMP_NAME "gmp")
    set(GMPXX_NAME "gmpxx")
elseif(CMAKE_CXX_COMPILER_ID MATCHES "Clang" OR CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
    set(GMP_NAME "libgmp.a")
    set(GMPXX_NAME "libgmpxx.a")
endif()

set(OS_NAME "")
if(CMAKE_SYSTEM_NAME STREQUAL "Windows")
    set(OS_NAME "windows-static" PARENT_SCOPE)
elseif(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    set(OS_NAME "linux" PARENT_SCOPE)
elseif(CMAKE_SYSTEM_NAME STREQUAL "Darwin")
    set(OS_NAME "osx" PARENT_SCOPE)
endif()

set(platform_name "")
if(CMAKE_SYSTEM_PROCESSOR MATCHES "x86_64|AMD64")
    set(platform_name "x64" PARENT_SCOPE)
elseif(CMAKE_SYSTEM_PROCESSOR MATCHES "aarch64|arm64")
    set(platform_name "arm64" PARENT_SCOPE)
endif()

#math test
#using gmp to test
set(GMP_INCLUDE_DIR "${VCPKG_ROOT}/installed/${OS_NAME}-${platform_name}/include/gmp.h")
set(GMP_LIBRARY "${VCPKG_ROOT}/installed/${OS_NAME}-${platform_name}/lib/${GMP_NAME}")
set(GMPXX_INCLUDE_DIR "${VCPKG_ROOT}/installed/${OS_NAME}-${platform_name}/include/gmpxx.h")
set(GMPXX_LIBRARY "${VCPKG_ROOT}/installed/${OS_NAME}-${platform_name}/lib/${GMPXX_NAME}")
add_executable(test_math test_math.cpp)
target_include_directories(test_math PRIVATE ${GMP_INCLUDE_DIR} ${GMPXX_INCLUDE_DIR})
target_link_libraries(test_math PRIVATE ${GMP_LIBRARY} ${GMPXX_LIBRARY})
link_dog_torch(test_math STATIC)

#SHA2 test
add_executable(test_SHA2 test_SHA2.cpp)
link_dog_torch(test_SHA2 STATIC)

#SM3 test
add_executable(test_SM3 test_SM3.cpp)
link_dog_torch(test_SM3 STATIC)

#BLAKE2 test
add_executable(test_BLAKE2 test_BLAKE2.cpp)
link_dog_torch(test_BLAKE2 STATIC)

#AES test
add_executable(test_AES test_AES.cpp)
link_dog_torch(test_AES STATIC)

#SM4 test
add_executable(test_SM4 test_SM4.cpp)
link_dog_torch(test_SM4 STATIC)

#Camellia test
add_executable(test_Camellia test_Camellia.cpp)
link_dog_torch(test_Camellia STATIC)

#mode test
add_executable(test_mode test_mode.cpp)
link_dog_torch(test_mode STATIC)

#hmac test
add_executable(test_hmac test_hmac.cpp)
link_dog_torch(test_hmac STATIC)

#hkdf test
add_executable(test_hkdf test_hkdf.cpp)
link_dog_torch(test_hkdf STATIC)

#RSA test
#using openssl to test
set(OPENSSL_ROOT_DIR "${VCPKG_ROOT}/installed/${OS_NAME}-${platform_name}")
find_package(OpenSSL REQUIRED)
add_executable(test_RSA test_RSA.cpp)
link_dog_torch(test_RSA STATIC)
target_link_libraries(test_RSA PRIVATE OpenSSL::Crypto)
# static OpenSSL on Windows pulls in Winsock (ws2_32) and CryptoAPI (crypt32)
if(WIN32)
    target_link_libraries(test_RSA PRIVATE ws2_32 crypt32 advapi32 user32)
endif()

#speed test
add_executable(test_speed test_speed.cpp)
link_dog_torch(test_speed STATIC)