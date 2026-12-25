cmake_minimum_required(VERSION 3.16)
file(STRINGS "${CMAKE_CURRENT_SOURCE_DIR}/VERSION" IRONTLS_VERSION)
project(irontls VERSION ${IRONTLS_VERSION} LANGUAGES CXX)

option(IRONTLS_BUILD_TESTS "Build irontls unit and TLS tests" ON)
option(IRONTLS_BUILD_EXAMPLES "Build irontls example binary" OFF)

find_package(CURL REQUIRED)
find_package(OpenSSL REQUIRED)
find_package(Threads REQUIRED)
find_package(Python3 REQUIRED COMPONENTS Interpreter)

set(CA_HEADER "${CMAKE_CURRENT_BINARY_DIR}/irontls_ca_bundle_data.hpp")
add_custom_command(
    OUTPUT "${CA_HEADER}"
    COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/scripts/embed_ca_bundle.py"
            "${CMAKE_CURRENT_SOURCE_DIR}/certs/cacert.pem" "${CA_HEADER}"
    DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/certs/cacert.pem"
            "${CMAKE_CURRENT_SOURCE_DIR}/scripts/embed_ca_bundle.py"
    COMMENT "Embedding Mozilla CA bundle into ${CA_HEADER}"
)

add_library(irontls STATIC
    src/clock.cpp
    src/tls.cpp
    "${CA_HEADER}"
)
add_library(irontls::irontls ALIAS irontls)

target_compile_features(irontls PUBLIC cxx_std_17)
target_include_directories(irontls
    PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
        $<INSTALL_INTERFACE:include>
    PRIVATE
        "${CMAKE_CURRENT_BINARY_DIR}"
)
target_compile_definitions(irontls PRIVATE
    IRONTLS_DATA_DIR="${CMAKE_INSTALL_PREFIX}/share/irontls"
    IRONTLS_SOURCE_DATA_DIR="${CMAKE_CURRENT_SOURCE_DIR}/certs"
)
target_link_libraries(irontls PUBLIC CURL::libcurl OpenSSL::SSL OpenSSL::Crypto Threads::Threads)
if(UNIX AND NOT APPLE)
    target_link_libraries(irontls PUBLIC rt)
endif()

if(IRONTLS_BUILD_TESTS)
    enable_testing()
    add_executable(irontls-clock-test tests/clock_test.cpp)
    target_link_libraries(irontls-clock-test PRIVATE irontls)
    add_test(NAME irontls-clock-test COMMAND irontls-clock-test)

    add_executable(irontls-tls-test tests/tls_test.cpp)
    target_link_libraries(irontls-tls-test PRIVATE irontls)
    add_test(NAME irontls-tls-test
             COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tests/tls_fixture.py" $<TARGET_FILE:irontls-tls-test>)
endif()

if(IRONTLS_BUILD_EXAMPLES)
    add_executable(irontls-https-get examples/https_get.cpp)
    target_link_libraries(irontls-https-get PRIVATE irontls)
endif()
