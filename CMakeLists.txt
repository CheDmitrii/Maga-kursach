cmake_minimum_required(VERSION 3.20)
project(sdm_proxy LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# Для удобства IDE.
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()

# ---------------------------------------------------------------------------
# Зависимости
# ---------------------------------------------------------------------------

# Boost.Asio
#find_package(Boost 1.74 REQUIRED COMPONENTS system)
#cmake_policy(SET CMP0167 NEW)
find_package(Boost 1.74 REQUIRED CONFIG COMPONENTS system)


# libpq (PostgreSQL клиент для incident_logger)
find_package(PkgConfig REQUIRED)
pkg_check_modules(LIBPQ REQUIRED libpq)

# OpenSSL — оставлено для будущей TLS-терминации
find_package(OpenSSL REQUIRED)

# Threads
find_package(Threads REQUIRED)

# hyrise/sql-parser:
#   После сборки https://github.com/hyrise/sql-parser
#   (make && sudo make install) кладёт заголовки в /usr/include/sqlparser
#   и libsqlparser.{so,a} в /usr/local/lib.
#   Если у вас нестандартный путь — задайте -DSQLPARSER_INCLUDE_DIR=... -DSQLPARSER_LIB=...
set(SQLPARSER_INCLUDE_DIR "/usr/include/sqlparser" CACHE PATH "hyrise/sql-parser headers")
set(SQLPARSER_LIBRARY      "sqlparser"            CACHE STRING "hyrise/sql-parser library name")

# nlohmann/json — header-only, ищем системно
find_path(NLOHMANN_JSON_INCLUDE_DIR nlohmann/json.hpp
          PATHS /usr/include /usr/local/include)
if(NOT NLOHMANN_JSON_INCLUDE_DIR)
    message(STATUS "nlohmann/json not found system-wide; fetching from third_party/")
    set(NLOHMANN_JSON_INCLUDE_DIR "${CMAKE_SOURCE_DIR}/third_party/nlohmann_json/include")
endif()

# cpp-httplib — header-only
find_path(CPPHTTPLIB_INCLUDE_DIR httplib.h
          PATHS /usr/include /usr/local/include)
if(NOT CPPHTTPLIB_INCLUDE_DIR)
    set(CPPHTTPLIB_INCLUDE_DIR "${CMAKE_SOURCE_DIR}/third_party/cpp-httplib")
endif()

# ---------------------------------------------------------------------------
# Библиотека ядра (используется и бинарём, и тестами)
# ---------------------------------------------------------------------------

add_library(sdm_core STATIC
        src/detect/sqli/SqliDetection.cpp
        src/detect/sqli/parse/SqliParseFailDetector.cpp
        src/detect/sqli/stacked/SqliStackedQueriesDetector.cpp
        src/detect/sqli/blind/boolean/SqliBlindBooleanDetector.cpp
        src/detect/sqli/blind/time/SqliBlindTimeDetector.cpp
        src/detect/sqli/inband/unionbased/SqliUnionBasedDetector.cpp
        src/detect/sqli/inband/comment/SqliCommentTruncationDetector.cpp
        src/detect/sqli/inband/error/SqliErrorBasedDetector.cpp
        src/pg/pg_protocol.cpp
        src/utils/logger.cpp
        src/metrics/metrics.cpp
        src/config/config.cpp
        src/logger_db/incident_logger.cpp
        src/proxy/proxy_session.cpp
        src/proxy/tcp_server.cpp
        src/admin/admin_api.cpp
)

target_include_directories(sdm_core PUBLIC
        ${CMAKE_SOURCE_DIR}/src
        ${SQLPARSER_INCLUDE_DIR}
        ${LIBPQ_INCLUDE_DIRS}
        ${NLOHMANN_JSON_INCLUDE_DIR}
        ${CPPHTTPLIB_INCLUDE_DIR}
)

target_link_libraries(sdm_core PUBLIC
        Boost::system
        ${SQLPARSER_LIBRARY}
        ${LIBPQ_LIBRARIES}
        OpenSSL::SSL
        OpenSSL::Crypto
        Threads::Threads
)

target_link_directories(sdm_core PUBLIC ${LIBPQ_LIBRARY_DIRS})

# ---------------------------------------------------------------------------
# Бинарь
# ---------------------------------------------------------------------------

add_executable(sdm_proxy src/main.cpp)
target_link_libraries(sdm_proxy PRIVATE sdm_core)

# ---------------------------------------------------------------------------
# Тесты
# ---------------------------------------------------------------------------

option(SDM_BUILD_TESTS "Build unit tests" ON)
if(SDM_BUILD_TESTS)
    find_package(GTest)
    if(GTest_FOUND)
        enable_testing()
        add_executable(sdm_tests
                tests/test_detector.cpp
                tests/test_pg_protocol.cpp
        )
        target_link_libraries(sdm_tests PRIVATE sdm_core GTest::gtest GTest::gtest_main)
        add_test(NAME sdm_tests COMMAND sdm_tests)
    else()
        message(STATUS "GTest not found — skipping tests")
    endif()
endif()

# ---------------------------------------------------------------------------
# Install
# ---------------------------------------------------------------------------

install(TARGETS sdm_proxy RUNTIME DESTINATION /usr/local/bin)
install(FILES deploy/sdm.yaml.example
        DESTINATION /etc/sdm RENAME sdm.yaml.example)
install(FILES deploy/sdm.service
        DESTINATION /etc/systemd/system)
