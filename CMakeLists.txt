cmake_minimum_required(VERSION 3.16)
project(BreachGuardPro LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release)
endif()

option(BUILD_TESTS "Build Google Test unit tests" ON)

include(FetchContent)
find_package(Threads REQUIRED)
find_package(OpenSSL REQUIRED)
find_package(CURL REQUIRED)
find_package(nlohmann_json REQUIRED)
find_package(PkgConfig REQUIRED)
pkg_search_module(MYSQL REQUIRED IMPORTED_TARGET mariadb libmariadb mysqlclient)

# Crow (web framework) and jwt-cpp (login tokens) are downloaded automatically.
set(CROW_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
set(CROW_BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(CROW_INSTALL OFF CACHE BOOL "" FORCE)
FetchContent_Declare(Crow GIT_REPOSITORY https://github.com/CrowCpp/Crow.git GIT_TAG v1.2.0)
set(JWT_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
set(JWT_BUILD_TESTS OFF CACHE BOOL "" FORCE)
FetchContent_Declare(jwt-cpp GIT_REPOSITORY https://github.com/Thalhammer/jwt-cpp.git GIT_TAG v0.7.0)
FetchContent_MakeAvailable(Crow jwt-cpp)

add_library(bgcore STATIC
  src/db.cpp
  src/security.cpp
  src/auth.cpp
  src/hibp.cpp
  src/mailer.cpp
  src/detection.cpp
  src/report.cpp)
target_include_directories(bgcore PUBLIC src)
target_compile_definitions(bgcore PUBLIC
  BG_WEB_DIR="${CMAKE_SOURCE_DIR}/web"
  BG_SQL_DIR="${CMAKE_SOURCE_DIR}/sql")
target_link_libraries(bgcore PUBLIC Crow::Crow jwt-cpp::jwt-cpp OpenSSL::SSL OpenSSL::Crypto
  CURL::libcurl nlohmann_json::nlohmann_json PkgConfig::MYSQL Threads::Threads)

add_executable(breachguard
  src/main.cpp
  src/routes_auth.cpp
  src/routes_check.cpp
  src/routes_monitor.cpp
  src/routes_dashboard.cpp)
target_link_libraries(breachguard PRIVATE bgcore)

if(BUILD_TESTS)
  FetchContent_Declare(googletest GIT_REPOSITORY https://github.com/google/googletest.git GIT_TAG v1.14.0)
  set(INSTALL_GTEST OFF CACHE BOOL "" FORCE)
  FetchContent_MakeAvailable(googletest)
  enable_testing()
  add_executable(unit_tests tests/test_core.cpp)
  target_link_libraries(unit_tests PRIVATE bgcore GTest::gtest_main)
  add_test(NAME unit_tests COMMAND unit_tests)
endif()
