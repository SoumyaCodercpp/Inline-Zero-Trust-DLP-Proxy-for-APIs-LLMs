cmake_minimum_required(VERSION 3.16)
project(zerotrust_dlp_proxy LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_library(dlp_core
    src/audit_logger.cpp
    src/dlp_scanner.cpp
    src/http_proxy.cpp
    src/policy_engine.cpp
)
target_include_directories(dlp_core PUBLIC include)

if(WIN32)
    target_compile_definitions(dlp_core PUBLIC WIN32_LEAN_AND_MEAN NOMINMAX)
    target_link_libraries(dlp_core PUBLIC ws2_32)
endif()

add_executable(dlp_proxy
    src/main.cpp
)
target_link_libraries(dlp_proxy PRIVATE dlp_core)

add_executable(dlp_tests
    tests/test_dlp_scanner.cpp
)
target_link_libraries(dlp_tests PRIVATE dlp_core)

add_executable(thread_pool_tests
    tests/test_thread_pool.cpp
)
target_link_libraries(thread_pool_tests PRIVATE dlp_core)

if(MINGW)
    target_link_options(dlp_proxy PRIVATE -static)
    target_link_options(dlp_tests PRIVATE -static)
    target_link_options(thread_pool_tests PRIVATE -static)
endif()
