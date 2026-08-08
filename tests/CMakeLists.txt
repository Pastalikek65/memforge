include(GoogleTest)

if(MEMFORGE_USE_SYSTEM_GTEST)
    find_package(GTest REQUIRED)
else()
    include(FetchContent)
    FetchContent_Declare(googletest
        URL https://github.com/google/googletest/archive/refs/tags/v1.16.0.zip
        DOWNLOAD_EXTRACT_TIMESTAMP TRUE)
    set(gtest_force_shared_crt ON CACHE BOOL "" FORCE)
    set(BUILD_GMOCK OFF CACHE BOOL "" FORCE)
    FetchContent_MakeAvailable(googletest)
endif()

add_executable(memforge-tests
    zero_memory_test.cpp
    memory_map_test.cpp
    elf_resolver_test.cpp
    integration_test.cpp)

target_link_libraries(memforge-tests PRIVATE memforge GTest::gtest_main GTest::gtest)

if(MEMFORGE_ENABLE_WARNINGS)
    setup_project_warnings(memforge-tests PRIVATE)
endif()

if(MEMFORGE_ENABLE_INTEGRATION_TESTS)
    target_compile_definitions(memforge-tests PRIVATE MEMFORGE_INTEGRATION_TESTS=1)
endif()

include(GoogleTest)
gtest_discover_tests(memforge-tests
    DISCOVERY_TIMEOUT 60)