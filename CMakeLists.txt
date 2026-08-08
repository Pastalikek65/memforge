cmake_minimum_required(VERSION 3.21)

project(memforge
    VERSION 0.4.0
    DESCRIPTION "Process memory analysis, code injection and anti-forensic memory hygiene toolkit (Linux, C++20)"
    LANGUAGES CXX ASM)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(NOT UNIX)
    message(FATAL_ERROR "memforge is currently Linux-only (see docs for the planned WinAPI backend)")
endif()

set(CMAKE_POSITION_INDEPENDENT_CODE ON)

# ---------------------------------------------------------------------------
# Options
# ---------------------------------------------------------------------------
option(MEMFORGE_ENABLE_WARNINGS        "Enable strict compiler warnings as errors" ON)
option(MEMFORGE_ENABLE_SANITIZERS      "Build with AddressSanitizer + UndefinedBehaviorSanitizer" OFF)
option(MEMFORGE_ENABLE_INTEGRATION_TESTS "Build ptrace-based integration tests" ON)
option(MEMFORGE_BUILD_EXAMPLES         "Build example binaries" ON)
option(MEMFORGE_BUILD_TESTS            "Build unit + integration tests (requires gtest)" ON)

# ---------------------------------------------------------------------------
# Compiler warnings
# ---------------------------------------------------------------------------
if(MEMFORGE_ENABLE_WARNINGS)
    include(cmake/CompilerWarnings.cmake)
endif()

if(MEMFORGE_ENABLE_SANITIZERS)
    add_compile_options(-fsanitize=address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=all)
    add_link_options(-fsanitize=address,undefined)
endif()

# ---------------------------------------------------------------------------
# Architecture selection (x86-64 / AArch64)
# ---------------------------------------------------------------------------
if(CMAKE_SYSTEM_PROCESSOR MATCHES "^(aarch64|arm64|ARM64)$")
    set(MEMFORGE_ARCH_SOURCES
        src/payload_aarch64.S
        src/trampoline_aarch64.S)
elseif(CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|amd64|AMD64)$")
    set(MEMFORGE_ARCH_SOURCES src/payload_x86_64.S)
else()
    message(FATAL_ERROR "memforge supports x86-64 and AArch64 only")
endif()

# ---------------------------------------------------------------------------
# Core library
# ---------------------------------------------------------------------------
add_library(memforge STATIC
    src/memory_map.cpp
    src/process.cpp
    src/process_memory.cpp
    src/syscall_injection.cpp
    src/elf.cpp
    src/symbol_resolver.cpp
    src/injector.cpp
    ${MEMFORGE_ARCH_SOURCES})

target_include_directories(memforge PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<BUILD_INTERFACE:${CMAKE_CURRENT_BINARY_DIR}/include>
    $<INSTALL_INTERFACE:include>)

configure_file(include/memforge/version.hpp.in
    ${CMAKE_CURRENT_BINARY_DIR}/include/memforge/version.hpp @ONLY)

target_compile_definitions(memforge PUBLIC
    MEMFORGE_VERSION_MAJOR=${PROJECT_VERSION_MAJOR}
    MEMFORGE_VERSION_MINOR=${PROJECT_VERSION_MINOR}
    MEMFORGE_VERSION_PATCH=${PROJECT_VERSION_PATCH})

target_compile_features(memforge PUBLIC cxx_std_20)

if(MEMFORGE_ENABLE_WARNINGS)
    setup_project_warnings(memforge PRIVATE)
endif()

add_library(memforge::memforge ALIAS memforge)

# ---------------------------------------------------------------------------
# Examples
# ---------------------------------------------------------------------------
if(MEMFORGE_BUILD_EXAMPLES)
    add_executable(memforge-dump-regions examples/dump_regions.cpp)
    target_link_libraries(memforge-dump-regions PRIVATE memforge)

    add_executable(memforge-selfcheck examples/selfcheck.cpp)
    target_link_libraries(memforge-selfcheck PRIVATE memforge)
endif()

# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------
if(MEMFORGE_BUILD_TESTS)
    enable_testing()
    add_subdirectory(tests)
endif()

# ---------------------------------------------------------------------------
# Install / export
# ---------------------------------------------------------------------------
include(GNUInstallDirs)
install(TARGETS memforge
    EXPORT memforgeTargets
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR})
install(DIRECTORY include/memforge DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
install(FILES ${CMAKE_CURRENT_BINARY_DIR}/include/memforge/version.hpp
    DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/memforge)
install(EXPORT memforgeTargets
    NAMESPACE memforge::
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/memforge)
