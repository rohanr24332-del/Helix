# CMakeLists.txt (root)
# ─────────────────────────────────────────────────────────────────────────────
# Helix Adaptive Runtime Integrity Framework v3.0
# Root build definition.
#
# Prerequisites:
#   • CMake 3.28+
#   • Visual Studio 2022 v143 toolset
#   • vcpkg with helix dependencies installed (vcpkg.json)
#   • Windows SDK 10.0.22621+  (mc.exe for ETW manifest)
# ─────────────────────────────────────────────────────────────────────────────

cmake_minimum_required(VERSION 3.28)

project(helix
    VERSION 3.0.0
    LANGUAGES CXX
    DESCRIPTION "Adaptive Runtime Integrity Framework"
)

# ── Language standard ──────────────────────────────────────────────────────
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# ── Options ────────────────────────────────────────────────────────────────
option(HELIX_ENABLE_TESTS      "Build unit and integration tests" OFF)
option(HELIX_ENABLE_PLUGINS    "Build bundled plugin examples"    ON)
option(HELIX_ENABLE_BENCHMARKS "Build microbenchmarks"            OFF)

# ── Output directories ─────────────────────────────────────────────────────
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/bin)
set(CMAKE_LIBRARY_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/lib)
set(CMAKE_ARCHIVE_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/lib)

# ── vcpkg / package dependencies ──────────────────────────────────────────
# Phase 4 activates OpenSSL (SHA-256 via EVP) and xxHash (fast tick scan).
find_package(OpenSSL REQUIRED)
find_package(xxHash CONFIG REQUIRED)

# ── Compiler flags ────────────────────────────────────────────────────────
if(MSVC)
    add_compile_options(
        /W4
        /std:c++20
        /guard:cf
        /sdl
        /GS
        /permissive-
        /Zc:preprocessor
        /utf-8
    )
    add_link_options(
        /DYNAMICBASE
        /NXCOMPAT
        /HIGHENTROPYVA
    )
else()
    add_compile_options(
        -Wall -Wextra
        -std=c++20
        -fstack-protector-strong
    )
endif()

# ── Version header ────────────────────────────────────────────────────────
configure_file(
    "${CMAKE_CURRENT_SOURCE_DIR}/cmake/HelixVersion.hpp.in"
    "${CMAKE_CURRENT_BINARY_DIR}/HelixVersion.hpp"
    @ONLY
)

# ── Core library ──────────────────────────────────────────────────────────
add_library(helix_core SHARED)

target_include_directories(helix_core
    PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
        $<INSTALL_INTERFACE:include>
    PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/src
        ${CMAKE_CURRENT_BINARY_DIR}   # HelixVersion.hpp + generated ETW header
)

# ── Phase 1: Event system ─────────────────────────────────────────────────
target_sources(helix_core PRIVATE
    src/util/HelixFwd.cpp
    src/events/EventTypes.cpp
    src/events/EventDispatcher.cpp
    src/events/EventBus.cpp
)

# ── Phase 2: Orchestration core ───────────────────────────────────────────
target_sources(helix_core PRIVATE
    src/core/HealthMonitor.cpp
    src/core/TaskScheduler.cpp
    src/core/HelixOrchestrator.cpp
)

# ── Phase 3: Telemetry ────────────────────────────────────────────────────
target_sources(helix_core PRIVATE
    src/telemetry/EtwProvider.cpp
    src/telemetry/JsonLogger.cpp
    src/telemetry/SiemForwarder.cpp
    src/telemetry/TelemetryMonitor.cpp
)

# ── Phase 4: Integrity Engine ─────────────────────────────────────────────
target_sources(helix_core PRIVATE
    src/integrity/HashUtil.cpp
    src/integrity/BaselineManager.cpp
    src/integrity/CodeSectionVerifier.cpp
    src/integrity/MemoryIntegrityScanner.cpp
    src/integrity/IntegrityEngine.cpp
)

# ── System libraries ──────────────────────────────────────────────────────
target_link_libraries(helix_core
    PUBLIC
    PRIVATE
        OpenSSL::Crypto     # SHA-256 via EVP (Phase 4 HashUtil)
        xxHash::xxhash      # xxHash3 fast scan (Phase 4 HashUtil)
        advapi32        # ETW: EventRegister / EventWrite / evntprov.h
        ole32
        oleaut32
        ncrypt          # TPM / CNG (Phase 8)
        Psapi           # GetModuleFileNameA / EnumProcessModules
        Shlwapi         # PathCombineA (JsonLogger)
        Wininet         # WinINet HTTP (SiemForwarder)
        Ws2_32          # Winsock (SiemForwarder TCP/UDP)
)

target_compile_definitions(helix_core PRIVATE HELIX_BUILDING_DLL=1)

# ── ETW manifest compilation ──────────────────────────────────────────────
# Phase 3 provides src/telemetry/helix_etw.man.  The mc.exe custom command
# below is now active because the file exists.
set(HELIX_ETW_MAN "${CMAKE_CURRENT_SOURCE_DIR}/src/telemetry/helix_etw.man")
set(HELIX_ETW_HDR "${CMAKE_CURRENT_BINARY_DIR}/helix_etw.h")
set(HELIX_ETW_RC  "${CMAKE_CURRENT_BINARY_DIR}/helix_etw.rc")
set(HELIX_ETW_BIN "${CMAKE_CURRENT_BINARY_DIR}/MSG00001.bin")

if(EXISTS "${HELIX_ETW_MAN}")
    find_program(MC_EXE mc.exe
        HINTS
            "$ENV{WindowsSdkDir}/bin/$ENV{WindowsSDKVersion}/x64"
            "C:/Program Files (x86)/Windows Kits/10/bin/10.0.22621.0/x64"
            "C:/Program Files (x86)/Windows Kits/10/bin/10.0.26100.0/x64"
    )
    if(MC_EXE)
        message(STATUS "Helix: ETW manifest will be compiled with ${MC_EXE}")
        add_custom_command(
            OUTPUT  "${HELIX_ETW_HDR}" "${HELIX_ETW_RC}" "${HELIX_ETW_BIN}"
            COMMAND "${MC_EXE}" -um
                    "${HELIX_ETW_MAN}"
                    -h "${CMAKE_CURRENT_BINARY_DIR}"
                    -r "${CMAKE_CURRENT_BINARY_DIR}"
            DEPENDS "${HELIX_ETW_MAN}"
            COMMENT "Compiling ETW manifest: helix_etw.man → helix_etw.h"
            VERBATIM
        )
        add_custom_target(helix_etw_gen
            DEPENDS "${HELIX_ETW_HDR}")
        add_dependencies(helix_core helix_etw_gen)
        # Embed the ETW message resource into helix_core.dll.
        target_sources(helix_core PRIVATE "${HELIX_ETW_RC}")
    else()
        message(WARNING
            "Helix: mc.exe not found — ETW manifest will not be compiled. "
            "EtwProvider will use raw EventWrite (no manifest-based decoding).")
    endif()
else()
    message(STATUS "Helix: ETW manifest not present — skipping mc.exe step.")
endif()

# ── Tests ─────────────────────────────────────────────────────────────────
if(HELIX_ENABLE_TESTS)
    enable_testing()
    add_subdirectory(tests)
endif()

# ── Plugins ───────────────────────────────────────────────────────────────
if(HELIX_ENABLE_PLUGINS)
    if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/plugins/integrity_reporter/CMakeLists.txt")
        add_subdirectory(plugins/integrity_reporter)
    endif()
    if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/plugins/health_api/CMakeLists.txt")
        add_subdirectory(plugins/health_api)
    endif()
endif()

# ── Install ───────────────────────────────────────────────────────────────
install(TARGETS helix_core
    RUNTIME DESTINATION bin
    LIBRARY DESTINATION lib
    ARCHIVE DESTINATION lib
)
install(DIRECTORY include/helix DESTINATION include)
