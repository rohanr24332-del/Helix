# tests/CMakeLists.txt
# ─────────────────────────────────────────────────────────────────────────────
# Helix unit test definitions.
# Phase 1: EventBus / LockFreeQueue / HelixEvent
# Phase 2: ISubsystem / HelixOrchestrator / TaskScheduler / HealthMonitor
# Phase 3: TelemetryMonitor / EtwProvider / JsonLogger / SiemForwarder
# ─────────────────────────────────────────────────────────────────────────────

find_package(GTest CONFIG REQUIRED)

# ── Common include target — public + private src/ headers ──────────────────
add_library(helix_test_includes INTERFACE)
target_include_directories(helix_test_includes INTERFACE
    ${CMAKE_SOURCE_DIR}/include
    ${CMAKE_SOURCE_DIR}/src
    ${CMAKE_BINARY_DIR}
)

# ── Phase 1: Event system ──────────────────────────────────────────────────
add_executable(test_event_bus
    unit/test_event_bus.cpp
)
target_link_libraries(test_event_bus PRIVATE
    helix_core
    helix_test_includes
    GTest::gtest
    GTest::gtest_main
)

# ── Phase 2: Orchestration core ────────────────────────────────────────────
add_executable(test_orchestration_core
    unit/test_orchestration_core.cpp
)
target_link_libraries(test_orchestration_core PRIVATE
    helix_core
    helix_test_includes
    GTest::gtest
    GTest::gtest_main
)

# ── Phase 3: Telemetry ─────────────────────────────────────────────────────
add_executable(test_telemetry
    unit/test_telemetry.cpp
)
target_link_libraries(test_telemetry PRIVATE
    helix_core
    helix_test_includes
    GTest::gtest
    GTest::gtest_main
)

# ── Phase 4: Integrity Engine ──────────────────────────────────────────────
add_executable(test_integrity
    unit/test_integrity.cpp
)
target_link_libraries(test_integrity PRIVATE
    helix_core
    helix_test_includes
    GTest::gtest
    GTest::gtest_main
)

# ── CTest integration ──────────────────────────────────────────────────────
include(GoogleTest)

gtest_discover_tests(test_event_bus
    WORKING_DIRECTORY ${CMAKE_BINARY_DIR}/bin
    PROPERTIES TIMEOUT 30
)
gtest_discover_tests(test_orchestration_core
    WORKING_DIRECTORY ${CMAKE_BINARY_DIR}/bin
    PROPERTIES TIMEOUT 60
)
gtest_discover_tests(test_telemetry
    WORKING_DIRECTORY ${CMAKE_BINARY_DIR}/bin
    PROPERTIES TIMEOUT 60
)
gtest_discover_tests(test_integrity
    WORKING_DIRECTORY ${CMAKE_BINARY_DIR}/bin
    PROPERTIES TIMEOUT 90
)

# ── Convenience target ─────────────────────────────────────────────────────
add_custom_target(run_tests
    COMMAND ${CMAKE_CTEST_COMMAND} --output-on-failure --parallel
    DEPENDS test_event_bus test_orchestration_core test_telemetry test_integrity
    WORKING_DIRECTORY ${CMAKE_BINARY_DIR}
    COMMENT "Running all Helix unit tests"
)
