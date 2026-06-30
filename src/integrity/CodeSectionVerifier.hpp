// src/integrity/CodeSectionVerifier.hpp
// ─────────────────────────────────────────────────────────────────────────────
// Helix Adaptive Runtime Integrity Framework v3.0
// CodeSectionVerifier — PE image code section enumeration and registration.
//
// Design:
//   CodeSectionVerifier enumerates the executable (.text, .code) sections of
//   loaded PE modules in the current process and registers them with the
//   BaselineManager.
//
//   Enumeration strategy:
//     1. EnumerateProcessModules() — uses EnumProcessModules (Psapi) to list
//        all currently loaded modules.
//     2. For each module, ParsePeSections() reads the PE header in-process
//        (no file I/O) to locate sections with IMAGE_SCN_MEM_EXECUTE set.
//     3. Each executable section becomes a MemoryRegion keyed as:
//        "module:<basename>:<section_name>"  e.g. "module:helix_core.dll:.text"
//     4. Optionally, a single "self" key registers the Helix DLL's own .text
//        section for self-integrity checks.
//
//   PE header parsing is done entirely via Windows in-process pointers:
//     HMODULE → IMAGE_DOS_HEADER → IMAGE_NT_HEADERS64 → IMAGE_SECTION_HEADER[]
//   No file I/O, no external library required.
//
// Thread safety:
//   EnumerateAndRegister() is called once from IntegrityEngine::Initialize()
//   on the orchestration thread before any worker threads start.  Thread-safe
//   for the BaselineManager API it calls.
// ─────────────────────────────────────────────────────────────────────────────
#pragma once

#include "helix/core/HelixFwd.hpp"
#include "BaselineManager.hpp"

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <Windows.h>
#include <Psapi.h>

namespace helix::integrity {

// ─────────────────────────────────────────────────────────────────────────────
// ModuleSectionInfo — descriptor for one PE executable section.
// ─────────────────────────────────────────────────────────────────────────────
struct ModuleSectionInfo {
    std::string moduleName;     ///< basename of the module file
    std::string sectionName;    ///< e.g. ".text", ".code"
    const void* baseAddress;    ///< virtual address of the section in-process
    size_t      sizeInMemory;   ///< VirtualSize from the section header
    HMODULE     moduleHandle;
};

// ─────────────────────────────────────────────────────────────────────────────
// CodeSectionVerifier
// ─────────────────────────────────────────────────────────────────────────────
class CodeSectionVerifier {
public:
    CodeSectionVerifier() = default;
    ~CodeSectionVerifier() = default;

    // Non-copyable, non-movable.
    CodeSectionVerifier(const CodeSectionVerifier&)            = delete;
    CodeSectionVerifier& operator=(const CodeSectionVerifier&) = delete;

    // ── Primary interface ─────────────────────────────────────────────────────

    /// Enumerate all executable sections of loaded PE modules and register
    /// them with the given BaselineManager.
    ///
    /// Parameters:
    ///   baseline       — where to register the discovered regions
    ///   algo           — hash algorithm for all registered regions
    ///   moduleFilter   — if non-empty, only modules whose basename contains
    ///                    this substring are included (case-insensitive).
    ///                    Empty string = all modules.
    ///   selfOnly       — if true, only register the calling module's sections
    ///                    (HMODULE from GetModuleHandleA(nullptr) is host EXE;
    ///                     use GetModuleHandleA("helix_core.dll") for our DLL)
    ///
    /// Returns number of sections registered.
    size_t EnumerateAndRegister(
        BaselineManager&  baseline,
        HashAlgorithm     algo         = HashAlgorithm::SHA256,
        std::string_view  moduleFilter = {},
        bool              selfOnly     = false);

    /// Register executable sections for a single known HMODULE.
    size_t RegisterModule(BaselineManager& baseline,
                          HMODULE          hModule,
                          HashAlgorithm    algo = HashAlgorithm::SHA256);

    // ── Discovery (useful for diagnostics / testing) ───────────────────────────

    /// Return all discovered sections without registering them.
    [[nodiscard]] std::vector<ModuleSectionInfo> Enumerate(
        std::string_view moduleFilter = {},
        bool             selfOnly     = false);

    [[nodiscard]] size_t LastRegisteredCount() const noexcept {
        return lastRegisteredCount_;
    }

private:
    /// Parse PE section headers for a single module and return executable ones.
    [[nodiscard]] std::vector<ModuleSectionInfo>
    ParseExecutableSections(HMODULE hModule) const noexcept;

    size_t lastRegisteredCount_{0};
};

} // namespace helix::integrity
