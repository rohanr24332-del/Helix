// src/integrity/CodeSectionVerifier.cpp
// ─────────────────────────────────────────────────────────────────────────────
// Helix Adaptive Runtime Integrity Framework v3.0
// CodeSectionVerifier implementation — in-process PE header parsing.
// ─────────────────────────────────────────────────────────────────────────────
#include "CodeSectionVerifier.hpp"

#include <algorithm>
#include <cctype>
#include <cstring>
#include <cstdio>

#pragma comment(lib, "Psapi.lib")

namespace helix::integrity {

// ─────────────────────────────────────────────────────────────────────────────
// ParseExecutableSections — read PE header in-process, no file I/O.
//
// Layout:
//   HMODULE == base address of the mapped image.
//   IMAGE_DOS_HEADER  → e_lfanew → IMAGE_NT_HEADERS64
//   IMAGE_NT_HEADERS64.FileHeader.NumberOfSections
//   IMAGE_NT_HEADERS64.OptionalHeader.SizeOfHeaders
//   IMAGE_SECTION_HEADER array immediately after NT headers.
// ─────────────────────────────────────────────────────────────────────────────
std::vector<ModuleSectionInfo>
CodeSectionVerifier::ParseExecutableSections(HMODULE hModule) const noexcept {
    std::vector<ModuleSectionInfo> result;

    if (!hModule) return result;

    // Get module basename.
    char modulePath[MAX_PATH] = {};
    if (!::GetModuleFileNameExA(::GetCurrentProcess(),
                                 hModule, modulePath, MAX_PATH)) {
        return result;
    }
    // Extract basename.
    std::string basename = modulePath;
    const auto slash = basename.find_last_of("\\/");
    if (slash != std::string::npos) basename = basename.substr(slash + 1);

    // Map the DOS header.
    const auto* dosHdr =
        reinterpret_cast<const IMAGE_DOS_HEADER*>(hModule);

    // Validate DOS magic.
    if (dosHdr->e_magic != IMAGE_DOS_SIGNATURE) return result;

    // Walk to NT headers (x64 only).
    const auto* ntHdr = reinterpret_cast<const IMAGE_NT_HEADERS64*>(
        reinterpret_cast<const uint8_t*>(hModule) + dosHdr->e_lfanew);

    if (ntHdr->Signature != IMAGE_NT_SIGNATURE)        return result;
    if (ntHdr->FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64) return result;

    const WORD sectionCount = ntHdr->FileHeader.NumberOfSections;

    // Section headers follow immediately after the optional header.
    const auto* sections = reinterpret_cast<const IMAGE_SECTION_HEADER*>(
        reinterpret_cast<const uint8_t*>(&ntHdr->OptionalHeader)
        + ntHdr->FileHeader.SizeOfOptionalHeader);

    for (WORD i = 0; i < sectionCount; ++i) {
        const auto& sec = sections[i];

        // Only include sections that are executable and non-empty.
        constexpr DWORD kExecFlag = IMAGE_SCN_MEM_EXECUTE;
        if (!(sec.Characteristics & kExecFlag)) continue;

        const DWORD virtualSize = sec.Misc.VirtualSize;
        if (virtualSize == 0) continue;

        // Section name is up to 8 bytes, not necessarily null-terminated.
        char secNameBuf[9] = {};
        std::memcpy(secNameBuf, sec.Name, 8);

        ModuleSectionInfo info;
        info.moduleName  = basename;
        info.sectionName = secNameBuf;
        info.baseAddress = reinterpret_cast<const void*>(
            reinterpret_cast<const uint8_t*>(hModule) + sec.VirtualAddress);
        info.sizeInMemory = static_cast<size_t>(virtualSize);
        info.moduleHandle = hModule;

        result.push_back(std::move(info));
    }

    return result;
}

// ─────────────────────────────────────────────────────────────────────────────
// Enumerate
// ─────────────────────────────────────────────────────────────────────────────
std::vector<ModuleSectionInfo>
CodeSectionVerifier::Enumerate(std::string_view moduleFilter,
                                bool             selfOnly) {
    std::vector<ModuleSectionInfo> all;

    if (selfOnly) {
        // Only the Helix DLL itself.
        HMODULE hSelf = ::GetModuleHandleA("helix_core.dll");
        if (!hSelf) {
            // Fallback: host executable.
            hSelf = ::GetModuleHandleA(nullptr);
        }
        if (hSelf) {
            auto sections = ParseExecutableSections(hSelf);
            for (auto& s : sections) all.push_back(std::move(s));
        }
        return all;
    }

    // Enumerate all modules loaded in the current process.
    HANDLE hProc = ::GetCurrentProcess();
    HMODULE modules[1024] = {};
    DWORD cbNeeded = 0;

    if (!::EnumProcessModules(hProc, modules, sizeof(modules), &cbNeeded)) {
        return all;
    }

    const DWORD moduleCount =
        std::min<DWORD>(cbNeeded / sizeof(HMODULE),
                        static_cast<DWORD>(std::size(modules)));

    // Convert filter to lowercase for case-insensitive comparison.
    std::string filterLower(moduleFilter);
    std::transform(filterLower.begin(), filterLower.end(),
                   filterLower.begin(),
                   [](unsigned char c){ return static_cast<char>(std::tolower(c)); });

    for (DWORD i = 0; i < moduleCount; ++i) {
        if (!modules[i]) continue;

        auto sections = ParseExecutableSections(modules[i]);
        if (sections.empty()) continue;

        if (!filterLower.empty()) {
            // Apply module name filter.
            std::string nameLower = sections[0].moduleName;
            std::transform(nameLower.begin(), nameLower.end(),
                           nameLower.begin(),
                           [](unsigned char c){ return static_cast<char>(std::tolower(c)); });
            if (nameLower.find(filterLower) == std::string::npos) continue;
        }

        for (auto& s : sections) all.push_back(std::move(s));
    }

    return all;
}

// ─────────────────────────────────────────────────────────────────────────────
// RegisterModule — register sections for a single HMODULE.
// ─────────────────────────────────────────────────────────────────────────────
size_t CodeSectionVerifier::RegisterModule(BaselineManager& baseline,
                                            HMODULE          hModule,
                                            HashAlgorithm    algo) {
    auto sections = ParseExecutableSections(hModule);
    size_t registered = 0;

    for (const auto& sec : sections) {
        std::string key = "module:" + sec.moduleName + ":" + sec.sectionName;

        MemoryRegion region(std::move(key),
                            sec.baseAddress,
                            sec.sizeInMemory,
                            algo);
        baseline.RegisterRegion(std::move(region));
        ++registered;
    }

    lastRegisteredCount_ += registered;
    return registered;
}

// ─────────────────────────────────────────────────────────────────────────────
// EnumerateAndRegister
// ─────────────────────────────────────────────────────────────────────────────
size_t CodeSectionVerifier::EnumerateAndRegister(
    BaselineManager&  baseline,
    HashAlgorithm     algo,
    std::string_view  moduleFilter,
    bool              selfOnly)
{
    lastRegisteredCount_ = 0;

    auto sections = Enumerate(moduleFilter, selfOnly);

    for (auto& sec : sections) {
        std::string key = "module:" + sec.moduleName + ":" + sec.sectionName;

        MemoryRegion region(std::move(key),
                            sec.baseAddress,
                            sec.sizeInMemory,
                            algo);
        baseline.RegisterRegion(std::move(region));
        ++lastRegisteredCount_;
    }

    return lastRegisteredCount_;
}

} // namespace helix::integrity
