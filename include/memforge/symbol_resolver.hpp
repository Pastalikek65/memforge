#pragma once

// Runtime symbol resolution against the target's loaded libraries.
//
// The entire lookup is dynamic — module base is located through the live
// VMA map, then the symbol is resolved by walking the module's in-memory
// ELF hash tables. No fixed offsets, no hardcoded libc versions: the same
// code path survives glibc updates, musl switches and ASLR reshuffles.

#include <memory>
#include <optional>
#include <string>

#include "memforge/elf.hpp"
#include "memforge/error.hpp"
#include "memforge/process_memory.hpp"

namespace memforge {

class SymbolResolver {
public:
    explicit SymbolResolver(ProcessMemory& memory);

    // Resolves |symbol| inside whichever loaded module whose mapping path
    // contains |moduleSubstring| (e.g. "libc.so.6").
    Result<u64> resolveInModule(const std::string& moduleSubstring,
                                const std::string& symbol);

    // Convenience: libc shortcut.
    Result<u64> resolveLibc(const std::string& symbol);

    // Base address of the resolved libc mapping (0 until first resolve).
    [[nodiscard]] u64 libcBase() const noexcept { return m_libcBase; }

private:
    ProcessMemory& m_memory;
    std::optional<ElfImage> m_libcImage;
    u64 m_libcBase = 0;
    bool m_libcLoaded = false;
};

}  // namespace memforge