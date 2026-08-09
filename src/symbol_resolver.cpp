#include "memforge/symbol_resolver.hpp"

#include <algorithm>
#include <string>

#include "memforge/memory_map.hpp"

namespace memforge {

SymbolResolver::SymbolResolver(ProcessMemory& memory) : m_memory(memory) {}

Result<u64> SymbolResolver::resolveInModule(const std::string& moduleSubstring,
                                            const std::string& symbol) {
    auto maps = MemoryMap::snapshot(m_memory.pid());
    if (!maps) return Result<u64>::fail(maps.error());

    u64 base = 0;
    for (const auto& region : maps.value()) {
        if (!region.isExecutable() || !region.prot.read) continue;
        if (region.mapping.find(moduleSubstring) != std::string::npos) {
            // The first mapping of an ELF module is usually a non-executable
            // read-only segment at fileOffset 0, so the load base must be
            // derived from the VMA file offset rather than taken naively.
            base = region.start - region.fileOffset;
            break;
        }
    }
    if (base == 0) {
        return Result<u64>::fail(makeError(
            "module '" + moduleSubstring + "' not found in target maps"));
    }

    auto image = ElfImage::fromRemote(m_memory, base);
    if (!image) return Result<u64>::fail(image.error());
    const auto address = image.value().resolveAddress(symbol);
    if (!address) {
        return Result<u64>::fail(makeError(
            "symbol '" + symbol + "' not exported by '" + moduleSubstring + "'"));
    }
    return Result<u64>::ok(*address);
}

Result<u64> SymbolResolver::resolveLibc(const std::string& symbol) {
    if (!m_libcLoaded) {
        auto maps = MemoryMap::snapshot(m_memory.pid());
        if (!maps) return Result<u64>::fail(maps.error());

        u64 base = 0;
        for (const auto& region : maps.value()) {
            if (!region.prot.read || !region.prot.exec) continue;
            if (region.mapping.find("libc.so") != std::string::npos ||
                region.mapping.find("libc-") != std::string::npos) {
                base = region.start - region.fileOffset;
                break;
            }
        }
        if (base == 0) {
            return Result<u64>::fail(makeError("libc mapping not found"));
        }
        auto image = ElfImage::fromRemote(m_memory, base);
        if (!image) return Result<u64>::fail(image.error());
        m_libcImage = std::move(image.value());
        m_libcBase = base;
        m_libcLoaded = true;
    }

    const auto address = m_libcImage->resolveAddress(symbol);
    if (!address) {
        return Result<u64>::fail(makeError(
            "libc symbol '" + symbol + "' not found"));
    }
    return Result<u64>::ok(*address);
}

}  // namespace memforge