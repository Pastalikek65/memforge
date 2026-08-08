#pragma once

// Remote ELF image parser.
//
// Reads a shared object *as mapped inside another process* and resolves the
// runtime address of its dynamic symbols. No hardcoded offsets anywhere:
// the ELF header, program headers, dynamic section and hash tables are all
// discovered by walking the image, which makes the resolution immune to
// libc version churn — the "dynamic address resolution" requirement.
//
// Handles both symbol hash flavors the kernel/ld.so support:
//   - GNU hash (DT_GNU_HASH, Bloom-filtered, default on modern glibc)
//   - SysV hash (DT_HASH, the classic fallback)

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <unordered_map>

#include "memforge/error.hpp"
#include "memforge/process_memory.hpp"

namespace memforge {

class ElfImage {
public:
    // Parses the ELF image resident at |base| inside the given process.
    static Result<ElfImage> fromRemote(const ProcessMemory& memory, u64 base);

    // Resolves |name| (e.g. "memcpy") to its runtime address inside the
    // target. std::nullopt when the symbol is not exported.
    std::optional<u64> resolveAddress(const std::string& name) const;

    // Load base of the parsed image (first PT_LOAD mapping start).
    [[nodiscard]] u64 base() const noexcept;

private:
    // Internally parsed representation, kept opaque; all parsing happens
    // in the .cpp where the ELF structures live.
    struct Impl;
    explicit ElfImage(std::unique_ptr<Impl> impl);

public:
    ElfImage(ElfImage&&) noexcept;
    ElfImage& operator=(ElfImage&&) noexcept;
    ~ElfImage();

private:
    std::unique_ptr<Impl> m_impl;
};

}  // namespace memforge