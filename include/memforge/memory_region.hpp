#pragma once

// Model of a single virtual memory region (a.k.a. "VMA") of a process.
//
// This is the platform-neutral shape both backends will produce:
//   Linux  : parsed from /proc/<pid>/maps
//   Windows: VAD walk via NtQueryVirtualMemory (future backend)

#include <cstdint>
#include <optional>
#include <string>

#include "memforge/platform.hpp"

namespace memforge {

// Permission bits, one-hot like the kernel's VM_READ/VM_WRITE/VM_EXEC.
struct Protection {
    bool read : 1 = false;
    bool write : 1 = false;
    bool exec : 1 = false;
    bool shared : 1 = false;   // MAP_SHARED / private mapping marker

    constexpr u8 raw() const noexcept {
        return static_cast<u8>((static_cast<u8>(read) << 2U) |
                               (static_cast<u8>(write) << 1U) |
                               (static_cast<u8>(exec) << 0U));
    }

    constexpr bool operator==(const Protection&) const noexcept = default;
};

struct MemoryRegion {
    u64 start = 0;             // page-aligned virtual start
    u64 end = 0;               // page-aligned virtual end (exclusive)
    Protection prot;
    u64 fileOffset = 0;        // offset into backing file (0 for anon)
    u32 devMajor = 0;
    u32 devMinor = 0;
    u64 inode = 0;
    std::string mapping;       // backing file path, "[heap]", "[stack]", ""

    [[nodiscard]] u64 size() const noexcept { return end - start; }
    [[nodiscard]] bool contains(u64 address) const noexcept {
        return address >= start && address < end;
    }
    [[nodiscard]] bool isAnonymous() const noexcept { return inode == 0 && mapping.find('/') == std::string::npos; }
    [[nodiscard]] bool isExecutable() const noexcept { return prot.exec; }
    [[nodiscard]] bool isWritable() const noexcept { return prot.write; }

    // Human-readable protection string, e.g. "r-xp".
    [[nodiscard]] std::string protectionString() const;
};

}  // namespace memforge