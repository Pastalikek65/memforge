#pragma once

// Snapshot + query of a process VMA map.
//
// The kernel exposes every VMA of a traced/visible process through
// /proc/<pid>/maps, one line per region:
//
//   7f6f2c000000-7f6f2c002000 r-xp 00000000 08:01 2359331 /usr/lib/.../libc.so.6
//
// Parsing here is deliberately manual (no regex): maps files rarely exceed
// a few hundred entries and the format is fixed-width; a hand-rolled state
// machine is both faster and trivially auditable.

#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "memforge/error.hpp"
#include "memforge/memory_region.hpp"
#include "memforge/platform.hpp"

namespace memforge {

class MemoryMap {
public:
    // Reads and parses /proc/<pid>/maps in a single pass.
    static Result<std::vector<MemoryRegion>> snapshot(std::uint64_t pid);

    // Parses a single maps line. Exposed for tests.
    static std::optional<MemoryRegion> parseLine(std::string_view line);

    // ---- queries over a snapshot ----------------------------------------

    // Binary search by virtual address (regions are sorted and disjoint).
    static std::optional<MemoryRegion> regionContaining(
        const std::vector<MemoryRegion>& regions, u64 address);

    // All regions whose permissions intersect |prot|.
    static std::vector<MemoryRegion> regionsWith(
        const std::vector<MemoryRegion>& regions, Protection prot);

    // Merge consecutive regions that are page-adjacent and share the same
    // backing (path+inode+props). Mirrors kernel VMA coalescing; keeps
    // downstream analysis compact.
    static std::vector<MemoryRegion> coalesce(std::vector<MemoryRegion> regions);
};

}  // namespace memforge