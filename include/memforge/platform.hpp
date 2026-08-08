#pragma once

// memforge platform abstraction.
//
// Backends: Linux, x86-64 *or* AArch64 (ptrace + /proc + process_vm_*).
// Code outside src/ and the arch-dependent tables must never branch on
// raw OS/arch macros directly — use the feature macros below.

#include <cstdint>
#include <cstring>

#if defined(__linux__)
#define MEMFORGE_OS_LINUX 1
#else
#error "memforge currently supports Linux only"
#endif

#if defined(__x86_64__)
#define MEMFORGE_ARCH_X86_64 1
#elif defined(__aarch64__)
#define MEMFORGE_ARCH_AARCH64 1
#else
#error "memforge currently supports x86-64 and AArch64 only"
#endif

namespace memforge {

using u8  = std::uint8_t;
using u16 = std::uint16_t;
using u32 = std::uint32_t;
using u64 = std::uint64_t;
using i32 = std::int32_t;
using i64 = std::int64_t;

static constexpr u64 kPageSize = 4096;

constexpr u64 alignUp(u64 value, u64 alignment = kPageSize) noexcept {
    return (value + alignment - 1) & ~(alignment - 1);
}

constexpr u64 alignDown(u64 value, u64 alignment = kPageSize) noexcept {
    return value & ~(alignment - 1);
}

}  // namespace memforge