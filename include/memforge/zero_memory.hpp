#pragma once

// Memory hygiene primitives.
//
// The guarantee this module exists for: once we are done with information,
// that information must not survive. Compilers aggressively delete writes
// they can prove are dead; a plain ZeroMemory() against a buffer that will
// be free()d is exactly the case they optimize out.
//
// zeroMemory() therefore performs the writes through a volatile pointer
// (writes the compiler cannot elide) and follows them with a compiler
// barrier + signal fence so the store cannot be reordered out of existence
// or moved past subsequent free/munmap by either the compiler or the CPU.

#include <cstddef>
#include <cstring>
#include <span>
#include <type_traits>

#include "memforge/platform.hpp"

namespace memforge {

inline void zeroMemory(void* ptr, std::size_t size) noexcept {
    if (ptr == nullptr || size == 0) return;

    volatile std::byte* out = static_cast<volatile std::byte*>(ptr);
    for (std::size_t i = 0; i < size; ++i) {
        out[i] = std::byte{0};
    }
    // Compiler barrier: nothing after this may hoist/sink across it.
    asm volatile("" ::: "memory");
    // Signal fence: publish to other threads on same core / visible at IRQ.
    std::atomic_signal_fence(std::memory_order_seq_cst);
}

// Overload for statically sized / typed objects. The object's lifetime is
// the caller's responsibility; we only guarantee the bytes are zeroed.
template <typename T>
    requires std::is_trivially_destructible_v<T>
void zeroObject(T& object) noexcept {
    zeroMemory(&object, sizeof(T));
}

}  // namespace memforge