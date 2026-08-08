// zero_memory guarantees: a compilers could legally elide, the volatile
// sink + barriers must produce a real store sequence and a real fence.

#include <array>
#include <cstddef>
#include <vector>

#include <gtest/gtest.h>

#include "memforge/zero_memory.hpp"

namespace memforge::test {

TEST(ZeroMemory, ZeroesFullBuffer) {
    std::vector<std::byte> buffer(4096, std::byte{0xAB});
    zeroMemory(buffer.data(), buffer.size());

    for (const std::byte b : buffer) {
        EXPECT_EQ(b, std::byte{0});
    }
}

TEST(ZeroMemory, HandlesEmptyAndNull) {
    zeroMemory(nullptr, 64);      // must not crash
    std::byte one{0x7F};
    zeroMemory(&one, 0);          // must not write
    EXPECT_EQ(one, std::byte{0x7F});
}

TEST(ZeroMemory, ZeroesObjects) {
    struct Record {
        u64 a;
        u64 b;
        std::array<std::byte, 32> blob;
    };
    Record r{0xDEADBEEF, 0xCAFEBABE, {}};
    std::fill(r.blob.begin(), r.blob.end(), std::byte{0x11});
    zeroObject(r);

    EXPECT_EQ(r.a, 0);
    EXPECT_EQ(r.b, 0);
    for (const std::byte b : r.blob) {
        EXPECT_EQ(b, std::byte{0});
    }
}

TEST(ZeroMemory, RepeatedZeroingIsIdempotent) {
    std::vector<std::byte> buffer(64, std::byte{0xFF});
    zeroMemory(buffer.data(), buffer.size());
    zeroMemory(buffer.data(), buffer.size());
    for (const std::byte b : buffer) {
        EXPECT_EQ(b, std::byte{0});
    }
}

}  // namespace memforge::test