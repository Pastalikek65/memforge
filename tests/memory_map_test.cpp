// VMA map parsing: fixture-driven parse tests, snapshot queries,
// and coalesce semantics.

#include <cstdint>
#include <string>
#include <string_view>
#include <unistd.h>
#include <vector>

#include <gtest/gtest.h>

#include "memforge/memory_map.hpp"
#include "memforge/memory_region.hpp"

namespace memforge::test {

using Map = memforge::MemoryMap;

TEST(MemoryMapParse, TypicalFileMapping) {
    const std::string_view line =
        "7f6f2c000000-7f6f2c002000 r-xp 00001000 07:01 2359331 "
        "/usr/lib/x86_64-linux-gnu/libc.so.6";

    const auto region = Map::parseLine(line);
    ASSERT_TRUE(region.has_value());

    EXPECT_EQ(region->start, 0x7f6f2c000000ULL);
    EXPECT_EQ(region->end, 0x7f6f2c002000ULL);
    EXPECT_TRUE(region->prot.read);
    EXPECT_FALSE(region->prot.write);
    EXPECT_TRUE(region->prot.exec);
    EXPECT_FALSE(region->prot.shared);
    EXPECT_EQ(region->fileOffset, 0x1000ULL);
    EXPECT_EQ(region->devMajor, 7);
    EXPECT_EQ(region->devMinor, 1);
    EXPECT_EQ(region->inode, 2359331);
    EXPECT_EQ(region->mapping, "/usr/lib/x86_64-linux-gnu/libc.so.6");
    EXPECT_EQ(region->size(), 0x2000ULL);
    EXPECT_TRUE(region->contains(0x7f6f2c001000ULL));
    EXPECT_FALSE(region->contains(0x7f6f2c002000ULL));
}

TEST(MemoryMapParse, AnonymousAndPseudofiles) {
    const auto stack = Map::parseLine(
        "7fff1c000000-7fff1c004000 rw-p 00000000 00:00 0 [stack]");
    ASSERT_TRUE(stack.has_value());
    EXPECT_TRUE(stack->isAnonymous());
    EXPECT_EQ(stack->mapping, "[stack]");
    EXPECT_TRUE(stack->prot.write);

    const auto heap = Map::parseLine(
        "55a0f0000000-55a0f2001000 rw-p 00000000 00:00 0 [heap]");
    ASSERT_TRUE(heap.has_value());
    EXPECT_EQ(heap->mapping, "[heap]");
}

TEST(MemoryMapParse, SharedAndNoAccessRatings) {
    const auto shared = Map::parseLine(
        "7f0000000000-7f0000001000 rw-s 00000000 00:01 0 /dev/shm/x");
    ASSERT_TRUE(shared.has_value());
    EXPECT_TRUE(shared->prot.shared);
    EXPECT_TRUE(shared->prot.write);

    const auto none = Map::parseLine(
        "7f0000001000-7f0000002000 ---p 00000000 00:00 0");
    ASSERT_TRUE(none.has_value());
    EXPECT_FALSE(none->prot.read);
    EXPECT_FALSE(none->prot.write);
    EXPECT_FALSE(none->prot.exec);
}

TEST(MemoryMapParse, GarbageRejected) {
    EXPECT_FALSE(Map::parseLine("garbage").has_value());
    EXPECT_FALSE(Map::parseLine("").has_value());
    EXPECT_FALSE(Map::parseLine("123-456").has_value());
    EXPECT_FALSE(Map::parseLine("zz-yy r-xp 0 00:00 0").has_value());
}

TEST(MemoryMapParse, EscapedSpacesInPathKept) {
    const std::string_view line =
        "100000000-100001000 r-xp 00000000 00:00 12 /tmp/dir\\040name";
    const auto region = Map::parseLine(line);
    ASSERT_TRUE(region.has_value());
    EXPECT_EQ(region->mapping, "/tmp/dir\\040name");
}

TEST(MemoryMapQuery, ContainsAnswersExactSemantics) {
    std::vector<MemoryRegion> regions;
    MemoryRegion a;
    a.start = 0x1000; a.end = 0x2000;
    MemoryRegion b;
    b.start = 0x5000; b.end = 0x8000;
    MemoryRegion c;
    c.start = 0xa000; c.end = 0xc000;
    regions.push_back(a);
    regions.push_back(b);
    regions.push_back(c);

    EXPECT_TRUE(Map::regionContaining(regions, 0x1500).has_value());
    EXPECT_FALSE(Map::regionContaining(regions, 0x3000).has_value());
    EXPECT_FALSE(Map::regionContaining(regions, 0x0fff).has_value());
    EXPECT_TRUE(Map::regionContaining(regions, 0xa000).has_value());
}

TEST(MemoryMapQuery, FlagsVector) {
    std::vector<MemoryRegion> regions;
    MemoryRegion rwx;
    rwx.start = 0x1000; rwx.end = 0x2000;
    rwx.prot.read = true; rwx.prot.exec = true;
    MemoryRegion rw;
    rw.start = 0x2000; rw.end = 0x3000;
    rw.prot.read = true; rw.prot.write = true;
    regions.push_back(rwx);
    regions.push_back(rw);

    memforge::Protection wantExec{};
    wantExec.exec = true;
    const auto execs = Map::regionsWith(regions, wantExec);
    ASSERT_EQ(execs.size(), 1);
    EXPECT_EQ(execs.front().start, 0x1000);

    memforge::Protection wantWrite{};
    wantWrite.write = true;
    const auto writables = Map::regionsWith(regions, wantWrite);
    ASSERT_EQ(writables.size(), 1);
    EXPECT_EQ(writables.front().start, 0x2000);
}

TEST(MemoryMapCoalesce, MergesAdjacentIdentical) {
    MemoryRegion a;
    a.start = 0x1000; a.end = 0x2000;
    a.prot.read = true;
    a.inode = 7;
    a.mapping = "x";

    MemoryRegion b;
    b.start = 0x2000; b.end = 0x3000;
    b.prot.read = true;
    b.inode = 7;
    b.fileOffset = a.size();
    b.mapping = "x";

    MemoryRegion c;
    c.start = 0x3000; c.end = 0x4000;
    c.prot.read = true;
    c.inode = 8;
    c.mapping = "x";

    std::vector<MemoryRegion> input;
    input.push_back(a);
    input.push_back(b);
    input.push_back(c);
    const auto merged = Map::coalesce(input);
    ASSERT_EQ(merged.size(), 2);
    EXPECT_EQ(merged[0].start, 0x1000);
    EXPECT_EQ(merged[0].end, 0x3000);
    EXPECT_EQ(merged[1].start, 0x3000);
}

TEST(MemorySnapshot, SelfMapIsSane) {
    const auto maps = Map::snapshot(static_cast<u64>(::getpid()));
    ASSERT_TRUE(maps.hasValue()) << maps.error().what();
    EXPECT_FALSE(maps.value().empty());

    bool sawStack = false;
    for (const auto& region : maps.value()) {
        if (region.mapping == "[stack]") sawStack = true;
    }
    EXPECT_TRUE(sawStack);
}

}  // namespace memforge::test