#include "memforge/memory_map.hpp"

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <fcntl.h>
#include <sstream>
#include <string>
#include <string_view>
#include <unistd.h>

namespace memforge {

namespace {

// Parse an unsigned hex run at the current cursor position.
bool parseHex(std::string_view line, std::size_t& pos, u64& out) {
    std::size_t i = pos;
    u64 value = 0;
    if (i >= line.size() ||!std::isxdigit(static_cast<unsigned char>(line[i]))) {
        return false;
    }
    while (i < line.size() && std::isxdigit(static_cast<unsigned char>(line[i]))) {
        const char c = line[i];
        const u64 digit = static_cast<u64>(c <= '9' ? c - '0' : (c | 0x20) - 'a' + 10);
        value = (value << 4U) | digit;
        ++i;
    }
    pos = i;
    out = value;
    return true;
}

void skipSpaces(std::string_view line, std::size_t& pos) {
    while (pos < line.size() && line[pos] == ' ') ++pos;
}

// Parse an unsigned decimal run at the current cursor position
// (inodes are printed in decimal by the kernel).
bool parseDecimal(std::string_view line, std::size_t& pos, u64& out) {
    std::size_t i = pos;
    u64 value = 0;
    if (i >= line.size() || line[i] < '0' || line[i] > '9') {
        return false;
    }
    while (i < line.size() && line[i] >= '0' && line[i] <= '9') {
        value = value * 10U + static_cast<u64>(line[i] - '0');
        ++i;
    }
    pos = i;
    out = value;
    return true;
}

}  // namespace

// Grammar (one line of /proc/<pid>/maps):
//   start-end perms offset major:minor inode [path]
// Fields are whitespace separated; the path may be empty (anonymous),
// "[heap]", "[stack]", or may itself contain (escaped) spaces. We keep the
// raw remainder of the line as the mapping name.

std::optional<MemoryRegion> MemoryMap::parseLine(std::string_view line) {
    MemoryRegion region{};
    std::size_t pos = 0;

    if (!parseHex(line, pos, region.start)) return std::nullopt;
    if (pos >= line.size() || line[pos] != '-') return std::nullopt;
    ++pos;
    if (!parseHex(line, pos, region.end)) return std::nullopt;
    if (pos >= line.size() || line[pos] != ' ') return std::nullopt;

    skipSpaces(line, pos);
    if (pos + 4 > line.size()) return std::nullopt;
    region.prot.read = line[pos] == 'r';
    region.prot.write = line[pos + 1] == 'w';
    region.prot.exec = line[pos + 2] == 'x';
    region.prot.shared = line[pos + 3] == 's';
    pos += 4;

    skipSpaces(line, pos);
    if (!parseHex(line, pos, region.fileOffset)) return std::nullopt;

    skipSpaces(line, pos);
    u64 device = 0;
    if (!parseHex(line, pos, device)) return std::nullopt;
    if (pos >= line.size() || line[pos] != ':') return std::nullopt;
    ++pos;
    u64 minor = 0;
    if (!parseHex(line, pos, minor)) return std::nullopt;
    region.devMajor = static_cast<u32>(device);
    region.devMinor = static_cast<u32>(minor);

    skipSpaces(line, pos);
    if (!parseDecimal(line, pos, region.inode)) return std::nullopt;

    skipSpaces(line, pos);
    if (pos < line.size()) {
        region.mapping = std::string(line.substr(pos));
    }
    return region;
}

Result<std::vector<MemoryRegion>> MemoryMap::snapshot(std::uint64_t pid) {
    const std::string path = "/proc/" + std::to_string(pid) + "/maps";
    const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return Result<std::vector<MemoryRegion>>::fail(
            makeError("cannot open " + path, errno));
    }

    struct FdGuard {
        int fd;
        ~FdGuard() { ::close(fd); }
    } guard{fd};

    std::string data;
    char buf[8192];
    for (;;) {
        const ssize_t n = ::read(fd, buf, sizeof(buf));
        if (n < 0) {
            if (errno == EINTR) continue;
            return Result<std::vector<MemoryRegion>>::fail(
                makeError("read failed on " + path, errno));
        }
        if (n == 0) break;
        data.append(buf, static_cast<std::size_t>(n));
    }

    std::vector<MemoryRegion> regions;
    regions.reserve(data.size() / 64U);  // typical lines are ~50-80 bytes

    std::size_t pos = 0;
    while (pos < data.size()) {
        const std::size_t eol = data.find('\n', pos);
        if (eol == std::string::npos) {
            const std::string_view tail(data.data() + pos, data.size() - pos);
            if (auto parsed = parseLine(tail)) {
                regions.push_back(*parsed);
            }
            break;
        }
        if (const std::string_view line(data.data() + pos, eol - pos);
            auto parsed = parseLine(line)) {
            regions.push_back(*parsed);
        }
        pos = eol + 1;
    }

    return Result<std::vector<MemoryRegion>>::ok(std::move(regions));
}

std::optional<MemoryRegion> MemoryMap::regionContaining(
    const std::vector<MemoryRegion>& regions, u64 address) {
    auto it = std::upper_bound(regions.begin(), regions.end(), address,
                               [](u64 addr, const MemoryRegion& region) {
                                   return addr < region.start;
                               });
    if (it == regions.begin()) return std::nullopt;
    --it;
    if (it->contains(address)) return *it;
    return std::nullopt;
}

std::vector<MemoryRegion> MemoryMap::regionsWith(
    const std::vector<MemoryRegion>& regions, Protection prot) {
    std::vector<MemoryRegion> hits;
    for (const auto& region : regions) {
        if ((region.prot.read && prot.read) ||
            (region.prot.write && prot.write) ||
            (region.prot.exec && prot.exec)) {
            hits.push_back(region);
        }
    }
    return hits;
}

std::vector<MemoryRegion> MemoryMap::coalesce(std::vector<MemoryRegion> regions) {
    if (regions.size() < 2) return regions;

    std::sort(regions.begin(), regions.end(),
              [](const MemoryRegion& a, const MemoryRegion& b) {
                  return a.start < b.start;
              });

    std::vector<MemoryRegion> merged;
    merged.reserve(regions.size());

    for (MemoryRegion& region : regions) {
        if (!merged.empty()) {
            MemoryRegion& last = merged.back();
            const bool adjacent = last.end == region.start;
            const bool samePerms = last.prot == region.prot;
            const bool sameBacking =
                last.inode == region.inode &&
                last.mapping == region.mapping &&
                last.devMajor == region.devMajor &&
                last.devMinor == region.devMinor &&
                last.fileOffset + last.size() == region.fileOffset;
            if (adjacent && samePerms && sameBacking) {
                last.end = region.end;
                continue;
            }
        }
        merged.push_back(std::move(region));
    }
    return merged;
}

}  // namespace memforge