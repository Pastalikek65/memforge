// Dumps the coalesced VMA map of a target process to stdout.
// Usage: memforge-dump-regions <pid>

#include <cstdio>
#include <cstdlib>
#include <string>

#include "memforge/injector.hpp"

namespace {

void printRegion(const memforge::MemoryRegion& region) {
    char device[32];
    std::snprintf(device, sizeof(device), "%02x:%02x",
                  region.devMajor, region.devMinor);
    std::printf("%016zx-%016zx %c%c%c%c %08zx %s %8zu  %s\n",
                static_cast<std::size_t>(region.start),
                static_cast<std::size_t>(region.end),
                region.prot.read ? 'r' : '-',
                region.prot.write ? 'w' : '-',
                region.prot.exec ? 'x' : '-',
                region.prot.shared ? 's' : 'p',
                static_cast<std::size_t>(region.fileOffset),
                device,
                static_cast<std::size_t>(region.inode),
                region.mapping.c_str());
}

}  // namespace

int main(int argc, char** argv) {
    if (argc != 2) {
        std::fprintf(stderr, "usage: %s <pid>\n", argv[0]);
        return 2;
    }
    char* end = nullptr;
    const unsigned long long pid = std::strtoull(argv[1], &end, 10);
    if (end == argv[1] || pid == 0) {
        std::fprintf(stderr, "invalid pid: %s\n", argv[1]);
        return 2;
    }

    auto injector = memforge::Injector::open(pid);
    if (!injector) {
        std::fprintf(stderr, "open failed: %s\n", injector.error().what().c_str());
        return 1;
    }

    auto& inj = *injector;
    auto regions = inj.coalescedSnapshot();
    if (!regions) {
        std::fprintf(stderr, "snapshot failed: %s\n", regions.error().what().c_str());
        return 1;
    }

    std::printf("%-16s %-4s %-8s %-6s %-16s  %s\n",
                "range", "prot", "offset", "dev", "inode", "path");
    for (const auto& region : regions.value()) {
        printRegion(region);
    }
    std::printf("— %zu regions —\n", regions.value().size());
    return 0;
}