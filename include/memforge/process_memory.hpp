#pragma once

// Bulk remote memory transfer with a three-layer fallback chain:
//
//   1. /proc/<pid>/mem    — pread/pwrite based, fastest, kernel-gated
//   2. process_vm_readv/writev — syscall path, no fd bookkeeping
//   3. ptrace poke/peek   — word-at-a-time, requires attached+stopped
//
// Every layer is tried in order and the first one that makes progress is
// used; partial success is ever reported up so callers can retry the tail.

#include <cstddef>
#include <span>

#include "memforge/error.hpp"
#include "memforge/process.hpp"

namespace memforge {

class ProcessMemory {
public:
    explicit ProcessMemory(const Process& process);

    ProcessMemory(const ProcessMemory&) = delete;
    ProcessMemory& operator=(const ProcessMemory&) = delete;
    ~ProcessMemory();

    // Reads up to dst.size() bytes; returns bytes actually read, or an
    // error if an underlying channel reported a hard failure.
    Result<std::size_t> read(u64 address, std::span<std::byte> dst) const;

    // Writes up to src.size() bytes; returns bytes actually written.
    Result<std::size_t> write(u64 address, std::span<const std::byte> src) const;

    // Convenience wrappers that insist on full transfer.
    Result<void> readExact(u64 address, std::span<std::byte> dst) const;
    Result<void> writeExact(u64 address, std::span<const std::byte> src) const;

    Result<u64> readWord(u64 address) const;

    [[nodiscard]] u64 pid() const noexcept { return m_process->pid(); }

private:
    Result<std::size_t> viaProcFile(u64 address, void* buf, std::size_t len,
                                    bool write) const;
    Result<std::size_t> viaProcessVm(u64 address, void* buf, std::size_t len,
                                     bool write) const;
    Result<std::size_t> viaPtrace(u64 address, void* buf, std::size_t len,
                                  bool write) const;

    const Process* m_process;
};

}  // namespace memforge