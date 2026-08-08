#include "memforge/process_memory.hpp"

#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <unistd.h>

namespace memforge {

namespace {

int openProcMem(u64 pid) {
    const std::string path = "/proc/" + std::to_string(pid) + "/mem";
    return ::open(path.c_str(), O_RDWR | O_CLOEXEC);
}

}  // namespace

ProcessMemory::ProcessMemory(const Process& process) : m_process(&process) {}

ProcessMemory::~ProcessMemory() = default;

Result<std::size_t> ProcessMemory::read(u64 address, std::span<std::byte> dst) const {
    if (dst.empty()) return Result<std::size_t>::ok(0);

    if (auto bytes = viaProcFile(address, dst.data(), dst.size(), false);
        bytes.hasValue() && bytes.value() > 0) {
        return bytes;
    }
    if (auto bytes = viaProcessVm(address, dst.data(), dst.size(), false);
        bytes.hasValue() && bytes.value() > 0) {
        return bytes;
    }
    if (auto bytes = viaPtrace(address, dst.data(), dst.size(), false);
        bytes.hasValue() && bytes.value() > 0) {
        return bytes;
    }
    return Result<std::size_t>::fail(makeError("all read channels failed for address range"));
}

Result<std::size_t> ProcessMemory::write(u64 address, std::span<const std::byte> src) const {
    if (src.empty()) return Result<std::size_t>::ok(0);

    if (auto bytes = viaProcFile(address, const_cast<std::byte*>(src.data()), src.size(), true);
        bytes.hasValue() && bytes.value() > 0) {
        return bytes;
    }
    if (auto bytes = viaProcessVm(address, const_cast<std::byte*>(src.data()), src.size(), true);
        bytes.hasValue() && bytes.value() > 0) {
        return bytes;
    }
    if (auto bytes = viaPtrace(address, const_cast<std::byte*>(src.data()), src.size(), true);
        bytes.hasValue() && bytes.value() > 0) {
        return bytes;
    }
    return Result<std::size_t>::fail(makeError("all write channels failed for address range"));
}

Result<u64> ProcessMemory::readWord(u64 address) const {
    std::byte buffer[sizeof(u64)]{};
    if (auto result = readExact(address, buffer); !result) {
        return Result<u64>::fail(result.error());
    }
    u64 word = 0;
    std::memcpy(&word, buffer, sizeof(word));
    return Result<u64>::ok(word);
}

Result<void> ProcessMemory::readExact(u64 address, std::span<std::byte> dst) const {
    std::size_t done = 0;
    while (done < dst.size()) {
        auto chunk = read(address + done, dst.subspan(done));
        if (!chunk || chunk.value() == 0) {
            return Result<void>::fail(makeError(
                "readExact stalled at +" + std::to_string(done) + " bytes"));
        }
        done += chunk.value();
    }
    return Result<void>::ok();
}

Result<void> ProcessMemory::writeExact(u64 address, std::span<const std::byte> src) const {
    std::size_t done = 0;
    while (done < src.size()) {
        auto chunk = write(address + done, src.subspan(done));
        if (!chunk || chunk.value() == 0) {
            return Result<void>::fail(makeError(
                "writeExact stalled at +" + std::to_string(done) + " bytes"));
        }
        done += chunk.value();
    }
    return Result<void>::ok();
}

// ---------------------------------------------------------------------------
// Channels
// ---------------------------------------------------------------------------

Result<std::size_t> ProcessMemory::viaProcFile(u64 address, void* buf,
                                               std::size_t len, bool w) const {
    const int fd = openProcMem(m_process->pid());
    if (fd < 0) {
        return Result<std::size_t>::fail(makeError("open /proc/<pid>/mem", errno));
    }
    struct CloseGuard {
        int fd;
        ~CloseGuard() { ::close(fd); }
    } guard{fd};

    const ssize_t r = w
        ? ::pwrite64(fd, buf, len, static_cast<off64_t>(address))
        : ::pread64(fd, buf, len, static_cast<off64_t>(address));
    if (r < 0) {
        return Result<std::size_t>::fail(makeError(w ? "pwrite64" : "pread64", errno));
    }
    return Result<std::size_t>::ok(static_cast<std::size_t>(r));
}

Result<std::size_t> ProcessMemory::viaProcessVm(u64 address, void* buf,
                                                std::size_t len, bool w) const {
    const pid_t pid = static_cast<pid_t>(m_process->pid());
    const iovec local{/* .iov_base = */ buf,
                      /* .iov_len = */ len};
    const iovec remote{reinterpret_cast<void*>(address), len};

    const ssize_t r = w
        ? ::syscall(SYS_process_vm_writev, pid, &local, 1UL, &remote, 1UL, 0UL)
        : ::syscall(SYS_process_vm_readv, pid, &local, 1UL, &remote, 1UL, 0UL);
    if (r < 0) {
        return Result<std::size_t>::fail(
            makeError(w ? "process_vm_writev" : "process_vm_readv", errno));
    }
    return Result<std::size_t>::ok(static_cast<std::size_t>(r));
}

Result<std::size_t> ProcessMemory::viaPtrace(u64 address, void* buf,
                                             std::size_t len, bool w) const {
    // Word-at-a-time PTRACE_POKEDATA/PEEKDATA walk. Handles unaligned
    // head/tail through read-modify-write; alignment in strict EFAULT
    // situations can still fail — the caller's fallback chain covers it.
    std::size_t done = 0;
    constexpr std::size_t kWord = sizeof(u64);

    auto pokeWord = [&](u64 addr, u64 data) {
        if (w) {
            if (auto r = m_process->poke(addr, data); !r) return false;
        } else {
            if (auto r = m_process->peek(addr); !r) return false;
        }
        return true;
    };

    // head: bytes before first 8-aligned boundary
    while (done < len && (address + done) % kWord != 0) {
        const u64 aligned = alignDown(address + done);
        const auto head = m_process->peek(aligned);
        if (!head) return Result<std::size_t>::fail(makeError("peek head failed"));
        const u64 offset = address + done - aligned; // kept
        if (w) {
            u64 merged = head.value();
            const std::size_t take = std::min(kWord - offset, len - done);
            std::memcpy(reinterpret_cast<std::byte*>(&merged) + offset,
                        static_cast<const std::byte*>(buf) + done, take);
            if (!pokeWord(aligned, merged)) {
                return Result<std::size_t>::fail(makeError("poke head failed"));
            }
            done += take;
        } else {
            const std::size_t take = std::min(kWord - offset, len - done);
            std::memcpy(static_cast<std::byte*>(buf) + done,
                        reinterpret_cast<const std::byte*>(&head.value()) + offset, take);
            done += take;
        }
    }

    // aligned bulk
    while (len - done >= kWord) {
        const u64 cur = address + done;
        if (w) {
            u64 word = 0;
            std::memcpy(&word, static_cast<const std::byte*>(buf) + done, kWord);
            if (!pokeWord(cur, word)) {
                return Result<std::size_t>::fail(makeError("poke bulk failed"));
            }
        } else {
            const auto word = m_process->peek(cur);
            if (!word) return Result<std::size_t>::fail(makeError("peek bulk failed"));
            std::memcpy(static_cast<std::byte*>(buf) + done, &word.value(), kWord);
        }
        done += kWord;
    }

    while (done < len) {
        const u64 aligned = alignDown(address + done);
        const auto word = m_process->peek(aligned);
        if (!word) return Result<std::size_t>::fail(makeError("peek tail failed"));
        const u64 offset = address + done - aligned; // kept
        const std::size_t take = len - done;
        if (w) {
            u64 merged = word.value();
            std::memcpy(reinterpret_cast<std::byte*>(&merged) + offset,
                        static_cast<const std::byte*>(buf) + done, take);
            if (!pokeWord(aligned, merged)) {
                return Result<std::size_t>::fail(makeError("poke tail failed"));
            }
        } else {
            std::memcpy(static_cast<std::byte*>(buf) + done,
                        reinterpret_cast<const std::byte*>(&word.value()) + offset, take);
        }
        done += take;
    }
    return Result<std::size_t>::ok(done);
}

}  // namespace memforge