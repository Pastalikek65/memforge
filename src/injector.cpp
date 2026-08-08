#include <optional>
#include "memforge/injector.hpp"

#include <array>
#include <cstring>
#include <exception>
#include <string>
#include <vector>

namespace memforge {

// ---------------------------------------------------------------------------
// RemotePayload
// ---------------------------------------------------------------------------

RemotePayload::RemotePayload(Injector* owner, u64 address, u64 size) noexcept
    : m_owner(owner), m_address(address), m_size(size) {}

RemotePayload::RemotePayload(RemotePayload&& other) noexcept
    : m_owner(other.m_owner), m_address(other.m_address), m_size(other.m_size) {
    other.m_owner = nullptr;
    other.m_address = 0;
    other.m_size = 0;
}

RemotePayload& RemotePayload::operator=(RemotePayload&& other) noexcept {
    if (this != &other) {
        release();
        m_owner = other.m_owner;
        m_address = other.m_address;
        m_size = other.m_size;
        other.m_owner = nullptr;
        other.m_address = 0;
        other.m_size = 0;
    }
    return *this;
}

RemotePayload::~RemotePayload() { release(); }

void RemotePayload::release() noexcept {
    if (m_owner != nullptr) {
        m_owner->wipeAndFree(m_address, m_size);
        m_owner = nullptr;
        m_address = 0;
        m_size = 0;
    }
}

// ---------------------------------------------------------------------------
// Injector
// ---------------------------------------------------------------------------

Injector::Injector(std::unique_ptr<Process> process)
    : m_process(std::move(process)),
      m_memory(std::make_unique<ProcessMemory>(*m_process)),
      m_syscall(std::make_unique<SyscallInjection>(*m_process, *m_memory)),
      m_resolver(std::make_unique<SymbolResolver>(*m_memory)) {}

Result<Injector> Injector::open(u64 pid) {
    auto process = Process::open(pid);
    if (!process) return Result<Injector>::fail(process.error());

    // Injector ctor intentionally runs before we return: the remote
    // trampoline page is mapped during construction, so an Injector that
    // exists always has a ready-to-use engine (or fails loudly in exec()).
    try {
        return Result<Injector>::ok(Injector(
            std::make_unique<Process>(std::move(process.value()))));
    } catch (const std::exception& e) {
        return Result<Injector>::fail(makeError(std::string("Injector init: ") + e.what()));
    }
}

Result<std::vector<MemoryRegion>> Injector::snapshot() const {
    return MemoryMap::snapshot(m_process->pid());
}

Result<std::vector<MemoryRegion>> Injector::coalescedSnapshot() const {
    auto maps = MemoryMap::snapshot(m_process->pid());
    if (!maps) return Result<std::vector<MemoryRegion>>::fail(maps.error());
    return Result<std::vector<MemoryRegion>>::ok(MemoryMap::coalesce(maps.value()));
}

Result<u64> Injector::resolveLibcSymbol(const std::string& symbol) {
    return m_resolver->resolveLibc(symbol);
}

Result<RemotePayload> Injector::allocate(u64 size) {
    auto address = m_syscall->remoteMmap(size, 0x1 | 0x2 /* RW */, 0x20 | 0x02);
    if (!address) return Result<RemotePayload>::fail(address.error());
    return Result<RemotePayload>::ok(RemotePayload(this, *address, size));
}

Result<void> Injector::writePayload(u64 address, std::span<const std::byte> data) {
    return m_memory->writeExact(address, data);
}

Result<void> Injector::makeExecutable(u64 address, u64 size) {
    return m_syscall->remoteMprotect(address, size, 0x1 | 0x4 /* RX */);
}

Result<void> Injector::spawnRemoteThread(u64 entry, u64 arg1, u64 arg2) {
    return m_syscall->spawnThread(entry, arg1, arg2);
}

Result<RemotePayload> Injector::deployAndRun(std::span<const std::byte> payload,
                                             u64 arg1, u64 arg2) {
    auto region = allocate(payload.size());
    if (!region) return Result<RemotePayload>::fail(region.error());

    if (auto w = writePayload(region.value().address(), payload); !w) {
        return Result<RemotePayload>::fail(w.error());
    }
    if (auto x = makeExecutable(region.value().address(), payload.size()); !x) {
        return Result<RemotePayload>::fail(x.error());
    }
    if (auto t = spawnRemoteThread(region.value().address(), arg1, arg2); !t) {
        return Result<RemotePayload>::fail(t.error());
    }
    return Result<RemotePayload>::ok(std::move(region.value()));
}

Result<long> Injector::rawSyscall(u64 number, u64 a1, u64 a2, u64 a3,
                                  u64 a4, u64 a5, u64 a6) {
    return m_syscall->execSyscall(number, a1, a2, a3, a4, a5, a6);
}

std::optional<long> Injector::lastExitStatus() const noexcept {
    return m_syscall ? m_syscall->lastExitStatus() : std::nullopt;
}

void Injector::wipeAndFree(u64 address, u64 size) noexcept {
    if (address == 0 || size == 0) return;
    // 1. zero the remote block so no payload residue survives
    std::vector<std::byte> zeros(static_cast<std::size_t>(size), std::byte{0});
    (void)m_memory->writeExact(address, zeros);
    // 2. reclaim the mapping
    (void)m_syscall->remoteMunmap(address, memforge::alignUp(size));
}

// ---------------------------------------------------------------------------
// Embedded payloads (src/payload.S)
// ---------------------------------------------------------------------------

extern "C" {
extern const std::byte memforge_payload_exit42_begin[];
extern const std::byte memforge_payload_exit42_end[];
extern const std::byte memforge_payload_write_begin[];
extern const std::byte memforge_payload_write_end[];
}

namespace {

std::span<const std::byte> payloadRange(const std::byte* begin,
                                        const std::byte* end) noexcept {
    const auto size = static_cast<std::size_t>(end - begin);
    return std::span<const std::byte>(begin, size);
}

}  // namespace

std::span<const std::byte> payloadExit42() noexcept {
    return payloadRange(memforge_payload_exit42_begin, memforge_payload_exit42_end);
}

std::span<const std::byte> payloadWriteMarker() noexcept {
    return payloadRange(memforge_payload_write_begin, memforge_payload_write_end);
}

}  // namespace memforge