#pragma once

// memforge public facade.
//
// One object per target process, owning the full toolchain:
//
//   Process            — the ptrace relationship
//   ProcessMemory      — bulk read/write into the target address space
//   SyscallInjection   — remote syscall engine (mmap/mprotect/munmap/clone)
//   SymbolResolver     — dynamic in-memory ELF symbol resolution
//
// Session-scoped payload allocations are handled by RemotePayload, which
// guarantees anti-forensic cleanup (zero-then-free) on destruction — see
// its documentation below.

#include <cstddef>
#include <memory>
#include <optional>
#include <span>
#include <vector>

#include "memforge/error.hpp"
#include "memforge/memory_map.hpp"
#include "memforge/memory_region.hpp"
#include "memforge/platform.hpp"
#include "memforge/process.hpp"
#include "memforge/process_memory.hpp"
#include "memforge/symbol_resolver.hpp"
#include "memforge/syscall_injection.hpp"

namespace memforge {

class Injector;   // fwd for RemotePayload's friend

// RAII handle to an allocation we placed inside the target.
//
//   allocate() maps the block
//   write()    copies payload bytes into it
//   protectExec() rotates RW -> RX            (W^X discipline)
//   release()  zeroes the block, then munmaps (anti-forensic)
//
// The destructor performs release() automatically. A payload launched as a
// remote thread must NOT be released before the thread terminates — the
// payload's own code is responsible for terminating itself (see payload.S,
// which always exits); after the target has exited, all its memory is gone
// with it.
class RemotePayload {
public:
    RemotePayload() = default;
    RemotePayload(Injector* owner, u64 address, u64 size) noexcept;

    RemotePayload(const RemotePayload&) = delete;
    RemotePayload& operator=(const RemotePayload&) = delete;
    RemotePayload(RemotePayload&& other) noexcept;
    RemotePayload& operator=(RemotePayload&& other) noexcept;
    ~RemotePayload();

    [[nodiscard]] u64 address() const noexcept { return m_address; }
    [[nodiscard]] u64 size() const noexcept { return m_size; }
    [[nodiscard]] bool valid() const noexcept { return m_owner != nullptr; }

    // Explicit release; idempotent.
    void release() noexcept;

private:
    Injector* m_owner = nullptr;
    u64 m_address = 0;
    u64 m_size = 0;
};

class Injector {
public:
    // Opens a session on |pid| (ptrace attach is deferred until needed and
    // performed right before the first privileged operation).
    static Result<Injector> open(u64 pid);

    Injector(const Injector&) = delete;
    Injector& operator=(const Injector&) = delete;
    Injector(Injector&&) noexcept = default;
    Injector& operator=(Injector&&) noexcept = default;
    ~Injector() = default;

    friend class RemotePayload;

    // ---- analysis --------------------------------------------------------

    Result<std::vector<MemoryRegion>> snapshot() const;
    Result<std::vector<MemoryRegion>> coalescedSnapshot() const;

    // ---- dynamic symbol resolution --------------------------------------
    Result<u64> resolveLibcSymbol(const std::string& symbol);

    // Base of the resolved libc mapping (0 before the first resolve).
    [[nodiscard]] u64 libcBase() const noexcept { return m_resolver->libcBase(); }

    // ---- payload deployment ---------------------------------------------
    // Maps |size| bytes inside the target as RW; caller writes code, then
    // calls makeExecutable() to rotate to RX before execution.
    // Allocates |size| bytes inside the target as RW (never RWX); the
    // caller writes code with writePayload() and rotates to RX with
    // makeExecutable() before execution — W^X policy.
    Result<RemotePayload> allocate(u64 size);
    Result<void> writePayload(u64 address, std::span<const std::byte> data);
    Result<void> makeExecutable(u64 address, u64 size);

    // Spawns a detached remote thread at |entry|.
    Result<void> spawnRemoteThread(u64 entry, u64 arg1 = 0, u64 arg2 = 0);

    // Convenience: allocate -> write -> RX -> spawn in one call.
    // The payload must terminate the thread (or the process) itself.
    Result<RemotePayload> deployAndRun(std::span<const std::byte> payload,
                                       u64 arg1 = 0, u64 arg2 = 0);

    // ---- raw syscall pass-through (advanced) -----------------------------
    Result<long> rawSyscall(u64 number, u64 a1 = 0, u64 a2 = 0, u64 a3 = 0,
                            u64 a4 = 0, u64 a5 = 0, u64 a6 = 0);

    // If the spawned payload's exit_group raced ahead of the tracer's
    // single-step trapping, the kernel's exit status was captured here
    // (positive exit code, or negative -signal). Nullopt if not observed.
    [[nodiscard]] std::optional<long> lastExitStatus() const noexcept;

    [[nodiscard]] u64 pid() const noexcept;
    Process& process() noexcept { return *m_process; }
    ProcessMemory& memory() noexcept { return *m_memory; }

private:
    explicit Injector(std::unique_ptr<Process> process);
    void wipeAndFree(u64 address, u64 size) noexcept;

    std::unique_ptr<Process> m_process;
    std::unique_ptr<ProcessMemory> m_memory;
    std::unique_ptr<SyscallInjection> m_syscall;
    std::unique_ptr<SymbolResolver> m_resolver;
};

// Standard embedded payloads (assembled in src/payload.S). See docs.
std::span<const std::byte> payloadExit42() noexcept;
std::span<const std::byte> payloadWriteMarker() noexcept;

}  // namespace memforge