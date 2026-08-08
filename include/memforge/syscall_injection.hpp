#pragma once

// Remote syscall engine and remote thread spawner.
//
// Executes arbitrary syscalls *inside* the traced process without the
// target ever running a byte of our control flow in its main thread:
//
//   execSyscall(nr, a1..a6)
//     1. saves the tracee register file
//     2. points RIP at a 3-byte "syscall; ret" trampoline in an RWX page
//        we mapped inside the target
//     3. single-steps the syscall instruction (kernel executes it)
//     4. harvests %rax (the return value / -errno)
//     5. restores the original register file
//
//   spawnThread(entry, arg1, arg2)
//     deploys a clone(2) trampoline: %rax=0 in the *child* selects the
//     payload path, the parent path returns straight to the saved RIP.
//     The child thread pops arg1/arg2 off its private stack slot and jumps
//     to |entry|. The child is not traced (no CLONE_PTRACE), so it runs
//     independently of us.
//
// The trampoline page lives in the target for the lifetime of this object;
// its destructor munmaps it through the same engine (anti-forensic hygiene:
// we reclaim everything we ever placed in the remote address space).

#include <cstddef>
#include <cstdint>
#include <optional>

#include "memforge/error.hpp"
#include "memforge/process.hpp"
#include "memforge/process_memory.hpp"

namespace memforge {

class SyscallInjection {
public:
    SyscallInjection(Process& process, ProcessMemory& memory);
    ~SyscallInjection();

    SyscallInjection(const SyscallInjection&) = delete;
    SyscallInjection& operator=(const SyscallInjection&) = delete;

    // Runs a syscall in the tracee; returns the kernel result
    // (negative = -errno).
    Result<long> execSyscall(u64 number, u64 a1 = 0, u64 a2 = 0, u64 a3 = 0,
                             u64 a4 = 0, u64 a5 = 0, u64 a6 = 0);

    // Convenience wrappers around execSyscall.
    Result<u64> remoteMmap(u64 size, int prot, int flags);
    Result<void> remoteMprotect(u64 address, u64 size, int prot);
    Result<void> remoteMunmap(u64 address, u64 size);

    // Spawns a detached remote thread at |entry|. |arg1|/|arg2| are placed
    // on the child stack and popped into rdi/rsi by the trampoline before
    // the jump. The child stack page is deliberately NOT reclaimed while
    // this object lives: the thread may outlive us. See docs/MEMORY_LAYOUT.
    Result<void> spawnThread(u64 entry, u64 arg1 = 0, u64 arg2 = 0);

    // When a spawned payload kills the whole tracee (exit_group) faster
    // than the tracer can observe the parent's trap, the kernel's exit
    // status is captured here (exit code, or negative -signal).
    [[nodiscard]] bool traceeExited() const noexcept {
        return m_lastExitStatus.has_value();
    }
    [[nodiscard]] std::optional<long> lastExitStatus() const noexcept {
        return m_lastExitStatus;
    }

private:
    Result<u64> allocateTrampolinePage();

    // First-syscall bootstrap: executes a syscall by borrowing the
    // tracee's next syscall-ENTRY stop (no trampoline page needed yet).
    Result<long> bootstrapSyscall(u64 number, u64 a1 = 0, u64 a2 = 0,
                                  u64 a3 = 0, u64 a4 = 0, u64 a5 = 0,
                                  u64 a6 = 0);
    // True when a stopped tracee's pc points at the syscall instruction
    // (i.e. the stop is at a syscall ENTRY rather than EXIT).
    bool isSyscallEntryStop(const Registers& regs) const;

    Process& m_process;
    ProcessMemory& m_memory;
    u64 m_trampoline = 0;   // RWX page mapped inside the target
    std::optional<long> m_lastExitStatus;
};

}  // namespace memforge