#pragma once

// Process handle: ptrace-based attach/detach + register access.
//
// Primary flow is PTRACE_SEIZE + PTRACE_INTERRUPT (non-intrusive). If
// seize is unsupported, a classic PTRACE_ATTACH is used as a fallback.
//
// Ownership: Process is move-only; the destructor detaches if still
// traced. Memory access goes through ProcessMemory, syscall orchestration
// through SyscallInjection.

#include <array>
#include <cstdint>

#include "memforge/error.hpp"
#include "memforge/platform.hpp"

namespace memforge {

// Architecture-neutral register file. The SyscallInjection engine works
// exclusively through this shape; the mapping between it and the native
// user-register structure lives in process.cpp.
struct Registers {
    u64 pc = 0;                 // x86: rip        | aarch64: pc
    u64 sp = 0;                 //       rsp       |          sp
    u64 syscallNumber = 0;      //       (orig)rax |          x8
    std::array<u64, 6> args{};  //       rdi rsi rdx r10 r8 r9 | x0..x5
    u64 result = 0;             //       rax       |          x0
};

class Process {
public:
    enum class TraceMode { Seize, Attach };

    static Result<Process> open(u64 pid, TraceMode mode = TraceMode::Seize);

    Process(const Process&) = delete;
    Process& operator=(const Process&) = delete;
    Process(Process&& other) noexcept;
    Process& operator=(Process&& other) noexcept;
    ~Process();

    [[nodiscard]] u64 pid() const noexcept { return m_pid; }
    [[nodiscard]] bool attached() const noexcept { return m_attached; }

    // Requests a stop and waits for confirmation. Idempotent.
    Result<void> interruptAndWait();

    // Architecture-neutral register access (the core of the injection
    // engine).
    Result<Registers> registers() const;
    Result<void> setRegisters(const Registers& regs) const;

    // Word-at-a-time access; see ProcessMemory for bulk transfers.
    Result<u64> peek(u64 address) const;
    Result<void> poke(u64 address, u64 data) const;

    // Reverts the trace relationship; the tracee resumes running.
    Result<void> detach() noexcept;

private:
    Process(u64 pid, bool attached) : m_pid(pid), m_attached(attached) {}

    u64 m_pid = 0;
    bool m_attached = false;
};

// Quick visibility check: can we open /proc/<pid>/maps for this process?
Result<bool> isProcessVisible(u64 pid);

}  // namespace memforge