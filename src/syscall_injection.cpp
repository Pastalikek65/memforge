#include "memforge/syscall_injection.hpp"

#include <array>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <signal.h>
#include <span>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#if defined(MEMFORGE_ARCH_X86_64)
// x86-64 trampolines are encoded inline (see below).
#elif defined(MEMFORGE_ARCH_AARCH64)
extern "C" {
extern const std::byte memforge_tramp_syscall_begin[];
extern const std::byte memforge_tramp_syscall_end[];
extern const std::byte memforge_tramp_clone_begin[];
extern const std::byte memforge_tramp_clone_end[];
extern const std::byte memforge_tramp_entry_slot[];
}
#endif

namespace memforge {

namespace {

// --- syscall numbers; __NR_* are arch-correct per <sys/syscall.h> --------
constexpr u64 kSysMmap     = static_cast<u64>(SYS_mmap);
constexpr u64 kSysMprotect = static_cast<u64>(SYS_mprotect);
constexpr u64 kSysMunmap   = static_cast<u64>(SYS_munmap);
constexpr u64 kSysClone    = static_cast<u64>(SYS_clone);

// clone(2) flags for a pthread-like child thread.
constexpr u64 kCloneThreadFlags = 0x100U | 0x200U | 0x400U | 0x800U | 0x10000U;

// PROT_* bits (identical on both arches).
constexpr int kProtRead = 0x1;
constexpr int kProtWrite = 0x2;
constexpr int kProtExec = 0x4;

constexpr u64 kSlotOffset = kPageSize - 32U;  // trampoline page tail: slots

#if defined(MEMFORGE_ARCH_X86_64)

// 3-byte `syscall; ret`.
constexpr std::array<std::byte, 3> kSyscallRetBytes{
    std::byte{0x0f}, std::byte{0x05}, std::byte{0xc3}};

// 22-byte clone trampoline (see docs in the header):
//   0 : syscall ; 2 : test rax,rax ; 5 : jne +0x0e
//   7 : pop rdi ; 8 : pop rsi ; 9 : mov rax, imm64 (patched)
//  19 : push rax ; 20 : ret (child) ; 21 : ret (parent)
constexpr std::array<std::byte, 22> kCloneTrampolineBytes{
    std::byte{0x0f}, std::byte{0x05},
    std::byte{0x48}, std::byte{0x85}, std::byte{0xc0},
    std::byte{0x75}, std::byte{0x0e},
    std::byte{0x5f},
    std::byte{0x5e},
    std::byte{0x48}, std::byte{0xb8},
    std::byte{0}, std::byte{0}, std::byte{0}, std::byte{0},
    std::byte{0}, std::byte{0}, std::byte{0}, std::byte{0},
    std::byte{0x50},
    std::byte{0xc3},
    std::byte{0xc3}};
constexpr std::size_t kCloneEntryPatchOffset = 11;  // mov rax imm64 payload

#endif  // MEMFORGE_ARCH_X86_64

// Waits for the tracee. Returns:
//   1 = SIGTRAP single-step stop
//   2 = tracee exited (status stored via |exitStatus| if non-null)
//   3 = some other ptrace stop
//   0 = timeout/waitpid error
int waitForTrap(u64 pid, long* exitStatus = nullptr) {
    constexpr int kTimeoutMs = 5000;
    int total = 0;
    while (total < kTimeoutMs) {
        int status = 0;
        const pid_t r = ::waitpid(static_cast<pid_t>(pid), &status,
                                  WNOHANG | WUNTRACED);
        if (r == static_cast<pid_t>(pid)) {
            if (WIFSTOPPED(status)) {
                if (WSTOPSIG(status) != SIGTRAP) {
                    ::fprintf(stderr,
                              "[dbg] waitForTrap: stop sig=%d (want SIGTRAP)\n",
                              WSTOPSIG(status));
                }
                return WSTOPSIG(status) == SIGTRAP ? 1 : 3;
            }
            if (WIFEXITED(status)) {
                if (exitStatus != nullptr) {
                    *exitStatus = static_cast<long>(WEXITSTATUS(status));
                }
                return 2;
            }
            if (WIFSIGNALED(status)) {
                if (exitStatus != nullptr) {
                    *exitStatus = -static_cast<long>(WTERMSIG(status));
                }
                return 2;
            }
            return 0;
        }
        if (r < 0) {
            if (errno == EINTR) continue;
            return 0;
        }
        ::usleep(2000);
        total += 2;
    }
    ::fprintf(stderr, "[dbg] waitForTrap: no trap within %dms\n", kTimeoutMs);
    return 0;
}

// Any ptrace stop on the tracee is fine here: a syscall stop, event stop,
// or signal-delivery stop all make it safe to touch registers. Polls with
// WNOHANG so a tracer that never stops cannot hang us forever.
bool waitForTraceeStop(u64 pid) {
    constexpr int kTimeoutMs = 3000;
    int total = 0;
    while (total < kTimeoutMs) {
        int status = 0;
        const pid_t r = ::waitpid(static_cast<pid_t>(pid), &status, WNOHANG | WUNTRACED);
        if (r == static_cast<pid_t>(pid)) {
            if (WIFSTOPPED(status)) return true;
            return false;  // exited or killed: no further stops possible
        }
        if (r < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        ::usleep(5000);
        total += 5;
    }
    ::fprintf(stderr, "[dbg] waitForTraceeStop: no stop within %dms\n", kTimeoutMs);
    return false;
}

}  // namespace

SyscallInjection::SyscallInjection(Process& process, ProcessMemory& memory)
    : m_process(process), m_memory(memory) {
    if (auto page = allocateTrampolinePage(); page) {
        m_trampoline = *page;
    }
}

SyscallInjection::~SyscallInjection() {
    if (m_trampoline != 0) {
        (void)execSyscall(kSysMunmap, m_trampoline, kPageSize);
    }
}

Result<u64> SyscallInjection::allocateTrampolinePage() {
    // Bootstrap problem: the first remote mmap cannot use the trampoline
    // path (the page does not exist yet). For that very first syscall we
    // hijack the tracee's next syscall *entry* via PTRACE_SYSCALL: we stop
    // the tracee right before it issues a syscall, rewrite the registers to
    // request mmap, let the kernel execute it, and harvest the result.
    auto result = m_trampoline == 0
                      ? bootstrapSyscall(kSysMmap, 0, kPageSize,
                                         kProtRead | kProtWrite | kProtExec,
                                         0x20U | 0x02U, static_cast<u64>(-1), 0)
                      : execSyscall(kSysMmap, 0, kPageSize,
                                    kProtRead | kProtWrite | kProtExec,
                                    0x20U | 0x02U, static_cast<u64>(-1), 0);
    if (!result) return Result<u64>::fail(result.error());
    if (*result < 0) {
        return Result<u64>::fail(makeError("remote mmap returned -errno: " +
                                           std::to_string(-*result)));
    }
    return Result<u64>::ok(static_cast<u64>(*result));
}

// Hijacks the tracee's next incoming syscall (any syscall will do) and
// replaces it with |number|/|args|. The tracee must be stopped. On success
// the original register file is restored and the tracee is left stopped.
//
// Note: we deliberately avoid PTRACE_SYSCALL here. Under some sandboxed
// kernels (e.g. proot-based environments) syscall-boundary stops are never
// delivered after exec, while ordinary single-step traps are. So we hunt
// for a syscall instruction (svc #0 / syscall) by single-stepping; the
// tracee makes normal progress meanwhile. Once pc points AT a syscall
// instruction we rewrite the register file, single-step (the kernel runs
// OUR syscall and traps right after it), and harvest the result.
Result<long> SyscallInjection::bootstrapSyscall(u64 number, u64 a1, u64 a2,
                                                u64 a3, u64 a4, u64 a5, u64 a6) {
    const pid_t tp = static_cast<pid_t>(m_process.pid());

    auto saved = m_process.registers();
    if (!saved) return Result<long>::fail(saved.error());

    constexpr int kMaxSteps = 100000;
    Registers cur = saved.value();
    for (int step = 0; step < kMaxSteps; ++step) {
        if (isSyscallEntryStop(cur)) break;
        if (::ptrace(PTRACE_SINGLESTEP, tp, nullptr, nullptr) != 0) {
            return Result<long>::fail(makeError("PTRACE_SINGLESTEP (bootstrap)", errno));
        }
        if (!waitForTraceeStop(static_cast<u64>(tp))) {
            return Result<long>::fail(makeError(
                "tracee did not stop while hunting for a syscall instruction"));
        }
        auto next = m_process.registers();
        if (!next) return Result<long>::fail(next.error());
        cur = next.value();
        if (step == kMaxSteps - 1) {
            return Result<long>::fail(makeError(
                "bootstrap: no syscall instruction found within " +
                std::to_string(kMaxSteps) + " steps"));
        }
    }

    // We are stopped right before a syscall instruction. Overwrite the
    // register file so the kernel executes OUR syscall on the next step.
    Registers hijacked = cur;
    hijacked.syscallNumber = number;
    hijacked.args = {a1, a2, a3, a4, a5, a6};
    if (auto s = m_process.setRegisters(hijacked); !s) {
        return Result<long>::fail(s.error());
    }

    // Single-step: kernel executes our syscall, traps right after.
    if (::ptrace(PTRACE_SINGLESTEP, tp, nullptr, nullptr) != 0) {
        (void)m_process.setRegisters(saved.value());
        return Result<long>::fail(makeError("PTRACE_SINGLESTEP (boot exec)", errno));
    }
    if (!waitForTraceeStop(static_cast<u64>(tp))) {
        (void)m_process.setRegisters(saved.value());
        return Result<long>::fail(makeError(
            "tracee did not stop after executing bootstrapped syscall"));
    }
    const auto after = m_process.registers();
    if (!after) {
        (void)m_process.setRegisters(saved.value());
        return Result<long>::fail(after.error());
    }

    const long result = static_cast<long>(static_cast<u64>(after.value().result));

    // The bootstrapped syscall already completed; put the tracee's own
    // registers back (pc still points at the original syscall instruction,
    // which never ran). The target is left stopped and coherent.
    if (auto s = m_process.setRegisters(saved.value()); !s) {
        return Result<long>::fail(s.error());
    }
    return Result<long>::ok(result);
}

bool SyscallInjection::isSyscallEntryStop(const Registers& regs) const {
    // A syscall-ENTRY stop has pc pointing AT the syscall instruction
    // (x86-64 `syscall` = 0f 05, aarch64 `svc #0` = d4000001). A syscall
    // EXIT stop has pc already past it.
#if defined(MEMFORGE_ARCH_AARCH64)
    const auto word = m_process.peek(regs.pc);
    if (!word) return false;
    return (word.value() & 0xffe0001fULL) == 0xd4000001ULL;
#elif defined(MEMFORGE_ARCH_X86_64)
    const auto word = m_process.peek(regs.pc);
    if (!word) return false;
    return (word.value() & 0xffffULL) == 0x050fULL;
#else
    return false;
#endif
}

Result<long> SyscallInjection::execSyscall(u64 number, u64 a1, u64 a2, u64 a3,
                                           u64 a4, u64 a5, u64 a6) {
    if (m_trampoline == 0) {
        return Result<long>::fail(makeError("no trampoline page available"));
    }

    auto saved = m_process.registers();
    if (!saved) return Result<long>::fail(saved.error());

#if defined(MEMFORGE_ARCH_X86_64)
    // 1. write `syscall; ret` into the target.
    if (auto w = m_memory.writeExact(m_trampoline, kSyscallRetBytes); !w) {
        return Result<long>::fail(w.error());
    }
    // 2. plant the return address at the stack slot.
    const u64 slot = m_trampoline + kSlotOffset;
    const u64 rip = saved.value().pc;
    if (auto w = m_memory.writeExact(
            slot, std::span<const std::byte>(reinterpret_cast<const std::byte*>(&rip),
                                             sizeof(rip)));
        !w) {
        return Result<long>::fail(w.error());
    }
#elif defined(MEMFORGE_ARCH_AARCH64)
    // 1. write the assembled syscall trampoline.
    const auto trampBegin = memforge_tramp_syscall_begin;
    const auto trampEnd = memforge_tramp_syscall_end;
    const std::size_t trampSize = static_cast<std::size_t>(trampEnd - trampBegin);
    if (auto w = m_memory.writeExact(
            m_trampoline,
            std::span<const std::byte>(trampBegin, trampSize));
        !w) {
        return Result<long>::fail(w.error());
    }
    // 2. plant the return address below sp (ldr x30, [sp]).
    const u64 slot = m_trampoline + kSlotOffset;
    const u64 pc = saved.value().pc;
    if (auto w = m_memory.writeExact(
            slot, std::span<const std::byte>(reinterpret_cast<const std::byte*>(&pc),
                                             sizeof(pc)));
        !w) {
        return Result<long>::fail(w.error());
    }
#endif

    // 3. synthetic register file: pc -> trampoline, sp -> slot, nr + args.
    Registers r = saved.value();
    r.pc = m_trampoline;
    r.sp = m_trampoline + kSlotOffset;
    r.syscallNumber = number;
    r.args = {a1, a2, a3, a4, a5, a6};
    if (auto s = m_process.setRegisters(r); !s) return Result<long>::fail(s.error());

    // 4. single-step: kernel executes; we trap right after.
    if (::ptrace(PTRACE_SINGLESTEP, static_cast<pid_t>(m_process.pid()),
                 nullptr, nullptr) != 0) {
        (void)m_process.setRegisters(saved.value());
        return Result<long>::fail(makeError("PTRACE_SINGLESTEP (syscall)", errno));
    }
    if (waitForTrap(m_process.pid()) != 1) {
        (void)m_process.setRegisters(saved.value());
        return Result<long>::fail(makeError("tracee did not trap after syscall"));
    }

    auto after = m_process.registers();
    if (!after) {
        (void)m_process.setRegisters(saved.value());
        return Result<long>::fail(after.error());
    }
    const long result = static_cast<long>(static_cast<u64>(after.value().result));

    // 5. restore; tracee resumes at its own pc.
    if (auto s = m_process.setRegisters(saved.value()); !s) {
        return Result<long>::fail(s.error());
    }
    return Result<long>::ok(result);
}

Result<u64> SyscallInjection::remoteMmap(u64 size, int prot, int flags) {
    auto result = execSyscall(kSysMmap, 0, size, static_cast<u64>(prot),
                              static_cast<u64>(flags), static_cast<u64>(-1), 0);
    if (!result) return Result<u64>::fail(result.error());
    if (*result < 0) {
        return Result<u64>::fail(makeError("remote mmap failed (-errno " +
                                           std::to_string(-*result) + ")"));
    }
    return Result<u64>::ok(static_cast<u64>(*result));
}

Result<void> SyscallInjection::remoteMprotect(u64 address, u64 size, int prot) {
    auto result = execSyscall(kSysMprotect, address, size,
                              static_cast<u64>(prot));
    if (!result) return Result<void>::fail(result.error());
    if (*result < 0) {
        return Result<void>::fail(makeError("remote mprotect failed (-errno " +
                                            std::to_string(-*result) + ")"));
    }
    return Result<void>::ok();
}

Result<void> SyscallInjection::remoteMunmap(u64 address, u64 size) {
    auto result = execSyscall(kSysMunmap, address, size);
    if (!result) return Result<void>::fail(result.error());
    if (*result < 0) {
        return Result<void>::fail(makeError("remote munmap failed (-errno " +
                                            std::to_string(-*result) + ")"));
    }
    return Result<void>::ok();
}

Result<void> SyscallInjection::spawnThread(u64 entry, u64 arg1, u64 arg2) {
    if (m_trampoline == 0) {
        return Result<void>::fail(makeError("no trampoline page available"));
    }

    auto saved = m_process.registers();
    if (!saved) return Result<void>::fail(saved.error());

#if defined(MEMFORGE_ARCH_X86_64)
    // 1. clone trampoline + patch the absolute entry pointer.
    auto trampoline = kCloneTrampolineBytes;
    std::memcpy(trampoline.data() + kCloneEntryPatchOffset, &entry, sizeof(entry));
    if (auto w = m_memory.writeExact(m_trampoline, trampoline); !w) {
        return Result<void>::fail(w.error());
    }

    // 2. stack slot: [0]=return, [8]=arg2, [16]=arg1 (child pops arg1 first).
    const u64 slot = m_trampoline + kSlotOffset;
    struct Slot {
        u64 returnPc;
        u64 arg2;
        u64 arg1;
    } layout{saved.value().pc, arg2, arg1};
    if (auto w = m_memory.writeExact(
            slot, std::span<const std::byte>(reinterpret_cast<const std::byte*>(&layout),
                                             sizeof(layout)));
        !w) {
        return Result<void>::fail(w.error());
    }
#elif defined(MEMFORGE_ARCH_AARCH64)
    // 1. clone trampoline + patch the literal entry slot.
    const auto begin = memforge_tramp_clone_begin;
    const auto end = memforge_tramp_clone_end;
    const std::size_t size = static_cast<std::size_t>(end - begin);
    const u64 entryOffset = static_cast<u64>(memforge_tramp_entry_slot -
                                             memforge_tramp_clone_begin);
    if (auto w = m_memory.writeExact(
            m_trampoline, std::span<const std::byte>(begin, size));
        !w) {
        return Result<void>::fail(w.error());
    }
    const u64 targetSlot = m_trampoline + entryOffset;
    if (auto w = m_memory.writeExact(
            targetSlot, std::span<const std::byte>(reinterpret_cast<const std::byte*>(&entry),
                                                   sizeof(entry)));
        !w) {
        return Result<void>::fail(w.error());
    }

    // 2. stack slot: [0]=return, [8]=reserved, [16]=arg1, [24]=arg2.
    const u64 slot = m_trampoline + kSlotOffset;
    struct Slot {
        u64 returnPc;
        u64 reserved;
        u64 arg1;
        u64 arg2;
    } layout{saved.value().pc, 0, arg1, arg2};
    if (auto w = m_memory.writeExact(
            slot, std::span<const std::byte>(reinterpret_cast<const std::byte*>(&layout),
                                             sizeof(layout)));
        !w) {
        return Result<void>::fail(w.error());
    }
#endif

    // 3. synthetic register file: same ABI on both arches.
    Registers r = saved.value();
    r.pc = m_trampoline;
    r.sp = m_trampoline + kSlotOffset;
    r.syscallNumber = kSysClone;
#if defined(MEMFORGE_ARCH_X86_64)
    // x86 trampoline: child pops rdi/rsi straight off its new stack, so the
    // child gets sp = slot+16 (arg1/arg2 start right there).
    constexpr u64 kChildStackDelta = 16U;
#else
    // aarch64 trampoline loads args at [sp,#16]/[sp,#24], so the child stack
    // must start exactly at the slot base.
    constexpr u64 kChildStackDelta = 0U;
#endif
    r.args = {kCloneThreadFlags, r.sp + kChildStackDelta, 0, 0, 0, 0};
    if (auto s = m_process.setRegisters(r); !s) return Result<void>::fail(s.error());

    // 4. single-step: kernel clones the thread; parent traps, child exits.
    if (::ptrace(PTRACE_SINGLESTEP, static_cast<pid_t>(m_process.pid()),
                 nullptr, nullptr) != 0) {
        (void)m_process.setRegisters(saved.value());
        return Result<void>::fail(makeError("PTRACE_SINGLESTEP (clone)", errno));
    }
    // The spawned payload may terminate the whole process group (exit_group
    // in the payload) before the parent's single-step trap is delivered; the
    // tracee then disappears with the exit status instead of trapping. Both
    // outcomes mean the clone ran (see waitForTrap's return contract).
    long exitStatus = 0;
    const int trap = waitForTrap(m_process.pid(), &exitStatus);
    if (trap == 1) {
        // Parent trapped normally: restore it; child continues on its own.
        if (auto s = m_process.setRegisters(saved.value()); !s) {
            return Result<void>::fail(s.error());
        }
        return Result<void>::ok();
    }
    if (trap == 2) {
        // Tracee exited while our syscall was in flight (payload's
        // exit_group). Nothing to restore; record what the kernel reaped.
        m_lastExitStatus = exitStatus;
        return Result<void>::ok();
    }
    (void)m_process.setRegisters(saved.value());
    return Result<void>::fail(makeError("tracee did not trap after clone"));
}

}  // namespace memforge