#include "memforge/process.hpp"

#include <cerrno>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <string>
#include <elf.h>
#include <sys/ptrace.h>
#include <sys/uio.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <unistd.h>

namespace memforge {

namespace {

bool waitForStopped(u64 pid) {
    constexpr int kTimeoutMs = 3000;
    int total = 0;
    while (total < kTimeoutMs) {
        int status = 0;
        const pid_t r =
            ::waitpid(static_cast<pid_t>(pid), &status, WNOHANG | WUNTRACED);
        if (r == static_cast<pid_t>(pid)) {
            if (WIFSTOPPED(status)) return true;
            return false;
        }
        if (r < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        ::usleep(5000);
        total += 5;
    }
    ::fprintf(stderr, "[dbg] waitForStopped: no stop within %dms\n", kTimeoutMs);
    return false;
}

}  // namespace

Result<bool> isProcessVisible(u64 pid) {
    const std::string path = "/proc/" + std::to_string(pid) + "/maps";
    // Under proot-based sandboxes the translated /proc may fail to list a
    // just-forked sibling even though it runs; probe generously and fall
    // back to a kill(0) liveness check before declaring the target lost.
    for (int attempt = 0; attempt < 40 + 120; ++attempt) {
        const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
        if (fd >= 0) {
            ::close(fd);
            return Result<bool>::ok(true);
        }
        if (errno == EINTR) continue;
        if (attempt >= 39 && attempt <= 43 && ::kill(static_cast<pid_t>(pid), 0) == 0) {
            return Result<bool>::ok(true);
        }
        if (attempt < 39) ::usleep(5000);
        if (attempt == 0 || (attempt >= 39 && attempt <= 43)) {
            int st = 0;
            const pid_t w = ::waitpid(static_cast<pid_t>(pid), &st, WNOHANG | WUNTRACED);
            ::fprintf(stderr, "[dbg] isProcessVisible(%llu) attempt %d errno=%d %s kill=%d waitpid=%d st=%04x\n",
                      static_cast<unsigned long long>(pid), attempt, errno, ::strerror(errno),
                      ::kill(static_cast<pid_t>(pid), 0) == 0, w, st);
        }
    }
    return Result<bool>::fail(makeError("target " + path + " is not visible", errno));
}

// ---------------------------------------------------------------------------
// attach/detach
// ---------------------------------------------------------------------------

Result<Process> Process::open(u64 pid, TraceMode mode) {
    {
        auto visible = isProcessVisible(pid);
        if (!visible) {
            return Result<Process>::fail(makeError(
                "target pid " + std::to_string(pid) +
                " rejected: " + visible.error().what()));
        }
    }

    if (mode == TraceMode::Seize) {
        // Non-intrusive path: PTRACE_SEIZE + PTRACE_INTERRUPT. The tracee
        // never receives a signal; its stop is a clean ptrace event stop.
        if (::ptrace(PTRACE_SEIZE, static_cast<pid_t>(pid), nullptr, nullptr) == 0) {
            if (::ptrace(PTRACE_INTERRUPT, static_cast<pid_t>(pid), nullptr, nullptr) != 0) {
                ::ptrace(PTRACE_DETACH, static_cast<pid_t>(pid), nullptr, nullptr);
                return Result<Process>::fail(makeError("PTRACE_INTERRUPT failed", errno));
            }
            if (!waitForStopped(pid)) {
                ::ptrace(PTRACE_DETACH, static_cast<pid_t>(pid), nullptr, nullptr);
                return Result<Process>::fail(makeError("tracee never reached stopped state"));
            }
            return Result<Process>::ok(Process(pid, true));
        }
        // Seize may fail with ESRCH/EPERM/EINVAL; fall through to ATTACH.
        if (errno != ESRCH && errno != EPERM && errno != EINVAL) {
            return Result<Process>::fail(makeError("PTRACE_SEIZE failed", errno));
        }
    }

    // Classic path: PTRACE_ATTACH delivers SIGSTOP implicitly.
    if (::ptrace(PTRACE_ATTACH, static_cast<pid_t>(pid), nullptr, nullptr) != 0) {
        return Result<Process>::fail(makeError("PTRACE_ATTACH failed", errno));
    }
    if (!waitForStopped(pid)) {
        ::ptrace(PTRACE_DETACH, static_cast<pid_t>(pid), nullptr, nullptr);
        return Result<Process>::fail(makeError("tracee did not stop after ATTACH"));
    }
    return Result<Process>::ok(Process(pid, true));
}

Process::Process(Process&& other) noexcept
    : m_pid(other.m_pid), m_attached(other.m_attached) {
    other.m_pid = 0;
    other.m_attached = false;
}

Process& Process::operator=(Process&& other) noexcept {
    if (this != &other) {
        if (m_attached) {
            ::ptrace(PTRACE_DETACH, static_cast<pid_t>(m_pid), nullptr, nullptr);
        }
        m_pid = other.m_pid;
        m_attached = other.m_attached;
        other.m_pid = 0;
        other.m_attached = false;
    }
    return *this;
}

Process::~Process() {
    if (m_attached) {
        ::ptrace(PTRACE_DETACH, static_cast<pid_t>(m_pid), nullptr, nullptr);
    }
}

Result<void> Process::interruptAndWait() {
    if (!m_attached) {
        return Result<void>::fail(makeError("process not attached"));
    }
    if (::ptrace(PTRACE_INTERRUPT, static_cast<pid_t>(m_pid), nullptr, nullptr) != 0) {
        if (errno == EIO) return Result<void>::ok();  // already stopped
        return Result<void>::fail(makeError("PTRACE_INTERRUPT failed", errno));
    }
    if (!waitForStopped(m_pid)) {
        return Result<void>::fail(makeError("tracee did not report stop"));
    }
    return Result<void>::ok();
}

// ---------------------------------------------------------------------------
// registers (architecture-neutral)
// ---------------------------------------------------------------------------

Result<Registers> Process::registers() const {
    Registers out{};

#if defined(MEMFORGE_ARCH_X86_64)
    user_regs_struct native{};
    {
        iovec io{&native, sizeof(native)};
        if (::ptrace(PTRACE_GETREGSET, static_cast<pid_t>(m_pid),
                     reinterpret_cast<void*>(NT_PRSTATUS), &io) != 0) {
            return Result<Registers>::fail(makeError("PTRACE_GETREGSET failed", errno));
        }
    }
    out.pc = native.rip;
    out.sp = native.rsp;
    out.syscallNumber = native.orig_rax;
    out.args = {native.rdi, native.rsi, native.rdx, native.r10, native.r8, native.r9};
    out.result = native.rax;
#elif defined(MEMFORGE_ARCH_AARCH64)
    user_regs_struct native{};
    {
        iovec io{&native, sizeof(native)};
        if (::ptrace(PTRACE_GETREGSET, static_cast<pid_t>(m_pid),
                     reinterpret_cast<void*>(NT_PRSTATUS), &io) != 0) {
            return Result<Registers>::fail(makeError("PTRACE_GETREGSET failed", errno));
        }
    }
    out.pc = native.pc;
    out.sp = native.sp;
    // aarch64 syscall number rides in x8, results come back in x0.
    out.syscallNumber = native.regs[8];
    for (u32 i = 0; i < 6; ++i) out.args[i] = native.regs[i];
    out.result = native.regs[0];
#else
#error "no architecture backend for register file"
#endif
    return Result<Registers>::ok(out);
}

Result<void> Process::setRegisters(const Registers& regs) const {
#if defined(MEMFORGE_ARCH_X86_64)
    user_regs_struct native{};
    {
        iovec io{&native, sizeof(native)};
        if (::ptrace(PTRACE_GETREGSET, static_cast<pid_t>(m_pid),
                     reinterpret_cast<void*>(NT_PRSTATUS), &io) != 0) {
            return Result<void>::fail(makeError("PTRACE_GETREGSET (read) failed", errno));
        }
    }
    native.rip = regs.pc;
    native.rsp = regs.sp;
    native.orig_rax = regs.syscallNumber;
    native.rax = regs.syscallNumber;
    native.rdi = regs.args[0];
    native.rsi = regs.args[1];
    native.rdx = regs.args[2];
    native.r10 = regs.args[3];
    native.r8 = regs.args[4];
    native.r9 = regs.args[5];
    {
        iovec io{&native, sizeof(native)};
        if (::ptrace(PTRACE_SETREGSET, static_cast<pid_t>(m_pid),
                     reinterpret_cast<void*>(NT_PRSTATUS), &io) != 0) {
            return Result<void>::fail(makeError("PTRACE_SETREGSET failed", errno));
        }
    }
#elif defined(MEMFORGE_ARCH_AARCH64)
    user_regs_struct native{};
    {
        iovec io{&native, sizeof(native)};
        if (::ptrace(PTRACE_GETREGSET, static_cast<pid_t>(m_pid),
                     reinterpret_cast<void*>(NT_PRSTATUS), &io) != 0) {
            return Result<void>::fail(makeError("PTRACE_GETREGSET (read) failed", errno));
        }
    }
    native.pc = regs.pc;
    native.sp = regs.sp;
    native.regs[8] = regs.syscallNumber;
    for (u32 i = 0; i < 6; ++i) native.regs[i] = regs.args[i];
    {
        iovec io{&native, sizeof(native)};
        if (::ptrace(PTRACE_SETREGSET, static_cast<pid_t>(m_pid),
                     reinterpret_cast<void*>(NT_PRSTATUS), &io) != 0) {
            return Result<void>::fail(makeError("PTRACE_SETREGSET failed", errno));
        }
    }
#else
#error "no architecture support for register file"
#endif
    return Result<void>::ok();
}

// ---------------------------------------------------------------------------
// word access
// ---------------------------------------------------------------------------

Result<u64> Process::peek(u64 address) const {
    errno = 0;
    const long value = ::ptrace(PTRACE_PEEKDATA, static_cast<pid_t>(m_pid),
                                reinterpret_cast<void*>(static_cast<std::uintptr_t>(address)),
                                nullptr);
    if (value == -1 && errno != 0) {
        return Result<u64>::fail(makeError("PTRACE_PEEKDATA failed", errno));
    }
    return Result<u64>::ok(static_cast<u64>(value));
}

Result<void> Process::poke(u64 address, u64 data) const {
    if (::ptrace(PTRACE_POKEDATA, static_cast<pid_t>(m_pid),
                 reinterpret_cast<void*>(static_cast<std::uintptr_t>(address)),
                 reinterpret_cast<void*>(data)) != 0) {
        return Result<void>::fail(makeError("PTRACE_POKEDATA failed", errno));
    }
    return Result<void>::ok();
}

Result<void> Process::detach() noexcept {
    if (!m_attached) return Result<void>::ok();
    const long r = ::ptrace(PTRACE_DETACH, static_cast<pid_t>(m_pid), nullptr, nullptr);
    m_attached = false;
    if (r != 0) {
        return Result<void>::fail(makeError("PTRACE_DETACH failed", errno));
    }
    return Result<void>::ok();
}

}  // namespace memforge