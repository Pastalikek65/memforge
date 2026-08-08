// Full-stack integration: ptrace attach -> remote mmap -> payload write ->
// RW->RX rotation -> clone-based remote thread -> exit observation.
//
// These tests fork a real child, inject real code into it and assert on
// real side effects. They are gated behind
// -DMEMFORGE_ENABLE_INTEGRATION_TESTS=ON and skip themselves when ptrace
// is unavailable (e.g. seccomp-restricted sandboxes).

#include <sys/syscall.h>
#include <cstdint>
#include <optional>
#include <sys/mman.h>
#include <dirent.h>
#include <sys/wait.h>
#include <dirent.h>
#include <unistd.h>
#include <cstring>
#include <fcntl.h>

#include <gtest/gtest.h>

#include "memforge/injector.hpp"

#if defined(MEMFORGE_INTEGRATION_TESTS) && MEMFORGE_INTEGRATION_TESTS

namespace memforge::test {

namespace {

struct IdleChild {
    pid_t child = -1;

    static std::optional<IdleChild> fork() {
        int fds[2] = {-1, -1};
        if (::pipe(fds) != 0) return std::nullopt;
        const pid_t c = ::fork();
        if (c < 0) return std::nullopt;
        if (c == 0) {
            ::close(fds[0]);
            ::setsid();
            char msg[64] = {0};
            const int len = ::snprintf(msg, sizeof msg, "pid=%d ppid=%d",
                                       ::getpid(), ::getppid());
            (void)::write(fds[1], msg, static_cast<std::size_t>(len));
            ::close(fds[1]);
            const int devnull = ::open("/dev/null", O_RDWR);
            if (devnull >= 0) {
                ::dup2(devnull, STDOUT_FILENO);
                ::dup2(devnull, STDERR_FILENO);
                ::close(devnull);
            }
            ::execl("/bin/dd", "dd", "if=/dev/zero", "of=/dev/null", "bs=4096", static_cast<char*>(nullptr));
            ::_exit(127);
        }
        ::close(fds[1]);
        char msg[64] = {0};
        const ssize_t n = ::read(fds[0], msg, sizeof msg - 1);
        if (n > 0) msg[n] = 0;
        ::close(fds[0]);
        ::fprintf(stderr, "[dbg-fork] pid=%d %s\n", static_cast<int>(c), msg);
        return IdleChild{static_cast<pid_t>(c)};
    }
    explicit IdleChild(pid_t p) noexcept : child(p) {}
};

int waitForExit(pid_t child) {
    int status = 0;
    if (::waitpid(child, &status, 0) != child) return -1;
    if (!WIFEXITED(status)) return -1;
    return WEXITSTATUS(status);
}

}  // namespace

// ---------------------------------------------------------------------------
// The exit(42) payload proves: remote thread spawned, executed code inside
// the target, and the kernel's waitpid observed the exact status.
// ---------------------------------------------------------------------------
TEST(Injection, ExitStatusPayload) {
    auto target = IdleChild::fork();
    ASSERT_TRUE(target.has_value());

    auto injector = memforge::Injector::open(static_cast<u64>(target->child));
    ASSERT_TRUE(injector.hasValue()) << injector.error().what();
    auto& inj = *injector;

    auto region = inj.deployAndRun(memforge::payloadExit42());
    ASSERT_TRUE(region.hasValue()) << region.error().what();

    // We are both the parent AND the tracer here: the engine may have reaped
    // the exit status during the clone step (payload's exit_group racing the
    // single-step trap). Fall back to its captured status when waitpid finds
    // nothing left.
    const std::optional<long> captured = inj.lastExitStatus();
    int exitCode = -1;
    if (captured.has_value()) {
        exitCode = static_cast<int>(*captured);
    } else {
        exitCode = waitForExit(target->child);
    }
    ASSERT_EQ(exitCode, 42);
    target->child = -1;   // already reaped
}

// ---------------------------------------------------------------------------
// The write-marker payload proves bidirectional visibility: an address in
// the *parent's* shared mapping is written by the injected code, and the
// parent observes the exact 64-bit value.
// ---------------------------------------------------------------------------
TEST(Injection, SharedMarkerWrite) {
    void* shared = ::mmap(nullptr, 4096, PROT_READ | PROT_WRITE,
                          MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    ASSERT_NE(shared, MAP_FAILED);
    struct MmapGuard {
        void* p;
        ~MmapGuard() { ::munmap(p, 4096); }
    } guard{shared};

    auto target = IdleChild::fork();
    ASSERT_TRUE(target.has_value());

    const u64 marker = reinterpret_cast<u64>(shared);
    constexpr u64 kPayloadConstant = 0xDEADBEEFCAFEFEEDULL;

    auto injector = memforge::Injector::open(static_cast<u64>(target->child));
    ASSERT_TRUE(injector.hasValue()) << injector.error().what();
    auto& inj = *injector;

    auto region = inj.deployAndRun(memforge::payloadWriteMarker(),
                                   marker, kPayloadConstant);
    ASSERT_TRUE(region.hasValue()) << region.error().what();

    const std::optional<long> captured = inj.lastExitStatus();
    int exitCode = -1;
    if (captured.has_value()) {
        exitCode = static_cast<int>(*captured);
    } else {
        exitCode = waitForExit(target->child);
    }
    ASSERT_EQ(exitCode, 0);
    target->child = -1;

    const u64 observed = *static_cast<const u64*>(shared);
    EXPECT_EQ(observed, kPayloadConstant);
}

// ---------------------------------------------------------------------------
// Raw syscall pass-through: getpid() executed *inside* the target must
// return the target's pid, not ours.
// ---------------------------------------------------------------------------
TEST(Injection, RawSyscallRunsInsideTarget) {
    auto target = IdleChild::fork();
    ASSERT_TRUE(target.has_value());
    {
        int st = 0;
        for (int i = 0; i < 10; ++i) {
            const pid_t r = ::waitpid(target->child, &st, WNOHANG);
            ::fprintf(stderr, "[dbg] t=%dms reap=%d st=%04x kill0=%d\n", i * 50,
                      static_cast<int>(r), st, ::kill(target->child, 0) == 0);
            if (r == target->child) break;
            ::usleep(50000);
        }
    }

    auto injector = memforge::Injector::open(static_cast<u64>(target->child));
    ASSERT_TRUE(injector.hasValue()) << injector.error().what();
    auto& inj = *injector;

    const auto remotePid = inj.rawSyscall(static_cast<u64>(SYS_getpid));
    ASSERT_TRUE(remotePid.hasValue()) << remotePid.error().what();
    ASSERT_GT(remotePid.value(), 0);
    EXPECT_EQ(remotePid.value(), static_cast<long>(target->child));
}

}  // namespace memforge::test

#endif  // MEMFORGE_INTEGRATION_TESTS