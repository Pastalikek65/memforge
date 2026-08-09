// Ends-to-end validation of the dynamic symbol resolver against a live
// forked child: the resolved offset of libc symbols inside the child must
// match dladdr()-derived offsets inside the (same libc) parent.

#include <cstdint>
#include <dlfcn.h>
#include <ctime>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <string>
#include <sys/wait.h>
#include <unistd.h>
#include <cerrno>
#include <vector>

#include <gtest/gtest.h>

#include "memforge/injector.hpp"

// The tests in this translation unit are ptrace-based integration tests:
// they fork a live child and resolve symbols in its remote address space,
// which is meaningless (and far too slow) under a sanitizer build. Gate
// them behind the same flag as integration_test.cpp rather than treat
// sanitizer runs as a second, slower copy of the same suite.
#if defined(MEMFORGE_INTEGRATION_TESTS)

namespace memforge::test {

namespace {

struct InjectionTarget {
    pid_t child = -1;

    explicit InjectionTarget(pid_t c) : child(c) {}

    static std::optional<InjectionTarget> forkIdleChild() {
        const pid_t child = ::fork();
        if (child < 0) return std::nullopt;
        if (child == 0) {
            for (;;) ::pause();
        }
        return InjectionTarget{child};
    }

    // The prvalue is materialized into a temporary before the move into
    // the caller's optional; without stealing the child the temporary's
    // destructor would SIGKILL the child right after fork().
    InjectionTarget(InjectionTarget&& other) noexcept : child(other.child) {
        other.child = -1;
    }
    InjectionTarget& operator=(InjectionTarget&& other) noexcept {
        child = other.child;
        other.child = -1;
        return *this;
    }
    InjectionTarget(const InjectionTarget&) = delete;
    InjectionTarget& operator=(const InjectionTarget&) = delete;

    ~InjectionTarget() {
        if (child > 0) {
            ::kill(child, SIGKILL);
            ::waitpid(child, nullptr, 0);
        }
    }
};

// Computes the st_value offset of |symbol| within our own process image
// using dladdr: address(base) => offset.
std::optional<u64> localSymbolOffset(const char* symbol) {
    void* address = ::dlsym(RTLD_DEFAULT, symbol);
    if (address == nullptr) return std::nullopt;

    Dl_info info{};
    if (::dladdr(address, &info) == 0 || info.dli_fbase == nullptr) {
        return std::nullopt;
    }
    const std::uintptr_t delta =
        reinterpret_cast<std::uintptr_t>(address) -
        reinterpret_cast<std::uintptr_t>(info.dli_fbase);
    return static_cast<u64>(delta);
}

}  // namespace

TEST(ElfResolver, DebugHelperOptional) {
    std::optional<InjectionTarget> target = InjectionTarget::forkIdleChild();
    ASSERT_TRUE(target.has_value());
    int st = 0;
    pid_t r = waitpid(target->child, &st, WNOHANG | WUNTRACED);
    fprintf(stderr, "[probe] helper-optional child=%d waitpid=%d st=%04x kill=%d errno=%d\n",
            target->child, r, st, ::kill(target->child, 0) == 0, errno);
}

TEST(ElfResolver, ResolvedOffsetsMatchDladdr) {
    auto target = InjectionTarget::forkIdleChild();
    ASSERT_TRUE(target.has_value()) << "fork failed";

    auto injector = memforge::Injector::open(static_cast<u64>(target->child));
    ASSERT_TRUE(injector.hasValue()) << injector.error().what();

    for (const char* symbol : {"malloc", "dlopen", "getpid"}) {
        const auto remote = (*injector).resolveLibcSymbol(symbol);
        ASSERT_TRUE(remote.hasValue()) << symbol << ": " << remote.error().what();

        const auto local = localSymbolOffset(symbol);
        ASSERT_TRUE(local.has_value()) << symbol << ": dlsym lookup failed";

        // remote address - libc base == st_value, and st_value must match
        // the offset computed from our own loaded libc image.
        const u64 libcBase = (*injector).libcBase();
        ASSERT_NE(libcBase, 0);
        const u64 remoteOffset = remote.value() - libcBase;
        EXPECT_EQ(remoteOffset, local.value())
            << "offset mismatch for " << symbol;
    }
}

TEST(ElfResolver, UnknownSymbolReturnsError) {
    auto target = InjectionTarget::forkIdleChild();
    ASSERT_TRUE(target.has_value());
    fprintf(stderr, "[probe] open on child=%d\n", target->child);
    sleep(1);
    if (::access("/tmp/chtag", F_OK) == 0) fprintf(stderr, "[probe] child tag EXISTS\n");
    int st0 = 0;
    pid_t r0 = ::waitpid(target->child, &st0, WNOHANG | WUNTRACED);
    fprintf(stderr, "[probe] after sleep: waitpid=%d st=%04x\n", r0, st0);
    errno = 0;
    int fd = ::open(("/proc/" + std::to_string(target->child) + "/maps").c_str(), O_RDONLY);
    fprintf(stderr, "[probe] direct open: %s (errno %d %s)\n", fd >= 0 ? "OK" : "FAIL", errno, ::strerror(errno));
    if (fd >= 0) ::close(fd);
    int st = 0;
    pid_t r = ::waitpid(target->child, &st, WNOHANG | WUNTRACED);
    fprintf(stderr, "[probe] waitpid=%d errno=%d st=%04x kill=%d\n", r, errno, st, ::kill(target->child, 0) == 0);

    auto injector = memforge::Injector::open(static_cast<u64>(target->child));
    ASSERT_TRUE(injector.hasValue());

    const auto missing = (*injector).resolveLibcSymbol(
        "memforge_symbol_that_does_not_exist_0xCAFE");
    EXPECT_FALSE(missing.hasValue());
}

}  // namespace memforge::test

TEST(ElfResolver, DebugForkProbe) {
    pid_t c = fork();
    ASSERT_GE(c, 0);
    if (c == 0) { for (;;) ::pause(); }
    fprintf(stderr, "[probe] forked child=%d\n", c);
    for (int i = 0; i < 5; ++i) {
        int st = 0;
        pid_t r = waitpid(c, &st, WNOHANG | WUNTRACED);
        fprintf(stderr, "[probe] %d: waitpid=%d errno=%d st=%x kill=%d\n", i, r, errno, st, kill(c, 0) == 0);
        usleep(20000);
    }
    kill(c, SIGKILL);
    waitpid(c, nullptr, 0);
}

#endif  // MEMFORGE_INTEGRATION_TESTS
