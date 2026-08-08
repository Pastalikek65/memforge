// End-to-end self check: forks a sleeping child, injects the exit(42)
// payload as a remote thread, and verifies the child died with status 42.
// Exercises the entire chain: ptrace attach, remote mmap, payload write,
// RW->RX rotation, clone-based remote thread, exit observation.

#include <cstdio>
#include <sys/wait.h>
#include <unistd.h>

#include "memforge/injector.hpp"

namespace {

constexpr int kExpectedExitCode = 42;

int run() {
    const pid_t child = ::fork();
    if (child < 0) {
        std::perror("fork");
        return 1;
    }
    if (child == 0) {
        // Child: idle until injected.
        for (;;) {
            ::pause();
        }
    }

    auto injector = memforge::Injector::open(static_cast<unsigned long long>(child));
    if (!injector) {
        std::fprintf(stderr, "attach to %d failed: %s\n", child,
                     injector.error().what().c_str());
        ::kill(child, SIGKILL);
        return 1;
    }

    auto payload = memforge::payloadExit42();
    std::printf("[*] deploying %zu-byte payload into pid %d\n",
                payload.size(), child);
    auto& inj = *injector;
    auto region = inj.deployAndRun(payload);
    if (!region) {
        std::fprintf(stderr, "deploy failed: %s\n", region.error().what().c_str());
        ::kill(child, SIGKILL);
        return 1;
    }

    // The remote thread runs exit_group(42); wait for the child to die.
    int status = 0;
    if (::waitpid(child, &status, 0) != child) {
        std::perror("waitpid");
        return 1;
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != kExpectedExitCode) {
        std::fprintf(stderr, "FAIL: child exited with status %d (expected %d)\n",
                     WIFEXITED(status) ? WEXITSTATUS(status) : -1, kExpectedExitCode);
        return 1;
    }

    std::printf("OK: injected thread terminated child with exit status %d\n",
                static_cast<int>(kExpectedExitCode));
    return 0;
}

}  // namespace

int main() { return run(); }