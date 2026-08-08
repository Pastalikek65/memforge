# memforge

**Process memory analysis, code injection and memory-hygiene toolkit for Linux (x86-64 / AArch64, C++20).**

memforge is a small, modern C++20 library for working with the address space of
other processes on Linux. It reads and writes remote memory through a
three-layer fallback chain (`/proc/<pid>/mem` → `process_vm_readv/writev` →
ptrace), resolves symbols from a live target's ELF dynamic tables, and can
inject short code payloads via arch-specific trampolines.

## Features

- **Remote memory I/O** — `ProcessMemory` with a 3-layer fallback channel, batch
  reads and partial-progress reporting.
- **Symbol resolution** — resolves names against a live process's own `.dynsym`
  using SysV *and* GNU hash tables (including the glibc ≥ 2.39 `_dl_new_hash`
  algorithm), with per-process caching.
- **Code injection** — arch-specific `AArch64` / `x86-64` payload assembly plus
  syscall-level helpers (`syscall_injection.h`).
- **VMA mapping** — coalesced virtual-memory-region map with protection flags,
  backing-file and anon detection.
- **Lifecycle support** — process attach/detach, resume, and zero the memory of a
  process (`zero_memory`).
- **Strict diagnostics** — warnings-as-errors builds, optional ASan+UBSan,
  gtest-based unit and ptrace-based integration tests.

## Build

```sh
cmake -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel
ctest --test-dir build --output-on-failure
```

Options:

| Flag | Default | Effect |
|---|---|---|
| `MEMFORGE_ENABLE_WARNINGS` | ON | strict warnings as errors |
| `MEMFORGE_ENABLE_SANITIZERS` | OFF | ASan + UBSan build |
| `MEMFORGE_ENABLE_INTEGRATION_TESTS` | ON | ptrace-based tests |
| `MEMFORGE_BUILD_EXAMPLES` | ON | example binaries |
| `MEMFORGE_BUILD_TESTS` | ON | gtest unit + integration tests |

## Usage

```cpp
#include <cstdio>
#include "memforge/process.hpp"
#include "memforge/process_memory.hpp"
#include "memforge/symbol_resolver.hpp"

int main() {
    memforge::Process proc(12345);                       // attach to pid
    memforge::ProcessMemory mem(proc);

    memforge::SymbolResolver resolver(mem, proc.baseAddress());
    if (auto addr = resolver.resolve("malloc")) {        // exact .dynsym lookup
        std::printf("malloc @ 0x%zx\n", *addr);
    }
    return 0;
}
```

Full examples live in [`examples/`](examples/): `memforge-dump-regions` dumps a
target's coalesced VMA map, `memforge-selfcheck` exercises the library against
its own process.

## Supported platforms

- Linux, x86-64 **or** AArch64 (one per build; see `platform.hpp`).
- glibc ≥ 2.39 `_dl_new_hash` GNU hash tables are handled natively.

## Tests

`tests/` contains unit tests (ELF hash + resolver) and integration tests that
attach to a forked child, resolve libc symbols live, and verify round-trip
reads/writes.

## Versioning

`project(VERSION 0.4.0)` in `CMakeLists.txt` is the single source of truth;
`memforge/version.hpp` is generated from it at configure time and exposes
`memforge::Version::string` ("0.4.0").

## Project layout

```
include/memforge/   public headers
src/                implementation + arch payload/trampoline assembly
examples/           sample binaries
tests/              gtest + integration tests
cmake/              compiler-warning hygiene
```