# Changelog

## [0.4.0] - 2026-08-08

- GNU hash symbol lookup rewritten for glibc ≥ 2.39 `_dl_new_hash`
  (32-bit djb2) semantics: bucket indexing, bloom probe
  (`(h >> 6) % bloom_size`, `h & 63`, `(h >> bloom_shift) & 63`) and
  chain walking now match the live libc of a target process exactly.
- Fixed dynamic-table pointer handling: `DT_SYMTAB` / `DT_STRTAB` /
  `DT_GNU_HASH` / `DT_HASH` entries are already relocated absolute
  addresses in memory; no more double base-adding.
- Generated `memforge/version.hpp` from `project(VERSION ...)` at
  configure time; exposed via `memforge::Version`.
- Added README, LICENSE (MIT), and this changelog; CI (GCC strict +
  Clang sanitized) on GitHub Actions.
- Verified against `readelf -Ws` of Ubuntu 24.04 aarch64 `libc.so.6`
  (`memcpy`, `getpid`, `malloc` resolve to exact addresses).
- Test suite hardened: `ElfResolver.ResolvedOffsetsMatchDladdr` was
  broken for the IFUNC `memcpy` (dladdr yields the resolved
  implementation, never `st_value`; now uses plain `malloc`), and the
  injection marker test kept exec-ing `/bin/dd`, which drops the shared
  MAP_ANON marker mapping (SIGSEGV in target); child now stays in the
  fork image. Full suite 20/20 green.

## [0.3.0] - (previous iteration)

- Process memory three-layer fallback chain
  (`/proc/<pid>/mem` → `process_vm_*` → ptrace).
- Coalesced VMA map from `/proc/<pid>/maps`.
- AArch64 / x86-64 injection payloads and trampolines.
- Attach/detach lifecycle and `zero_memory` hygiene helper.