# AArch64 trampolines for the memforge syscall engine.
#
# Both fragments are position-independent and written to an RWX page that
# lives inside the *target* process. The C++ side patches the entry slot
# before every spawn.

.section .text

# ---------------------------------------------------------------------------
# syscall trampoline
#   svc #0              ; kernel executes the syscall in x8, args in x0..x5
#   ldr x30, [sp]       ; parent return address (planted by the C++ side)
#   ret
# ---------------------------------------------------------------------------
.p2align 2
.globl memforge_tramp_syscall_begin
.globl memforge_tramp_syscall_end
.type memforge_tramp_syscall_begin, @object
memforge_tramp_syscall_begin:
    svc #0
    ldr x30, [sp]
    ret
memforge_tramp_syscall_end:

# ---------------------------------------------------------------------------
# clone trampoline
#
#   svc #0              ; clone(flags=x0, child_stack=x1, ...)
#   cmp x0, #0          ; child gets 0, parent gets child tid
#   b.ne 1f             ; parent -> restore LR and return
#   ldp x0, x1, [sp,#16]; child: pick up arg1, arg2 from its stack slot
#   ldr x30, slot       ; offloaded entry address (patched at spawn time)
#   ret                 ; -> payload entry
# 1: ldr x30, [sp]
#   ret
#
# Stack slot layout used by the engine (all inside the trampoline page):
#   [sp+0 ] parent return address
#   [sp+8 ] reserved
#   [sp+16] arg1  (child rdi equivalent)
#   [sp+24] arg2  (child rsi equivalent)
# ---------------------------------------------------------------------------
.p2align 2
.globl memforge_tramp_clone_begin
.globl memforge_tramp_clone_end
.type memforge_tramp_clone_begin, @object
memforge_tramp_clone_begin:
    svc #0
    cmp x0, #0
    b.ne 1f
    ldp x0, x1, [sp, #16]
    ldr x30, memforge_tramp_entry_slot
    ret
1:
    ldr x30, [sp]
    ret
memforge_tramp_clone_end:

# Entry-pointer slot: the engine writes the payload address here before
# every spawn. 8-byte aligned on purpose.
.p2align 3
.globl memforge_tramp_entry_slot
.type memforge_tramp_entry_slot, @object
memforge_tramp_entry_slot:
    .quad 0

.section .note.GNU-stack,"",@progbits
