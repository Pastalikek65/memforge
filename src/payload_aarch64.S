# AArch64 payload fragments embedded into the memforge library.
# Position-independent, no libc, same semantics as the x86-64 variants:
# both terminate the thread group (exit_group) so the tracer observes the
# exit status exactly.

.section .text

# ---------------------------------------------------------------------------
# memforge_payload_exit42
#   x8 = 94 (__NR_exit_group); x0 = 42; svc #0
# ---------------------------------------------------------------------------
.globl memforge_payload_exit42_begin
.globl memforge_payload_exit42_end
.type memforge_payload_exit42_begin, @object
.p2align 2
memforge_payload_exit42_begin:
    mov w0, #42
    mov x8, #94
    svc #0
memforge_payload_exit42_end:
    nop

# ---------------------------------------------------------------------------
# memforge_payload_write_marker
#   *(uint64_t*)(x0) = x1 ; exit_group(0)
#   (x0 gets arg1, x1 gets arg2 from the clone trampoline)
# ---------------------------------------------------------------------------
.globl memforge_payload_write_begin
.globl memforge_payload_write_end
.type memforge_payload_write_begin, @object
.p2align 2
memforge_payload_write_begin:
    str x1, [x0]
    mov w0, #0
    mov x8, #94
    svc #0
memforge_payload_write_end:
    nop

.section .note.GNU-stack,"",@progbits
