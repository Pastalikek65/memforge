# x86-64 payload fragments embedded into the memforge library.
#
# Both payloads are position-independent, rely on no libc and kill the
# thread group they run in (exit_group) — which is precisely what makes
# them observable from the tracer side: a remote thread that terminates
# the target with a known exit status is the cleanest possible proof that
# the entire injection chain (alloc -> write -> RX -> clone) worked.

.section .text

# ---------------------------------------------------------------------------
# memforge_payload_exit42
#   exit_group(42)
# Used by the integration test: waitpid() must report exit status 42.
#      0: bf 2a 00 00 00        movl $0x2a, %edi
#      5: b8 e7 00 00 00        movl $231, %eax        ; __NR_exit_group
#     a: 0f 05                  syscall
# ---------------------------------------------------------------------------
.globl memforge_payload_exit42_begin
.globl memforge_payload_exit42_end
.type memforge_payload_exit42_begin, @object
.p2align 2
memforge_payload_exit42_begin:
    movl $42, %edi
    movl $231, %eax
    syscall
memforge_payload_exit42_end:
    nop

# ---------------------------------------------------------------------------
# memforge_payload_write_marker
#   *(uint64_t*)(rdi) = rsi; exit_group(0)
#
# Writes a marker into a caller-supplied address (rdi gets arg1 from the
# clone trampoline, rsi gets arg2). Used to prove bidirectional visibility
# of the injected execution without relying on process exit codes.
#      0x48 0x89 0x37            movq %rsi, (%rdi)
#      0x31 0xff                 xorl %edi, %edi
#      0xb8 0xe7 0x00 0x00 0x00  movl $231, %eax
#      0x0f 0x05                 syscall
# ---------------------------------------------------------------------------
.globl memforge_payload_write_begin
.globl memforge_payload_write_end
.type memforge_payload_write_begin, @object
.p2align 2
memforge_payload_write_begin:
    movq %rsi, (%rdi)
    xorl %edi, %edi
    movl $231, %eax
    syscall
memforge_payload_write_end:
    nop

.section .note.GNU-stack,"",@progbits
