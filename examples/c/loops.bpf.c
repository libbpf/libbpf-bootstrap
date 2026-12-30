// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>

char LICENSE[] SEC("license") = "Dual BSD/GPL";

#define ITERATIONS 1000

int my_pid;
int sum;
int repetitions;
bool done;

/* Clang < 13 does not emit the .ksyms BTF needed by kfunc calls. */
const volatile bool unsupported_compiler = __clang_major__ < 13;

SEC("tp/syscalls/sys_enter_getpid")
int handle_getpid(void *ctx)
{
#if __clang_major__ >= 13
	int pid = bpf_get_current_pid_tgid() >> 32;
	int i, total = 0, count = 0;

	if (pid != my_pid)
		return 0;

	/* bpf_for() iterates over a half-open range: [0, ITERATIONS). */
	bpf_for(i, 0, ITERATIONS) {
		total += i;
	}

	/* bpf_repeat() is useful when the iteration number is not needed. */
	bpf_repeat(ITERATIONS) {
		count++;
	}

	sum = total;
	repetitions = count;
	done = true;
#endif
	return 0;
}
